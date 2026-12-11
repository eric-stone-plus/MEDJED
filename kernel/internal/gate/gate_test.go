package gate_test

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"medjed.dev/kernel/internal/action"
	"medjed.dev/kernel/internal/approval"
	"medjed.dev/kernel/internal/decision"
	"medjed.dev/kernel/internal/gate"
	"medjed.dev/kernel/internal/instrument"
	"medjed.dev/kernel/internal/ledger"
	"medjed.dev/kernel/internal/roe"
	"medjed.dev/kernel/internal/testutil"
)

type fakeLane struct{ ok bool }

func (f fakeLane) Available(string) bool { return f.ok }

var (
	exploitEntry = instrument.Entry{
		Name: "exploit-runner", Kinds: []action.Kind{action.KindExploit},
		Reversibility: instrument.Write, Params: map[string]instrument.Param{},
	}
	destructiveEntry = instrument.Entry{
		Name: "wiper", Kinds: []action.Kind{action.KindExploit},
		Reversibility: instrument.Destructive, Params: map[string]instrument.Param{},
	}
)

func base(t *testing.T) gate.Request {
	t.Helper()
	led, err := ledger.Open(filepath.Join(t.TempDir(), "ledger.jsonl"))
	if err != nil {
		t.Fatalf("open ledger: %v", err)
	}
	return gate.Request{
		Action: testutil.Action(),
		Entry:  instrument.Registry["nmap"],
		Policy: testutil.Policy(t),
		Ledger: led,
		Now:    testutil.Now,
	}
}

func spend(t *testing.T, led *ledger.Ledger, n int, kind, host, principal string) {
	t.Helper()
	for i := 0; i < n; i++ {
		if _, err := led.Append(ledger.Record{
			Engagement: "acme-q4",
			ActionID:   fmt.Sprintf("spent-%03d", i),
			Phase:      ledger.PhaseDecision,
			Verdict:    "allow",
			Kind:       kind,
			Host:       host,
			Principal:  principal,
			Build:      "test",
		}); err != nil {
			t.Fatalf("spend: %v", err)
		}
	}
}

func grant(t *testing.T, a action.Action, at time.Time, ttl time.Duration) *approval.Store {
	t.Helper()
	st, err := approval.Open(filepath.Join(t.TempDir(), "approvals.jsonl"))
	if err != nil {
		t.Fatalf("open approvals: %v", err)
	}
	if err := st.Add(approval.Grant{
		Engagement: a.Engagement, Scope: approval.ScopeAction, ActionID: a.ID, ActionDigest: a.Digest(),
		By: "operator", At: at, ExpiresAt: at.Add(ttl), Note: "test",
	}); err != nil {
		t.Fatalf("add grant: %v", err)
	}
	return st
}

func grantClass(t *testing.T, engagement string, kind action.Kind, at time.Time, ttl time.Duration) *approval.Store {
	t.Helper()
	st, err := approval.Open(filepath.Join(t.TempDir(), "approvals.jsonl"))
	if err != nil {
		t.Fatalf("open approvals: %v", err)
	}
	if err := st.Add(approval.Grant{
		Engagement: engagement, Scope: approval.ScopeClass, Kind: string(kind),
		By: "operator", At: at, ExpiresAt: at.Add(ttl), Note: "class grant",
	}); err != nil {
		t.Fatalf("add class grant: %v", err)
	}
	return st
}

func TestAllowsAnInScopeRead(t *testing.T) {
	d := gate.Run(base(t))
	if d.Verdict != decision.Allow {
		t.Fatalf("want allow, got %s", d.String())
	}
	if d.Checker != "chain" {
		t.Fatalf("an allow should come from the chain, got %q", d.Checker)
	}
}

func TestRefusesBeforeTheWindowOpens(t *testing.T) {
	r := base(t)
	r.Now = r.Policy.Doc.Engagement.StartsAt.Add(-time.Minute)
	d := gate.Run(r)
	if d.Verdict != decision.Deny || d.Checker != "authorization.window" {
		t.Fatalf("want authorization.window deny, got %s", d.String())
	}
}

func TestRefusesAtTheClosingInstant(t *testing.T) {
	r := base(t)
	r.Now = r.Policy.Doc.Engagement.EndsAt
	d := gate.Run(r)
	if d.Verdict != decision.Deny || d.Checker != "authorization.window" {
		t.Fatalf("the closing instant must already be closed, got %s", d.String())
	}
}

func TestRefusesAnOutOfScopeName(t *testing.T) {
	r := base(t)
	r.Action.Target.Host = "evil.example"
	r.Action.Target.IP = "10.20.0.10"
	d := gate.Run(r)
	if d.Verdict != decision.Deny || d.Checker != "authorization.scope" {
		t.Fatalf("want scope deny, got %s", d.String())
	}
}

func TestRefusesAnAddressOutsideScopeEvenWhenTheNameIsInside(t *testing.T) {
	r := base(t)
	r.Action.Target.IP = "192.0.2.7"
	d := gate.Run(r)
	if d.Verdict != decision.Deny || !strings.Contains(d.Reason, "resolves") {
		t.Fatalf("a name must not launder an address, got %s", d.String())
	}
}

func TestRefusesANameWithoutAnAddress(t *testing.T) {
	r := base(t)
	r.Action.Target.IP = ""
	d := gate.Run(r)
	if d.Verdict != decision.Deny || d.Checker != "authorization.scope" {
		t.Fatalf("a name the gate cannot resolve must be denied, got %s", d.String())
	}
	if !strings.Contains(d.Reason, "no resolved address") {
		t.Fatalf("the reason should say the address is missing, got %q", d.Reason)
	}
}

func TestRefusesADestinationParameterOutsideScope(t *testing.T) {
	r := base(t)
	r.Entry = instrument.Entry{
		Name: "ssrf-runner", Kinds: []action.Kind{action.KindProbe},
		Reversibility: instrument.Read,
		Params: map[string]instrument.Param{
			"target_url": {Kind: instrument.ParamString, Destination: true},
		},
	}
	r.Action.Instrument = "ssrf-runner"
	r.Action.Params = map[string]any{"target_url": "http://192.0.2.7/"}
	d := gate.Run(r)
	if d.Verdict != decision.Deny || d.Checker != "authorization.scope" {
		t.Fatalf("a second destination must be judged, got %s", d.String())
	}
}

func TestAllowsADestinationParameterInsideScope(t *testing.T) {
	r := base(t)
	r.Entry = instrument.Entry{
		Name: "ssrf-runner", Kinds: []action.Kind{action.KindProbe},
		Reversibility: instrument.Read,
		Params: map[string]instrument.Param{
			"target_url": {Kind: instrument.ParamString, Destination: true},
		},
	}
	r.Action.Instrument = "ssrf-runner"
	r.Action.Params = map[string]any{"target_url": "https://10.20.0.10/"}
	d := gate.Run(r)
	if d.Verdict != decision.Allow {
		t.Fatalf("an in-scope destination must be allowed, got %s", d.String())
	}
}

func TestRefusesANonHTTPSDestination(t *testing.T) {
	r := base(t)
	r.Entry = instrument.Entry{
		Name: "ssrf-runner", Kinds: []action.Kind{action.KindProbe},
		Reversibility: instrument.Read,
		Params: map[string]instrument.Param{
			"target_url": {Kind: instrument.ParamString, Destination: true},
		},
	}
	r.Action.Instrument = "ssrf-runner"
	r.Action.Params = map[string]any{"target_url": "file:///etc/passwd"}
	d := gate.Run(r)
	if d.Verdict != decision.Deny || d.Checker != "authorization.scope" {
		t.Fatalf("a file: destination must be denied, got %s", d.String())
	}
}

func TestRefusesAnExcludedHost(t *testing.T) {
	r := base(t)
	r.Action.Target.Host = "billing.acme.test"
	d := gate.Run(r)
	if d.Verdict != decision.Deny || d.Checker != "authorization.scope" {
		t.Fatalf("want scope deny, got %s", d.String())
	}
	if !strings.Contains(d.Reason, "exclude") {
		t.Fatalf("the reason should name the exclusion, got %q", d.Reason)
	}
}

func TestRefusesADisabledTechnique(t *testing.T) {
	r := base(t)
	r.Action.Kind = action.KindPrivesc
	d := gate.Run(r)
	if d.Verdict != decision.Deny || d.Checker != "policy.technique" {
		t.Fatalf("want technique deny, got %s", d.String())
	}
}

func TestRefusesAPortOutsideThePolicy(t *testing.T) {
	r := base(t)
	r.Action.Target.Port = 8080
	d := gate.Run(r)
	if d.Verdict != decision.Deny || d.Checker != "policy.ports" {
		t.Fatalf("want port deny, got %s", d.String())
	}
}

func TestDestructiveNeedsAClass(t *testing.T) {
	r := base(t)
	r.Entry = destructiveEntry
	r.Action.Kind = action.KindExploit
	d := gate.Run(r)
	if d.Verdict != decision.Deny || d.Checker != "policy.destructive" {
		t.Fatalf("a destructive instrument without a class must be refused, got %s", d.String())
	}
}

func TestDestructiveClassMustBeAllowed(t *testing.T) {
	r := base(t)
	r.Entry = destructiveEntry
	r.Action.Kind = action.KindExploit
	r.Action.DestructiveClass = "data-loss"
	d := gate.Run(r)
	if d.Verdict != decision.Deny || d.Checker != "policy.destructive" {
		t.Fatalf("a denied class must be refused, got %s", d.String())
	}
}

func TestDestructiveClassAllowedStillNeedsApproval(t *testing.T) {
	r := base(t)
	r.Entry = destructiveEntry
	r.Action.Kind = action.KindExploit
	r.Action.DestructiveClass = "reversible-write"
	d := gate.Run(r)
	if d.Verdict != decision.RequireApproval {
		t.Fatalf("an allowed destructive class still needs the human gate, got %s", d.String())
	}
}

func TestApprovalTurnsTheSameActionIntoAnAllow(t *testing.T) {
	r := base(t)
	r.Entry = destructiveEntry
	r.Action.Kind = action.KindExploit
	r.Action.DestructiveClass = "reversible-write"
	r.Approvals = grant(t, r.Action, testutil.Now.Add(-time.Minute), time.Hour)
	if d := gate.Run(r); d.Verdict != decision.Allow {
		t.Fatalf("a valid grant should allow, got %s", d.String())
	}
}

func TestApprovalIsBoundToTheActionDigest(t *testing.T) {
	r := base(t)
	r.Entry = destructiveEntry
	r.Action.Kind = action.KindExploit
	r.Action.DestructiveClass = "reversible-write"

	approved := r.Action
	approved.Params = map[string]any{"profile": "full-tcp"}
	r.Approvals = grant(t, approved, testutil.Now.Add(-time.Minute), time.Hour)

	d := gate.Run(r)
	if d.Verdict != decision.RequireApproval {
		t.Fatalf("a grant for different content must not authorize this action, got %s", d.String())
	}
}

func TestApprovalExpires(t *testing.T) {
	r := base(t)
	r.Entry = destructiveEntry
	r.Action.Kind = action.KindExploit
	r.Action.DestructiveClass = "reversible-write"
	r.Approvals = grant(t, r.Action, testutil.Now.Add(-2*time.Hour), time.Hour)
	d := gate.Run(r)
	if d.Verdict != decision.RequireApproval {
		t.Fatalf("an expired grant is no grant, got %s", d.String())
	}
}

func TestDenyDominatesARequireApproval(t *testing.T) {
	r := base(t)
	r.Entry = exploitEntry
	r.Action.Kind = action.KindExploit
	r.Action.Target.Host = "evil.example"
	r.Action.Target.IP = ""
	d := gate.Run(r)
	if d.Verdict != decision.Deny {
		t.Fatalf("a denial must dominate a pending approval, got %s", d.String())
	}
}

func TestBudgetActionsExhausted(t *testing.T) {
	r := base(t)
	spend(t, r.Ledger, r.Policy.Doc.Budgets.MaxActions, "probe", "other.acme.test", "")
	d := gate.Run(r)
	if d.Verdict != decision.Deny || d.Checker != "budget.actions" {
		t.Fatalf("want budget.actions deny, got %s", d.String())
	}
}

func TestBudgetPerHostExhausted(t *testing.T) {
	r := base(t)
	spend(t, r.Ledger, r.Policy.Doc.Budgets.MaxRequestsPerHost, "probe", "app.acme.test", "")
	d := gate.Run(r)
	if d.Verdict != decision.Deny || d.Checker != "budget.host" {
		t.Fatalf("want budget.host deny, got %s", d.String())
	}
}

func TestBudgetPerPrincipalExhausted(t *testing.T) {
	r := base(t)
	r.Entry = instrument.Registry["hydra"]
	r.Action.Instrument = "hydra"
	r.Action.Kind = action.KindCredential
	r.Action.Target.Port = 22
	r.Action.Principal = "svc-deploy"
	r.Action.Params = map[string]any{
		"service": "ssh", "userlist": "users.txt", "passlist": "pass.txt",
	}
	spend(t, r.Ledger, r.Policy.Doc.Budgets.MaxCredentialAttemptsPerPrincipal, "credential", "app.acme.test", "svc-deploy")
	d := gate.Run(r)
	if d.Verdict != decision.Deny || d.Checker != "budget.principal" {
		t.Fatalf("want budget.principal deny, got %s", d.String())
	}
}

func TestClassPerHostLimitCountsOnlyThatClass(t *testing.T) {
	r := base(t)
	r.Entry = instrument.Registry["hydra"]
	r.Action.Instrument = "hydra"
	r.Action.Kind = action.KindCredential
	r.Action.Target.Port = 22
	r.Action.Params = map[string]any{
		"service": "ssh", "userlist": "users.txt", "passlist": "pass.txt",
	}
	// Spend the class limit on credential, plus a pile of probes on the same
	// host: the probes must not count toward the credential class limit.
	spend(t, r.Ledger, 3, "credential", "app.acme.test", "")
	spend(t, r.Ledger, 5, "probe", "app.acme.test", "")
	d := gate.Run(r)
	if d.Verdict != decision.Deny || d.Checker != "policy.technique" {
		t.Fatalf("want technique deny after the class limit, got %s", d.String())
	}
}

func TestConcurrencyLimit(t *testing.T) {
	r := base(t)
	r.InFlight = r.Policy.Doc.Budgets.MaxConcurrent
	d := gate.Run(r)
	if d.Verdict != decision.Deny || d.Checker != "budget.concurrency" {
		t.Fatalf("want concurrency deny, got %s", d.String())
	}
}

func TestLaneRequiredButNotConfigured(t *testing.T) {
	r := base(t)
	r.Policy.Doc.Identity.RequireLane = true
	d := gate.Run(r)
	if d.Verdict != decision.Deny || d.Checker != "identity.lane" {
		t.Fatalf("a required lane that does not exist must fail closed, got %s", d.String())
	}
}

func TestLaneRequiredButUnavailable(t *testing.T) {
	r := base(t)
	r.Policy.Doc.Identity.RequireLane = true
	r.Lane = fakeLane{ok: false}
	d := gate.Run(r)
	if d.Verdict != decision.Deny || d.Checker != "identity.lane" {
		t.Fatalf("want lane deny, got %s", d.String())
	}
}

func TestLaneAvailableAllows(t *testing.T) {
	r := base(t)
	r.Policy.Doc.Identity.RequireLane = true
	r.Lane = fakeLane{ok: true}
	if d := gate.Run(r); d.Verdict != decision.Allow {
		t.Fatalf("want allow through a healthy lane, got %s", d.String())
	}
}

func TestMissingLedgerFailsClosed(t *testing.T) {
	r := base(t)
	r.Ledger = nil
	d := gate.Run(r)
	if d.Verdict != decision.Deny || d.Checker != "budget.ledger" {
		t.Fatalf("without a ledger the chain cannot know what was spent and must refuse, got %s", d.String())
	}
}

func TestUnreadableLedgerFailsClosed(t *testing.T) {
	r := base(t)
	spend(t, r.Ledger, 1, "probe", "other.acme.test", "")
	// Remove the ledger's directory after it has a record: OpenStats will
	// fail to read, and the checker must deny rather than assume zero spend.
	if err := os.RemoveAll(filepath.Dir(r.Ledger.Path())); err != nil {
		t.Fatal(err)
	}
	d := gate.Run(r)
	if d.Verdict != decision.Deny {
		t.Fatalf("an unreadable ledger must fail closed, got %s", d.String())
	}
}

func exploitRequest(t *testing.T, policy *roe.Policy) gate.Request {
	t.Helper()
	r := base(t)
	r.Policy = policy
	r.Entry = exploitEntry
	r.Action = testutil.Mutate(func(a *action.Action) {
		a.Instrument = "exploit-runner"
		a.Kind = action.KindExploit
		a.Params = map[string]any{}
	})
	return r
}

func TestPriorVerifyIsOffByDefault(t *testing.T) {
	pol := testutil.Policy(t, func(d *roe.Document) {
		d.Approvals.Required = false
		d.Techniques.Classes[action.KindExploit] = roe.ClassPolicy{Enabled: true}
	})
	r := exploitRequest(t, pol)
	if d := gate.Run(r); d.Verdict != decision.Allow {
		t.Fatalf("a range profile must not require prior verification: %s", d.String())
	}
}

func TestPriorVerifyDeniesUntilAVerifyIsRecorded(t *testing.T) {
	pol := testutil.Policy(t, func(d *roe.Document) {
		d.Approvals.Required = false
		d.Techniques.Classes[action.KindExploit] = roe.ClassPolicy{Enabled: true, RequirePriorVerify: true}
	})
	r := exploitRequest(t, pol)
	d := gate.Run(r)
	if d.Verdict != decision.Deny || d.Checker != "policy.provenance" {
		t.Fatalf("want a provenance denial, got %s", d.String())
	}
	// A verify on another host must not satisfy it.
	spend(t, r.Ledger, 1, "verify", "db.acme.test", "")
	if d := gate.Run(r); d.Checker != "policy.provenance" {
		t.Fatalf("another host's verify must not count, got %s", d.String())
	}
	spend(t, r.Ledger, 1, "verify", "app.acme.test", "")
	if d := gate.Run(r); d.Verdict != decision.Allow {
		t.Fatalf("a verify on the same host should satisfy the rule, got %s", d.String())
	}
}
