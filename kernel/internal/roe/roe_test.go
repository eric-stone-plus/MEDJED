package roe_test

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"medjed.dev/kernel/internal/action"
	"medjed.dev/kernel/internal/instrument"
	"medjed.dev/kernel/internal/roe"
	"medjed.dev/kernel/internal/testutil"
)

func parse(t *testing.T, mutate func(*roe.Document)) (*roe.Policy, error) {
	t.Helper()
	doc := testutil.Document()
	if mutate != nil {
		mutate(&doc)
	}
	return roe.Parse(testutil.Bytes(t, doc))
}

func TestParseAcceptsACompleteDocument(t *testing.T) {
	pol, err := parse(t, nil)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if pol.Doc.Engagement.ID != "acme-q4" {
		t.Fatalf("engagement id = %q", pol.Doc.Engagement.ID)
	}
	if len(pol.Include) != 2 || len(pol.Exclude) != 2 {
		t.Fatalf("compiled matchers: %d include, %d exclude", len(pol.Include), len(pol.Exclude))
	}
	if pol.Digest == "" {
		t.Fatal("a parsed policy must carry a digest")
	}
}

func TestZeroActionBudgetMeansNoCeiling(t *testing.T) {
	pol, err := parse(t, func(d *roe.Document) { d.Budgets.MaxActions = 0 })
	if err != nil {
		t.Fatalf("0 must mean no ceiling, not an invalid budget: %v", err)
	}
	if pol.Doc.Budgets.MaxActions != 0 {
		t.Fatalf("max_actions = %d", pol.Doc.Budgets.MaxActions)
	}
}

func TestParseRefusesUnknownTopLevelFields(t *testing.T) {
	var m map[string]any
	if err := json.Unmarshal(testutil.Bytes(t, testutil.Document()), &m); err != nil {
		t.Fatal(err)
	}
	m["allow_everything"] = true
	if _, err := roe.Parse(testutil.Bytes(t, m)); err == nil {
		t.Fatal("an unknown top-level key must be refused")
	}
}

func TestParseRefusesTrailingData(t *testing.T) {
	raw := append(testutil.Bytes(t, testutil.Document()), []byte("\n{}\n")...)
	if _, err := roe.Parse(raw); err == nil {
		t.Fatal("two documents in one file must be refused")
	}
}

func TestValidateRefusals(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*roe.Document)
		want   string
	}{
		{"schema version", func(d *roe.Document) { d.SchemaVersion = 2 }, "schema_version"},
		{"engagement id", func(d *roe.Document) { d.Engagement.ID = "ACME" }, "engagement id"},
		{"authorization ref", func(d *roe.Document) { d.Engagement.AuthorizationRef = "" }, "authorization_ref"},
		{"missing start", func(d *roe.Document) { d.Engagement.StartsAt = time.Time{} }, "starts_at and ends_at"},
		{"backwards window", func(d *roe.Document) {
			d.Engagement.EndsAt = d.Engagement.StartsAt.Add(-time.Hour)
		}, "ends_at must be after"},
		{"empty scope", func(d *roe.Document) { d.Scope.Include = nil }, "scope.include is empty"},
		{"negative per-host", func(d *roe.Document) {
			d.Techniques.Classes[action.KindProbe] = roe.ClassPolicy{Enabled: true, MaxPerHost: -1}
		}, "max_per_host"},
		{"unknown class", func(d *roe.Document) {
			d.Techniques.Classes[action.Kind("rce")] = roe.ClassPolicy{Enabled: true}
		}, "unknown class"},
		{"negative action budget", func(d *roe.Document) { d.Budgets.MaxActions = -1 }, "max_actions"},
		{"zero concurrency", func(d *roe.Document) { d.Budgets.MaxConcurrent = 0 }, "max_concurrent"},
		{"amendment without author", func(d *roe.Document) {
			d.Amendments = []roe.Amendment{{At: testutil.Now, Reason: "widened"}}
		}, "every amendment"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := parse(t, tc.mutate)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("want error containing %q, got %v", tc.want, err)
			}
		})
	}
}

func TestPortAllowed(t *testing.T) {
	pol, err := parse(t, func(d *roe.Document) {
		d.Scope.Ports = roe.PortPolicy{Allow: []int{80, 443}, Deny: []int{443}, DenyAllElse: true}
	})
	if err != nil {
		t.Fatal(err)
	}
	cases := map[int]bool{0: true, 80: true, 443: false, 8080: false}
	for port, want := range cases {
		if got := pol.PortAllowed(port); got != want {
			t.Errorf("PortAllowed(%d) = %v, want %v", port, got, want)
		}
	}
}

func TestPortPolicyWithoutAllowListDeniesOnlyWhenAsked(t *testing.T) {
	pol, err := parse(t, func(d *roe.Document) {
		d.Scope.Ports = roe.PortPolicy{Deny: []int{22}}
	})
	if err != nil {
		t.Fatal(err)
	}
	if pol.PortAllowed(22) {
		t.Fatal("a denied port must be refused")
	}
	if !pol.PortAllowed(9999) {
		t.Fatal("with no allow list and no deny_all_else, other ports stay open")
	}
}

func TestDestructiveAllowed(t *testing.T) {
	pol, err := parse(t, nil)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		class string
		want  bool
	}{
		{"reversible-write", true},
		{"data-loss", false},
		{"unlisted", false}, // default_deny
	}
	for _, tc := range cases {
		got, why := pol.DestructiveAllowed(tc.class)
		if got != tc.want {
			t.Errorf("DestructiveAllowed(%q) = %v (%s), want %v", tc.class, got, why, tc.want)
		}
	}
}

func TestMissingClassIsDisabled(t *testing.T) {
	pol, err := parse(t, nil)
	if err != nil {
		t.Fatal(err)
	}
	if pol.ClassPolicy(action.KindExfiltrate).Enabled {
		t.Fatal("a class absent from the document must be disabled")
	}
	if !pol.ClassPolicy(action.KindProbe).Enabled {
		t.Fatal("a declared class must be enabled")
	}
}

func TestLaneRequiredOnlyByPolicy(t *testing.T) {
	pol, err := parse(t, nil)
	if err != nil {
		t.Fatal(err)
	}
	if pol.LaneRequired() {
		t.Fatal("the fixture does not require a lane")
	}
	// An instrument's preference must not gate: a lab session with no egress
	// plane keeps its whole toolkit.
	if !instrument.Registry["httpx"].PrefersLane {
		t.Fatal("httpx is expected to prefer the lane in the registry")
	}
	pol.Doc.Identity.RequireLane = true
	if !pol.LaneRequired() {
		t.Fatal("an engagement that requires the lane must require it")
	}
}

func TestDigestIsStableAcrossFormatting(t *testing.T) {
	doc := testutil.Document()
	compact, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	pretty, err := json.MarshalIndent(doc, "", "    ")
	if err != nil {
		t.Fatal(err)
	}
	a, err := roe.Parse(compact)
	if err != nil {
		t.Fatal(err)
	}
	b, err := roe.Parse(pretty)
	if err != nil {
		t.Fatal(err)
	}
	if a.Digest != b.Digest {
		t.Fatalf("formatting must not change the digest: %s vs %s", a.Digest, b.Digest)
	}
}

func TestDigestChangesOnSemanticEdit(t *testing.T) {
	before, err := parse(t, nil)
	if err != nil {
		t.Fatal(err)
	}
	after, err := parse(t, func(d *roe.Document) { d.Scope.Include = append(d.Scope.Include, "10.30.0.0/24") })
	if err != nil {
		t.Fatal(err)
	}
	if before.Digest == after.Digest {
		t.Fatal("widening the scope must change the digest, or a seal cannot prove which terms applied")
	}
}

func TestSummaryNamesTheAuthorization(t *testing.T) {
	pol, err := parse(t, nil)
	if err != nil {
		t.Fatal(err)
	}
	s := pol.Summary()
	for _, want := range []string{"acme-q4", "SOW-2026-14", "budgets", "digest"} {
		if !strings.Contains(s, want) {
			t.Errorf("summary is missing %q:\n%s", want, s)
		}
	}
}
