// Package gate is the ordered chain that decides whether an action may run.
//
// The order is not cosmetic. Authorization is checked before scope, scope
// before technique, technique before budget, and approval last — because a
// later checker may only narrow what an earlier one allowed, never widen it.
// Deny dominates: the chain returns the first denial even if a later checker
// would have asked for approval.
//
// Every checker is a pure function of the request and the ledger. Nothing here
// reads the network, consults a model, or trusts the caller's identity: a
// request that says requested_by="operator" is recorded, not believed.
package gate

import (
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"

	"medjed.dev/kernel/internal/action"
	"medjed.dev/kernel/internal/approval"
	"medjed.dev/kernel/internal/decision"
	"medjed.dev/kernel/internal/instrument"
	"medjed.dev/kernel/internal/ledger"
	"medjed.dev/kernel/internal/roe"
	"medjed.dev/kernel/internal/scope"
)

// Lane reports whether the egress plane can carry a class of traffic.
type Lane interface {
	Available(class string) bool
}

// Request is everything the chain may consult.
type Request struct {
	Action    action.Action
	Entry     instrument.Entry
	Policy    *roe.Policy
	Ledger    *ledger.Ledger
	Approvals *approval.Store
	Lane      Lane
	Now       time.Time
	// InFlight is how many executions this engagement already has running.
	InFlight int
}

// Run evaluates the chain and returns one decision.
func Run(r Request) decision.Decision {
	if r.Now.IsZero() {
		r.Now = time.Now().UTC()
	}
	if r.Ledger == nil {
		// Every budget and per-host limit lives in the ledger. Without one the
		// chain cannot know what has already been spent, so it refuses rather
		// than assuming zero.
		d := decision.New(decision.Deny, "budget.ledger",
			"no ledger is configured, so spend cannot be established", r.Action.ID, r.Action.Engagement)
		return d
	}
	checkers := []func() *decision.Decision{
		r.checkAuthorizationWindow,
		r.checkScope,
		r.checkTechnique,
		r.checkProvenance,
		r.checkPorts,
		r.checkDestructive,
		r.checkBudgetActions,
		r.checkBudgetHost,
		r.checkBudgetPrincipal,
		r.checkConcurrency,
		r.checkIdentity,
		r.checkApproval,
	}
	var pending []decision.Decision
	for _, check := range checkers {
		d := check()
		if d == nil {
			continue
		}
		if d.Verdict == decision.Deny {
			return *d
		}
		pending = append(pending, *d)
	}
	if len(pending) > 0 {
		return pending[0]
	}
	return decision.New(decision.Allow, "chain", "every checker passed", r.Action.ID, r.Action.Engagement)
}

func (r Request) deny(checker, format string, args ...any) *decision.Decision {
	d := decision.New(decision.Deny, checker, fmt.Sprintf(format, args...), r.Action.ID, r.Action.Engagement)
	return &d
}

func (r Request) checkAuthorizationWindow() *decision.Decision {
	e := r.Policy.Doc.Engagement
	if r.Now.Before(e.StartsAt) {
		return r.deny("authorization.window", "engagement starts at %s, now is %s",
			e.StartsAt.Format(time.RFC3339), r.Now.Format(time.RFC3339))
	}
	if !r.Now.Before(e.EndsAt) {
		return r.deny("authorization.window", "engagement ended at %s, now is %s",
			e.EndsAt.Format(time.RFC3339), r.Now.Format(time.RFC3339))
	}
	return nil
}

func (r Request) checkScope() *decision.Decision {
	if d := r.checkDestination(r.Action.Target.Host, r.Action.Target.IP, "target"); d != nil {
		return d
	}
	// A manifest may declare a URL parameter the tool contacts. Judging only
	// Action.Target would leave that second destination unchecked: a rule
	// could point the target at an in-scope address and the parameter at an
	// arbitrary one.
	for name, p := range r.Entry.Params {
		if !p.Destination {
			continue
		}
		raw, ok := r.Action.Params[name].(string)
		if !ok || strings.TrimSpace(raw) == "" {
			continue
		}
		host, ip, port, err := parseDestination(raw)
		if err != nil {
			return r.deny("authorization.scope", "parameter %q: %v", name, err)
		}
		if !r.Policy.PortAllowed(port) {
			return r.deny("policy.ports", "parameter %q port %d is not allowed by the RoE", name, port)
		}
		if d := r.checkDestination(host, ip.String(), "parameter "+name); d != nil {
			return d
		}
	}
	return nil
}

// checkDestination judges one name/address pair. A name without an address is
// refused: the gate does not resolve DNS, so the address the runner will use
// has not been judged. Callers that accept hostnames must resolve them and
// pass the result in the action.
func (r Request) checkDestination(name, ipText, what string) *decision.Decision {
	var ip net.IP
	if ipText != "" {
		ip = net.ParseIP(ipText)
		if ip == nil {
			return r.deny("authorization.scope", "%s address %q is not an IP", what, ipText)
		}
	}
	if ip == nil && name != "" {
		ip = net.ParseIP(name)
	}
	if name != "" && ip == nil {
		return r.deny("authorization.scope",
			"%s %q has no resolved address; scope requires both a name and an address", what, name)
	}
	v := scope.Evaluate(r.Policy.Include, r.Policy.Exclude, name, ip)
	if !v.Allowed {
		return r.deny("authorization.scope", "%s", v.Reason)
	}
	return nil
}

// parseDestination reads a URL parameter into the name and address the scope
// checker judges. Only http and https are reachable through these manifests;
// file:, gopher: and similar schemes would read local files or speak another
// protocol without a scope check.
func parseDestination(raw string) (string, net.IP, int, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return "", nil, 0, fmt.Errorf("invalid URL: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return "", nil, 0, fmt.Errorf("scheme %q is not http or https", u.Scheme)
	}
	if u.User != nil {
		return "", nil, 0, fmt.Errorf("URL must not carry credentials")
	}
	host := u.Hostname()
	if host == "" {
		return "", nil, 0, fmt.Errorf("URL has no host")
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return "", nil, 0, fmt.Errorf("host %q is not an IP; pass a resolved address", host)
	}
	port := 80
	if u.Scheme == "https" {
		port = 443
	}
	if p := u.Port(); p != "" {
		number, err := strconv.Atoi(p)
		if err != nil || number < 1 || number > 65535 {
			return "", nil, 0, fmt.Errorf("port %q is out of range", p)
		}
		port = number
	}
	return host, ip, port, nil
}

func (r Request) checkTechnique() *decision.Decision {
	cp := r.Policy.ClassPolicy(r.Action.Kind)
	if !cp.Enabled {
		return r.deny("policy.technique", "technique class %q is not enabled in the RoE", r.Action.Kind)
	}
	if cp.MaxPerHost > 0 && r.Ledger != nil {
		stats, err := r.Ledger.OpenStats(r.Action.Engagement)
		if err != nil {
			return r.deny("policy.technique", "cannot read the ledger: %v", err)
		}
		key := string(r.Action.Kind) + "\x00" + r.host()
		if stats.ByClassHost[key] >= cp.MaxPerHost {
			return r.deny("policy.technique", "class %q already used %d times on %s (limit %d)",
				r.Action.Kind, stats.ByClassHost[key], r.host(), cp.MaxPerHost)
		}
	}
	return nil
}

// checkProvenance enforces the plan-compiler rule: when a class demands it, an
// action may not run on a host until a verify action on that host is recorded as
// allowed. Off by default, so it never narrows a range run; a client engagement
// turns it on for exploit, privesc and lateral.
func (r Request) checkProvenance() *decision.Decision {
	if r.Ledger == nil {
		return nil
	}
	if !r.Policy.ClassPolicy(r.Action.Kind).RequirePriorVerify {
		return nil
	}
	stats, err := r.Ledger.OpenStats(r.Action.Engagement)
	if err != nil {
		return r.deny("policy.provenance", "cannot read the ledger: %v", err)
	}
	if stats.ByClassHost["verify\x00"+r.host()] == 0 {
		return r.deny("policy.provenance",
			"class %q requires a recorded verify on %s first", r.Action.Kind, r.host())
	}
	return nil
}

func (r Request) checkPorts() *decision.Decision {
	if !r.Policy.PortAllowed(r.Action.Target.Port) {
		return r.deny("policy.ports", "port %d is not permitted by the RoE port policy", r.Action.Target.Port)
	}
	return nil
}

func (r Request) checkDestructive() *decision.Decision {
	if r.Action.DestructiveClass != "" {
		ok, why := r.Policy.DestructiveAllowed(r.Action.DestructiveClass)
		if !ok {
			return r.deny("policy.destructive", "%s", why)
		}
	}
	if r.Entry.Reversibility != instrument.Destructive {
		return nil
	}
	if r.Action.DestructiveClass == "" {
		return r.deny("policy.destructive",
			"instrument %q is destructive and the action names no destructive_class", r.Entry.Name)
	}
	return nil
}

func (r Request) checkBudgetActions() *decision.Decision {
	if r.Ledger == nil {
		return nil
	}
	b := r.Policy.Doc.Budgets
	stats, err := r.Ledger.OpenStats(r.Action.Engagement)
	if err != nil {
		return r.deny("budget.actions", "cannot read the ledger: %v", err)
	}
	if b.MaxActions > 0 && stats.Allowed >= b.MaxActions {
		return r.deny("budget.actions", "engagement has spent %d of %d allowed actions", stats.Allowed, b.MaxActions)
	}
	return nil
}

func (r Request) checkBudgetHost() *decision.Decision {
	if r.Ledger == nil {
		return nil
	}
	b := r.Policy.Doc.Budgets
	if b.MaxRequestsPerHost <= 0 {
		return nil
	}
	stats, err := r.Ledger.OpenStats(r.Action.Engagement)
	if err != nil {
		return r.deny("budget.host", "cannot read the ledger: %v", err)
	}
	if stats.ByHost[r.host()] >= b.MaxRequestsPerHost {
		return r.deny("budget.host", "%s already received %d requests (limit %d)",
			r.host(), stats.ByHost[r.host()], b.MaxRequestsPerHost)
	}
	return nil
}

func (r Request) checkBudgetPrincipal() *decision.Decision {
	if r.Ledger == nil || r.Action.Kind != action.KindCredential || r.Action.Principal == "" {
		return nil
	}
	b := r.Policy.Doc.Budgets
	if b.MaxCredentialAttemptsPerPrincipal <= 0 {
		return nil
	}
	stats, err := r.Ledger.OpenStats(r.Action.Engagement)
	if err != nil {
		return r.deny("budget.principal", "cannot read the ledger: %v", err)
	}
	if stats.ByPrincipal[r.Action.Principal] >= b.MaxCredentialAttemptsPerPrincipal {
		return r.deny("budget.principal", "principal %s already spent %d credential attempts (limit %d)",
			r.Action.Principal, stats.ByPrincipal[r.Action.Principal], b.MaxCredentialAttemptsPerPrincipal)
	}
	return nil
}

func (r Request) checkConcurrency() *decision.Decision {
	limit := r.Policy.Doc.Budgets.MaxConcurrent
	if limit > 0 && r.InFlight >= limit {
		return r.deny("budget.concurrency", "%d actions already in flight (limit %d)", r.InFlight, limit)
	}
	return nil
}

func (r Request) checkIdentity() *decision.Decision {
	if !r.Policy.LaneRequired() {
		return nil
	}
	class := ""
	if len(r.Policy.Doc.Identity.LaneClasses) > 0 {
		class = r.Policy.Doc.Identity.LaneClasses[0]
	}
	if r.Lane == nil {
		return r.deny("identity.lane", "the RoE requires the egress plane and none is configured")
	}
	if !r.Lane.Available(class) {
		return r.deny("identity.lane", "the egress plane has no usable %q lane", class)
	}
	return nil
}

func (r Request) checkApproval() *decision.Decision {
	cp := r.Policy.ClassPolicy(r.Action.Kind)
	need := cp.RequiresApproval
	if r.Entry.Reversibility == instrument.Destructive && r.Policy.Doc.Approvals.Required {
		need = true
	}
	if !need {
		return nil
	}
	if r.Approvals == nil {
		d := decision.New(decision.RequireApproval, "approval.required",
			"the RoE requires a recorded approval and no approval store is configured",
			r.Action.ID, r.Action.Engagement)
		return &d
	}
	digest := r.Action.Digest()
	g, ok := r.Approvals.Find(r.Action.Engagement, r.Action.ID, digest, string(r.Action.Kind), r.host(), r.Now)
	if !ok {
		d := decision.New(decision.RequireApproval, "approval.required",
			"no valid grant for this action or its technique class", r.Action.ID, r.Action.Engagement)
		d.Detail = map[string]string{"action_digest": digest, "kind": string(r.Action.Kind)}
		return &d
	}
	_ = g
	return nil
}

func (r Request) host() string {
	if r.Action.Target.Host != "" {
		return strings.ToLower(strings.TrimSuffix(r.Action.Target.Host, "."))
	}
	return r.Action.Target.IP
}
