// Package roe is the rules-of-engagement document and its compiled form.
//
// The RoE is deliberately wide. A narrow gate that only answers "is this host
// in scope" leaves the operator to police time windows, technique classes,
// credential budgets, destructive classes, identity and evidence by habit.
// Every one of those becomes a checker, and every checker is data in this
// document rather than code, so an engagement can be narrowed without a build
// and widened only by an amendment that is recorded.
//
// What the document cannot do is change itself. The kernel loads it once,
// compiles it, and keeps the digest. Amendments are append-only entries that
// were written before the engagement started; an amendment after the fact is a
// different engagement, not an edit.
package roe

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
	"time"

	"medjed.dev/kernel/internal/action"
	"medjed.dev/kernel/internal/scope"
)

// SchemaVersion is the only accepted version.
const SchemaVersion = 1

// Document is the engagement's terms.
type Document struct {
	SchemaVersion int          `json:"schema_version"`
	Engagement    Engagement   `json:"engagement"`
	Scope         Scope        `json:"scope"`
	Techniques    Techniques   `json:"techniques"`
	Budgets       Budgets      `json:"budgets"`
	Destructive   Destructive  `json:"destructive"`
	Identity      Identity     `json:"identity"`
	Evidence      EvidenceRule `json:"evidence"`
	Approvals     Approvals    `json:"approvals"`
	Amendments    []Amendment  `json:"amendments,omitempty"`
}

// Engagement is who authorized what, for how long.
type Engagement struct {
	ID               string    `json:"id"`
	Client           string    `json:"client"`
	AuthorizationRef string    `json:"authorization_ref"`
	Operator         string    `json:"operator"`
	StartsAt         time.Time `json:"starts_at"`
	EndsAt           time.Time `json:"ends_at"`
	Timezone         string    `json:"timezone"`
}

// Scope is where the engagement may touch.
type Scope struct {
	// Include entries are CIDR ("10.0.0.0/24"), host ("api.example.com"), or
	// ASN ("asn:AS15169"). A bare domain matches the domain and its subdomains
	// at a label boundary; it never matches a suffix inside a longer label.
	Include []string `json:"include"`
	// Exclude is checked after include and always wins.
	Exclude []string `json:"exclude"`
	// Ports constrains the destination port. An empty policy means "any port
	// the technique needs", which is what most engagements intend.
	Ports PortPolicy `json:"ports"`
	// MaxRedirects bounds a follow. Zero means do not follow.
	MaxRedirects int `json:"max_redirects"`
	// FollowCertificateSAN allows a redirect whose certificate names a
	// different in-scope host. Off by default: a SAN is a claim by the target.
	FollowCertificateSAN bool `json:"follow_certificate_san"`
	// MaxDepth bounds crawl depth.
	MaxDepth int `json:"max_depth"`
}

// PortPolicy is an allow/deny list over destination ports.
type PortPolicy struct {
	Allow       []int `json:"allow,omitempty"`
	Deny        []int `json:"deny,omitempty"`
	DenyAllElse bool  `json:"deny_all_else"`
}

// Techniques is the per-kind policy. A kind missing from Classes is disabled.
type Techniques struct {
	Classes map[action.Kind]ClassPolicy `json:"classes"`
}

// ClassPolicy is one technique class.
type ClassPolicy struct {
	Enabled          bool `json:"enabled"`
	RequiresApproval bool `json:"requires_approval"`
	MaxPerHost       int  `json:"max_per_host"`
	// RequirePriorVerify refuses this class on a host until a verify action on
	// the same host is recorded as allowed. It is off by default: a range run
	// keeps its whole surface, a client engagement can demand evidence before
	// exploitation.
	RequirePriorVerify bool `json:"require_prior_verify,omitempty"`
}

// Budgets bounds volume.
type Budgets struct {
	MaxActions                        int `json:"max_actions"`
	MaxRequestsPerHost                int `json:"max_requests_per_host"`
	MaxCredentialAttemptsPerPrincipal int `json:"max_credential_attempts_per_principal"`
	MaxConcurrent                     int `json:"max_concurrent"`
	// LockoutAware makes the credential checker refuse a principal that has
	// already produced lockout evidence in the ledger.
	LockoutAware bool `json:"lockout_aware"`
}

// Destructive bounds irreversible work.
type Destructive struct {
	// DefaultDeny refuses any destructive class not listed in Allowed.
	DefaultDeny bool     `json:"default_deny"`
	Allowed     []string `json:"allowed,omitempty"`
	Denied      []string `json:"denied,omitempty"`
}

// Identity constrains where traffic may originate.
type Identity struct {
	RequireLane        bool     `json:"require_lane"`
	LaneClasses        []string `json:"lane_classes,omitempty"`
	AllowedSourceCIDRs []string `json:"allowed_source_cidrs,omitempty"`
}

// EvidenceRule says what the engagement must retain.
type EvidenceRule struct {
	CaptureRequests  bool `json:"capture_requests"`
	CaptureResponses bool `json:"capture_responses"`
	RetentionDays    int  `json:"retention_days"`
	SealRequired     bool `json:"seal_required"`
}

// Approvals is who may authorize a gated action.
type Approvals struct {
	Required   bool     `json:"required"`
	Approvers  []string `json:"approvers"`
	Channel    string   `json:"channel"`
	TTLMinutes int      `json:"ttl_minutes"`
}

// Amendment is one recorded change to the terms.
type Amendment struct {
	At     time.Time `json:"at"`
	By     string    `json:"by"`
	Reason string    `json:"reason"`
	// Changes are human-readable statements; the chain hashes them so a later
	// edit to the narrative is visible.
	Changes []string `json:"changes"`
}

// Policy is the compiled document.
type Policy struct {
	Doc    Document
	Digest string
	// Include and Exclude are compiled matchers.
	Include []scope.Matcher
	Exclude []scope.Matcher
	// SourceCIDRs is the compiled identity allowlist.
	SourceCIDRs []scope.Matcher
}

// Load reads, validates, and compiles a document.
func Load(path string) (*Policy, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("roe: %w", err)
	}
	return Parse(b)
}

// Parse compiles a document from bytes.
func Parse(b []byte) (*Policy, error) {
	var d Document
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&d); err != nil {
		return nil, fmt.Errorf("roe: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, fmt.Errorf("roe: trailing data after the document")
	}
	if err := d.Validate(); err != nil {
		return nil, err
	}
	p := &Policy{Doc: d, Digest: digestOf(b)}
	for _, s := range d.Scope.Include {
		m, err := scope.Compile(s)
		if err != nil {
			return nil, fmt.Errorf("roe: scope include %q: %w", s, err)
		}
		p.Include = append(p.Include, m)
	}
	for _, s := range d.Scope.Exclude {
		m, err := scope.Compile(s)
		if err != nil {
			return nil, fmt.Errorf("roe: scope exclude %q: %w", s, err)
		}
		p.Exclude = append(p.Exclude, m)
	}
	for _, s := range d.Identity.AllowedSourceCIDRs {
		m, err := scope.Compile(s)
		if err != nil {
			return nil, fmt.Errorf("roe: identity source cidr %q: %w", s, err)
		}
		p.SourceCIDRs = append(p.SourceCIDRs, m)
	}
	return p, nil
}

func digestOf(b []byte) string {
	// Hash the parsed-and-reencoded form so formatting churn does not change
	// the digest but a semantic edit always does.
	var v any
	if err := json.Unmarshal(b, &v); err != nil {
		sum := sha256.Sum256(b)
		return hex.EncodeToString(sum[:])
	}
	canon, err := json.Marshal(v)
	if err != nil {
		canon = b
	}
	sum := sha256.Sum256(canon)
	return hex.EncodeToString(sum[:])
}

var engagementIDPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{2,63}$`)

// Validate enforces the document's own invariants. A document that cannot be
// judged is refused at load, not at the first action.
func (d Document) Validate() error {
	if d.SchemaVersion != SchemaVersion {
		return fmt.Errorf("roe: schema_version %d, want %d", d.SchemaVersion, SchemaVersion)
	}
	if !engagementIDPattern.MatchString(d.Engagement.ID) {
		return fmt.Errorf("roe: engagement id %q must match %s", d.Engagement.ID, engagementIDPattern)
	}
	if strings.TrimSpace(d.Engagement.AuthorizationRef) == "" {
		return fmt.Errorf("roe: authorization_ref is required — an engagement without a named authorization is not authorized")
	}
	if d.Engagement.EndsAt.IsZero() || d.Engagement.StartsAt.IsZero() {
		return fmt.Errorf("roe: starts_at and ends_at are required")
	}
	if !d.Engagement.EndsAt.After(d.Engagement.StartsAt) {
		return fmt.Errorf("roe: ends_at must be after starts_at")
	}
	if len(d.Scope.Include) == 0 {
		return fmt.Errorf("roe: scope.include is empty — an engagement that authorizes nothing cannot run")
	}
	for _, c := range d.Techniques.Classes {
		if c.MaxPerHost < 0 {
			return fmt.Errorf("roe: techniques: max_per_host must not be negative")
		}
	}
	for k := range d.Techniques.Classes {
		if !k.Valid() {
			return fmt.Errorf("roe: techniques: unknown class %q", k)
		}
	}
	if d.Budgets.MaxActions < 0 {
		return fmt.Errorf("roe: budgets.max_actions must not be negative (0 means no ceiling)")
	}
	if d.Budgets.MaxConcurrent <= 0 {
		return fmt.Errorf("roe: budgets.max_concurrent must be positive")
	}
	if d.Destructive.DefaultDeny && len(d.Destructive.Allowed) == 0 && d.Approvals.Required {
		// Not an error: the engagement simply authorizes no destructive class.
		_ = d
	}
	for _, a := range d.Amendments {
		if a.At.IsZero() || strings.TrimSpace(a.By) == "" || strings.TrimSpace(a.Reason) == "" {
			return fmt.Errorf("roe: every amendment needs at, by and reason")
		}
	}
	return nil
}

// ClassPolicy returns the policy for a kind. A missing class is disabled, which
// is the fail-closed default.
func (p *Policy) ClassPolicy(k action.Kind) ClassPolicy {
	if p.Doc.Techniques.Classes == nil {
		return ClassPolicy{}
	}
	return p.Doc.Techniques.Classes[k]
}

// PortAllowed reports whether the destination port is permitted.
func (p *Policy) PortAllowed(port int) bool {
	pp := p.Doc.Scope.Ports
	if port == 0 {
		return true // no port in the action: the instrument decides
	}
	for _, d := range pp.Deny {
		if d == port {
			return false
		}
	}
	if len(pp.Allow) == 0 {
		return !pp.DenyAllElse
	}
	for _, a := range pp.Allow {
		if a == port {
			return true
		}
	}
	return false
}

// DestructiveAllowed reports whether a destructive class is permitted.
func (p *Policy) DestructiveAllowed(class string) (bool, string) {
	for _, d := range p.Doc.Destructive.Denied {
		if d == class {
			return false, "class " + class + " is explicitly denied"
		}
	}
	for _, a := range p.Doc.Destructive.Allowed {
		if a == class {
			return true, ""
		}
	}
	if p.Doc.Destructive.DefaultDeny {
		return false, "class " + class + " is not in the allowed set and the document denies by default"
	}
	return true, ""
}

// LaneRequired reports whether the engagement demands the egress plane. Only
// the RoE can demand it: an instrument's preference is advice, not a gate.
func (p *Policy) LaneRequired() bool {
	return p.Doc.Identity.RequireLane
}

// Summary is a one-screen description for `roe validate`.
func (p *Policy) Summary() string {
	var b strings.Builder
	fmt.Fprintf(&b, "engagement   %s (%s)\n", p.Doc.Engagement.ID, p.Doc.Engagement.Client)
	fmt.Fprintf(&b, "authorized   %s\n", p.Doc.Engagement.AuthorizationRef)
	fmt.Fprintf(&b, "window       %s → %s (%s)\n",
		p.Doc.Engagement.StartsAt.Format(time.RFC3339),
		p.Doc.Engagement.EndsAt.Format(time.RFC3339),
		p.Doc.Engagement.Timezone)
	fmt.Fprintf(&b, "scope        %d include, %d exclude\n", len(p.Include), len(p.Exclude))
	enabled := make([]string, 0, len(p.Doc.Techniques.Classes))
	for k, c := range p.Doc.Techniques.Classes {
		if c.Enabled {
			s := string(k)
			if c.RequiresApproval {
				s += "+approval"
			}
			enabled = append(enabled, s)
		}
	}
	fmt.Fprintf(&b, "techniques   %s\n", strings.Join(enabled, ", "))
	actions := fmt.Sprintf("%d", p.Doc.Budgets.MaxActions)
	if p.Doc.Budgets.MaxActions == 0 {
		actions = "unlimited"
	}
	fmt.Fprintf(&b, "budgets      %s actions, %d req/host, %d cred/principal, %d concurrent\n",
		actions, p.Doc.Budgets.MaxRequestsPerHost,
		p.Doc.Budgets.MaxCredentialAttemptsPerPrincipal, p.Doc.Budgets.MaxConcurrent)
	fmt.Fprintf(&b, "destructive  default_deny=%v allowed=%v\n", p.Doc.Destructive.DefaultDeny, p.Doc.Destructive.Allowed)
	fmt.Fprintf(&b, "identity     require_lane=%v classes=%v\n", p.Doc.Identity.RequireLane, p.Doc.Identity.LaneClasses)
	fmt.Fprintf(&b, "digest       %s\n", p.Digest)
	return b.String()
}
