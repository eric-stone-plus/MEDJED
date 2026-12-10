// Package decision is the kernel's answer to an action.
//
// A verdict is one of three values and nothing else. There is no "warn" and no
// "allow with notes": a gate that can be satisfied by interpretation is not a
// gate. Every denial names the checker that fired, so the refusal is auditable
// without reading the kernel.
package decision

import (
	"encoding/json"
	"fmt"
)

// Verdict is the closed set of outcomes.
type Verdict string

const (
	// Allow means every checker passed and the action may execute.
	Allow Verdict = "allow"
	// Deny means at least one checker refused. Nothing executes.
	Deny Verdict = "deny"
	// RequireApproval means the policy permits the action only with a recorded
	// human decision. Nothing executes until that decision exists.
	RequireApproval Verdict = "require_approval"
)

// Valid reports whether v is in the closed set.
func (v Verdict) Valid() bool {
	return v == Allow || v == Deny || v == RequireApproval
}

// Decision is the result of running the chain.
type Decision struct {
	Verdict Verdict `json:"verdict"`
	// Checker is the name of the checker that produced the verdict.
	Checker string `json:"checker"`
	// Reason is a short human sentence, safe to show to the operator.
	Reason string `json:"reason"`
	// Detail carries machine-readable context (matched scope entry, budget
	// remaining, the approval that is missing). Never carries credentials.
	Detail map[string]string `json:"detail,omitempty"`
	// ActionID and Engagement tie the decision to the record it will produce.
	ActionID   string `json:"action_id"`
	Engagement string `json:"engagement"`
}

// New builds a decision for an action.
func New(v Verdict, checker, reason, actionID, engagement string) Decision {
	return Decision{Verdict: v, Checker: checker, Reason: reason, ActionID: actionID, Engagement: engagement}
}

// With adds one detail key.
func (d Decision) With(k, v string) Decision {
	if d.Detail == nil {
		d.Detail = map[string]string{}
	}
	d.Detail[k] = v
	return d
}

// Allowed reports whether the action may execute now.
func (d Decision) Allowed() bool { return d.Verdict == Allow }

// String renders one line for the operator.
func (d Decision) String() string {
	return fmt.Sprintf("%s by %s: %s", d.Verdict, d.Checker, d.Reason)
}

// JSON renders the decision for the ledger and for --json output.
func (d Decision) JSON() ([]byte, error) { return json.Marshal(d) }
