// Package testutil builds the fixtures the kernel's tests share.
//
// It is a normal package rather than a _test.go file so every package's tests
// can import it; nothing in cmd/ imports it, so it never reaches the binary.
package testutil

import (
	"encoding/json"
	"testing"
	"time"

	"medjed.dev/kernel/internal/action"
	"medjed.dev/kernel/internal/roe"
)

// Now is the instant the fixtures are written against. It is derived from the
// wall clock so the fixture engagement window stays open as the suite ages;
// truncating to the second keeps JSON round-trips exact.
var Now = time.Now().UTC().Truncate(time.Second)

// Document is a complete, valid engagement.
func Document() roe.Document {
	return roe.Document{
		SchemaVersion: roe.SchemaVersion,
		Engagement: roe.Engagement{
			ID:               "acme-q4",
			Client:           "Acme",
			AuthorizationRef: "SOW-2026-14",
			Operator:         "operator",
			StartsAt:         Now.Add(-24 * time.Hour),
			EndsAt:           Now.Add(24 * time.Hour),
			Timezone:         "UTC",
		},
		Scope: roe.Scope{
			Include: []string{"10.20.0.0/24", "acme.test"},
			Exclude: []string{"10.20.0.9", "billing.acme.test"},
			Ports: roe.PortPolicy{
				Allow:       []int{22, 80, 443},
				DenyAllElse: true,
			},
			MaxRedirects: 2,
			MaxDepth:     2,
		},
		Techniques: roe.Techniques{Classes: map[action.Kind]roe.ClassPolicy{
			action.KindProbe:      {Enabled: true},
			action.KindScan:       {Enabled: true},
			action.KindVerify:     {Enabled: true},
			action.KindCredential: {Enabled: true, MaxPerHost: 3},
			action.KindExploit:    {Enabled: true, RequiresApproval: true},
			action.KindPrivesc:    {Enabled: false},
		}},
		Budgets: roe.Budgets{
			MaxActions:                        50,
			MaxRequestsPerHost:                10,
			MaxCredentialAttemptsPerPrincipal: 2,
			MaxConcurrent:                     2,
			LockoutAware:                      true,
		},
		Destructive: roe.Destructive{
			DefaultDeny: true,
			Allowed:     []string{"reversible-write"},
			Denied:      []string{"data-loss"},
		},
		Identity: roe.Identity{RequireLane: false},
		Evidence: roe.EvidenceRule{
			CaptureRequests:  true,
			CaptureResponses: true,
			RetentionDays:    90,
			SealRequired:     true,
		},
		Approvals: roe.Approvals{
			Required:   true,
			Approvers:  []string{"operator"},
			Channel:    "chat",
			TTLMinutes: 60,
		},
	}
}

// Policy compiles a document, applying mutations first.
func Policy(t *testing.T, mutate ...func(*roe.Document)) *roe.Policy {
	t.Helper()
	doc := Document()
	for _, m := range mutate {
		m(&doc)
	}
	b, err := json.Marshal(doc)
	if err != nil {
		t.Fatalf("marshal roe: %v", err)
	}
	pol, err := roe.Parse(b)
	if err != nil {
		t.Fatalf("parse roe: %v", err)
	}
	return pol
}

// Action is a valid probe against an in-scope host.
func Action() action.Action {
	return action.Action{
		ID:          "act-001",
		Engagement:  "acme-q4",
		Instrument:  "nmap",
		Kind:        action.KindProbe,
		Target:      action.Target{Host: "app.acme.test", IP: "10.20.0.10", Port: 443, Scheme: "https"},
		Params:      map[string]any{"profile": "top100"},
		RequestedBy: "agent",
	}
}

// Mutate applies changes to a copy of the default action.
func Mutate(mutate ...func(*action.Action)) action.Action {
	a := Action()
	for _, m := range mutate {
		m(&a)
	}
	return a
}

// Bytes marshals a value, failing the test on error.
func Bytes(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return b
}
