// Package contracts_test checks the JSON schemas against the Go structs.
//
// This is deliberately a drift check, not a general JSON Schema validator: the
// Go structs are the source of truth, and the failure this catches is a field
// renamed or removed on one side of the boundary.
package contracts_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"medjed.dev/kernel/internal/action"
	"medjed.dev/kernel/internal/decision"
	"medjed.dev/kernel/internal/ledger"
)

func TestRequiredFieldsMatch(t *testing.T) {
	cases := []struct {
		schema string
		sample any
	}{
		{"action.json", action.Action{
			ID: "test-001", Engagement: "test", Instrument: "curl",
			Kind: action.KindProbe, Target: action.Target{Host: "127.0.0.1"},
			RequestedBy: "test",
		}},
		{"decision.json", decision.New(decision.Allow, "test", "ok", "test-001", "test")},
		{"record.json", ledger.Record{
			Seq: 1, At: time.Now().UTC(), Engagement: "test", ActionID: "test-001",
			Phase: ledger.PhaseDecision, Build: "test", PrevHash: "genesis",
			Hash: strings.Repeat("a", 64),
		}},
	}
	for _, tc := range cases {
		t.Run(tc.schema, func(t *testing.T) {
			raw, err := os.ReadFile(filepath.Join("..", "..", "..", "contracts", tc.schema))
			if err != nil {
				t.Fatal(err)
			}
			var schema struct {
				Required   []string       `json:"required"`
				Properties map[string]any `json:"properties"`
			}
			if err := json.Unmarshal(raw, &schema); err != nil {
				t.Fatal(err)
			}
			if len(schema.Required) == 0 {
				t.Fatalf("%s has no required list", tc.schema)
			}
			b, err := json.Marshal(tc.sample)
			if err != nil {
				t.Fatal(err)
			}
			var doc map[string]any
			if err := json.Unmarshal(b, &doc); err != nil {
				t.Fatal(err)
			}
			for _, key := range schema.Required {
				if _, ok := doc[key]; !ok {
					t.Errorf("%s requires %q but the Go value does not emit it", tc.schema, key)
				}
			}
		})
	}
}

func TestActionHasNoFreeFormCommand(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "contracts", "action.json"))
	if err != nil {
		t.Fatal(err)
	}
	var schema struct {
		Properties map[string]any `json:"properties"`
	}
	if err := json.Unmarshal(raw, &schema); err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{"cmd", "command", "argv", "args", "shell"} {
		if _, ok := schema.Properties[forbidden]; ok {
			t.Errorf("action schema exposes a free-form %q field", forbidden)
		}
	}
}
