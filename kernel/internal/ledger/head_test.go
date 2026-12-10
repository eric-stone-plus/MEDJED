package ledger_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"medjed.dev/kernel/internal/ledger"
)

// A hash chain cannot detect a clean suffix truncation: any prefix still
// verifies. The head file is the external anchor that catches it.
func TestVerifyFileDetectsACleanSuffixTruncation(t *testing.T) {
	l, path := open(t)
	appendRecord(t, l, nil)
	appendRecord(t, l, func(r *ledger.Record) { r.ActionID = "act-002" })

	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	lines := strings.Split(strings.TrimRight(string(b), "\n"), "\n")
	if len(lines) != 2 {
		t.Fatalf("want 2 records, got %d", len(lines))
	}
	if err := os.WriteFile(path, []byte(lines[0]+"\n"), 0o640); err != nil {
		t.Fatalf("truncate: %v", err)
	}

	if _, err := ledger.VerifyFile(path); err == nil {
		t.Fatal("a clean prefix of a two-record ledger must not verify")
	} else if !strings.Contains(err.Error(), "truncated") {
		t.Fatalf("the error should name the truncation, got %v", err)
	}
}

func TestOpenRefusesATruncatedLedger(t *testing.T) {
	l, path := open(t)
	appendRecord(t, l, nil)
	appendRecord(t, l, func(r *ledger.Record) { r.ActionID = "act-002" })

	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	lines := strings.Split(strings.TrimRight(string(b), "\n"), "\n")
	if err := os.WriteFile(path, []byte(lines[0]+"\n"), 0o640); err != nil {
		t.Fatalf("truncate: %v", err)
	}

	if _, err := ledger.Open(path); err == nil {
		t.Fatal("a truncated ledger must not be opened for appending")
	}
}

// A head that lags the ledger is a crash between the append and the anchor
// update. The covered record still matches, so verification passes and the
// next append heals the anchor.
func TestAStaleHeadIsAllowedAndHealed(t *testing.T) {
	l, path := open(t)
	appendRecord(t, l, nil)
	appendRecord(t, l, func(r *ledger.Record) { r.ActionID = "act-002" })

	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read ledger: %v", err)
	}
	lines := strings.Split(strings.TrimRight(string(b), "\n"), "\n")
	var first ledger.Record
	if err := json.Unmarshal([]byte(lines[0]), &first); err != nil {
		t.Fatalf("parse first record: %v", err)
	}
	stale := []byte(`{"seq":1,"hash":"` + first.Hash + `"}` + "\n")
	if err := os.WriteFile(filepath.Join(path+".head"), stale, 0o640); err != nil {
		t.Fatalf("write stale head: %v", err)
	}
	if _, err := ledger.VerifyFile(path); err != nil {
		t.Fatalf("a head behind the ledger is a crash window, not tampering: %v", err)
	}
	l2, err := ledger.Open(path)
	if err != nil {
		t.Fatalf("open with a stale head: %v", err)
	}
	appendRecord(t, l2, func(r *ledger.Record) { r.ActionID = "act-003" })
	healed, err := os.ReadFile(filepath.Join(path + ".head"))
	if err != nil {
		t.Fatalf("read healed head: %v", err)
	}
	if !strings.Contains(string(healed), `"seq":3`) {
		t.Fatalf("the next append must heal the head, got %s", healed)
	}
}
