package ledger_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"medjed.dev/kernel/internal/ledger"
)

// A missing anchor must not turn a truncated ledger into a clean chain. Every
// entry point that can spend budget or bless a report has to refuse it.
func TestNonEmptyLedgerWithoutAHeadIsRefused(t *testing.T) {
	l, path := open(t)
	appendRecord(t, l, nil)
	appendRecord(t, l, func(r *ledger.Record) { r.ActionID = "act-002" })
	appendRecord(t, l, func(r *ledger.Record) { r.ActionID = "act-003" })
	if err := os.Remove(path + ".head"); err != nil {
		t.Fatal(err)
	}

	if _, err := ledger.VerifyFile(path); err == nil {
		t.Fatal("VerifyFile accepted a non-empty ledger with no head")
	} else if !strings.Contains(err.Error(), "head") {
		t.Fatalf("the error should name the missing head, got %v", err)
	}
	if _, err := ledger.Open(path); err == nil {
		t.Fatal("Open accepted a non-empty ledger with no head")
	}
	if _, err := l.OpenStats("acme-q4"); err == nil {
		t.Fatal("OpenStats folded a ledger with no head")
	}
	if _, err := l.Append(ledger.Record{Engagement: "acme-q4", Phase: ledger.PhaseDecision, Build: "test"}); err == nil {
		t.Fatal("Append continued a ledger with no head")
	}
	recs, err := ledger.Read(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) != 3 {
		t.Fatalf("a refused append changed the ledger: %d records", len(recs))
	}
}

// A pre-anchor ledger is the one explicit exception; the next append writes the
// anchor so the exception does not persist.
func TestLegacyLedgerWithoutAHeadCanBeOpenedExplicitly(t *testing.T) {
	l, path := open(t)
	appendRecord(t, l, nil)
	if err := os.Remove(path + ".head"); err != nil {
		t.Fatal(err)
	}
	opts := ledger.Options{AllowMissingHead: true}
	if _, err := ledger.VerifyFileWithOptions(path, opts); err != nil {
		t.Fatalf("legacy verification: %v", err)
	}
	l2, err := ledger.OpenWithOptions(path, opts)
	if err != nil {
		t.Fatalf("legacy open: %v", err)
	}
	if _, err := l2.Append(ledger.Record{Engagement: "acme-q4", Phase: ledger.PhaseDecision, Build: "test"}); err != nil {
		t.Fatalf("legacy append: %v", err)
	}
	if _, err := ledger.VerifyFile(path); err != nil {
		t.Fatalf("the legacy append did not write an anchor: %v", err)
	}
}

// Zeroing the ledger while the anchor survives is a truncation.
func TestZeroedLedgerIsRefused(t *testing.T) {
	l, path := open(t)
	appendRecord(t, l, nil)
	appendRecord(t, l, func(r *ledger.Record) { r.ActionID = "act-002" })
	if err := os.WriteFile(path, nil, 0o640); err != nil {
		t.Fatal(err)
	}

	if _, err := ledger.VerifyFile(path); err == nil {
		t.Fatal("VerifyFile accepted a zeroed ledger with an intact head")
	}
	if _, err := ledger.Open(path); err == nil {
		t.Fatal("Open accepted a zeroed ledger with an intact head")
	}
	if _, err := l.OpenStats("acme-q4"); err == nil {
		t.Fatal("OpenStats folded a zeroed ledger")
	}
	if _, err := l.Append(ledger.Record{Engagement: "acme-q4", Phase: ledger.PhaseDecision, Build: "test"}); err == nil {
		t.Fatal("Append restarted a zeroed ledger")
	}
}

// A zeroed file plus a deleted anchor on an already-open ledger is still a
// disappearance of records the handle knows about.
func TestZeroedLedgerWithDeletedHeadIsRefusedByAnOpenHandle(t *testing.T) {
	l, path := open(t)
	appendRecord(t, l, nil)
	appendRecord(t, l, func(r *ledger.Record) { r.ActionID = "act-002" })
	if err := os.WriteFile(path, nil, 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(path + ".head"); err != nil {
		t.Fatal(err)
	}
	if _, err := l.OpenStats("acme-q4"); err == nil {
		t.Fatal("OpenStats forgot records after the file was emptied")
	}
	if _, err := l.Append(ledger.Record{Engagement: "acme-q4", Phase: ledger.PhaseDecision, Build: "test"}); err == nil {
		t.Fatal("Append restarted a ledger that was emptied under the handle")
	}
}

// Append re-verifies the whole chain and the anchor under the lock; a
// truncation is not healed by appending a new record on top of it.
func TestAppendRefusesATruncatedLedger(t *testing.T) {
	l, path := open(t)
	appendRecord(t, l, nil)
	appendRecord(t, l, func(r *ledger.Record) { r.ActionID = "act-002" })
	appendRecord(t, l, func(r *ledger.Record) { r.ActionID = "act-003" })

	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimRight(string(b), "\n"), "\n")
	if err := os.WriteFile(path, []byte(lines[0]+"\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err := l.Append(ledger.Record{Engagement: "acme-q4", ActionID: "forged", Phase: ledger.PhaseDecision, Build: "test"}); err == nil {
		t.Fatal("Append re-anchored a truncated ledger")
	}
	if _, err := ledger.VerifyFile(path); err == nil {
		t.Fatal("the truncated ledger verifies")
	}
}

// A failed head write must not leave a durable record the caller was told did
// not happen. The append is rolled back and the anchor stays where it was.
func TestAppendRollsBackWhenTheHeadCannotBeWritten(t *testing.T) {
	l, path := open(t)
	appendRecord(t, l, nil)
	appendRecord(t, l, func(r *ledger.Record) { r.ActionID = "act-002" })

	// A directory at the temp path makes writeHead's open fail before the
	// record can be anchored.
	tmp := path + ".head.tmp"
	if err := os.MkdirAll(filepath.Join(tmp, "block"), 0o750); err != nil {
		t.Fatal(err)
	}
	if _, err := l.Append(ledger.Record{Engagement: "acme-q4", ActionID: "act-003", Phase: ledger.PhaseDecision, Build: "test"}); err == nil {
		t.Fatal("Append succeeded while the head write failed")
	}
	recs, err := ledger.Read(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) != 2 {
		t.Fatalf("the failed append was not rolled back: %d records", len(recs))
	}
	if _, err := ledger.VerifyFile(path); err != nil {
		t.Fatalf("the ledger is broken after a failed head write: %v", err)
	}

	if err := os.RemoveAll(tmp); err != nil {
		t.Fatal(err)
	}
	got, err := l.Append(ledger.Record{Engagement: "acme-q4", ActionID: "act-003", Phase: ledger.PhaseDecision, Build: "test"})
	if err != nil {
		t.Fatalf("append after the head path was repaired: %v", err)
	}
	if got.Seq != 3 {
		t.Fatalf("repaired append seq = %d, want 3", got.Seq)
	}
	if _, err := ledger.VerifyFile(path); err != nil {
		t.Fatalf("verify after the repaired append: %v", err)
	}
}

// A head edit that does not match the record it names is caught; only a
// coordinated rewrite of the ledger and the anchor falls into the unkeyed
// limit below.
func TestHeadEditedToAWrongHashIsRefused(t *testing.T) {
	l, path := open(t)
	appendRecord(t, l, nil)
	h := []byte(`{"seq":1,"hash":"deadbeef"}` + "\n")
	if err := os.WriteFile(filepath.Join(path+".head"), h, 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err := ledger.VerifyFile(path); err == nil {
		t.Fatal("VerifyFile accepted a head hash that does not match the record")
	}
}

// A head edited to the hash of the surviving prefix, together with truncation
// to that prefix, is indistinguishable from the crash window: the chain is
// unkeyed, so an attacker with write access can rewrite both files. The seal's
// whole-file digest is what binds the final bytes; it cannot prove the history
// was never rewritten. This test records that boundary rather than pretending
// the chain catches it.
func TestHeadEditedToATruncatedPrefixIsTheUnkeyedLimit(t *testing.T) {
	l, path := open(t)
	appendRecord(t, l, nil)
	second := appendRecord(t, l, func(r *ledger.Record) { r.ActionID = "act-002" })
	appendRecord(t, l, func(r *ledger.Record) { r.ActionID = "act-003" })

	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimRight(string(b), "\n"), "\n")
	if err := os.WriteFile(path, []byte(strings.Join(lines[:2], "\n")+"\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	h := []byte(`{"seq":2,"hash":"` + second.Hash + `"}` + "\n")
	if err := os.WriteFile(filepath.Join(path+".head"), h, 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err := ledger.VerifyFile(path); err != nil {
		t.Fatalf("the documented unkeyed rewrite limit changed: %v", err)
	}
}

// A fresh verifier cannot tell a coordinated rewrite from the crash window,
// but a handle that already saw the longer ledger can: the record count only
// grows. This closes the truncation for an in-process writer and stats fold.
func TestAnOpenHandleRefusesACoordinatedTruncation(t *testing.T) {
	l, path := open(t)
	appendRecord(t, l, nil)
	second := appendRecord(t, l, func(r *ledger.Record) { r.ActionID = "act-002" })
	appendRecord(t, l, func(r *ledger.Record) { r.ActionID = "act-003" })

	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimRight(string(b), "\n"), "\n")
	if err := os.WriteFile(path, []byte(strings.Join(lines[:2], "\n")+"\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	h := []byte(`{"seq":2,"hash":"` + second.Hash + `"}` + "\n")
	if err := os.WriteFile(filepath.Join(path+".head"), h, 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err := l.Append(ledger.Record{Engagement: "acme-q4", ActionID: "forged", Phase: ledger.PhaseDecision, Build: "test"}); err == nil {
		t.Fatal("Append accepted a coordinated truncation it had already seen past")
	}
	if _, err := l.OpenStats("acme-q4"); err == nil {
		t.Fatal("OpenStats folded a coordinated truncation it had already seen past")
	}
}

// The anchor must not make a clean ledger fail.
func TestCleanLedgerWithAHeadStillVerifies(t *testing.T) {
	l, path := open(t)
	appendRecord(t, l, nil)
	appendRecord(t, l, func(r *ledger.Record) { r.ActionID = "act-002" })
	sum, err := ledger.VerifyFile(path)
	if err != nil {
		t.Fatalf("clean ledger: %v", err)
	}
	if sum.Records != 2 {
		t.Fatalf("clean ledger records = %d, want 2", sum.Records)
	}
	if _, err := ledger.Open(path); err != nil {
		t.Fatalf("clean ledger open: %v", err)
	}
	if _, err := l.OpenStats("acme-q4"); err != nil {
		t.Fatalf("clean ledger stats: %v", err)
	}
}

// A truncation visible to a fresh Open is also visible to the stats fold.
func TestOpenStatsRefusesATruncatedLedger(t *testing.T) {
	l, path := open(t)
	appendRecord(t, l, nil)
	appendRecord(t, l, func(r *ledger.Record) { r.ActionID = "act-002" })
	appendRecord(t, l, func(r *ledger.Record) { r.ActionID = "act-003" })

	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimRight(string(b), "\n"), "\n")
	if err := os.WriteFile(path, []byte(lines[0]+"\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err := l.OpenStats("acme-q4"); err == nil {
		t.Fatal("OpenStats folded a truncated ledger and reset the budget")
	}
}
