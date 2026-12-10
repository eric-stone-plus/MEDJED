package ledger_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"medjed.dev/kernel/internal/ledger"
)

func open(t *testing.T) (*ledger.Ledger, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "engagement.jsonl")
	l, err := ledger.Open(path)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	return l, path
}

func appendRecord(t *testing.T, l *ledger.Ledger, mutate func(*ledger.Record)) ledger.Record {
	t.Helper()
	r := ledger.Record{
		Engagement: "acme-q4", ActionID: "act-001", Phase: ledger.PhaseDecision,
		Verdict: "allow", Checker: "chain", Kind: "probe", Host: "app.acme.test",
		Build: "test",
	}
	if mutate != nil {
		mutate(&r)
	}
	got, err := l.Append(r)
	if err != nil {
		t.Fatalf("append: %v", err)
	}
	return got
}

func TestAppendChainsRecords(t *testing.T) {
	l, path := open(t)
	first := appendRecord(t, l, nil)
	second := appendRecord(t, l, func(r *ledger.Record) { r.ActionID = "act-002" })

	if first.Seq != 1 || second.Seq != 2 {
		t.Fatalf("sequence: %d, %d", first.Seq, second.Seq)
	}
	if first.PrevHash != "genesis" {
		t.Fatalf("first prev_hash = %q, want genesis", first.PrevHash)
	}
	if second.PrevHash != first.Hash {
		t.Fatalf("second record must chain to the first")
	}
	sum, err := ledger.VerifyFile(path)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if sum.Records != 2 || sum.LastHash != second.Hash {
		t.Fatalf("summary = %+v", sum)
	}
}

func TestVerifyDetectsAnEditedRecord(t *testing.T) {
	l, path := open(t)
	appendRecord(t, l, nil)
	appendRecord(t, l, nil)

	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	edited := strings.Replace(string(b), `"verdict":"allow"`, `"verdict":"deny"`, 1)
	if edited == string(b) {
		t.Fatal("the fixture did not contain the expected field")
	}
	if err := os.WriteFile(path, []byte(edited), 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err := ledger.VerifyFile(path); err == nil {
		t.Fatal("an edited record must break verification")
	}
}

func TestVerifyDetectsADeletedRecord(t *testing.T) {
	l, path := open(t)
	appendRecord(t, l, nil)
	appendRecord(t, l, nil)
	appendRecord(t, l, nil)

	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	if len(lines) != 3 {
		t.Fatalf("expected 3 lines, got %d", len(lines))
	}
	if err := os.WriteFile(path, []byte(lines[0]+"\n"+lines[2]+"\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err := ledger.VerifyFile(path); err == nil {
		t.Fatal("a deleted record must break the sequence")
	}
}

func TestVerifyDetectsReordering(t *testing.T) {
	l, path := open(t)
	appendRecord(t, l, nil)
	appendRecord(t, l, nil)

	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	if err := os.WriteFile(path, []byte(lines[1]+"\n"+lines[0]+"\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err := ledger.VerifyFile(path); err == nil {
		t.Fatal("reordered records must break the chain")
	}
}

func TestOpenRefusesABrokenLedger(t *testing.T) {
	_, path := open(t)
	if err := os.WriteFile(path, []byte(`{"seq":2,"hash":"nope"}`+"\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err := ledger.Open(path); err == nil {
		t.Fatal("appending to a broken chain would launder the break")
	}
}

func TestStatsCountsOnlyAllowsForTheEngagement(t *testing.T) {
	l, _ := open(t)
	appendRecord(t, l, nil)
	appendRecord(t, l, func(r *ledger.Record) { r.Verdict = "deny"; r.Host = "denied.acme.test" })
	appendRecord(t, l, func(r *ledger.Record) { r.Engagement = "other" })
	appendRecord(t, l, func(r *ledger.Record) { r.Phase = ledger.PhaseResult })

	stats, err := l.OpenStats("acme-q4")
	if err != nil {
		t.Fatal(err)
	}
	if stats.Allowed != 1 {
		t.Fatalf("allowed = %d, want 1", stats.Allowed)
	}
	if stats.Denied != 1 {
		t.Fatalf("denied = %d, want 1", stats.Denied)
	}
	if stats.ByHost["app.acme.test"] != 1 {
		t.Fatalf("per-host counts = %v", stats.ByHost)
	}
	if stats.ByHost["denied.acme.test"] != 0 {
		t.Fatal("a refusal must not consume the host budget")
	}
}

func TestAppendNormalizesATrailingDotHost(t *testing.T) {
	l, path := open(t)
	r := appendRecord(t, l, func(r *ledger.Record) { r.Host = "APP.Acme.Test." })
	if r.Host != "app.acme.test" {
		t.Fatalf("host = %q; a trailing dot would split the per-host budget", r.Host)
	}
	recs, err := ledger.Read(path)
	if err != nil {
		t.Fatal(err)
	}
	stats := ledger.Fold(recs, "acme-q4")
	if stats.ByHost["app.acme.test"] != 1 {
		t.Fatalf("per-host counts = %v", stats.ByHost)
	}
}

func TestFoldLowercasesHostsFromOlderLedgers(t *testing.T) {
	recs := []ledger.Record{{
		Engagement: "acme-q4", Phase: ledger.PhaseDecision, Verdict: "allow",
		Kind: "probe", Host: "APP.Acme.Test",
	}}
	stats := ledger.Fold(recs, "acme-q4")
	if stats.ByHost["app.acme.test"] != 1 {
		t.Fatalf("a case variant must count against the same host: %v", stats.ByHost)
	}
	if stats.ByClassHost["probe\x00app.acme.test"] != 1 {
		t.Fatalf("class/host counts = %v", stats.ByClassHost)
	}
}

func TestStatsTrackClassAndPrincipal(t *testing.T) {
	l, _ := open(t)
	appendRecord(t, l, func(r *ledger.Record) { r.Kind = "credential"; r.Principal = "svc" })
	appendRecord(t, l, func(r *ledger.Record) { r.Kind = "credential"; r.Principal = "svc" })
	appendRecord(t, l, func(r *ledger.Record) { r.Kind = "probe" })

	stats, err := l.OpenStats("acme-q4")
	if err != nil {
		t.Fatal(err)
	}
	if stats.ByPrincipal["svc"] != 2 {
		t.Fatalf("principal count = %d", stats.ByPrincipal["svc"])
	}
	if stats.ByClassHost["credential\x00app.acme.test"] != 2 {
		t.Fatalf("class/host count = %v", stats.ByClassHost)
	}
	if stats.ByCredential != 2 {
		t.Fatalf("credential count = %d", stats.ByCredential)
	}
}

func TestOpenStatsFailsWhenTheLedgerDisappears(t *testing.T) {
	l, path := open(t)
	appendRecord(t, l, nil)
	if err := os.RemoveAll(filepath.Dir(path)); err != nil {
		t.Fatal(err)
	}
	if _, err := l.OpenStats("acme-q4"); err == nil {
		t.Fatal("a vanished ledger must be an error, not an empty history")
	}
}

func TestReadTreatsAMissingFileAsEmpty(t *testing.T) {
	recs, err := ledger.Read(filepath.Join(t.TempDir(), "absent.jsonl"))
	if err != nil {
		t.Fatalf("missing file should read as empty: %v", err)
	}
	if len(recs) != 0 {
		t.Fatalf("got %d records", len(recs))
	}
}

func TestAppendTruncatesTimestampsToMilliseconds(t *testing.T) {
	l, _ := open(t)
	r := appendRecord(t, l, func(r *ledger.Record) {
		r.At = time.Date(2026, 12, 8, 12, 0, 0, 123456789, time.UTC)
	})
	if r.At.Nanosecond()%int(time.Millisecond) != 0 {
		t.Fatalf("timestamp was not truncated: %s", r.At)
	}
}

func TestAppendStampsAZeroTimestamp(t *testing.T) {
	l, _ := open(t)
	before := time.Now().UTC().Add(-time.Second)
	r := appendRecord(t, l, func(r *ledger.Record) { r.At = time.Time{} })
	if r.At.IsZero() {
		t.Fatal("a zero timestamp must be stamped at append time")
	}
	if r.At.Before(before) {
		t.Fatalf("stamped time %s is not the append time", r.At)
	}
}

func TestAppendStampsANearZeroTimestampThatTruncatesToZero(t *testing.T) {
	l, _ := open(t)
	r := appendRecord(t, l, func(r *ledger.Record) {
		r.At = time.Date(1, 1, 1, 0, 0, 0, 500_000, time.UTC)
	})
	if r.At.IsZero() {
		t.Fatal("truncation landed on the zero time and it was written")
	}
}

func TestTwoOpenHandlesAppendASingleChain(t *testing.T) {
	path := filepath.Join(t.TempDir(), "engagement.jsonl")
	a, err := ledger.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	b, err := ledger.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	first := appendRecord(t, a, nil)
	second := appendRecord(t, b, nil)
	if first.Seq != 1 || second.Seq != 2 {
		t.Fatalf("seqs = %d, %d; a stale handle duplicated the chain head", first.Seq, second.Seq)
	}
	recs, err := ledger.Read(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ledger.Verify(recs); err != nil {
		t.Fatalf("the chain must verify after two writers: %v", err)
	}
}

func TestAppendLowercasesTheHost(t *testing.T) {
	l, path := open(t)
	r := appendRecord(t, l, func(r *ledger.Record) { r.Host = "APP.Acme.Test" })
	if r.Host != "app.acme.test" {
		t.Fatalf("host = %q; a case variant would reset the per-host budget", r.Host)
	}
	recs, err := ledger.Read(path)
	if err != nil {
		t.Fatal(err)
	}
	if recs[0].Host != "app.acme.test" {
		t.Fatalf("stored host = %q", recs[0].Host)
	}
}
