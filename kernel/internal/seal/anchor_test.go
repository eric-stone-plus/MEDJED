package seal_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"medjed.dev/kernel/internal/ledger"
	"medjed.dev/kernel/internal/seal"
)

// An empty proxy index is the SHA-256 of no bytes; sealing it would claim the
// engagement's traffic was covered when nothing was recorded.
func TestSealRefusesAnEmptyProxyIndex(t *testing.T) {
	ledgerPath := makeLedger(t, 2)
	empty := filepath.Join(t.TempDir(), "empty.jsonl")
	if err := os.WriteFile(empty, nil, 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err := seal.Create(ledgerPath, "acme-q4", "roed", empty); err == nil {
		t.Fatal("Create accepted an empty proxy index")
	} else if !strings.Contains(err.Error(), "empty") {
		t.Fatalf("the error should name the empty index, got %v", err)
	}

	index := filepath.Join(t.TempDir(), "index.jsonl")
	if err := os.WriteFile(index, []byte("{\"kind\":\"http\",\"verdict\":\"allow\"}\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	m, err := seal.Create(ledgerPath, "acme-q4", "roed", index)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(index, nil, 0o640); err != nil {
		t.Fatal(err)
	}
	if err := seal.Verify(m, ledgerPath, index); err == nil {
		t.Fatal("Verify accepted an empty proxy index")
	} else if !strings.Contains(err.Error(), "empty") {
		t.Fatalf("the error should name the empty index, got %v", err)
	}
}

// A ledger truncated after its head was deleted used to seal as a shorter
// history. Create and Verify both check the anchor now.
func TestSealRefusesAHeadlessTruncatedLedger(t *testing.T) {
	path := makeLedger(t, 3)
	m, err := seal.Create(path, "acme-q4", "roed")
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimRight(string(b), "\n"), "\n")
	if err := os.WriteFile(path, []byte(lines[0]+"\n"+lines[1]+"\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(path + ".head"); err != nil {
		t.Fatal(err)
	}
	if _, err := seal.Create(path, "acme-q4", "roed"); err == nil {
		t.Fatal("Create sealed a headless truncated ledger")
	}
	if err := seal.Verify(m, path); err == nil {
		t.Fatal("Verify accepted a headless truncated ledger")
	}
}

// Deleting only the anchor is enough: the seal must not verify a non-empty
// ledger whose anchor has gone missing.
func TestSealVerifyChecksTheHead(t *testing.T) {
	path := makeLedger(t, 2)
	m, err := seal.Create(path, "acme-q4", "roed")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(path + ".head"); err != nil {
		t.Fatal(err)
	}
	if err := seal.Verify(m, path); err == nil {
		t.Fatal("Verify ignored a missing head")
	} else if !strings.Contains(err.Error(), "head") {
		t.Fatalf("the error should name the head, got %v", err)
	}
}

// The explicit legacy path exists for pre-anchor ledgers and must keep working.
func TestSealLegacyOptionsAllowAMissingHead(t *testing.T) {
	path := makeLedger(t, 2)
	if err := os.Remove(path + ".head"); err != nil {
		t.Fatal(err)
	}
	opts := ledger.Options{AllowMissingHead: true}
	m, err := seal.CreateWithOptions(path, "acme-q4", "roed", opts)
	if err != nil {
		t.Fatalf("legacy create: %v", err)
	}
	if err := seal.VerifyWithOptions(m, path, opts); err != nil {
		t.Fatalf("legacy verify: %v", err)
	}
	if err := seal.Verify(m, path); err == nil {
		t.Fatal("strict Verify accepted the legacy ledger")
	}
}
