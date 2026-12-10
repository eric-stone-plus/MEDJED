package seal_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"medjed.dev/kernel/internal/seal"
)

// The proxy index is not a hash chain. Binding its digest to the seal is what
// makes an edit or a clean truncation of the traffic record detectable.
func TestSealCoversTheProxyIndex(t *testing.T) {
	ledgerPath := makeLedger(t, 2)
	index := filepath.Join(t.TempDir(), "index.jsonl")
	if err := os.WriteFile(index, []byte("{\"kind\":\"http\",\"verdict\":\"allow\"}\n"), 0o640); err != nil {
		t.Fatal(err)
	}

	m, err := seal.Create(ledgerPath, "acme-q4", "roed", index)
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if m.ProxyIndex == "" {
		t.Fatal("the manifest does not carry a proxy index digest")
	}
	if err := seal.Verify(m, ledgerPath, index); err != nil {
		t.Fatalf("verify: %v", err)
	}

	if err := os.WriteFile(index, []byte("{\"kind\":\"http\",\"verdict\":\"deny\"}\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := seal.Verify(m, ledgerPath, index); err == nil {
		t.Fatal("an edited proxy index must fail seal verify")
	} else if !strings.Contains(err.Error(), "proxy index") {
		t.Fatalf("the error should name the proxy index, got %v", err)
	}
}

func TestSealVerifyRequiresTheCoveredIndex(t *testing.T) {
	ledgerPath := makeLedger(t, 2)
	index := filepath.Join(t.TempDir(), "index.jsonl")
	if err := os.WriteFile(index, []byte("{}\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	m, err := seal.Create(ledgerPath, "acme-q4", "roed", index)
	if err != nil {
		t.Fatal(err)
	}
	if err := seal.Verify(m, ledgerPath); err == nil {
		t.Fatal("verify must ask for the covered index rather than skip it")
	}
}

func TestSealRefusesAnUncoveredIndexArgument(t *testing.T) {
	ledgerPath := makeLedger(t, 2)
	m, err := seal.Create(ledgerPath, "acme-q4", "roed")
	if err != nil {
		t.Fatal(err)
	}
	if err := seal.Verify(m, ledgerPath, "/tmp/not-covered"); err == nil {
		t.Fatal("passing an index the seal does not cover must fail")
	}
}
