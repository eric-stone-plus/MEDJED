package doctor

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"medjed.dev/kernel/internal/instrument"
)

func TestRunReportsMissingToolkit(t *testing.T) {
	home := t.TempDir()
	rep := Run(Options{Home: home})
	if rep.Ready {
		t.Fatal("an empty toolkit root was reported ready")
	}
	if rep.Failures == 0 {
		t.Fatal("no failures counted for an empty toolkit root")
	}
	found := false
	for _, c := range rep.Checks {
		if c.Name == "package.medjed_recon" && c.Status == "fail" {
			found = true
		}
	}
	if !found {
		t.Fatalf("checks do not report the missing recon package: %+v", rep.Checks)
	}
}

func TestWritableDir(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "ledger")
	if err := writableDir(dir); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("writableDir left %d entries", len(entries))
	}
}

func TestWritableDirRefusesFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := writableDir(path); err == nil {
		t.Fatal("writableDir accepted a regular file")
	}
}

func TestOneLine(t *testing.T) {
	got := oneLine([]byte("first\nsecond\n"))
	if got != "first" {
		t.Fatalf("oneLine = %q", got)
	}
	long := strings.Repeat("x", 200)
	if got := oneLine([]byte(long)); len(got) != 120 {
		t.Fatalf("oneLine length = %d, want 120", len(got))
	}
}

func TestCausewayVersion(t *testing.T) {
	got := causewayVersion([]byte(`{"version":"0.1.0","gitCommit":"fde6203dabb74437a9cb2ef5f1141e515b53f90c","gitDirty":false}`))
	if want := "causeway 0.1.0 (fde6203dabb7)"; got != want {
		t.Fatalf("causewayVersion = %q, want %q", got, want)
	}
	got = causewayVersion([]byte(`{"version":"0.1.0","gitCommit":"fde6203dabb74437a9cb2ef5f1141e515b53f90c","gitDirty":true}`))
	if want := "causeway 0.1.0 (fde6203dabb7 dirty)"; got != want {
		t.Fatalf("causewayVersion dirty = %q, want %q", got, want)
	}
	if got := causewayVersion([]byte("not json")); got != "not json" {
		t.Fatalf("causewayVersion fallback = %q", got)
	}
}

// TestToolMatrixIsCompleteAndUnique keeps the capability report honest: every
// binary a shipped instrument can exec must be in the matrix, or the doctor
// reports a tool as absent while the instrument still runs it.
func TestToolMatrixIsCompleteAndUnique(t *testing.T) {
	known := make(map[string]bool, len(matrix))
	for _, name := range matrix {
		if known[name] {
			t.Errorf("doctor matrix lists %q twice", name)
		}
		known[name] = true
	}

	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot locate the test file")
	}
	root := filepath.Join(filepath.Dir(file), "..", "..", "..")
	paths, err := filepath.Glob(filepath.Join(root, "instruments", "*.json"))
	if err != nil {
		t.Fatal(err)
	}
	if len(paths) == 0 {
		t.Fatalf("no manifests under %s", filepath.Join(root, "instruments"))
	}
	for _, path := range paths {
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var m instrument.Manifest
		if err := json.Unmarshal(b, &m); err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		if len(m.Argv) == 0 {
			t.Fatalf("%s: manifest has no argv", path)
		}
		// The loader execs argv[0] verbatim, so that token is the binary the
		// matrix must list.
		if !known[m.Argv[0]] {
			t.Errorf("%s: binary %q is missing from the doctor matrix", filepath.Base(path), m.Argv[0])
		}
	}
}
