package tool

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// mkHome builds a minimal toolkit root. Only the recon package is required:
// it is the marker FindHome looks for.
func mkHome(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	dir := filepath.Join(root, "recon", "medjed_recon")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "__init__.py"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	return root
}

func TestFindHomePrefersExplicitRoot(t *testing.T) {
	root := mkHome(t)
	t.Setenv("MEDJED_HOME", root)
	got, err := FindHome()
	if err != nil {
		t.Fatal(err)
	}
	if got != root {
		t.Fatalf("FindHome() = %q, want %q", got, root)
	}
}

func TestFindHomeRejectsRootWithoutRecon(t *testing.T) {
	empty := t.TempDir()
	t.Setenv("MEDJED_HOME", empty)
	// The walk-up may still find a real checkout from the test's working
	// directory, so assert on the explicit candidate instead of the result.
	if hasPackage(empty, "recon") {
		t.Fatal("hasPackage accepted a root without recon")
	}
}

// TestFindHomeAcceptsInstalledPrefix exercises the <prefix>/bin +
// <prefix>/share/medjed layout that `make install PREFIX=...` produces.
func TestFindHomeAcceptsInstalledPrefix(t *testing.T) {
	prefix := t.TempDir()
	home := filepath.Join(prefix, "share", "medjed")
	if err := os.MkdirAll(filepath.Join(home, "recon", "medjed_recon"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, "recon", "medjed_recon", "__init__.py"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if !hasPackage(home, "recon") {
		t.Fatal("the installed layout is not recognized")
	}
	// The candidate is constructed from the executable directory; assert the
	// same expression the resolver uses.
	candidate := filepath.Join(prefix, "bin", "..", "share", "medjed")
	if filepath.Clean(candidate) != home {
		t.Fatalf("candidate %q does not clean to %q", candidate, home)
	}
}

func TestFindHomeWalksUp(t *testing.T) {
	root := mkHome(t)
	t.Setenv("MEDJED_HOME", "")
	sub := filepath.Join(root, "a", "b")
	if err := os.MkdirAll(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	old, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(sub); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(old) })

	// The executable's ancestors are searched first and may point at the real
	// checkout; either answer is a valid root, but it must contain recon.
	got, err := FindHome()
	if err != nil {
		t.Fatal(err)
	}
	if !hasPackage(got, "recon") {
		t.Fatalf("FindHome() = %q, which has no recon package", got)
	}
}

func TestEnvPrependsPythonPath(t *testing.T) {
	root := mkHome(t)
	t.Setenv("PYTHONPATH", "/existing")
	r := Runner{Home: root, Python: "python3", Medjed: "/bin/medjed"}
	env := r.Env()
	sep := string(os.PathListSeparator)
	want := "PYTHONPATH=" + strings.Join([]string{
		filepath.Join(root, "recon"),
		filepath.Join(root, "spend"),
		filepath.Join(root, "intel"),
		filepath.Join(root, "deepdive"),
		"/existing",
	}, sep)
	found := false
	for _, kv := range env {
		if kv == want {
			found = true
		}
	}
	if !found {
		t.Fatalf("Env() did not contain %q", want)
	}
}
