// Package tool locates the toolkit's Python packages and runs them.
//
// The kernel is the only process that holds the RoE and writes the ledger. The
// Python engines are ordinary subprocesses: they receive the toolkit root and
// the kernel binary through the environment, and every target action they take
// is a `medjed exec` call back into this binary. Keeping the lookup here means
// a checkout, an installed seat and a `MEDJED_HOME` override all work without a
// second configuration file.
package tool

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// Runner is one resolved toolkit environment.
type Runner struct {
	Home   string
	Python string
	Medjed string
}

// FindHome returns the toolkit root.
//
// Order matters: an explicit MEDJED_HOME wins, then the executable's ancestors
// (a checkout runs bin/medjed), then the current directory (a source-tree
// invocation), then the installed data directory. A root without the recon
// package is not accepted: a half-installed toolkit that silently runs the
// kernel alone is the failure this check exists to prevent.
func FindHome() (string, error) {
	candidates := make([]string, 0, 8)
	if v := strings.TrimSpace(os.Getenv("MEDJED_HOME")); v != "" {
		candidates = append(candidates, v)
	}
	if exe, err := os.Executable(); err == nil {
		dir := filepath.Dir(exe)
		candidates = append(candidates, ancestors(dir)...)
		// An installed seat keeps the kernel in <prefix>/bin and the toolkit
		// in <prefix>/share/medjed. The ancestor walk alone would miss that
		// layout when PREFIX is not ~/.local.
		candidates = append(candidates, filepath.Join(dir, "..", "share", "medjed"))
	}
	if cwd, err := os.Getwd(); err == nil {
		candidates = append(candidates, ancestors(cwd)...)
	}
	if home, err := os.UserHomeDir(); err == nil {
		candidates = append(candidates, filepath.Join(home, ".local", "share", "medjed"))
	}
	seen := map[string]bool{}
	for _, dir := range candidates {
		dir = filepath.Clean(dir)
		if seen[dir] {
			continue
		}
		seen[dir] = true
		if hasPackage(dir, "recon") {
			return dir, nil
		}
	}
	return "", fmt.Errorf("tool: cannot find the medjed toolkit root; set MEDJED_HOME or run from the checkout")
}

func ancestors(dir string) []string {
	out := make([]string, 0, 8)
	for {
		out = append(out, dir)
		parent := filepath.Dir(dir)
		if parent == dir {
			return out
		}
		dir = parent
	}
}

func hasPackage(root, name string) bool {
	// The recon package is the marker because every install includes it; the
	// other packages may be optional in a future split.
	_, err := os.Stat(filepath.Join(root, name, "medjed_"+name, "__init__.py"))
	return err == nil
}

// New resolves the runner from the environment.
func New() (Runner, error) {
	home, err := FindHome()
	if err != nil {
		return Runner{}, err
	}
	python := strings.TrimSpace(os.Getenv("MEDJED_PYTHON"))
	if python == "" {
		python = "python3"
	}
	medjed, err := os.Executable()
	if err != nil {
		return Runner{}, fmt.Errorf("tool: locate medjed: %w", err)
	}
	return Runner{Home: home, Python: python, Medjed: medjed}, nil
}

// Env is the child environment: the caller's environment plus the toolkit
// pointers. Each Python package is its own source root (`recon/medjed_recon`,
// `spend/medjed_spend`, `intel/medjed_intel`), so all three roots go on
// PYTHONPATH. PYTHONPATH is prepended, never replaced, so an operator's own
// modules keep working.
func (r Runner) Env() []string {
	env := os.Environ()
	parts := []string{
		filepath.Join(r.Home, "recon"),
		filepath.Join(r.Home, "spend"),
		filepath.Join(r.Home, "intel"),
		filepath.Join(r.Home, "deepdive"),
	}
	if old := os.Getenv("PYTHONPATH"); old != "" {
		parts = append(parts, old)
	}
	env = append(env,
		"MEDJED_ROOT="+r.Home,
		"MEDJED_BIN="+r.Medjed,
		"PYTHONPATH="+strings.Join(parts, string(os.PathListSeparator)),
	)
	return env
}

// Run executes one Python module and returns its exit code.
//
// A non-zero exit is not a Go error: the Python CLI uses 3 for a gate denial
// and 4 for an unmet approval, exactly as the kernel does, and the caller must
// propagate those codes rather than turn them into a generic failure.
func (r Runner) Run(module string, args []string) (int, error) {
	cmd := exec.Command(r.Python, append([]string{"-m", module}, args...)...)
	cmd.Env = r.Env()
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		if exit, ok := err.(*exec.ExitError); ok {
			return exit.ExitCode(), nil
		}
		return 1, fmt.Errorf("tool: run %s: %w", module, err)
	}
	return 0, nil
}

// ImportCheck verifies that a package is importable in the runner environment.
func (r Runner) ImportCheck(module string) error {
	cmd := exec.Command(r.Python, "-c", "import "+module)
	cmd.Env = r.Env()
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s: %s", module, strings.TrimSpace(string(out)))
	}
	return nil
}
