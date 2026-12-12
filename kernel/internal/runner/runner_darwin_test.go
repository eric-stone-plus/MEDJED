//go:build darwin

package runner_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"medjed.dev/kernel/internal/runner"
)

// TestSandboxExecContainsWrites proves the Darwin backend keeps the bwrap
// contract that matters: the scratch stays writable and a path outside it is
// refused by the kernel.
func TestSandboxExecContainsWrites(t *testing.T) {
	if _, err := exec.LookPath("sandbox-exec"); err != nil {
		t.Skip("sandbox-exec is not installed")
	}
	scratch := t.TempDir()
	outside := filepath.Join(t.TempDir(), "escape")
	o := runner.Options{
		Sandbox: "sandbox-exec",
		Timeout: 10 * time.Second,
		Scratch: scratch,
	}
	res, err := runner.Run([]string{
		"/bin/sh", "-c",
		`printf inside > inside.txt; printf escape > "$1"`,
		"sh", outside,
	}, o)
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if res.Sandbox != "sandbox-exec" {
		t.Fatalf("sandbox = %q, want sandbox-exec", res.Sandbox)
	}
	if res.ExitCode == 0 {
		t.Fatalf("the escape write succeeded: stdout=%s stderr=%s", res.Stdout, res.Stderr)
	}
	if _, err := os.Stat(filepath.Join(scratch, "inside.txt")); err != nil {
		t.Fatalf("inside write: %v", err)
	}
	if _, err := os.Stat(outside); !os.IsNotExist(err) {
		t.Fatalf("escape file exists: %v", err)
	}
}

// TestSandboxExecEscapesScratch proves a scratch path containing a quote is
// escaped in the profile and the escaped profile still allows the scratch
// write; a legitimate path must not fail closed.
func TestSandboxExecEscapesScratch(t *testing.T) {
	if _, err := exec.LookPath("sandbox-exec"); err != nil {
		t.Skip("sandbox-exec is not installed")
	}
	scratch := filepath.Join(t.TempDir(), `quote"name`)
	if err := os.MkdirAll(scratch, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	o := runner.Options{
		Sandbox: "sandbox-exec",
		Timeout: 10 * time.Second,
		Scratch: scratch,
	}
	res, err := runner.Run([]string{"/bin/sh", "-c", `printf inside > inside.txt`}, o)
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if res.ExitCode != 0 {
		t.Fatalf("exit = %d, stderr = %s", res.ExitCode, res.Stderr)
	}
	if _, err := os.Stat(filepath.Join(scratch, "inside.txt")); err != nil {
		t.Fatalf("inside write: %v", err)
	}
}

// TestSandboxExecAutoDetected proves an empty Sandbox value selects the
// Darwin backend when bwrap is absent, so callers do not need a platform
// switch.
func TestSandboxExecAutoDetected(t *testing.T) {
	if _, err := exec.LookPath("sandbox-exec"); err != nil {
		t.Skip("sandbox-exec is not installed")
	}
	o := runner.Options{Timeout: 10 * time.Second, Scratch: t.TempDir()}
	res, err := runner.Run([]string{"/bin/echo", "ok"}, o)
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if res.Sandbox != "sandbox-exec" {
		t.Fatalf("sandbox = %q, want sandbox-exec", res.Sandbox)
	}
	if res.ExitCode != 0 {
		t.Fatalf("exit = %d, stderr = %s", res.ExitCode, res.Stderr)
	}
}
