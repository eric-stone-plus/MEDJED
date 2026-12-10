package runner_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"medjed.dev/kernel/internal/runner"
)

func opts() runner.Options {
	return runner.Options{Sandbox: "none", AllowUnsandboxed: true, Timeout: 5 * time.Second}
}

func TestRunsAndCapturesStdout(t *testing.T) {
	res, err := runner.Run([]string{"/bin/echo", "hello"}, opts())
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if res.ExitCode != 0 {
		t.Fatalf("exit = %d", res.ExitCode)
	}
	if string(res.Stdout) != "hello\n" {
		t.Fatalf("stdout = %q", res.Stdout)
	}
	if res.Sandbox != "none" {
		t.Fatalf("sandbox = %q, want none", res.Sandbox)
	}
	if res.Argv[0] != "/bin/echo" {
		t.Fatalf("argv = %v", res.Argv)
	}
}

func TestNonZeroExitIsAResultNotAnError(t *testing.T) {
	res, err := runner.Run([]string{"/bin/sh", "-c", "exit 7"}, opts())
	if err != nil {
		t.Fatalf("a non-zero exit must not be a runner error: %v", err)
	}
	if res.ExitCode != 7 {
		t.Fatalf("exit = %d", res.ExitCode)
	}
}

func TestScrubsTheParentEnvironment(t *testing.T) {
	t.Setenv("http_proxy", "http://127.0.0.1:9")
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:9")
	res, err := runner.Run([]string{"/usr/bin/env"}, opts())
	if err != nil {
		t.Fatal(err)
	}
	out := string(res.Stdout)
	for _, leaked := range []string{"http_proxy", "HTTPS_PROXY"} {
		if strings.Contains(out, leaked) {
			t.Fatalf("%s leaked into the child environment:\n%s", leaked, out)
		}
	}
}

func TestPassesExplicitExtraEnv(t *testing.T) {
	o := opts()
	o.ExtraEnv = []string{"MEDJED_TEST=1"}
	res, err := runner.Run([]string{"/usr/bin/env"}, o)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(res.Stdout), "MEDJED_TEST=1") {
		t.Fatalf("explicit env missing:\n%s", res.Stdout)
	}
}

func TestTimeoutIsReported(t *testing.T) {
	o := opts()
	o.Timeout = 100 * time.Millisecond
	res, err := runner.Run([]string{"/bin/sleep", "2"}, o)
	if err == nil {
		t.Fatal("a timeout must be reported as an error")
	}
	if !res.TimedOut {
		t.Fatal("the result must say it timed out")
	}
}

func TestEmptyArgvIsRefused(t *testing.T) {
	if _, err := runner.Run(nil, opts()); err == nil {
		t.Fatal("empty argv must be refused")
	}
}

func TestUnsandboxedRunRequiresOptIn(t *testing.T) {
	o := runner.Options{Sandbox: "none", Timeout: time.Second}
	if _, err := runner.Run([]string{"/bin/echo", "x"}, o); err == nil {
		t.Fatal("an unsandboxed run without the opt-in must be refused")
	}
}

func TestZeroTimeoutMeansNoDeadline(t *testing.T) {
	o := opts()
	o.Timeout = 0
	res, err := runner.Run([]string{"/bin/sleep", "0.2"}, o)
	if err != nil {
		t.Fatalf("a zero timeout must not become an immediate deadline: %v", err)
	}
	if res.TimedOut {
		t.Fatal("the run must not be reported as timed out")
	}
}

func TestOutputIsCappedAndReported(t *testing.T) {
	o := opts()
	o.MaxOutput = 8
	res, err := runner.Run([]string{"/bin/echo", "abcdefghijklmnop"}, o)
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if res.ExitCode != 0 {
		t.Fatalf("a capped capture must not kill the child: exit = %d", res.ExitCode)
	}
	if len(res.Stdout) != 8 || string(res.Stdout) != "abcdefgh" {
		t.Fatalf("stdout = %q, want the first 8 bytes", res.Stdout)
	}
	if !res.StdoutTruncated {
		t.Fatal("the truncation flag is not set")
	}
}

func TestRunResolvesAToolOnTheParentPath(t *testing.T) {
	dir := t.TempDir()
	tool := filepath.Join(dir, "tool")
	if err := os.WriteFile(tool, []byte("#!/bin/sh\nprintf resolved\n"), 0o755); err != nil {
		t.Fatalf("write tool: %v", err)
	}
	t.Setenv("PATH", dir)
	res, err := runner.Run([]string{"tool"}, opts())
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if string(res.Stdout) != "resolved" {
		t.Fatalf("stdout = %q, want the resolved tool output", res.Stdout)
	}
	if len(res.Argv) != 1 || res.Argv[0] != "tool" {
		t.Fatalf("argv = %v, want the original name", res.Argv)
	}
}

func TestSuppliedScratchKeepsArtifacts(t *testing.T) {
	dir := t.TempDir()
	o := opts()
	o.Scratch = dir
	res, err := runner.Run([]string{"/bin/sh", "-c", `printf artifact > "$HOME/out"`}, o)
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if res.ExitCode != 0 {
		t.Fatalf("exit = %d", res.ExitCode)
	}
	if _, err := os.Stat(filepath.Join(dir, "out")); err != nil {
		t.Fatalf("artifact: %v", err)
	}
}

func TestSuppliedScratchIsWritableInsideBwrap(t *testing.T) {
	if _, err := exec.LookPath("bwrap"); err != nil {
		t.Skip("bwrap is not installed")
	}
	dir := t.TempDir()
	o := opts()
	o.Sandbox = "bwrap"
	o.Scratch = dir
	res, err := runner.Run([]string{"/bin/sh", "-c", `printf artifact > "$HOME/out"`}, o)
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if res.ExitCode != 0 {
		t.Fatalf("exit = %d, stderr = %s", res.ExitCode, res.Stderr)
	}
	if res.Sandbox != "bwrap" {
		t.Fatalf("sandbox = %q, want bwrap", res.Sandbox)
	}
	if _, err := os.Stat(filepath.Join(dir, "out")); err != nil {
		t.Fatalf("artifact: %v", err)
	}
}

func TestRelativeScratchIsResolved(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	o := opts()
	o.Scratch = "relative"
	res, err := runner.Run([]string{"/bin/sh", "-c", `printf artifact > "$HOME/out"`}, o)
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if res.ExitCode != 0 {
		t.Fatalf("exit = %d, stderr = %s", res.ExitCode, res.Stderr)
	}
	if _, err := os.Stat(filepath.Join(dir, "relative", "out")); err != nil {
		t.Fatalf("artifact: %v", err)
	}
}

func TestStdinIsFedToTheProcess(t *testing.T) {
	o := opts()
	o.Stdin = []byte("GET / HTTP/1.1\r\nHost: app.acme.test\r\n\r\n")
	res, err := runner.Run([]string{"/bin/cat"}, o)
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if string(res.Stdout) != string(o.Stdin) {
		t.Fatalf("stdin did not reach the child: %q", res.Stdout)
	}
}
