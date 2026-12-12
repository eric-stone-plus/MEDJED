// Package runner executes an already-approved argv.
//
// It never decides anything: by the time it is called, the chain has allowed
// the action and the argv was rendered from typed fields. Its job is to run it
// with as little of the operator's environment as possible and to say honestly
// what sandbox was used, because the ledger records that string and a seal that
// claims isolation it did not have is worse than no seal.
package runner

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
	"unicode"
)

// DefaultMaxOutput bounds each captured stream. A target that streams a huge
// response must not be able to OOM the kernel or the engine that parses it;
// the excess is dropped and the truncation is recorded.
const DefaultMaxOutput = 16 << 20

// Result is what happened.
type Result struct {
	Argv     []string  `json:"argv"`
	Sandbox  string    `json:"sandbox"`
	ExitCode int       `json:"exit_code"`
	Stdout   []byte    `json:"-"`
	Stderr   []byte    `json:"-"`
	Started  time.Time `json:"started"`
	Finished time.Time `json:"finished"`
	TimedOut bool      `json:"timed_out"`
	// StdoutTruncated and StderrTruncated say the cap dropped bytes. The
	// parser sees a shorter stream; this flag keeps that visible.
	StdoutTruncated bool `json:"stdout_truncated,omitempty"`
	StderrTruncated bool `json:"stderr_truncated,omitempty"`
}

// cappedBuffer accepts at most max bytes and drops the rest. It reports a full
// write to the child even when dropping, so a chatty tool is not killed by a
// short write; the cap is the recorder's bound, not the tool's.
type cappedBuffer struct {
	buf       bytes.Buffer
	max       int
	truncated bool
}

func (b *cappedBuffer) Write(p []byte) (int, error) {
	remaining := b.max - b.buf.Len()
	if remaining > 0 {
		if len(p) > remaining {
			b.buf.Write(p[:remaining])
			b.truncated = true
		} else {
			b.buf.Write(p)
		}
	} else if len(p) > 0 {
		b.truncated = true
	}
	return len(p), nil
}

// Options bounds the run.
type Options struct {
	// AllowUnsandboxed permits execution when no sandbox tool is present. The
	// record then says sandbox="none", so the choice is visible in the seal.
	AllowUnsandboxed bool
	Timeout          time.Duration
	Scratch          string
	// Sandbox selects the isolation: "" auto-detects bwrap, then sandbox-exec
	// where the host provides it; "bwrap" requires bwrap; "sandbox-exec" requires
	// that sandbox; "none" forces a direct run (and still needs AllowUnsandboxed).
	Sandbox string
	// ExtraEnv is added to the minimal environment, never merged from os.Environ.
	ExtraEnv []string
	// MaxOutput caps each captured stream. Zero selects DefaultMaxOutput.
	MaxOutput int
	// Stdin is fed to the process. It is the payload path: a raw request or a
	// body never has to pass through argv.
	Stdin []byte
}

// Run executes argv.
func Run(argv []string, opt Options) (Result, error) {
	if len(argv) == 0 {
		return Result{}, errors.New("runner: empty argv")
	}
	// A zero timeout means no deadline: a full-range scan may legitimately run
	// for hours, and the caller asked for it. A negative timeout asks for the
	// conservative default.
	if opt.Timeout < 0 {
		opt.Timeout = 5 * time.Minute
	}
	scratch := opt.Scratch
	if scratch == "" {
		dir, err := os.MkdirTemp("", "medjed-run-*")
		if err != nil {
			return Result{}, fmt.Errorf("runner: %w", err)
		}
		defer os.RemoveAll(dir)
		scratch = dir
	} else {
		// bwrap resolves the bind source against its own cwd, which is the
		// scratch directory itself. A relative path would become
		// scratch/scratch and fail, so the runner always binds an absolute
		// path.
		abs, err := filepath.Abs(scratch)
		if err != nil {
			return Result{}, fmt.Errorf("runner: %w", err)
		}
		scratch = abs
	}
	if err := os.MkdirAll(scratch, 0o700); err != nil {
		return Result{}, fmt.Errorf("runner: %w", err)
	}

	cmd, sandbox, err := build(resolveArgv(argv), opt, scratch)
	if err != nil {
		return Result{}, err
	}

	ctx := context.Background()
	cancel := func() {}
	if opt.Timeout > 0 {
		ctx, cancel = context.WithTimeout(ctx, opt.Timeout)
	}
	defer cancel()
	cmd = exec.CommandContext(ctx, cmd.Path, cmd.Args[1:]...)
	cmd.Dir = scratch
	cmd.Env = env(scratch, opt.ExtraEnv)
	if opt.Stdin != nil {
		cmd.Stdin = bytes.NewReader(opt.Stdin)
	}

	limit := opt.MaxOutput
	if limit <= 0 {
		limit = DefaultMaxOutput
	}
	stdout := &cappedBuffer{max: limit}
	stderr := &cappedBuffer{max: limit}
	cmd.Stdout = stdout
	cmd.Stderr = stderr

	res := Result{Argv: argv, Sandbox: sandbox, Started: time.Now().UTC()}
	err = cmd.Run()
	res.Finished = time.Now().UTC()
	res.Stdout = stdout.buf.Bytes()
	res.Stderr = stderr.buf.Bytes()
	res.StdoutTruncated = stdout.truncated
	res.StderrTruncated = stderr.truncated
	if cmd.ProcessState != nil {
		res.ExitCode = cmd.ProcessState.ExitCode()
	}
	if ctx.Err() == context.DeadlineExceeded {
		res.TimedOut = true
		return res, fmt.Errorf("runner: %s exceeded %s", filepath.Base(argv[0]), opt.Timeout)
	}
	if err != nil {
		// A non-zero exit is a result, not a runner failure.
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return res, nil
		}
		return res, fmt.Errorf("runner: %w", err)
	}
	return res, nil
}

// resolveArgv replaces argv[0] with the absolute path the parent resolves.
// bwrap runs the child with a minimal PATH, so a tool installed under the
// operator's home would otherwise fail at execvp even though the parent can
// find it. The original argv is still what the result records.
func resolveArgv(argv []string) []string {
	if len(argv) == 0 {
		return argv
	}
	path, err := exec.LookPath(argv[0])
	if err != nil {
		return argv
	}
	if !filepath.IsAbs(path) {
		abs, err := filepath.Abs(path)
		if err != nil {
			return argv
		}
		path = abs
	}
	resolved := append([]string(nil), argv...)
	resolved[0] = path
	return resolved
}

// build chooses the sandbox and rewrites argv to enter it.
func build(argv []string, opt Options, scratch string) (*exec.Cmd, string, error) {
	switch opt.Sandbox {
	case "", "none", "bwrap", "sandbox-exec":
	default:
		return nil, "", fmt.Errorf("runner: unknown sandbox %q", opt.Sandbox)
	}
	if opt.Sandbox != "none" {
		want := opt.Sandbox
		if want == "" {
			switch runtime.GOOS {
			case "linux":
				want = "bwrap"
			case "darwin":
				want = "sandbox-exec"
			}
		}
		switch want {
		case "bwrap":
			if runtime.GOOS != "linux" {
				return nil, "", errors.New("runner: bwrap is only available on Linux")
			}
			path, err := exec.LookPath("bwrap")
			if err != nil {
				if opt.Sandbox == "bwrap" {
					return nil, "", errors.New("runner: bwrap was required but is not installed")
				}
				break
			}
			args := []string{
				"--die-with-parent",
				"--new-session",
				"--unshare-pid",
				"--unshare-ipc",
				"--unshare-uts",
				"--ro-bind", "/", "/",
				"--tmpfs", "/tmp",
				"--bind", scratch, scratch,
				"--chdir", scratch,
				"--proc", "/proc",
				"--dev", "/dev",
				"--",
			}
			args = append(args, argv...)
			return exec.Command(path, args...), "bwrap", nil
		case "sandbox-exec":
			if runtime.GOOS != "darwin" {
				return nil, "", errors.New("runner: sandbox-exec is not available on this host")
			}
			path, err := exec.LookPath("sandbox-exec")
			if err != nil {
				if opt.Sandbox == "sandbox-exec" {
					return nil, "", errors.New("runner: sandbox-exec was required but is not installed")
				}
				break
			}
			profile, err := darwinProfile(scratch)
			if err != nil {
				return nil, "", err
			}
			args := append([]string{"-p", profile, "--"}, argv...)
			return exec.Command(path, args...), "sandbox-exec", nil
		}
	}
	if !opt.AllowUnsandboxed {
		return nil, "", errors.New("runner: no sandbox available (bwrap or sandbox-exec not found); pass allow-unsandboxed to record an unsandboxed run")
	}
	return exec.Command(argv[0], argv[1:]...), "none", nil
}

// darwinProfile is the write-containment sandbox used when bwrap is absent.
// It keeps the bwrap contract that matters most for an approved action: the
// host is readable, the network is reachable, and writes land only in the
// scratch directory and the standard stream devices. Unlike bwrap it does not
// create a PID or IPC namespace, so the ledger names it separately instead of
// claiming bwrap's isolation.
func darwinProfile(scratch string) (string, error) {
	real, err := filepath.EvalSymlinks(scratch)
	if err != nil {
		return "", fmt.Errorf("runner: resolve scratch for sandbox-exec: %w", err)
	}
	quoted, err := quoteSBPL(real)
	if err != nil {
		return "", err
	}
	return "(version 1)\n" +
		"(allow default)\n" +
		"(deny file-write*)\n" +
		"(allow file-write* (subpath " + quoted + ")" +
		` (literal "/dev/null") (literal "/dev/tty") (subpath "/dev/fd"))` + "\n", nil
}

// quoteSBPL returns path as a quoted Sandbox profile string. The profile
// language recognizes \" and \\ inside a quoted string, so those bytes are
// escaped; a control character is rejected because it would break the profile
// line, and a relative path is rejected because the profile is a policy. Every
// other byte is literal, including spaces and non-ASCII path components.
func quoteSBPL(path string) (string, error) {
	if !filepath.IsAbs(path) {
		return "", errors.New("runner: scratch path is not absolute")
	}
	var quoted strings.Builder
	quoted.WriteByte('"')
	for _, r := range path {
		switch {
		case r == '"' || r == '\\':
			quoted.WriteByte('\\')
			quoted.WriteRune(r)
		case unicode.IsControl(r):
			return "", errors.New("runner: scratch path contains a control character")
		default:
			quoted.WriteRune(r)
		}
	}
	quoted.WriteByte('"')
	return quoted.String(), nil
}

// env is the whole environment a tool sees. Proxy variables are absent unless
// the caller passed them explicitly, so a tool cannot inherit the operator's
// shell egress by accident.
func env(scratch string, extra []string) []string {
	base := []string{
		"PATH=/usr/local/bin:/usr/bin:/bin",
		"HOME=" + scratch,
		"TMPDIR=" + scratch,
		"LANG=C.UTF-8",
	}
	return append(base, extra...)
}
