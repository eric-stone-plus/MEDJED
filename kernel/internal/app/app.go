// Package app is the kernel's whole surface: the functions the CLI and the MCP
// server both call.
//
// Keeping them here rather than in the command is what makes "the CLI and the
// MCP server agree" a structural property instead of a promise. There is one
// implementation of check and one of exec, and two adapters over it.
package app

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"medjed.dev/kernel/internal/action"
	"medjed.dev/kernel/internal/approval"
	"medjed.dev/kernel/internal/buildinfo"
	"medjed.dev/kernel/internal/claim"
	"medjed.dev/kernel/internal/decision"
	"medjed.dev/kernel/internal/evidence"
	"medjed.dev/kernel/internal/gate"
	"medjed.dev/kernel/internal/instrument"
	"medjed.dev/kernel/internal/lane"
	"medjed.dev/kernel/internal/ledger"
	"medjed.dev/kernel/internal/roe"
	"medjed.dev/kernel/internal/runner"
	"medjed.dev/kernel/internal/seal"
)

// Paths is where an engagement's state lives.
type Paths struct {
	Roe         string
	LedgerDir   string
	EvidenceDir string
	Approvals   string
	LaneSocket  string
	// Instruments is a directory of JSON tool manifests. Empty uses the
	// built-in registry.
	Instruments string
	// Corpus is the derived-index directory produced by medjed-absorb.
	Corpus string
	// Claims is the append-only claim ledger.
	Claims string
}

// CheckResult is the answer to one action.
type CheckResult struct {
	Decision      decision.Decision `json:"decision"`
	ActionDigest  string            `json:"action_digest"`
	RoeDigest     string            `json:"roe_digest"`
	Instrument    string            `json:"instrument"`
	Reversibility string            `json:"reversibility"`
	Argv          []string          `json:"argv,omitempty"`
}

// Check loads the engagement, decodes the action, renders its argv and runs the
// chain. It records nothing: a check is a question, not an action.
func Check(p Paths, actionBytes []byte) (CheckResult, error) {
	pol, err := roe.Load(p.Roe)
	if err != nil {
		return CheckResult{}, err
	}
	act, err := action.Decode(actionBytes)
	if err != nil {
		return CheckResult{}, err
	}
	// The engagement selector names the ledger and resets its budgets, so it is
	// not the caller's to choose: it must be the engagement the RoE authorizes.
	if act.Engagement != pol.Doc.Engagement.ID {
		return CheckResult{}, fmt.Errorf("action engagement %q does not match the RoE engagement %q",
			act.Engagement, pol.Doc.Engagement.ID)
	}
	reg, err := instrument.LoadDir(p.Instruments)
	if err != nil {
		return CheckResult{}, err
	}
	entry, err := instrument.Resolve(reg, act.Instrument, act.Kind)
	if err != nil {
		return CheckResult{}, err
	}
	if err := entry.ValidateParams(act); err != nil {
		return CheckResult{}, err
	}
	argv, err := entry.Render(act)
	if err != nil {
		return CheckResult{}, err
	}
	led, err := openLedger(p, act.Engagement)
	if err != nil {
		return CheckResult{}, err
	}
	appr, err := openApprovals(p)
	if err != nil {
		return CheckResult{}, err
	}
	d := gate.Run(gate.Request{
		Action:    act,
		Entry:     entry,
		Policy:    pol,
		Ledger:    led,
		Approvals: appr,
		Lane:      lane.Socket{Path: p.LaneSocket},
		Now:       time.Now().UTC(),
	})
	return CheckResult{
		Decision:      d,
		ActionDigest:  act.Digest(),
		RoeDigest:     pol.Digest,
		Instrument:    entry.Name,
		Reversibility: string(entry.Reversibility),
		Argv:          argv,
	}, nil
}

// ExecOptions bounds an execution.
type ExecOptions struct {
	AllowUnsandboxed bool
	Timeout          time.Duration
	ExtraEnv         []string
	// Scratch is a writable directory the caller keeps across actions. When it
	// is empty the runner uses a temporary directory and removes it after the
	// run; when it is set the kernel binds it into the sandbox and leaves the
	// artifacts in place for a later action to read.
	Scratch string
	// Sandbox is "" (auto-detect bwrap, then sandbox-exec where the host
	// provides it), "bwrap" (require bwrap), "sandbox-exec" (require that
	// sandbox), or "none" (direct run, still requires AllowUnsandboxed). The
	// choice is recorded.
	Sandbox string
}

// ExecResult is the decision plus what happened.
type ExecResult struct {
	Decision     decision.Decision `json:"decision"`
	Argv         []string          `json:"argv,omitempty"`
	Sandbox      string            `json:"sandbox,omitempty"`
	ExitCode     int               `json:"exit_code"`
	Stdout       string            `json:"stdout,omitempty"`
	Stderr       string            `json:"stderr,omitempty"`
	StdoutDigest string            `json:"stdout_digest,omitempty"`
	StderrDigest string            `json:"stderr_digest,omitempty"`
	StdinDigest  string            `json:"stdin_digest,omitempty"`
	Ledger       string            `json:"ledger"`
	TimedOut     bool              `json:"timed_out,omitempty"`
	// StdoutTruncated and StderrTruncated say the capture cap dropped bytes.
	// The evidence digest covers what was kept.
	StdoutTruncated bool `json:"stdout_truncated,omitempty"`
	StderrTruncated bool `json:"stderr_truncated,omitempty"`
}

// Exec runs the chain, records the decision, and executes only when allowed.
//
// The decision is recorded even when it denies, because a refusal is part of
// the engagement's history: a report that hides what the gate stopped is not
// showing the work.
func Exec(p Paths, actionBytes []byte, opt ExecOptions) (ExecResult, error) {
	pol, err := roe.Load(p.Roe)
	if err != nil {
		return ExecResult{}, err
	}
	act, err := action.Decode(actionBytes)
	if err != nil {
		return ExecResult{}, err
	}
	if act.Engagement != pol.Doc.Engagement.ID {
		return ExecResult{}, fmt.Errorf("action engagement %q does not match the RoE engagement %q",
			act.Engagement, pol.Doc.Engagement.ID)
	}
	reg, err := instrument.LoadDir(p.Instruments)
	if err != nil {
		return ExecResult{}, err
	}
	entry, err := instrument.Resolve(reg, act.Instrument, act.Kind)
	if err != nil {
		return ExecResult{}, err
	}
	if err := entry.ValidateParams(act); err != nil {
		return ExecResult{}, err
	}
	argv, err := entry.Render(act)
	if err != nil {
		return ExecResult{}, err
	}
	led, err := openLedger(p, act.Engagement)
	if err != nil {
		return ExecResult{}, err
	}
	appr, err := openApprovals(p)
	if err != nil {
		return ExecResult{}, err
	}
	d := gate.Run(gate.Request{
		Action:    act,
		Entry:     entry,
		Policy:    pol,
		Ledger:    led,
		Approvals: appr,
		Lane:      lane.Socket{Path: p.LaneSocket},
		Now:       time.Now().UTC(),
	})

	out := ExecResult{Decision: d, Argv: argv, Ledger: led.Path()}
	if d.Allowed() {
		release, ok, err := acquireSlot(p.LedgerDir, act.Engagement, pol.Doc.Budgets.MaxConcurrent)
		if err != nil {
			return out, err
		}
		if !ok {
			d = decision.New(decision.Deny, "budget.concurrency",
				fmt.Sprintf("all %d concurrency slots are in use", pol.Doc.Budgets.MaxConcurrent),
				act.ID, act.Engagement)
			out.Decision = d
		} else {
			defer release()
		}
	}
	if _, err := led.Append(recordFor(act, entry, d)); err != nil {
		return out, err
	}
	if !d.Allowed() {
		return out, nil
	}

	res, runErr := runner.Run(argv, runner.Options{
		AllowUnsandboxed: opt.AllowUnsandboxed,
		Timeout:          opt.Timeout,
		ExtraEnv:         opt.ExtraEnv,
		Sandbox:          opt.Sandbox,
		Scratch:          opt.Scratch,
		Stdin:            act.Stdin,
	})
	out.Sandbox = res.Sandbox
	out.ExitCode = res.ExitCode
	out.TimedOut = res.TimedOut
	out.Stdout = string(res.Stdout)
	out.Stderr = string(res.Stderr)
	out.StdoutTruncated = res.StdoutTruncated
	out.StderrTruncated = res.StderrTruncated

	store, err := evidence.Open(p.EvidenceDir)
	if err != nil {
		return out, err
	}
	rec := recordFor(act, entry, d)
	rec.Phase = ledger.PhaseResult
	rec.Outcome = "executed"
	if runErr != nil {
		// The runner refused before starting (for example, the sandbox could
		// not be built). The record must say so rather than claim a run.
		rec.Outcome = "error"
	} else if res.ExitCode != 0 || res.TimedOut {
		rec.Outcome = "failed"
	}
	rec.ExitCode = res.ExitCode
	rec.Sandbox = res.Sandbox
	if len(act.Stdin) > 0 {
		ref, err := store.Put(act.Stdin)
		if err != nil {
			return out, err
		}
		rec.StdinDigest = ref.Digest
		out.StdinDigest = ref.Digest
	}
	if len(res.Stdout) > 0 {
		ref, err := store.Put(res.Stdout)
		if err != nil {
			return out, err
		}
		rec.StdoutDigest = ref.Digest
		out.StdoutDigest = ref.Digest
	}
	if len(res.Stderr) > 0 {
		ref, err := store.Put(res.Stderr)
		if err != nil {
			return out, err
		}
		rec.StderrDigest = ref.Digest
		out.StderrDigest = ref.Digest
	}
	if _, err := led.Append(rec); err != nil {
		return out, err
	}
	if runErr != nil {
		return out, runErr
	}
	return out, nil
}

// ValidateRoe loads and prints the compiled document.
func ValidateRoe(path string) (*roe.Policy, error) { return roe.Load(path) }

// Grant records a human approval. An action grant binds to one digest; a class
// grant covers a technique class (optionally one host) for the engagement.
func Grant(p Paths, actionBytes []byte, by, note string, scope approval.Scope, kind, host string, ttl time.Duration) (approval.Grant, error) {
	act, err := action.Decode(actionBytes)
	if err != nil {
		return approval.Grant{}, err
	}
	if ttl <= 0 {
		ttl = 60 * time.Minute
	}
	now := time.Now().UTC()
	g := approval.Grant{
		Engagement: act.Engagement,
		Scope:      scope,
		By:         by,
		At:         now,
		ExpiresAt:  now.Add(ttl),
		Note:       note,
	}
	switch scope {
	case approval.ScopeClass:
		if kind == "" {
			kind = string(act.Kind)
		}
		g.Kind = kind
		g.Host = host
	default:
		g.Scope = approval.ScopeAction
		g.ActionID = act.ID
		g.ActionDigest = act.Digest()
	}
	store, err := approval.Open(p.Approvals)
	if err != nil {
		return approval.Grant{}, err
	}
	if err := store.Add(g); err != nil {
		return approval.Grant{}, err
	}
	return g, nil
}

// VerifyLedger checks a ledger's chain.
func VerifyLedger(path string) (ledger.Summary, error) { return ledger.VerifyFile(path) }

// Seal writes a manifest for a ledger under a given RoE.
func Seal(ledgerPath, roePath, out string, proxyIndex ...string) (seal.Manifest, error) {
	pol, err := roe.Load(roePath)
	if err != nil {
		return seal.Manifest{}, err
	}
	m, err := seal.Create(ledgerPath, pol.Doc.Engagement.ID, pol.Digest, proxyIndex...)
	if err != nil {
		return seal.Manifest{}, err
	}
	if err := seal.Write(out, m); err != nil {
		return seal.Manifest{}, err
	}
	return m, nil
}

// VerifySeal re-checks a manifest against its ledger and, when the seal
// covers one, the proxy index.
func VerifySeal(manifestPath, ledgerPath string, proxyIndex ...string) error {
	m, err := seal.Read(manifestPath)
	if err != nil {
		return err
	}
	return seal.Verify(m, ledgerPath, proxyIndex...)
}

// LedgerPath is where an engagement's ledger lives.
func LedgerPath(p Paths, engagement string) string {
	return filepath.Join(p.LedgerDir, engagement+".jsonl")
}

func openLedger(p Paths, engagement string) (*ledger.Ledger, error) {
	dir := p.LedgerDir
	if dir == "" {
		return nil, fmt.Errorf("app: ledger directory is required")
	}
	return ledger.Open(filepath.Join(dir, engagement+".jsonl"))
}

func openApprovals(p Paths) (*approval.Store, error) {
	if p.Approvals == "" {
		return nil, nil
	}
	if _, err := os.Stat(p.Approvals); err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("app: %w", err)
	}
	return approval.Open(p.Approvals)
}

// AddClaim validates and records a claim. Receipts are verified against the
// evidence store before the claim is accepted: a receipt that does not match is
// a refusal, not a warning.
func AddClaim(p Paths, claimBytes []byte) (claim.Claim, error) {
	if p.Claims == "" {
		return claim.Claim{}, fmt.Errorf("claim: no claim ledger is configured")
	}
	var c claim.Claim
	dec := json.NewDecoder(bytes.NewReader(claimBytes))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return claim.Claim{}, fmt.Errorf("claim: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return claim.Claim{}, fmt.Errorf("claim: trailing data after the document")
	}
	if len(c.Receipts) > 0 {
		if p.EvidenceDir == "" {
			return claim.Claim{}, fmt.Errorf("claim %s: receipts need an evidence directory", c.ID)
		}
		store, err := evidence.Open(p.EvidenceDir)
		if err != nil {
			return claim.Claim{}, err
		}
		if err := c.VerifyReceipts(store.Get); err != nil {
			return claim.Claim{}, err
		}
	}
	st, err := claim.Open(p.Claims)
	if err != nil {
		return claim.Claim{}, err
	}
	return st.Add(c)
}

// ClaimsReport reads the claim ledger.
func ClaimsReport(p Paths) ([]claim.Claim, error) {
	if p.Claims == "" {
		return nil, fmt.Errorf("claim: no claim ledger is configured")
	}
	st, err := claim.Open(p.Claims)
	if err != nil {
		return nil, err
	}
	return st.All()
}

func recordFor(act action.Action, entry instrument.Entry, d decision.Decision) ledger.Record {
	rec := ledger.Record{
		Engagement:   act.Engagement,
		ActionID:     act.ID,
		Phase:        ledger.PhaseDecision,
		Verdict:      string(d.Verdict),
		Checker:      d.Checker,
		Reason:       d.Reason,
		Kind:         string(act.Kind),
		Instrument:   entry.Name,
		Host:         act.Target.Name(),
		Port:         act.Target.Port,
		Principal:    act.Principal,
		Class:        act.DestructiveClass,
		ActionDigest: act.Digest(),
		Operator:     act.RequestedBy,
		Build:        buildinfo.String(),
	}
	if len(act.Stdin) > 0 {
		sum := sha256.Sum256(act.Stdin)
		rec.StdinDigest = hex.EncodeToString(sum[:])
	}
	return rec
}
