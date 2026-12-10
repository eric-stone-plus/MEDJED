package app_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"medjed.dev/kernel/internal/action"
	"medjed.dev/kernel/internal/app"
	"medjed.dev/kernel/internal/approval"
	"medjed.dev/kernel/internal/claim"
	"medjed.dev/kernel/internal/decision"
	"medjed.dev/kernel/internal/evidence"
	"medjed.dev/kernel/internal/instrument"
	"medjed.dev/kernel/internal/ledger"
	"medjed.dev/kernel/internal/testutil"
)

func TestMain(m *testing.M) {
	instrument.Registry["test-echo"] = instrument.Entry{
		Name: "test-echo", Kinds: []action.Kind{action.KindProbe}, Reversibility: instrument.Read,
		Params: map[string]instrument.Param{"msg": {Kind: instrument.ParamString, MaxLen: 32}},
		Render: func(a action.Action) ([]string, error) {
			return []string{"/bin/echo", instrument.String(a, "msg", "ok")}, nil
		},
	}
	instrument.Registry["test-exploit"] = instrument.Entry{
		Name: "test-exploit", Kinds: []action.Kind{action.KindExploit}, Reversibility: instrument.Write,
		Params: map[string]instrument.Param{},
		Render: func(action.Action) ([]string, error) {
			return []string{"/bin/echo", "exploited"}, nil
		},
	}
	instrument.Registry["test-cat"] = instrument.Entry{
		Name: "test-cat", Kinds: []action.Kind{action.KindProbe, action.KindExploit}, Reversibility: instrument.Read,
		Params: map[string]instrument.Param{},
		Render: func(action.Action) ([]string, error) {
			return []string{"/bin/cat"}, nil
		},
	}
	instrument.Registry["test-sleep"] = instrument.Entry{
		Name: "test-sleep", Kinds: []action.Kind{action.KindProbe}, Reversibility: instrument.Read,
		Params: map[string]instrument.Param{},
		Render: func(action.Action) ([]string, error) {
			return []string{"/bin/sleep", "0.4"}, nil
		},
	}
	os.Exit(m.Run())
}

func setup(t *testing.T) (app.Paths, []byte) {
	t.Helper()
	dir := t.TempDir()
	roePath := filepath.Join(dir, "roe.json")
	if err := os.WriteFile(roePath, testutil.Bytes(t, testutil.Document()), 0o640); err != nil {
		t.Fatal(err)
	}
	p := app.Paths{
		Roe:         roePath,
		LedgerDir:   filepath.Join(dir, "ledger"),
		EvidenceDir: filepath.Join(dir, "evidence"),
		Approvals:   filepath.Join(dir, "approvals.jsonl"),
		Claims:      filepath.Join(dir, "claims.jsonl"),
	}
	a := testutil.Mutate(func(a *action.Action) {
		a.Instrument = "test-echo"
		a.Kind = action.KindProbe
		a.Params = map[string]any{"msg": "hello"}
	})
	return p, testutil.Bytes(t, a)
}

func TestExecEnforcesMaxConcurrent(t *testing.T) {
	p, _ := setup(t)
	doc := testutil.Document()
	doc.Budgets.MaxConcurrent = 1
	if err := os.WriteFile(p.Roe, testutil.Bytes(t, doc), 0o640); err != nil {
		t.Fatal(err)
	}
	a := testutil.Mutate(func(a *action.Action) {
		a.Instrument = "test-sleep"
		a.Kind = action.KindProbe
		a.Params = map[string]any{}
	})
	b := testutil.Bytes(t, a)
	opt := app.ExecOptions{AllowUnsandboxed: true, Sandbox: "none"}
	done := make(chan error, 1)
	go func() {
		_, err := app.Exec(p, b, opt)
		done <- err
	}()
	slot := filepath.Join(p.LedgerDir, "acme-q4.slots", "0.lock")
	deadline := time.Now().Add(3 * time.Second)
	for {
		if _, err := os.Stat(slot); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the first exec never took a concurrency slot")
		}
		time.Sleep(5 * time.Millisecond)
	}
	res, err := app.Exec(p, b, opt)
	if err != nil {
		t.Fatalf("second exec: %v", err)
	}
	if res.Decision.Verdict != decision.Deny || res.Decision.Checker != "budget.concurrency" {
		t.Fatalf("want a concurrency denial, got %s", res.Decision.String())
	}
	if err := <-done; err != nil {
		t.Fatalf("first exec: %v", err)
	}
}

func TestCheckRefusesAnActionForAnotherEngagement(t *testing.T) {
	p, b := setup(t)
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	m["engagement"] = "acme-q4-other"
	other, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := app.Check(p, other); err == nil {
		t.Fatal("an action naming another engagement must be refused: the selector resets every budget")
	}
	if _, err := app.Exec(p, other, app.ExecOptions{AllowUnsandboxed: true, Sandbox: "none"}); err == nil {
		t.Fatal("exec must refuse a mismatched engagement too")
	}
}

func TestCheckAllowsAnInScopeAction(t *testing.T) {
	p, b := setup(t)
	res, err := app.Check(p, b)
	if err != nil {
		t.Fatalf("check: %v", err)
	}
	if res.Decision.Verdict != decision.Allow {
		t.Fatalf("decision = %s", res.Decision.String())
	}
	if len(res.Argv) != 2 || res.Argv[1] != "hello" {
		t.Fatalf("argv = %v", res.Argv)
	}
	if res.RoeDigest == "" || res.ActionDigest == "" {
		t.Fatal("the result must name the RoE and action digests")
	}
}

func TestCheckRefusesAnOutOfScopeAction(t *testing.T) {
	p, b := setup(t)
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	m["target"] = map[string]any{"host": "evil.example"}
	res, err := app.Check(p, testutil.Bytes(t, m))
	if err != nil {
		t.Fatalf("check: %v", err)
	}
	if res.Decision.Verdict != decision.Deny {
		t.Fatalf("decision = %s", res.Decision.String())
	}
}

func TestExecRecordsDecisionAndResult(t *testing.T) {
	p, b := setup(t)
	res, err := app.Exec(p, b, app.ExecOptions{AllowUnsandboxed: true, Sandbox: "none", Timeout: 10 * time.Second})
	if err != nil {
		t.Fatalf("exec: %v", err)
	}
	if !res.Decision.Allowed() || res.ExitCode != 0 {
		t.Fatalf("exec result = %+v", res)
	}
	if res.Stdout != "hello\n" {
		t.Fatalf("stdout = %q", res.Stdout)
	}
	recs, err := ledger.Read(res.Ledger)
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) != 2 {
		t.Fatalf("want a decision and a result record, got %d", len(recs))
	}
	if recs[0].Phase != ledger.PhaseDecision || recs[1].Phase != ledger.PhaseResult {
		t.Fatalf("phases = %s, %s", recs[0].Phase, recs[1].Phase)
	}
	if recs[1].Sandbox != res.Sandbox {
		t.Fatalf("the record must say which sandbox ran: record %q, result %q", recs[1].Sandbox, res.Sandbox)
	}
	if _, err := ledger.VerifyFile(res.Ledger); err != nil {
		t.Fatalf("ledger does not verify: %v", err)
	}
	store, err := evidence.Open(p.EvidenceDir)
	if err != nil {
		t.Fatal(err)
	}
	got, err := store.Get(res.StdoutDigest)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "hello\n" {
		t.Fatalf("evidence = %q", got)
	}
}

func TestExecRecordsARefusalWithoutExecuting(t *testing.T) {
	p, b := setup(t)
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	m["target"] = map[string]any{"host": "evil.example"}
	res, err := app.Exec(p, testutil.Bytes(t, m), app.ExecOptions{AllowUnsandboxed: true})
	if err != nil {
		t.Fatalf("exec: %v", err)
	}
	if res.Decision.Verdict != decision.Deny {
		t.Fatalf("decision = %s", res.Decision.String())
	}
	recs, err := ledger.Read(res.Ledger)
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) != 1 || recs[0].Verdict != "deny" {
		t.Fatalf("a refusal must be recorded and nothing executed: %+v", recs)
	}
}

func TestExecRecordsAnErrorWhenTheRunnerCannotStart(t *testing.T) {
	p, b := setup(t)
	t.Setenv("PATH", t.TempDir())
	res, err := app.Exec(p, b, app.ExecOptions{Sandbox: "bwrap"})
	if err == nil {
		t.Fatal("exec without bwrap on PATH must report the runner error")
	}
	recs, rerr := ledger.Read(res.Ledger)
	if rerr != nil {
		t.Fatal(rerr)
	}
	if len(recs) != 2 {
		t.Fatalf("want a decision and a result record, got %d", len(recs))
	}
	if recs[1].Outcome != "error" {
		t.Fatalf("outcome = %q; a runner that never started is not an execution", recs[1].Outcome)
	}
	if recs[1].Sandbox != "" {
		t.Fatalf("sandbox = %q; nothing ran", recs[1].Sandbox)
	}
}

func TestExecRequiresApprovalThenAllowsAfterAGrant(t *testing.T) {
	p, _ := setup(t)
	a := testutil.Mutate(func(a *action.Action) {
		a.Instrument = "test-exploit"
		a.Kind = action.KindExploit
		a.Params = map[string]any{}
	})
	b := testutil.Bytes(t, a)

	res, err := app.Exec(p, b, app.ExecOptions{AllowUnsandboxed: true})
	if err != nil {
		t.Fatal(err)
	}
	if res.Decision.Verdict != decision.RequireApproval {
		t.Fatalf("want require_approval, got %s", res.Decision.String())
	}

	if _, err := app.Grant(p, b, "operator", "test", approval.ScopeAction, "", "", time.Hour); err != nil {
		t.Fatalf("grant: %v", err)
	}
	res, err = app.Exec(p, b, app.ExecOptions{AllowUnsandboxed: true})
	if err != nil {
		t.Fatal(err)
	}
	if !res.Decision.Allowed() {
		t.Fatalf("after a grant the action should run, got %s", res.Decision.String())
	}
}

func TestClassGrantCoversADifferentAction(t *testing.T) {
	p, _ := setup(t)
	first := testutil.Mutate(func(a *action.Action) {
		a.Instrument = "test-exploit"
		a.Kind = action.KindExploit
		a.Params = map[string]any{}
	})
	if _, err := app.Grant(p, testutil.Bytes(t, first), "operator", "class", approval.ScopeClass, "exploit", "", time.Hour); err != nil {
		t.Fatalf("class grant: %v", err)
	}
	second := first
	second.ID = "act-002"
	res, err := app.Check(p, testutil.Bytes(t, second))
	if err != nil {
		t.Fatal(err)
	}
	if !res.Decision.Allowed() {
		t.Fatalf("a class grant should cover another action of that class, got %s", res.Decision.String())
	}
}

func TestSealAndVerify(t *testing.T) {
	p, b := setup(t)
	res, err := app.Exec(p, b, app.ExecOptions{AllowUnsandboxed: true})
	if err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "seal.json")
	m, err := app.Seal(res.Ledger, p.Roe, out)
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	if m.Records != 2 {
		t.Fatalf("records = %d", m.Records)
	}
	if err := app.VerifySeal(out, res.Ledger); err != nil {
		t.Fatalf("verify: %v", err)
	}
}

func TestValidateRoeRejectsAnUnknownField(t *testing.T) {
	p, _ := setup(t)
	var m map[string]any
	if err := json.Unmarshal(testutil.Bytes(t, testutil.Document()), &m); err != nil {
		t.Fatal(err)
	}
	m["extra"] = true
	if err := os.WriteFile(p.Roe, testutil.Bytes(t, m), 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err := app.ValidateRoe(p.Roe); err == nil {
		t.Fatal("an unknown RoE field must be refused")
	}
}

func TestExecFeedsThePayloadAndRecordsItsDigest(t *testing.T) {
	p, _ := setup(t)
	payload := "GET /admin HTTP/1.1\r\nHost: app.acme.test\r\nX-Test: 1\r\n\r\n"
	a := testutil.Mutate(func(a *action.Action) {
		a.Instrument = "test-cat"
		a.Kind = action.KindProbe
		a.Params = map[string]any{}
		a.Stdin = []byte(payload)
	})
	res, err := app.Exec(p, testutil.Bytes(t, a), app.ExecOptions{AllowUnsandboxed: true, Sandbox: "none"})
	if err != nil {
		t.Fatalf("exec: %v", err)
	}
	if res.Stdout != payload {
		t.Fatalf("the payload did not reach the tool: %q", res.Stdout)
	}
	if res.StdinDigest == "" {
		t.Fatal("the result must name the payload digest")
	}
	recs, err := ledger.Read(res.Ledger)
	if err != nil {
		t.Fatal(err)
	}
	if recs[1].StdinDigest != res.StdinDigest {
		t.Fatalf("result digest %q != record digest %q", res.StdinDigest, recs[1].StdinDigest)
	}
	store, err := evidence.Open(p.EvidenceDir)
	if err != nil {
		t.Fatal(err)
	}
	got, err := store.Get(res.StdinDigest)
	if err != nil {
		t.Fatalf("payload bytes were not stored as evidence: %v", err)
	}
	if string(got) != payload {
		t.Fatalf("stored payload = %q", got)
	}
}

func TestARefusedActionStillRecordsItsPayloadDigest(t *testing.T) {
	p, _ := setup(t)
	a := testutil.Mutate(func(a *action.Action) {
		a.Instrument = "test-cat"
		a.Kind = action.KindProbe
		a.Params = map[string]any{}
		a.Stdin = []byte("POST /admin HTTP/1.1\r\n\r\n")
		a.Target = action.Target{Host: "evil.example"}
	})
	res, err := app.Exec(p, testutil.Bytes(t, a), app.ExecOptions{AllowUnsandboxed: true, Sandbox: "none"})
	if err != nil {
		t.Fatalf("exec: %v", err)
	}
	if res.Decision.Verdict != decision.Deny {
		t.Fatalf("decision = %s", res.Decision.String())
	}
	recs, err := ledger.Read(res.Ledger)
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) != 1 {
		t.Fatalf("a refusal must not execute: %d records", len(recs))
	}
	if recs[0].StdinDigest == "" {
		t.Fatal("a refused payload is still evidence of what was attempted")
	}
}

func TestAddClaimVerifiesReceiptsAgainstTheEvidenceStore(t *testing.T) {
	p, _ := setup(t)
	store, err := evidence.Open(p.EvidenceDir)
	if err != nil {
		t.Fatal(err)
	}
	ref, err := store.Put([]byte("HTTP/1.1 200 OK\r\nServer: nginx\r\n"))
	if err != nil {
		t.Fatal(err)
	}
	c := claim.Claim{
		ID: "c-001", Statement: "The server is nginx.", Tier: claim.ToolOutput,
		Status: claim.Confirmed, KillCondition: "A second request returns another Server header.",
		SnapshotAt: time.Now().UTC(),
		Receipts:   []claim.Receipt{{Evidence: ref.Digest, Excerpt: "Server: nginx"}},
	}
	if _, err := app.AddClaim(p, testutil.Bytes(t, c)); err != nil {
		t.Fatalf("a matching receipt should be accepted: %v", err)
	}
	bad := c
	bad.ID = "c-002"
	bad.Receipts = []claim.Receipt{{Evidence: ref.Digest, Excerpt: "Server: apache"}}
	if _, err := app.AddClaim(p, testutil.Bytes(t, bad)); err == nil {
		t.Fatal("a fabricated receipt must be refused")
	}
	claims, err := app.ClaimsReport(p)
	if err != nil {
		t.Fatal(err)
	}
	if len(claims) != 1 {
		t.Fatalf("the refused claim must not be recorded: %d", len(claims))
	}
}
