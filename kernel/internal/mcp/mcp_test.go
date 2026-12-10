package mcp_test

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"medjed.dev/kernel/internal/action"
	"medjed.dev/kernel/internal/app"
	"medjed.dev/kernel/internal/instrument"
	"medjed.dev/kernel/internal/mcp"
	"medjed.dev/kernel/internal/testutil"
)

func TestMain(m *testing.M) {
	instrument.Registry["test-echo"] = instrument.Entry{
		Name: "test-echo", Kinds: []action.Kind{action.KindProbe}, Reversibility: instrument.Read,
		Params: map[string]instrument.Param{"msg": {Kind: instrument.ParamString}},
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
	os.Exit(m.Run())
}

func server(t *testing.T) (*mcp.Server, *bytes.Buffer) {
	t.Helper()
	dir := t.TempDir()
	roePath := filepath.Join(dir, "roe.json")
	if err := os.WriteFile(roePath, testutil.Bytes(t, testutil.Document()), 0o640); err != nil {
		t.Fatal(err)
	}
	corpusDir := filepath.Join(dir, "corpus")
	if err := os.MkdirAll(corpusDir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(corpusDir, "cve-index.jsonl"),
		[]byte(`{"cve":"CVE-2024-4577","title":"PHP CGI RCE","product":"PHP","primary":true,"source":"CVE/a.md"}`+"\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	return &mcp.Server{
		Out: &out,
		Paths: app.Paths{
			Roe:         roePath,
			LedgerDir:   filepath.Join(dir, "ledger"),
			EvidenceDir: filepath.Join(dir, "evidence"),
			Approvals:   filepath.Join(dir, "approvals.jsonl"),
			Corpus:      corpusDir,
		},
		Exec: app.ExecOptions{AllowUnsandboxed: true, Sandbox: "none"},
	}, &out
}

func call(t *testing.T, s *mcp.Server, id int, method string, params any) map[string]any {
	t.Helper()
	req := map[string]any{"jsonrpc": "2.0", "id": id, "method": method}
	if params != nil {
		req["params"] = params
	}
	b, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	s.In = strings.NewReader(string(b) + "\n")
	if err := s.Serve(); err != nil {
		t.Fatalf("serve: %v", err)
	}
	var resp map[string]any
	dec := json.NewDecoder(s.Out.(*bytes.Buffer))
	if err := dec.Decode(&resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	return resp
}

func contentText(t *testing.T, resp map[string]any) string {
	t.Helper()
	result, ok := resp["result"].(map[string]any)
	if !ok {
		t.Fatalf("no result in %v", resp)
	}
	content, ok := result["content"].([]any)
	if !ok || len(content) == 0 {
		t.Fatalf("no content in %v", result)
	}
	first, _ := content[0].(map[string]any)
	text, _ := first["text"].(string)
	return text
}

func TestInitialize(t *testing.T) {
	s, _ := server(t)
	resp := call(t, s, 1, "initialize", map[string]any{})
	result := resp["result"].(map[string]any)
	if result["protocolVersion"] != mcp.ProtocolVersion {
		t.Fatalf("protocolVersion = %v", result["protocolVersion"])
	}
	info := result["serverInfo"].(map[string]any)
	if info["name"] != "medjed" {
		t.Fatalf("serverInfo = %v", info)
	}
}

func TestToolsListCoversTheWholeSurface(t *testing.T) {
	s, _ := server(t)
	resp := call(t, s, 1, "tools/list", map[string]any{})
	tools := resp["result"].(map[string]any)["tools"].([]any)
	names := map[string]bool{}
	for _, raw := range tools {
		tool := raw.(map[string]any)
		names[tool["name"].(string)] = true
		if tool["inputSchema"] == nil {
			t.Errorf("tool %v has no schema", tool["name"])
		}
	}
	for _, want := range []string{"medjed_check", "medjed_exec", "medjed_roe_validate", "medjed_ledger_verify", "medjed_seal", "medjed_grant", "medjed_intel", "medjed_claim_add", "medjed_claim_report"} {
		if !names[want] {
			t.Errorf("missing tool %q", want)
		}
	}
}

func TestCheckReturnsAnAllow(t *testing.T) {
	s, _ := server(t)
	a := testutil.Mutate(func(a *action.Action) {
		a.Instrument = "test-echo"
		a.Kind = action.KindProbe
		a.Params = map[string]any{"msg": "hi"}
	})
	resp := call(t, s, 1, "tools/call", map[string]any{
		"name":      "medjed_check",
		"arguments": map[string]any{"action": a},
	})
	if resp["result"].(map[string]any)["isError"] != false {
		t.Fatalf("check failed: %v", resp)
	}
	text := contentText(t, resp)
	if !strings.Contains(text, `"verdict": "allow"`) {
		t.Fatalf("text = %s", text)
	}
}

func TestCheckReturnsADenyAsAResultNotAnError(t *testing.T) {
	s, _ := server(t)
	a := testutil.Mutate(func(a *action.Action) {
		a.Instrument = "test-echo"
		a.Kind = action.KindProbe
		a.Params = map[string]any{}
		a.Target = action.Target{Host: "evil.example"}
	})
	resp := call(t, s, 1, "tools/call", map[string]any{
		"name":      "medjed_check",
		"arguments": map[string]any{"action": a},
	})
	if resp["result"].(map[string]any)["isError"] != false {
		t.Fatalf("a denial is a decision, not a transport error: %s", contentText(t, resp))
	}
	if !strings.Contains(contentText(t, resp), `"verdict": "deny"`) {
		t.Fatalf("text = %s", contentText(t, resp))
	}
}

func TestUnknownToolIsAnError(t *testing.T) {
	s, _ := server(t)
	resp := call(t, s, 1, "tools/call", map[string]any{"name": "nope", "arguments": map[string]any{}})
	if resp["result"].(map[string]any)["isError"] != true {
		t.Fatalf("unknown tool must set isError: %v", resp)
	}
}

func TestUnknownMethodIsAJSONRPCError(t *testing.T) {
	s, _ := server(t)
	resp := call(t, s, 1, "resources/list", map[string]any{})
	errObj, ok := resp["error"].(map[string]any)
	if !ok {
		t.Fatalf("expected an error object: %v", resp)
	}
	if errObj["code"].(float64) != -32601 {
		t.Fatalf("code = %v", errObj["code"])
	}
}

func TestNotificationGetsNoResponse(t *testing.T) {
	s, out := server(t)
	s.In = strings.NewReader(`{"jsonrpc":"2.0","method":"notifications/initialized"}` + "\n")
	if err := s.Serve(); err != nil {
		t.Fatal(err)
	}
	if out.Len() != 0 {
		t.Fatalf("a notification must not be answered: %s", out.String())
	}
}

func TestParseErrorIsReported(t *testing.T) {
	s, _ := server(t)
	s.In = strings.NewReader("{not json}\n")
	if err := s.Serve(); err != nil {
		t.Fatal(err)
	}
	var resp map[string]any
	if err := json.NewDecoder(s.Out.(*bytes.Buffer)).Decode(&resp); err != nil {
		t.Fatal(err)
	}
	if resp["error"].(map[string]any)["code"].(float64) != -32700 {
		t.Fatalf("resp = %v", resp)
	}
}

func TestExecThroughMCPRunsAndRecords(t *testing.T) {
	s, _ := server(t)
	a := testutil.Mutate(func(a *action.Action) {
		a.Instrument = "test-echo"
		a.Kind = action.KindProbe
		a.Params = map[string]any{"msg": "mcp"}
	})
	resp := call(t, s, 1, "tools/call", map[string]any{
		"name":      "medjed_exec",
		"arguments": map[string]any{"action": a},
	})
	text := contentText(t, resp)
	if !strings.Contains(text, `"stdout": "mcp\n"`) {
		t.Fatalf("text = %s", text)
	}
}

func TestExecAcceptsAnExplicitZeroTimeout(t *testing.T) {
	s, _ := server(t)
	a := testutil.Mutate(func(a *action.Action) {
		a.Instrument = "test-echo"
		a.Kind = action.KindProbe
		a.Params = map[string]any{"msg": "no-deadline"}
	})
	resp := call(t, s, 1, "tools/call", map[string]any{
		"name":      "medjed_exec",
		"arguments": map[string]any{"action": a, "timeout_seconds": 0},
	})
	if resp["result"].(map[string]any)["isError"] != false {
		t.Fatalf("0 must mean no deadline, not a refusal: %s", contentText(t, resp))
	}
	if !strings.Contains(contentText(t, resp), `"stdout": "no-deadline\n"`) {
		t.Fatalf("text = %s", contentText(t, resp))
	}
}

func TestExecRejectsANegativeTimeout(t *testing.T) {
	s, _ := server(t)
	a := testutil.Mutate(func(a *action.Action) {
		a.Instrument = "test-echo"
		a.Kind = action.KindProbe
		a.Params = map[string]any{"msg": "x"}
	})
	resp := call(t, s, 1, "tools/call", map[string]any{
		"name":      "medjed_exec",
		"arguments": map[string]any{"action": a, "timeout_seconds": -1},
	})
	if resp["result"].(map[string]any)["isError"] != true {
		t.Fatalf("a negative timeout must be refused: %s", contentText(t, resp))
	}
}

func TestGrantThenExploitIsAllowed(t *testing.T) {
	s, _ := server(t)
	a := testutil.Mutate(func(a *action.Action) {
		a.Instrument = "test-exploit"
		a.Kind = action.KindExploit
		a.Params = map[string]any{}
	})
	before := call(t, s, 1, "tools/call", map[string]any{
		"name":      "medjed_check",
		"arguments": map[string]any{"action": a},
	})
	if !strings.Contains(contentText(t, before), "require_approval") {
		t.Fatalf("before grant: %s", contentText(t, before))
	}
	granted := call(t, s, 2, "tools/call", map[string]any{
		"name": "medjed_grant",
		"arguments": map[string]any{
			"action": a, "by": "operator", "scope": "class", "kind": "exploit", "ttl_minutes": 60,
		},
	})
	if granted["result"].(map[string]any)["isError"] != false {
		t.Fatalf("grant failed: %v", granted)
	}
	after := call(t, s, 3, "tools/call", map[string]any{
		"name":      "medjed_check",
		"arguments": map[string]any{"action": a},
	})
	if !strings.Contains(contentText(t, after), `"verdict": "allow"`) {
		t.Fatalf("after grant: %s", contentText(t, after))
	}
}

func TestIntelQueriesTheCorpus(t *testing.T) {
	s, _ := server(t)
	resp := call(t, s, 1, "tools/call", map[string]any{
		"name":      "medjed_intel",
		"arguments": map[string]any{"query": "CVE-2024-4577", "kind": "cve"},
	})
	text := contentText(t, resp)
	if !strings.Contains(text, "PHP CGI RCE") {
		t.Fatalf("text = %s", text)
	}
}

func TestIntelWithoutACorpusIsAnError(t *testing.T) {
	s, _ := server(t)
	s.Paths.Corpus = ""
	resp := call(t, s, 1, "tools/call", map[string]any{
		"name":      "medjed_intel",
		"arguments": map[string]any{"query": "x"},
	})
	if resp["result"].(map[string]any)["isError"] != true {
		t.Fatalf("an unconfigured corpus must be an error: %v", resp)
	}
}

func TestIntelWithoutAQueryIsAnError(t *testing.T) {
	s, _ := server(t)
	resp := call(t, s, 1, "tools/call", map[string]any{
		"name":      "medjed_intel",
		"arguments": map[string]any{},
	})
	if resp["result"].(map[string]any)["isError"] != true {
		t.Fatalf("an empty query must be an error, as it is on the CLI: %v", resp)
	}
}

func TestRoeValidateThroughMCP(t *testing.T) {
	s, _ := server(t)
	resp := call(t, s, 1, "tools/call", map[string]any{
		"name": "medjed_roe_validate", "arguments": map[string]any{},
	})
	text := contentText(t, resp)
	if !strings.Contains(text, `"engagement": "acme-q4"`) {
		t.Fatalf("text = %s", text)
	}
	if !strings.Contains(text, `"digest"`) {
		t.Fatalf("no digest in %s", text)
	}
}

func TestLedgerVerifyAndSealThroughMCP(t *testing.T) {
	s, _ := server(t)
	a := testutil.Mutate(func(a *action.Action) {
		a.Instrument = "test-echo"
		a.Kind = action.KindProbe
		a.Params = map[string]any{"msg": "seal-me"}
	})
	exec := call(t, s, 1, "tools/call", map[string]any{
		"name": "medjed_exec", "arguments": map[string]any{"action": a},
	})
	if exec["result"].(map[string]any)["isError"] != false {
		t.Fatalf("exec: %s", contentText(t, exec))
	}
	ledgerPath := filepath.Join(s.Paths.LedgerDir, "acme-q4.jsonl")
	verify := call(t, s, 2, "tools/call", map[string]any{
		"name": "medjed_ledger_verify", "arguments": map[string]any{"ledger": ledgerPath},
	})
	if !strings.Contains(contentText(t, verify), `"Records"`) {
		t.Fatalf("verify: %s", contentText(t, verify))
	}
	sealPath := filepath.Join(t.TempDir(), "seal.json")
	sealed := call(t, s, 3, "tools/call", map[string]any{
		"name": "medjed_seal", "arguments": map[string]any{"ledger": ledgerPath, "out": sealPath},
	})
	if sealed["result"].(map[string]any)["isError"] != false {
		t.Fatalf("seal: %s", contentText(t, sealed))
	}
	if _, err := os.Stat(sealPath); err != nil {
		t.Fatalf("the seal was not written: %v", err)
	}
	// A ledger altered after sealing must fail verification through MCP too.
	b, err := os.ReadFile(ledgerPath)
	if err != nil {
		t.Fatal(err)
	}
	tampered := strings.Replace(string(b), "acme-q4", "acme-q5", 1)
	if err := os.WriteFile(ledgerPath, []byte(tampered), 0o640); err != nil {
		t.Fatal(err)
	}
	broken := call(t, s, 4, "tools/call", map[string]any{
		"name": "medjed_ledger_verify", "arguments": map[string]any{"ledger": ledgerPath},
	})
	if broken["result"].(map[string]any)["isError"] != true {
		t.Fatalf("a tampered ledger must be an error: %s", contentText(t, broken))
	}
}

func TestClaimAddAndReportThroughMCP(t *testing.T) {
	s, _ := server(t)
	s.Paths.Claims = filepath.Join(t.TempDir(), "claims.jsonl")
	c := map[string]any{
		"id": "c-001", "statement": "The edge is nginx.",
		"source_tier": "tool_output", "status": "confirmed",
		"kill_condition": "A second response omits the Server header.",
		"snapshot_at":    "2026-12-08T12:00:00Z",
	}
	added := call(t, s, 1, "tools/call", map[string]any{
		"name": "medjed_claim_add", "arguments": map[string]any{"claim": c},
	})
	if added["result"].(map[string]any)["isError"] != false {
		t.Fatalf("claim add: %s", contentText(t, added))
	}
	report := call(t, s, 2, "tools/call", map[string]any{
		"name": "medjed_claim_report", "arguments": map[string]any{},
	})
	text := contentText(t, report)
	if !strings.Contains(text, "c-001") || !strings.Contains(text, "The edge is nginx.") {
		t.Fatalf("report = %s", text)
	}
	// A claim with no kill condition is refused, not stored.
	bad := map[string]any{
		"id": "c-002", "statement": "Something.",
		"source_tier": "tool_output", "status": "confirmed",
		"snapshot_at": "2026-12-08T12:00:00Z",
	}
	refused := call(t, s, 3, "tools/call", map[string]any{
		"name": "medjed_claim_add", "arguments": map[string]any{"claim": bad},
	})
	if refused["result"].(map[string]any)["isError"] != true {
		t.Fatalf("a claim without a kill condition must be refused: %s", contentText(t, refused))
	}
}
