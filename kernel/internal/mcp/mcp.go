// Package mcp exposes the kernel over the Model Context Protocol's stdio
// transport.
//
// This is an adapter, not a second implementation: every tool calls the same
// app function the CLI calls, so a decision obtained through MCP is the same
// decision obtained through the command line. The transport is newline-
// delimited JSON-RPC 2.0, which is what MCP stdio specifies.
package mcp

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"

	"medjed.dev/kernel/internal/app"
	"medjed.dev/kernel/internal/approval"
	"medjed.dev/kernel/internal/buildinfo"
	"medjed.dev/kernel/internal/claim"
	"medjed.dev/kernel/internal/corpus"
)

// ProtocolVersion is the MCP revision this server speaks.
const ProtocolVersion = "2024-11-05"

// Server serves one stdio connection.
type Server struct {
	In    io.Reader
	Out   io.Writer
	Paths app.Paths
	Exec  app.ExecOptions
}

type request struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type response struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

// Serve reads requests until EOF.
func (s *Server) Serve() error {
	sc := bufio.NewScanner(s.In)
	// The largest action carries an 8 MiB stdin blob, which base64-encodes to
	// about 10.7 MiB inside one JSON-RPC line.
	sc.Buffer(make([]byte, 0, 64*1024), 16*1024*1024)
	enc := json.NewEncoder(s.Out)
	for sc.Scan() {
		line := sc.Bytes()
		if len(line) == 0 {
			continue
		}
		var req request
		if err := json.Unmarshal(line, &req); err != nil {
			if err := enc.Encode(response{JSONRPC: "2.0", Error: &rpcError{Code: -32700, Message: "parse error"}}); err != nil {
				return err
			}
			continue
		}
		resp, ok := s.handle(req)
		if !ok {
			continue // notification: no response
		}
		if err := enc.Encode(resp); err != nil {
			return err
		}
	}
	return sc.Err()
}

func (s *Server) handle(req request) (response, bool) {
	resp := response{JSONRPC: "2.0", ID: req.ID}
	if len(req.ID) == 0 {
		// Notification. Only the initialized notification is defined for us.
		return response{}, false
	}
	switch req.Method {
	case "initialize":
		resp.Result = map[string]any{
			"protocolVersion": ProtocolVersion,
			"capabilities":    map[string]any{"tools": map[string]any{"listChanged": false}},
			"serverInfo":      map[string]any{"name": "medjed", "version": buildinfo.Version},
		}
	case "ping":
		resp.Result = map[string]any{}
	case "tools/list":
		resp.Result = map[string]any{"tools": tools()}
	case "tools/call":
		result, err := s.call(req.Params)
		if err != nil {
			resp.Result = map[string]any{
				"content": []map[string]any{{"type": "text", "text": err.Error()}},
				"isError": true,
			}
			return resp, true
		}
		resp.Result = map[string]any{
			"content": []map[string]any{{"type": "text", "text": result}},
			"isError": false,
		}
	default:
		resp.Error = &rpcError{Code: -32601, Message: fmt.Sprintf("method %q not found", req.Method)}
	}
	return resp, true
}

func (s *Server) call(params json.RawMessage) (string, error) {
	var call struct {
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments"`
	}
	if err := json.Unmarshal(params, &call); err != nil {
		return "", fmt.Errorf("tools/call: %w", err)
	}
	switch call.Name {
	case "medjed_check":
		var args struct {
			Action json.RawMessage `json:"action"`
		}
		if err := json.Unmarshal(call.Arguments, &args); err != nil {
			return "", fmt.Errorf("medjed_check: %w", err)
		}
		res, err := app.Check(s.Paths, args.Action)
		if err != nil {
			return "", err
		}
		return toJSON(res)
	case "medjed_exec":
		var args struct {
			Action           json.RawMessage `json:"action"`
			AllowUnsandboxed bool            `json:"allow_unsandboxed"`
			// A pointer distinguishes "not sent" from an explicit 0, which
			// means no deadline, exactly as --timeout 0 does on the CLI.
			TimeoutSeconds *int `json:"timeout_seconds"`
		}
		if err := json.Unmarshal(call.Arguments, &args); err != nil {
			return "", fmt.Errorf("medjed_exec: %w", err)
		}
		opt := s.Exec
		if args.AllowUnsandboxed {
			opt.AllowUnsandboxed = true
		}
		if args.TimeoutSeconds != nil {
			if *args.TimeoutSeconds < 0 {
				return "", fmt.Errorf("medjed_exec: timeout_seconds must not be negative")
			}
			opt.Timeout = time.Duration(*args.TimeoutSeconds) * time.Second
		}
		res, err := app.Exec(s.Paths, args.Action, opt)
		if err != nil {
			return "", err
		}
		return toJSON(res)
	case "medjed_roe_validate":
		pol, err := app.ValidateRoe(s.Paths.Roe)
		if err != nil {
			return "", err
		}
		return toJSON(map[string]string{"engagement": pol.Doc.Engagement.ID, "digest": pol.Digest, "summary": pol.Summary()})
	case "medjed_ledger_verify":
		var args struct {
			Ledger string `json:"ledger"`
		}
		if err := json.Unmarshal(call.Arguments, &args); err != nil {
			return "", fmt.Errorf("medjed_ledger_verify: %w", err)
		}
		sum, err := app.VerifyLedger(args.Ledger)
		if err != nil {
			return "", err
		}
		return toJSON(sum)
	case "medjed_seal":
		var args struct {
			Ledger string `json:"ledger"`
			Out    string `json:"out"`
		}
		if err := json.Unmarshal(call.Arguments, &args); err != nil {
			return "", fmt.Errorf("medjed_seal: %w", err)
		}
		m, err := app.Seal(args.Ledger, s.Paths.Roe, args.Out)
		if err != nil {
			return "", err
		}
		return toJSON(m)
	case "medjed_grant":
		var args struct {
			Action     json.RawMessage `json:"action"`
			By         string          `json:"by"`
			Note       string          `json:"note"`
			Scope      string          `json:"scope"`
			Kind       string          `json:"kind"`
			Host       string          `json:"host"`
			TTLMinutes int             `json:"ttl_minutes"`
		}
		if err := json.Unmarshal(call.Arguments, &args); err != nil {
			return "", fmt.Errorf("medjed_grant: %w", err)
		}
		scope := approval.ScopeAction
		if args.Scope == string(approval.ScopeClass) || (args.Scope == "" && args.Kind != "") {
			scope = approval.ScopeClass
		}
		g, err := app.Grant(s.Paths, args.Action, args.By, args.Note, scope, args.Kind, args.Host, time.Duration(args.TTLMinutes)*time.Minute)
		if err != nil {
			return "", err
		}
		return toJSON(g)
	case "medjed_intel":
		var args struct {
			Query string `json:"query"`
			Kind  string `json:"kind"`
			Limit int    `json:"limit"`
			Full  bool   `json:"full"`
		}
		if err := json.Unmarshal(call.Arguments, &args); err != nil {
			return "", fmt.Errorf("medjed_intel: %w", err)
		}
		if strings.TrimSpace(args.Query) == "" {
			return "", fmt.Errorf("medjed_intel: query is required")
		}
		if args.Limit <= 0 {
			args.Limit = 20
		}
		idx, err := corpus.Open(s.Paths.Corpus)
		if err != nil {
			return "", err
		}
		switch args.Kind {
		case "cve":
			return toJSON(map[string]any{"kind": "cve", "hits": idx.CVEs(args.Query)})
		case "poc":
			return toJSON(map[string]any{"kind": "poc", "hits": idx.POCs(args.Query, args.Limit)})
		case "fingerprint":
			return toJSON(map[string]any{"kind": "fingerprint", "hits": idx.Fingerprints(args.Query, args.Limit)})
		case "technique":
			hits := idx.TechniquesNamed(args.Query, args.Limit)
			out := map[string]any{"kind": "technique", "hits": hits}
			if args.Full && len(hits) > 0 {
				body, err := idx.Body(hits[0].Name)
				if err != nil {
					return "", err
				}
				out["body"] = body
			}
			return toJSON(out)
		case "law":
			return toJSON(map[string]any{"kind": "law", "hits": idx.LawsMatching(args.Query, args.Limit)})
		default:
			return toJSON(map[string]any{"kind": "lookup", "hits": idx.Lookup(args.Query, args.Limit)})
		}
	case "medjed_claim_add":
		var args struct {
			Claim json.RawMessage `json:"claim"`
		}
		if err := json.Unmarshal(call.Arguments, &args); err != nil {
			return "", fmt.Errorf("medjed_claim_add: %w", err)
		}
		c, err := app.AddClaim(s.Paths, args.Claim)
		if err != nil {
			return "", err
		}
		return toJSON(c)
	case "medjed_claim_report":
		claims, err := app.ClaimsReport(s.Paths)
		if err != nil {
			return "", err
		}
		return toJSON(map[string]any{
			"summary":  claim.Summarize(claims),
			"claims":   claims,
			"markdown": claim.Markdown(claims),
		})
	default:
		return "", fmt.Errorf("unknown tool %q", call.Name)
	}
}

func toJSON(v any) (string, error) {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func tools() []map[string]any {
	actionSchema := map[string]any{
		"type":        "object",
		"description": "The typed action document. Unknown fields are refused.",
	}
	return []map[string]any{
		{
			"name":        "medjed_check",
			"description": "Run the gate on an action and return the decision without executing it.",
			"inputSchema": map[string]any{
				"type":       "object",
				"properties": map[string]any{"action": actionSchema},
				"required":   []string{"action"},
			},
		},
		{
			"name":        "medjed_exec",
			"description": "Run the gate, record the decision, and execute the action only if allowed.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"action":            actionSchema,
					"allow_unsandboxed": map[string]any{"type": "boolean"},
					"timeout_seconds":   map[string]any{"type": "integer", "minimum": 0, "description": "0 means no deadline."},
				},
				"required": []string{"action"},
			},
		},
		{
			"name":        "medjed_roe_validate",
			"description": "Load and summarise the engagement's rules of engagement.",
			"inputSchema": map[string]any{"type": "object", "properties": map[string]any{}},
		},
		{
			"name":        "medjed_ledger_verify",
			"description": "Verify a ledger's hash chain and return its summary.",
			"inputSchema": map[string]any{
				"type":       "object",
				"properties": map[string]any{"ledger": map[string]any{"type": "string"}},
				"required":   []string{"ledger"},
			},
		},
		{
			"name":        "medjed_seal",
			"description": "Seal a ledger under the configured RoE and write a manifest.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"ledger": map[string]any{"type": "string"},
					"out":    map[string]any{"type": "string"},
				},
				"required": []string{"ledger", "out"},
			},
		},
		{
			"name":        "medjed_grant",
			"description": "Record a human approval: one action by digest, or a whole technique class for the engagement.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"action":      actionSchema,
					"by":          map[string]any{"type": "string"},
					"note":        map[string]any{"type": "string"},
					"scope":       map[string]any{"type": "string", "enum": []string{"action", "class"}},
					"kind":        map[string]any{"type": "string"},
					"host":        map[string]any{"type": "string"},
					"ttl_minutes": map[string]any{"type": "integer", "minimum": 1},
				},
				"required": []string{"action", "by"},
			},
		},
		{
			"name":        "medjed_intel",
			"description": "Query the local corpus: CVE advisories, reproduction documents, FOFA fingerprints, technique pages and the regulatory index.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"query": map[string]any{"type": "string"},
					"kind":  map[string]any{"type": "string", "enum": []string{"lookup", "cve", "poc", "fingerprint", "technique", "law"}},
					"limit": map[string]any{"type": "integer", "minimum": 1},
					"full":  map[string]any{"type": "boolean", "description": "include the vendored technique page"},
				},
				"required": []string{"query"},
			},
		},
		{
			"name":        "medjed_claim_add",
			"description": "Record a falsifiable finding. A claim without a kill condition is refused; receipts are verified against stored evidence.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"claim": map[string]any{
						"type":        "object",
						"description": "id, statement, source_tier, status, kill_condition, snapshot_at, evidence[], receipts[]",
					},
				},
				"required": []string{"claim"},
			},
		},
		{
			"name":        "medjed_claim_report",
			"description": "Render the claim ledger as a report table, including killed claims.",
			"inputSchema": map[string]any{"type": "object", "properties": map[string]any{}},
		},
	}
}
