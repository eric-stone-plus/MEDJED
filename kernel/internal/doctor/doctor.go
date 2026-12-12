// Package doctor is the toolkit's warm-up: it checks that every part a host
// session is about to use is present and that the gate, runner, evidence store
// and ledger can complete one real loopback action.
//
// The checks are deliberately split into failures and warnings. A missing
// scanner is a capability warning: the toolkit still gates what it has. A
// missing Python package, rule corpus, instrument directory or corpus index is
// a failure, because the corresponding command cannot be functional.
package doctor

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"medjed.dev/kernel/internal/app"
	"medjed.dev/kernel/internal/buildinfo"
	"medjed.dev/kernel/internal/corpus"
	"medjed.dev/kernel/internal/egress"
	"medjed.dev/kernel/internal/instrument"
	"medjed.dev/kernel/internal/ledger"
	"medjed.dev/kernel/internal/roe"
	"medjed.dev/kernel/internal/tool"
)

// Check is one readiness line.
type Check struct {
	Name   string `json:"name"`
	Status string `json:"status"` // ok | warn | fail
	Detail string `json:"detail,omitempty"`
}

// ToolCheck is one external tool in the capability matrix.
type ToolCheck struct {
	Name   string `json:"name"`
	Status string `json:"status"` // ok | missing
	Path   string `json:"path,omitempty"`
}

// Report is the doctor's answer.
type Report struct {
	Version  string      `json:"version"`
	Home     string      `json:"home,omitempty"`
	Checks   []Check     `json:"checks"`
	Tools    []ToolCheck `json:"tools"`
	Ready    bool        `json:"ready"`
	Warnings int         `json:"warnings"`
	Failures int         `json:"failures"`
}

// Options selects what to check.
type Options struct {
	Home         string
	Roe          string
	Instruments  string
	Corpus       string
	EgressSocket string
	Warmup       bool
}

// Run performs the checks. It never returns an error: a broken environment is
// a report, not a crash.
func Run(opt Options) Report {
	rep := Report{Version: buildinfo.String(), Checks: make([]Check, 0, 16)}
	add := func(name, status, detail string) {
		rep.Checks = append(rep.Checks, Check{Name: name, Status: status, Detail: detail})
		switch status {
		case "warn":
			rep.Warnings++
		case "fail":
			rep.Failures++
		}
	}

	home := strings.TrimSpace(opt.Home)
	if home == "" {
		found, err := tool.FindHome()
		if err != nil {
			add("home", "fail", err.Error())
		} else {
			home = found
			add("home", "ok", home)
		}
	} else {
		if _, err := os.Stat(home); err != nil {
			add("home", "fail", fmt.Sprintf("%s: %v", home, err))
		} else {
			add("home", "ok", home)
		}
	}
	rep.Home = home

	python := strings.TrimSpace(os.Getenv("MEDJED_PYTHON"))
	if python == "" {
		python = "python3"
	}
	if path, err := exec.LookPath(python); err != nil {
		add("python", "fail", fmt.Sprintf("%s not found", python))
	} else {
		out, err := exec.Command(path, "--version").CombinedOutput()
		if err != nil {
			add("python", "fail", strings.TrimSpace(string(out)))
		} else {
			add("python", "ok", strings.TrimSpace(string(out)))
		}
	}

	if home != "" {
		runner := tool.Runner{Home: home, Python: python}
		if exe, err := os.Executable(); err == nil {
			runner.Medjed = exe
		}
		for _, module := range []string{"medjed_recon", "medjed_spend", "medjed_intel", "medjed_deepdive"} {
			if err := runner.ImportCheck(module); err != nil {
				add("package."+module, "fail", err.Error())
			} else {
				add("package."+module, "ok", "importable")
			}
		}
	}

	sandboxStatus, sandboxDetail := sandboxCheck()
	add("sandbox", sandboxStatus, sandboxDetail)

	roePath := opt.Roe
	if roePath == "" && home != "" {
		roePath = filepath.Join(home, "roe", "range.json")
	}
	if roePath == "" {
		add("roe", "fail", "no RoE path")
	} else if pol, err := roe.Load(roePath); err != nil {
		add("roe", "fail", fmt.Sprintf("%s: %v", roePath, err))
	} else {
		add("roe", "ok", fmt.Sprintf("%s, engagement %s, %d include entries, %d techniques",
			roePath, pol.Doc.Engagement.ID, len(pol.Doc.Scope.Include), len(pol.Doc.Techniques.Classes)))
		if pol.LaneRequired() {
			// A synthetic warm-up RoE must not hide a real requirement: the
			// operator's RoE says every action needs the lane, so readiness
			// is false until that lane answers.
			socket := opt.EgressSocket
			if socket == "" {
				socket = discoverEgressSocket(home)
			}
			if socket == "" {
				add("identity.lane", "fail", "the RoE requires a lane, but no causeway control socket was found")
			} else if err := egress.Ping(socket, 5*time.Second); err != nil {
				add("identity.lane", "fail", fmt.Sprintf("%s: %v", socket, err))
			} else {
				add("identity.lane", "ok", socket)
			}
		}
	}

	if home != "" {
		checkRuleDir := func(name, dir string) {
			n, err := countJSON(dir)
			if err != nil {
				add(name, "fail", err.Error())
				return
			}
			if n == 0 {
				add(name, "fail", fmt.Sprintf("%s has no rules", dir))
				return
			}
			add(name, "ok", fmt.Sprintf("%d rules", n))
		}
		checkRuleDir("rules.recon", filepath.Join(home, "rules", "recon"))
		checkRuleDir("rules.spend", filepath.Join(home, "rules", "spend"))
		// The deep-dive corpus is reviewed procedure data; a short corpus means
		// the install is incomplete, not that the engine can improvise.
		if n, err := countJSON(filepath.Join(home, "rules", "deepdive")); err != nil {
			add("rules.deepdive", "fail", err.Error())
		} else if n < 30 {
			add("rules.deepdive", "fail", fmt.Sprintf("%d templates, want at least 30", n))
		} else {
			add("rules.deepdive", "ok", fmt.Sprintf("%d templates", n))
		}
	}

	instruments := opt.Instruments
	if instruments == "" && home != "" {
		instruments = filepath.Join(home, "instruments")
	}
	if instruments == "" {
		add("instruments", "warn", "no instruments directory; only the built-in four are available")
	} else if reg, err := instrument.LoadDir(instruments); err != nil {
		add("instruments", "fail", err.Error())
	} else {
		add("instruments", "ok", fmt.Sprintf("%d instruments", len(reg)))
	}

	corpusDir := opt.Corpus
	if corpusDir == "" && home != "" {
		corpusDir = filepath.Join(home, "corpus")
	}
	if corpusDir == "" {
		add("corpus", "fail", "no corpus directory")
	} else if idx, err := corpus.Open(corpusDir); err != nil {
		add("corpus", "fail", err.Error())
	} else {
		stats := idx.Stats()
		if stats["cve"]+stats["poc"]+stats["techniques"]+stats["laws"] == 0 {
			add("corpus", "fail", fmt.Sprintf("%s holds no records; run the corpus builder", corpusDir))
		} else {
			add("corpus", "ok", fmt.Sprintf("%d CVE, %d PoC, %d techniques, %d laws",
				stats["cve"], stats["poc"], stats["techniques"], stats["laws"]))
		}
	}

	if home != "" {
		for _, dir := range []string{filepath.Join(home, "var", "ledger"), filepath.Join(home, "var", "evidence")} {
			if err := writableDir(dir); err != nil {
				add("state."+filepath.Base(dir), "fail", err.Error())
			} else {
				add("state."+filepath.Base(dir), "ok", dir)
			}
		}
	}

	causeway := ""
	for _, candidate := range causewayCandidates(home) {
		if _, err := os.Stat(candidate); err == nil {
			causeway = candidate
			break
		}
	}
	if causeway == "" {
		if runtime.GOOS == "darwin" {
			add("egress.binary", "warn", "causeway is Linux-only; egress is unavailable on this host (the built-in proxy still works)")
		} else {
			add("egress.binary", "warn", "causeway not found (build egress/ or install causeway)")
		}
	} else {
		out, err := exec.Command(causeway, "--build-info").CombinedOutput()
		if err != nil {
			add("egress.binary", "warn", fmt.Sprintf("%s: %v", causeway, err))
		} else {
			add("egress.binary", "ok", fmt.Sprintf("%s: %s", causeway, causewayVersion(out)))
		}
	}
	if opt.EgressSocket == "" {
		add("egress.socket", "ok", "not configured")
	} else if err := egress.Ping(opt.EgressSocket, 5*time.Second); err != nil {
		add("egress.socket", "fail", err.Error())
	} else {
		add("egress.socket", "ok", opt.EgressSocket)
	}

	add("proxy", "ok", "built in; start with medjed proxy")

	rep.Tools = toolMatrix()
	for _, t := range rep.Tools {
		if t.Status == "missing" {
			rep.Warnings++
		}
	}

	if opt.Warmup {
		status, detail := warmup(home, instruments)
		add("warmup", status, detail)
	}

	rep.Ready = rep.Failures == 0
	return rep
}

func countJSON(dir string) (int, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return 0, fmt.Errorf("%s: %w", dir, err)
	}
	n := 0
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		path := filepath.Join(dir, e.Name())
		b, err := os.ReadFile(path)
		if err != nil {
			return 0, fmt.Errorf("%s: %w", path, err)
		}
		var doc any
		if err := json.Unmarshal(b, &doc); err != nil {
			return 0, fmt.Errorf("%s is not valid JSON: %w", path, err)
		}
		n++
	}
	return n, nil
}

// discoverEgressSocket looks where CAUSEWAY puts its control socket.
func discoverEgressSocket(home string) string {
	candidates := []string{}
	if data := os.Getenv("XDG_DATA_HOME"); data != "" {
		candidates = append(candidates, filepath.Join(data, "causeway", "run", "control.sock"))
	}
	if userHome, err := os.UserHomeDir(); err == nil {
		candidates = append(candidates, filepath.Join(userHome, ".local", "share", "causeway", "run", "control.sock"))
	}
	if home != "" {
		candidates = append(candidates, filepath.Join(home, "var", "causeway.sock"))
	}
	for _, candidate := range candidates {
		if _, err := os.Stat(candidate); err == nil {
			return candidate
		}
	}
	return ""
}

// sandboxCheck reports the isolation the runner will actually use. bwrap is
// the full namespace sandbox; where a host has no bwrap but has sandbox-exec,
// that is a write-containment fallback without PID/IPC namespaces, and the
// detail says so.
func sandboxCheck() (string, string) {
	if path, err := exec.LookPath("bwrap"); err == nil {
		out, _ := exec.Command(path, "--version").CombinedOutput()
		return "ok", strings.TrimSpace(string(out))
	}
	if runtime.GOOS == "darwin" {
		if path, err := exec.LookPath("sandbox-exec"); err == nil {
			out, err := exec.Command(path, "-p", "(version 1)(allow default)", "/usr/bin/true").CombinedOutput()
			if err != nil {
				return "warn", fmt.Sprintf("sandbox-exec found but its probe failed: %v: %s", err, strings.TrimSpace(string(out)))
			}
			return "ok", "sandbox-exec (write containment; no PID/IPC namespace)"
		}
	}
	return "warn", "no sandbox found; exec fails closed unless --unsafe-direct is recorded"
}

func writableDir(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("%s: %w", dir, err)
	}
	f, err := os.CreateTemp(dir, ".doctor-*")
	if err != nil {
		return fmt.Errorf("%s: %w", dir, err)
	}
	name := f.Name()
	if err := f.Close(); err != nil {
		return err
	}
	return os.Remove(name)
}

func causewayCandidates(home string) []string {
	out := []string{}
	if home != "" {
		out = append(out,
			filepath.Join(home, "bin", "causeway"),
			// An installed seat keeps the binary in <prefix>/bin while the
			// toolkit root is <prefix>/share/medjed.
			filepath.Join(home, "..", "..", "bin", "causeway"),
			filepath.Join(home, "egress", "target", "release", "causeway"),
		)
	}
	if path, err := exec.LookPath("causeway"); err == nil {
		out = append(out, path)
	}
	return out
}

func oneLine(b []byte) string {
	s := strings.TrimSpace(string(b))
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	if len(s) > 120 {
		s = s[:117] + "..."
	}
	return s
}

// causewayVersion turns `--build-info` JSON into one line. A build without
// parseable identity is reported verbatim rather than hidden.
func causewayVersion(b []byte) string {
	var info struct {
		Version   string `json:"version"`
		GitCommit string `json:"gitCommit"`
		GitDirty  bool   `json:"gitDirty"`
	}
	if err := json.Unmarshal(b, &info); err != nil || info.Version == "" {
		return oneLine(b)
	}
	commit := info.GitCommit
	if len(commit) > 12 {
		commit = commit[:12]
	}
	suffix := ""
	if info.GitDirty {
		suffix = " dirty"
	}
	return fmt.Sprintf("causeway %s (%s%s)", info.Version, commit, suffix)
}

var matrix = []string{
	"curl", "nmap", "httpx", "nuclei", "ffuf", "feroxbuster", "gobuster",
	"whatweb", "nikto", "wpscan", "sqlmap", "dalfox", "katana", "subfinder",
	"amass", "naabu", "masscan", "rustscan", "arjun", "kr", "graphw00f",
	"jsluice", "trufflehog", "git-dumper", "h2csmuggler", "jwt_tool",
	"dnsx", "dnsrecon", "gau", "uncover", "whois", "enum4linux",
	"enum4linux-ng", "hydra", "nxc", "kerbrute", "ldapsearch", "smbclient",
	"redis-cli", "ssh", "nc", "certipy", "evil-winrm", "hashcat", "john",
	"chisel", "searchsploit", "cargo",
}

func toolMatrix() []ToolCheck {
	out := make([]ToolCheck, 0, len(matrix))
	for _, name := range matrix {
		path, err := exec.LookPath(name)
		if err != nil {
			out = append(out, ToolCheck{Name: name, Status: "missing"})
			continue
		}
		out = append(out, ToolCheck{Name: name, Status: "ok", Path: path})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// warmup runs one real loopback action through the gate, the instrument
// renderer, the sandboxed runner, the evidence store and the ledger. A toolkit
// that cannot complete this loop is not ready, even if every file exists.
func warmup(home, instruments string) (string, string) {
	if home == "" {
		return "fail", "no toolkit root"
	}
	if _, err := exec.LookPath("curl"); err != nil {
		return "fail", "curl not found"
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, "medjed-doctor-ok")
	}))
	defer srv.Close()
	addr, ok := srv.Listener.Addr().(*net.TCPAddr)
	if !ok {
		return "fail", "test listener is not TCP"
	}

	tmp, err := os.MkdirTemp("", "medjed-doctor-")
	if err != nil {
		return "fail", err.Error()
	}
	defer os.RemoveAll(tmp)

	roePath := filepath.Join(tmp, "roe.json")
	if err := writeWarmupRoe(filepath.Join(home, "roe", "range.json"), roePath); err != nil {
		return "fail", err.Error()
	}
	action, err := json.Marshal(map[string]any{
		"id":           "doctor-warmup-001",
		"engagement":   "doctor-warmup",
		"instrument":   "curl",
		"kind":         "probe",
		"target":       map[string]any{"host": "127.0.0.1", "port": addr.Port, "scheme": "http", "path": "/"},
		"params":       map[string]any{"timeout": 10},
		"requested_by": "medjed-doctor",
	})
	if err != nil {
		return "fail", err.Error()
	}
	ledgerDir := filepath.Join(tmp, "ledger")
	evidenceDir := filepath.Join(tmp, "evidence")
	res, err := app.Exec(app.Paths{
		Roe:         roePath,
		LedgerDir:   ledgerDir,
		EvidenceDir: evidenceDir,
		Instruments: instruments,
	}, action, app.ExecOptions{Timeout: 15 * time.Second})
	if err != nil {
		return "fail", err.Error()
	}
	if !res.Decision.Allowed() {
		return "fail", fmt.Sprintf("gate refused: %s", res.Decision.String())
	}
	if res.ExitCode != 0 {
		return "fail", fmt.Sprintf("curl exit %d: %s", res.ExitCode, strings.TrimSpace(res.Stderr))
	}
	if !bytes.Contains([]byte(res.Stdout), []byte("medjed-doctor-ok")) {
		return "fail", "response marker missing"
	}
	sum, err := ledger.VerifyFile(filepath.Join(ledgerDir, "doctor-warmup.jsonl"))
	if err != nil {
		return "fail", err.Error()
	}
	if sum.Records != 2 {
		return "fail", fmt.Sprintf("ledger has %d records, want 2", sum.Records)
	}
	return "ok", fmt.Sprintf("gate allow, curl exit 0, marker present, %d ledger records", sum.Records)
}

func writeWarmupRoe(src, dst string) error {
	b, err := os.ReadFile(src)
	if err != nil {
		return fmt.Errorf("read range profile: %w", err)
	}
	var doc map[string]any
	if err := json.Unmarshal(b, &doc); err != nil {
		return fmt.Errorf("decode range profile: %w", err)
	}
	engagement, ok := doc["engagement"].(map[string]any)
	if !ok {
		return fmt.Errorf("range profile has no engagement object")
	}
	engagement["id"] = "doctor-warmup"
	engagement["starts_at"] = "2020-01-01T00:00:00Z"
	engagement["ends_at"] = "2035-01-01T00:00:00Z"
	scope, ok := doc["scope"].(map[string]any)
	if !ok {
		return fmt.Errorf("range profile has no scope object")
	}
	scope["include"] = []any{"127.0.0.1/32"}
	scope["exclude"] = []any{}
	budgets, ok := doc["budgets"].(map[string]any)
	if !ok {
		return fmt.Errorf("range profile has no budgets object")
	}
	budgets["max_actions"] = 10
	budgets["max_concurrent"] = 1
	identity, ok := doc["identity"].(map[string]any)
	if !ok {
		return fmt.Errorf("range profile has no identity object")
	}
	identity["require_lane"] = false
	approvals, ok := doc["approvals"].(map[string]any)
	if !ok {
		return fmt.Errorf("range profile has no approvals object")
	}
	approvals["required"] = false
	destructive, ok := doc["destructive"].(map[string]any)
	if !ok {
		return fmt.Errorf("range profile has no destructive object")
	}
	destructive["default_deny"] = true
	destructive["allowed"] = []any{}
	destructive["denied"] = []any{}
	out, err := json.Marshal(doc)
	if err != nil {
		return err
	}
	return os.WriteFile(dst, out, 0o600)
}
