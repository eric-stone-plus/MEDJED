// Command medjed is the kernel's only binary.
//
// Every subcommand is one gated action or one query over the record, JSON in /
// JSON out, so a host session can drive it as a subprocess without an SDK. The
// MCP subcommand serves the same functions over stdio for hosts that prefer
// tools to processes.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"sort"
	"time"

	"medjed.dev/kernel/internal/app"
	"medjed.dev/kernel/internal/approval"
	"medjed.dev/kernel/internal/buildinfo"
	"medjed.dev/kernel/internal/claim"
	"medjed.dev/kernel/internal/corpus"
	"medjed.dev/kernel/internal/decision"
	"medjed.dev/kernel/internal/instrument"
	"medjed.dev/kernel/internal/ledger"
	"medjed.dev/kernel/internal/mcp"
	"medjed.dev/kernel/internal/tool"
)

// Exit codes. A denial is not an error: it is a decision, and it gets its own
// code so a caller can distinguish "the gate said no" from "the kernel broke".
const (
	exitOK       = 0
	exitError    = 1
	exitUsage    = 2
	exitDenied   = 3
	exitApproval = 4
)

func main() {
	code, err := dispatch(os.Args[1:])
	if err != nil {
		// -h/--help on a flag-based subcommand is a successful request for
		// usage, not a usage error; the flag package already printed it.
		if errors.Is(err, flag.ErrHelp) {
			os.Exit(exitOK)
		}
		fmt.Fprintf(os.Stderr, "medjed: %v\n", err)
		if code == exitOK {
			code = exitError
		}
	}
	os.Exit(code)
}

func dispatch(args []string) (int, error) {
	if len(args) == 0 {
		usage(os.Stderr)
		return exitUsage, nil
	}
	switch args[0] {
	case "version", "--version", "-v":
		fmt.Println(buildinfo.String())
		return exitOK, nil
	case "help", "--help", "-h":
		usage(os.Stdout)
		return exitOK, nil
	case "instruments":
		return cmdInstruments(args[1:])
	case "roe":
		return cmdRoe(args[1:])
	case "check":
		return cmdCheck(args[1:])
	case "exec":
		return cmdExec(args[1:])
	case "grant":
		return cmdGrant(args[1:])
	case "ledger":
		return cmdLedger(args[1:])
	case "seal":
		return cmdSeal(args[1:])
	case "mcp":
		return cmdMCP(args[1:])
	case "intel":
		return cmdIntel(args[1:])
	case "claim":
		return cmdClaim(args[1:])
	case "recon":
		return cmdRecon(args[1:])
	case "spend":
		return cmdSpend(args[1:])
	case "deepdive":
		return cmdDeepdive(args[1:])
	case "egress":
		return cmdEgress(args[1:])
	case "proxy":
		return cmdProxy(args[1:])
	case "doctor":
		return cmdDoctor(args[1:])
	default:
		return exitUsage, fmt.Errorf("unknown command %q (see medjed help)", args[0])
	}
}

func usage(w io.Writer) {
	fmt.Fprint(w, `medjed — governed action kernel

usage:
  medjed roe validate   --roe FILE [--json]
  medjed check          --roe FILE --action FILE [--ledger DIR] [--approvals FILE] [--lane SOCK]
  medjed exec           --roe FILE --action FILE --ledger DIR --evidence DIR [--approvals FILE]
                        [--lane SOCK] [--unsafe-direct] [--timeout 300] [--env K=V]...
  medjed grant          --approvals FILE --action FILE --by NAME [--note TEXT] [--ttl 60]
                        [--kind CLASS [--host HOST]]   # class grant instead of one action
  medjed ledger verify  --ledger FILE [--allow-missing-head]
  medjed seal           --ledger FILE --roe FILE --out FILE [--proxy-index FILE]
  medjed seal verify    --seal FILE --ledger FILE [--proxy-index FILE]
  medjed instruments    [--instruments DIR]
  medjed intel          --corpus DIR (--cve ID | --search TERM | --fingerprint TERM
                        | --technique NAME [--full] | --law TERM | --query TERM) [--limit 20]
  medjed intel live     lookup-product|cve|exploit|prioritize|advisory ...   # Python intel
  medjed intel mcp      [--corpus DIR] [--cache DIR]                        # intel MCP server
  medjed recon          run|report|rules|parsers|doctor ...                 # Python recon
  medjed spend          run|rules|report|doctor ...                         # Python spend
  medjed deepdive       run|status|nodes|templates|report|advise ...        # Python deepdive
  medjed egress         status|switch|reload|probe|probe-now|events|start|stop ...
  medjed proxy          --roe FILE --listen 127.0.0.1:8080 --evidence DIR --index FILE
                        [--max-body BYTES]
                        # --ledger is accepted for parity and ignored; the proxy
                        # records to --index (default var/proxy/index.jsonl)
                        # --upstream is accepted but unsupported: plain HTTP and
                        # CONNECT are refused while it is set
  medjed doctor         [--warmup] [--json]                                 # toolkit warm-up;
                        # creates var/ledger and var/evidence when absent
  medjed claim add      --claims FILE --evidence DIR --claim FILE|-
  medjed claim report   --claims FILE [--markdown]
  medjed mcp            [--roe FILE] [--ledger DIR] [--evidence DIR] [--approvals FILE] [--lane SOCK]
  medjed version

Action documents are JSON. Unknown fields are refused, and there is no field
that carries a free-form command line: the kernel renders argv from typed
parameters declared by the instrument registry.

exit codes: 0 ok, 1 error, 2 usage, 3 denied, 4 approval required
`)
}

func bindPaths(fs *flag.FlagSet) *app.Paths {
	p := &app.Paths{}
	fs.StringVar(&p.Roe, "roe", "", "path to the RoE document")
	fs.StringVar(&p.LedgerDir, "ledger", "var/ledger", "directory holding per-engagement ledgers")
	fs.StringVar(&p.EvidenceDir, "evidence", "var/evidence", "content-addressed evidence directory")
	fs.StringVar(&p.Approvals, "approvals", "", "path to the approval file")
	fs.StringVar(&p.LaneSocket, "lane", "", "path to the egress plane's control socket")
	fs.StringVar(&p.Instruments, "instruments", os.Getenv("MEDJED_INSTRUMENTS"), "directory of JSON tool manifests (empty uses the built-in registry)")
	fs.StringVar(&p.Corpus, "corpus", os.Getenv("MEDJED_CORPUS"), "directory of derived corpus indexes")
	fs.StringVar(&p.Claims, "claims", os.Getenv("MEDJED_CLAIMS"), "path to the append-only claim ledger")
	return p
}

func cmdRoe(args []string) (int, error) {
	if len(args) == 0 || args[0] != "validate" {
		return exitUsage, fmt.Errorf("usage: medjed roe validate --roe FILE [--json]")
	}
	fs := flag.NewFlagSet("roe validate", flag.ContinueOnError)
	p := bindPaths(fs)
	asJSON := fs.Bool("json", false, "print the compiled document as JSON")
	if err := fs.Parse(args[1:]); err != nil {
		return exitUsage, err
	}
	pol, err := app.ValidateRoe(p.Roe)
	if err != nil {
		return exitError, err
	}
	if *asJSON {
		return printJSON(map[string]any{
			"engagement": pol.Doc.Engagement.ID,
			"client":     pol.Doc.Engagement.Client,
			"digest":     pol.Digest,
			"document":   pol.Doc,
		})
	}
	fmt.Print(pol.Summary())
	return exitOK, nil
}

func cmdCheck(args []string) (int, error) {
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	p := bindPaths(fs)
	actionPath := fs.String("action", "", "path to the action document, or - for stdin")
	text := fs.Bool("text", false, "print a one-line human verdict instead of JSON")
	if err := fs.Parse(args); err != nil {
		return exitUsage, err
	}
	b, err := readAction(*actionPath)
	if err != nil {
		return exitError, err
	}
	res, err := app.Check(*p, b)
	if err != nil {
		return exitError, err
	}
	if *text {
		fmt.Println(res.Decision.String())
	} else if code, err := printJSON(res); err != nil {
		return code, err
	}
	return codeFor(res.Decision), nil
}

func cmdExec(args []string) (int, error) {
	fs := flag.NewFlagSet("exec", flag.ContinueOnError)
	p := bindPaths(fs)
	actionPath := fs.String("action", "", "path to the action document, or - for stdin")
	unsafe := fs.Bool("unsafe-direct", false, "allow execution when no sandbox is available (recorded as sandbox=none)")
	timeout := fs.Int("timeout", 300, "execution timeout in seconds")
	scratch := fs.String("scratch", "", "writable directory shared across actions and kept after the run")
	var env stringList
	fs.Var(&env, "env", "extra environment entry K=V (repeatable)")
	if err := fs.Parse(args); err != nil {
		return exitUsage, err
	}
	b, err := readAction(*actionPath)
	if err != nil {
		return exitError, err
	}
	res, err := app.Exec(*p, b, app.ExecOptions{
		AllowUnsandboxed: *unsafe,
		Timeout:          time.Duration(*timeout) * time.Second,
		ExtraEnv:         env,
		Scratch:          *scratch,
	})
	if err != nil {
		return exitError, err
	}
	if code, err := printJSON(res); err != nil {
		return code, err
	}
	if !res.Decision.Allowed() {
		return codeFor(res.Decision), nil
	}
	if res.ExitCode != 0 {
		return exitError, nil
	}
	return exitOK, nil
}

func cmdGrant(args []string) (int, error) {
	fs := flag.NewFlagSet("grant", flag.ContinueOnError)
	p := bindPaths(fs)
	actionPath := fs.String("action", "", "path to the action document, or - for stdin")
	by := fs.String("by", "", "who is approving")
	note := fs.String("note", "", "why")
	kind := fs.String("kind", "", "approve a technique class instead of one action (implies --scope class)")
	host := fs.String("host", "", "restrict a class grant to one host")
	ttl := fs.Int("ttl", 60, "minutes the grant stays valid")
	if err := fs.Parse(args); err != nil {
		return exitUsage, err
	}
	if *by == "" {
		return exitUsage, fmt.Errorf("grant needs --by")
	}
	b, err := readAction(*actionPath)
	if err != nil {
		return exitError, err
	}
	scope := approval.ScopeAction
	if *kind != "" {
		scope = approval.ScopeClass
	}
	g, err := app.Grant(*p, b, *by, *note, scope, *kind, *host, time.Duration(*ttl)*time.Minute)
	if err != nil {
		return exitError, err
	}
	return printJSON(g)
}

// cmdIntel queries the derived corpus. It never fetches: a hit names a source
// path, and reading that source is a separate recorded action.
func cmdIntel(args []string) (int, error) {
	if len(args) > 0 && (args[0] == "live" || args[0] == "mcp") {
		runner, err := tool.New()
		if err != nil {
			return exitError, err
		}
		if args[0] == "live" {
			return runner.Run("medjed_intel", args[1:])
		}
		return runner.Run("medjed_intel", args)
	}
	fs := flag.NewFlagSet("intel", flag.ContinueOnError)
	p := bindPaths(fs)
	cve := fs.String("cve", "", "look up one CVE id")
	search := fs.String("search", "", "search reproduction titles, categories and CVE ids")
	fingerprint := fs.String("fingerprint", "", "match a banner against the shipped FOFA fingerprints")
	technique := fs.String("technique", "", "look up a payload-corpus technique")
	law := fs.String("law", "", "search the regulatory citation index")
	query := fs.String("query", "", "unified lookup: CVE id, product, banner or technique")
	limit := fs.Int("limit", 20, "maximum hits")
	full := fs.Bool("full", false, "include the vendored technique page when --technique matches")
	if err := fs.Parse(args); err != nil {
		return exitUsage, err
	}
	if *cve == "" && *search == "" && *fingerprint == "" && *technique == "" && *law == "" && *query == "" {
		return exitUsage, fmt.Errorf("intel needs one of --cve, --search, --fingerprint, --technique, --law, --query")
	}
	idx, err := corpus.Open(p.Corpus)
	if err != nil {
		return exitError, err
	}
	out := map[string]any{"stats": idx.Stats()}
	switch {
	case *cve != "":
		out["kind"] = "cve"
		out["hits"] = idx.CVEs(*cve)
	case *search != "":
		out["kind"] = "poc"
		out["hits"] = idx.POCs(*search, *limit)
	case *fingerprint != "":
		out["kind"] = "fingerprint"
		out["hits"] = idx.Fingerprints(*fingerprint, *limit)
	case *technique != "":
		out["kind"] = "technique"
		hits := idx.TechniquesNamed(*technique, *limit)
		out["hits"] = hits
		if *full && len(hits) > 0 {
			body, err := idx.Body(hits[0].Name)
			if err != nil {
				return exitError, err
			}
			out["body"] = body
		}
	case *law != "":
		out["kind"] = "law"
		out["hits"] = idx.LawsMatching(*law, *limit)
	case *query != "":
		out["kind"] = "lookup"
		out["hits"] = idx.Lookup(*query, *limit)
	default:
		return exitUsage, fmt.Errorf("intel needs one of --cve, --search, --fingerprint, --technique, --law, --query")
	}
	return printJSON(out)
}

func cmdClaim(args []string) (int, error) {
	if len(args) == 0 {
		return exitUsage, fmt.Errorf("usage: medjed claim add|report")
	}
	switch args[0] {
	case "add":
		fs := flag.NewFlagSet("claim add", flag.ContinueOnError)
		p := bindPaths(fs)
		claimPath := fs.String("claim", "", "path to the claim document, or - for stdin")
		if err := fs.Parse(args[1:]); err != nil {
			return exitUsage, err
		}
		b, err := readAction(*claimPath)
		if err != nil {
			return exitError, err
		}
		c, err := app.AddClaim(*p, b)
		if err != nil {
			return exitError, err
		}
		return printJSON(c)
	case "report":
		fs := flag.NewFlagSet("claim report", flag.ContinueOnError)
		p := bindPaths(fs)
		markdown := fs.Bool("markdown", false, "print the report table instead of JSON")
		if err := fs.Parse(args[1:]); err != nil {
			return exitUsage, err
		}
		claims, err := app.ClaimsReport(*p)
		if err != nil {
			return exitError, err
		}
		if *markdown {
			fmt.Print(claim.Markdown(claims))
			return exitOK, nil
		}
		return printJSON(map[string]any{"summary": claim.Summarize(claims), "claims": claims})
	default:
		return exitUsage, fmt.Errorf("usage: medjed claim add|report")
	}
}

func cmdLedger(args []string) (int, error) {
	if len(args) == 0 || args[0] != "verify" {
		return exitUsage, fmt.Errorf("usage: medjed ledger verify --ledger FILE [--allow-missing-head]")
	}
	fs := flag.NewFlagSet("ledger verify", flag.ContinueOnError)
	path := fs.String("ledger", "", "path to the ledger file")
	allowMissingHead := fs.Bool("allow-missing-head", false, "accept a non-empty ledger written before the head anchor existed")
	if err := fs.Parse(args[1:]); err != nil {
		return exitUsage, err
	}
	if *path == "" {
		return exitUsage, fmt.Errorf("ledger verify needs --ledger FILE")
	}
	sum, err := ledger.VerifyFileWithOptions(*path, ledger.Options{AllowMissingHead: *allowMissingHead})
	if err != nil {
		return exitError, err
	}
	return printJSON(sum)
}

func cmdSeal(args []string) (int, error) {
	if len(args) > 0 && args[0] == "verify" {
		fs := flag.NewFlagSet("seal verify", flag.ContinueOnError)
		manifest := fs.String("seal", "", "path to the manifest")
		ledgerPath := fs.String("ledger", "", "path to the ledger file")
		proxyIndex := fs.String("proxy-index", "", "path to the proxy index the seal covers")
		if err := fs.Parse(args[1:]); err != nil {
			return exitUsage, err
		}
		if *manifest == "" || *ledgerPath == "" {
			return exitUsage, fmt.Errorf("seal verify needs --seal and --ledger")
		}
		if err := app.VerifySeal(*manifest, *ledgerPath, *proxyIndex); err != nil {
			return exitError, err
		}
		fmt.Println("seal verified")
		return exitOK, nil
	}
	fs := flag.NewFlagSet("seal", flag.ContinueOnError)
	p := bindPaths(fs)
	out := fs.String("out", "", "path to write the manifest")
	proxyIndex := fs.String("proxy-index", "", "optional proxy index to bind to the seal")
	if err := fs.Parse(args); err != nil {
		return exitUsage, err
	}
	if p.LedgerDir == "" || *out == "" {
		return exitUsage, fmt.Errorf("seal needs --ledger and --out")
	}
	m, err := app.Seal(p.LedgerDir, p.Roe, *out, *proxyIndex)
	if err != nil {
		return exitError, err
	}
	return printJSON(m)
}

func cmdMCP(args []string) (int, error) {
	fs := flag.NewFlagSet("mcp", flag.ContinueOnError)
	p := bindPaths(fs)
	unsafe := fs.Bool("unsafe-direct", false, "allow execution when no sandbox is available")
	timeout := fs.Int("timeout", 300, "default execution timeout in seconds")
	if err := fs.Parse(args); err != nil {
		return exitUsage, err
	}
	srv := &mcp.Server{
		In:    os.Stdin,
		Out:   os.Stdout,
		Paths: *p,
		Exec:  app.ExecOptions{AllowUnsandboxed: *unsafe, Timeout: time.Duration(*timeout) * time.Second},
	}
	if err := srv.Serve(); err != nil {
		return exitError, err
	}
	return exitOK, nil
}

func cmdInstruments(args []string) (int, error) {
	fs := flag.NewFlagSet("instruments", flag.ContinueOnError)
	dir := fs.String("instruments", os.Getenv("MEDJED_INSTRUMENTS"), "directory of JSON tool manifests")
	if err := fs.Parse(args); err != nil {
		return exitUsage, err
	}
	reg, err := instrument.LoadDir(*dir)
	if err != nil {
		return exitError, err
	}
	names := make([]string, 0, len(reg))
	for name := range reg {
		names = append(names, name)
	}
	sort.Strings(names)
	out := make([]map[string]any, 0, len(names))
	for _, name := range names {
		e := reg[name]
		kinds := make([]string, 0, len(e.Kinds))
		for _, k := range e.Kinds {
			kinds = append(kinds, string(k))
		}
		params := make([]string, 0, len(e.Params))
		for p := range e.Params {
			params = append(params, p)
		}
		sort.Strings(params)
		out = append(out, map[string]any{
			"name":          e.Name,
			"kinds":         kinds,
			"reversibility": string(e.Reversibility),
			"prefers_lane":  e.PrefersLane,
			"params":        params,
		})
	}
	return printJSON(out)
}

func readAction(path string) ([]byte, error) {
	if path == "" {
		return nil, fmt.Errorf("--action is required")
	}
	if path == "-" {
		return io.ReadAll(os.Stdin)
	}
	return os.ReadFile(path)
}

func printJSON(v any) (int, error) {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return exitError, err
	}
	return exitOK, nil
}

// codeFor maps a decision to its exit code. A denial and an unmet approval are
// different outcomes: the caller must be able to tell "do not do this" from
// "record an approval, then retry".
func codeFor(d decision.Decision) int {
	switch d.Verdict {
	case decision.Allow:
		return exitOK
	case decision.RequireApproval:
		return exitApproval
	default:
		return exitDenied
	}
}

type stringList []string

func (s *stringList) String() string { return fmt.Sprint(*s) }

func (s *stringList) Set(v string) error {
	*s = append(*s, v)
	return nil
}
