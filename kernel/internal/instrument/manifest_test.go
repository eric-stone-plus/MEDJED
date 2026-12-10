package instrument_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"medjed.dev/kernel/internal/action"
	"medjed.dev/kernel/internal/instrument"
	"medjed.dev/kernel/internal/testutil"
)

func writeManifest(t *testing.T, dir, name, body string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o640); err != nil {
		t.Fatal(err)
	}
}

func TestLoadDirMergesOverTheBuiltins(t *testing.T) {
	dir := t.TempDir()
	writeManifest(t, dir, "scanner.json", `{
		"name": "scanner",
		"kinds": ["scan"],
		"reversibility": "read",
		"params": {"ports": {"kind": "string", "max_len": 32, "flag": "-p", "required": true}},
		"argv": ["scanner", "{ports}", "{target}"]
	}`)
	reg, err := instrument.LoadDir(dir)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if _, ok := reg["nmap"]; !ok {
		t.Fatal("built-ins must remain available")
	}
	e, err := instrument.Resolve(reg, "scanner", action.KindScan)
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	a := testutil.Mutate(func(a *action.Action) {
		a.Instrument = "scanner"
		a.Kind = action.KindScan
		a.Params = map[string]any{"ports": "80,443"}
	})
	argv, err := e.Render(a)
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	want := []string{"scanner", "-p", "80,443", "10.20.0.10"}
	if strings.Join(argv, " ") != strings.Join(want, " ") {
		t.Fatalf("argv = %v, want %v", argv, want)
	}
}

func TestManifestRejectsAnUndeclaredPlaceholder(t *testing.T) {
	dir := t.TempDir()
	writeManifest(t, dir, "bad.json", `{
		"name": "bad", "kinds": ["scan"], "reversibility": "read",
		"params": {}, "argv": ["bad", "{missing}"]
	}`)
	if _, err := instrument.LoadDir(dir); err == nil {
		t.Fatal("an argv placeholder with no declaration must be refused")
	}
}

func TestManifestRejectsAnUnknownReversibility(t *testing.T) {
	dir := t.TempDir()
	writeManifest(t, dir, "bad.json", `{
		"name": "bad", "kinds": ["scan"], "reversibility": "sometimes",
		"params": {}, "argv": ["bad", "{target}"]
	}`)
	if _, err := instrument.LoadDir(dir); err == nil {
		t.Fatal("an unknown reversibility must be refused")
	}
}

func TestManifestRejectsAnUnknownKind(t *testing.T) {
	dir := t.TempDir()
	writeManifest(t, dir, "bad.json", `{
		"name": "bad", "kinds": ["rce"], "reversibility": "read",
		"params": {}, "argv": ["bad", "{target}"]
	}`)
	if _, err := instrument.LoadDir(dir); err == nil {
		t.Fatal("a kind outside the vocabulary must be refused")
	}
}

func TestManifestRejectsRedefiningABuiltin(t *testing.T) {
	dir := t.TempDir()
	writeManifest(t, dir, "nmap.json", `{
		"name": "nmap", "kinds": ["scan"], "reversibility": "read",
		"params": {}, "argv": ["nmap", "{target}"]
	}`)
	if _, err := instrument.LoadDir(dir); err == nil {
		t.Fatal("redefining a built-in must be refused, not silently shadow it")
	}
}

func TestManifestRejectsUnknownFields(t *testing.T) {
	dir := t.TempDir()
	writeManifest(t, dir, "bad.json", `{
		"name": "bad", "kinds": ["scan"], "reversibility": "read",
		"params": {}, "argv": ["bad", "{target}"], "shell": "sh -c"
	}`)
	if _, err := instrument.LoadDir(dir); err == nil {
		t.Fatal("an unknown manifest field must be refused")
	}
}

func TestBoolParameterIsAFlaOnlyWhenTrue(t *testing.T) {
	dir := t.TempDir()
	writeManifest(t, dir, "tool.json", `{
		"name": "tool", "kinds": ["probe"], "reversibility": "read",
		"params": {"loud": {"kind": "bool", "flag": "-v"}},
		"argv": ["tool", "{loud}", "{target}"]
	}`)
	reg, err := instrument.LoadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	e := reg["tool"]
	a := testutil.Mutate(func(a *action.Action) {
		a.Instrument = "tool"
		a.Kind = action.KindProbe
		a.Params = map[string]any{"loud": false}
	})
	argv, err := e.Render(a)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.Join(argv, " "), "-v") {
		t.Fatalf("a false bool must not emit its flag: %v", argv)
	}
	a.Params["loud"] = true
	argv, err = e.Render(a)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(argv, " "), "-v") {
		t.Fatalf("a true bool must emit its flag: %v", argv)
	}
}

func TestRequiredParameterMustBePresent(t *testing.T) {
	dir := t.TempDir()
	writeManifest(t, dir, "tool.json", `{
		"name": "tool", "kinds": ["probe"], "reversibility": "read",
		"params": {"key": {"kind": "string", "flag": "-k", "required": true}},
		"argv": ["tool", "{key}", "{target}"]
	}`)
	reg, err := instrument.LoadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	a := testutil.Mutate(func(a *action.Action) {
		a.Instrument = "tool"
		a.Kind = action.KindProbe
		a.Params = map[string]any{}
	})
	if _, err := reg["tool"].Render(a); err == nil {
		t.Fatal("a missing required parameter must refuse the render")
	}
}

func TestRequiresPortRefusesAnActionWithoutOne(t *testing.T) {
	dir := t.TempDir()
	writeManifest(t, dir, "tool.json", `{
		"name": "tool", "kinds": ["probe"], "reversibility": "read",
		"requires_port": true, "params": {}, "argv": ["tool", "{port}", "{target}"]
	}`)
	reg, err := instrument.LoadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	a := testutil.Mutate(func(a *action.Action) {
		a.Instrument = "tool"
		a.Kind = action.KindProbe
		a.Target.Port = 0
	})
	if _, err := reg["tool"].Render(a); err == nil {
		t.Fatal("an instrument that needs a port must refuse without one")
	}
}

func TestURLBuiltinRendersSchemeHostPort(t *testing.T) {
	dir := t.TempDir()
	writeManifest(t, dir, "tool.json", `{
		"name": "tool", "kinds": ["probe"], "reversibility": "read",
		"params": {}, "argv": ["tool", "{url}"]
	}`)
	reg, err := instrument.LoadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	a := testutil.Mutate(func(a *action.Action) {
		a.Instrument = "tool"
		a.Kind = action.KindProbe
		a.Target = action.Target{Host: "app.acme.test", IP: "10.20.0.10", Port: 8443, Scheme: "https"}
	})
	argv, err := reg["tool"].Render(a)
	if err != nil {
		t.Fatal(err)
	}
	if argv[1] != "https://10.20.0.10:8443" {
		t.Fatalf("url = %q", argv[1])
	}
}

func TestLoadDirWithoutADirectoryReturnsBuiltins(t *testing.T) {
	reg, err := instrument.LoadDir("")
	if err != nil {
		t.Fatal(err)
	}
	if len(reg) != len(instrument.Registry) {
		t.Fatalf("got %d entries, want the %d built-ins", len(reg), len(instrument.Registry))
	}
}

func TestResolveRefusesAKindTheInstrumentDoesNotServe(t *testing.T) {
	reg, err := instrument.LoadDir("")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := instrument.Resolve(reg, "nmap", action.KindExploit); err == nil {
		t.Fatal("nmap does not serve exploit and must be refused")
	}
}

func TestShippedManifestsCompile(t *testing.T) {
	// The manifests in the repository are part of the product; a broken one
	// must fail the suite, not the first engagement.
	reg, err := instrument.LoadDir(filepath.Join("..", "..", "..", "instruments"))
	if err != nil {
		t.Fatalf("shipped manifests: %v", err)
	}
	for _, name := range []string{
		"naabu", "ffuf", "gobuster", "nikto", "sqlmap", "whatweb", "curl", "subfinder", "wpscan",
		"nxc", "kerbrute", "hashcat", "john", "chisel", "nc", "ssh", "smbclient", "ldapsearch",
		"redis-cli", "certipy", "evil-winrm", "masscan", "rustscan", "feroxbuster",
	} {
		if _, ok := reg[name]; !ok {
			t.Errorf("shipped manifest %q did not load", name)
		}
	}
}

func TestShippedCurlRendersRepeatedHeaders(t *testing.T) {
	reg, err := instrument.LoadDir(filepath.Join("..", "..", "..", "instruments"))
	if err != nil {
		t.Fatal(err)
	}
	e, err := instrument.Resolve(reg, "curl", action.KindProbe)
	if err != nil {
		t.Fatal(err)
	}
	a := testutil.Mutate(func(a *action.Action) {
		a.Instrument = "curl"
		a.Kind = action.KindProbe
		a.Target = action.Target{Host: "app.acme.test", Port: 443}
		a.Params = map[string]any{"method": "GET", "headers": "X-A: 1\nX-B: 2"}
	})
	argv, err := e.Render(a)
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(argv, " ")
	if !strings.Contains(joined, "-H X-A: 1 -H X-B: 2") {
		t.Fatalf("headers must render as repeated flags: %v", argv)
	}
}

func TestLinesParameterRendersRepeatedFlags(t *testing.T) {
	dir := t.TempDir()
	writeManifest(t, dir, "tool.json", `{
		"name": "tool", "kinds": ["probe"], "reversibility": "read",
		"params": {"headers": {"kind": "lines", "flag": "-H", "max_len": 8192}},
		"argv": ["tool", "{headers}", "{url}"]
	}`)
	reg, err := instrument.LoadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	a := testutil.Mutate(func(a *action.Action) {
		a.Instrument = "tool"
		a.Kind = action.KindProbe
		a.Params = map[string]any{"headers": "Authorization: Bearer x\nCookie: sid=1"}
	})
	if err := reg["tool"].ValidateParams(a); err != nil {
		t.Fatalf("validate: %v", err)
	}
	argv, err := reg["tool"].Render(a)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"tool", "-H", "Authorization: Bearer x", "-H", "Cookie: sid=1", "https://10.20.0.10:443"}
	if strings.Join(argv, "\x00") != strings.Join(want, "\x00") {
		t.Fatalf("argv = %q, want %q", argv, want)
	}
}

func TestStringParameterAcceptsALargePayload(t *testing.T) {
	dir := t.TempDir()
	writeManifest(t, dir, "tool.json", `{
		"name": "tool", "kinds": ["exploit"], "reversibility": "write",
		"params": {"body": {"kind": "string", "flag": "-d"}},
		"argv": ["tool", "{body}", "{url}"]
	}`)
	reg, err := instrument.LoadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	payload := strings.Repeat("A", 5000) + "' OR 1=1-- -"
	a := testutil.Mutate(func(a *action.Action) {
		a.Instrument = "tool"
		a.Kind = action.KindExploit
		a.Params = map[string]any{"body": payload}
	})
	if err := reg["tool"].ValidateParams(a); err != nil {
		t.Fatalf("a 5 KB payload must be accepted: %v", err)
	}
	argv, err := reg["tool"].Render(a)
	if err != nil {
		t.Fatal(err)
	}
	if argv[2] != payload {
		t.Fatalf("payload was altered: %q", argv[2])
	}
}

func TestStringParameterRefusesNUL(t *testing.T) {
	dir := t.TempDir()
	writeManifest(t, dir, "tool.json", `{
		"name": "tool", "kinds": ["probe"], "reversibility": "read",
		"params": {"p": {"kind": "string"}},
		"argv": ["tool", "{p}", "{url}"]
	}`)
	reg, err := instrument.LoadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	a := testutil.Mutate(func(a *action.Action) {
		a.Instrument = "tool"
		a.Kind = action.KindProbe
		a.Params = map[string]any{"p": "a\x00b"}
	})
	if err := reg["tool"].ValidateParams(a); err == nil {
		t.Fatal("a NUL byte cannot pass through execve and must be refused")
	}
}
