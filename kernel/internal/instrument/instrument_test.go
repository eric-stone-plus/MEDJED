package instrument_test

import (
	"strings"
	"testing"

	"medjed.dev/kernel/internal/action"
	"medjed.dev/kernel/internal/instrument"
	"medjed.dev/kernel/internal/testutil"
)

// The built-in registry is the fallback when no manifest directory is given. It
// is small on purpose, but it is still reachable, so its renderers need the same
// coverage as the manifest path.

func TestReversibilityRankFailsClosed(t *testing.T) {
	if instrument.Read.Rank() != 0 || instrument.Write.Rank() != 1 || instrument.Destructive.Rank() != 2 {
		t.Fatal("rank order is wrong")
	}
	if got := instrument.Reversibility("unknown").Rank(); got != 3 {
		t.Fatalf("an unknown class must rank worst, got %d", got)
	}
	if instrument.Reversibility("unknown").Valid() {
		t.Fatal("an unknown class must not be valid")
	}
	if !instrument.Read.Valid() || !instrument.Write.Valid() || !instrument.Destructive.Valid() {
		t.Fatal("the three known classes must be valid")
	}
}

func TestLookupChecksTheKind(t *testing.T) {
	if _, err := instrument.Lookup("nmap", action.KindProbe); err != nil {
		t.Fatalf("nmap serves probe: %v", err)
	}
	if _, err := instrument.Lookup("nmap", action.KindCredential); err == nil {
		t.Fatal("nmap does not serve credential")
	}
	if _, err := instrument.Lookup("no-such-tool", action.KindProbe); err == nil {
		t.Fatal("an unknown name must not resolve")
	}
}

func TestParamHelpersIgnoreTheWrongType(t *testing.T) {
	a := action.Action{Params: map[string]any{
		"str":  "value",
		"num":  float64(7),
		"flag": true,
	}}
	if got := instrument.String(a, "str", "def"); got != "value" {
		t.Fatalf("String = %q", got)
	}
	if got := instrument.String(a, "num", "def"); got != "def" {
		t.Fatalf("a non-string must fall back, got %q", got)
	}
	if got := instrument.Bool(a, "flag", false); !got {
		t.Fatal("Bool = false")
	}
	if got := instrument.Bool(a, "str", true); !got {
		t.Fatal("a non-bool must fall back")
	}
	if got := instrument.Int(a, "num", 0); got != 7 {
		t.Fatalf("Int = %d", got)
	}
	if got := instrument.Int(a, "str", 3); got != 3 {
		t.Fatalf("a non-number must fall back, got %d", got)
	}
}

func TestNmapPrefersTheJudgedIP(t *testing.T) {
	a := testutil.Mutate(func(a *action.Action) {
		a.Instrument = "nmap"
		a.Kind = action.KindProbe
		a.Params = map[string]any{"profile": "service"}
		a.Target = action.Target{Host: "app.acme.test", IP: "10.0.0.5"}
	})
	e, err := instrument.Lookup("nmap", action.KindProbe)
	if err != nil {
		t.Fatal(err)
	}
	argv, err := e.Render(a)
	if err != nil {
		t.Fatal(err)
	}
	if argv[len(argv)-1] != "10.0.0.5" {
		t.Fatalf("argv targets the hostname, not the judged IP: %v", argv)
	}
	if !strings.Contains(strings.Join(argv, " "), "-sV") {
		t.Fatalf("service profile not rendered: %v", argv)
	}
}

func TestNmapRefusesAnInvalidPortSpec(t *testing.T) {
	a := testutil.Mutate(func(a *action.Action) {
		a.Instrument = "nmap"
		a.Kind = action.KindProbe
		a.Params = map[string]any{"ports": "80;rm -rf /"}
	})
	e, err := instrument.Lookup("nmap", action.KindProbe)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.Render(a); err == nil {
		t.Fatal("a shell-shaped port spec must be refused")
	}
}

func TestHttpxBuildsTheURL(t *testing.T) {
	a := testutil.Mutate(func(a *action.Action) {
		a.Instrument = "httpx"
		a.Kind = action.KindProbe
		a.Params = map[string]any{"tech_detect": true, "title": false}
		a.Target = action.Target{Host: "app.acme.test", Port: 8443, Scheme: "https"}
	})
	e, err := instrument.Lookup("httpx", action.KindProbe)
	if err != nil {
		t.Fatal(err)
	}
	argv, err := e.Render(a)
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(argv, " ")
	if !strings.Contains(joined, "https://app.acme.test:8443") {
		t.Fatalf("url = %v", argv)
	}
	if !strings.Contains(joined, "-tech-detect") || strings.Contains(joined, "-title") {
		t.Fatalf("bool params not honoured: %v", argv)
	}
	if !strings.Contains(joined, "-status-code") {
		t.Fatalf("status_code defaults to true: %v", argv)
	}
}

func TestNucleiRefusesTagsWithSpaces(t *testing.T) {
	base := testutil.Mutate(func(a *action.Action) {
		a.Instrument = "nuclei"
		a.Kind = action.KindScan
		a.Params = map[string]any{"severity": "critical,high"}
	})
	e, err := instrument.Lookup("nuclei", action.KindScan)
	if err != nil {
		t.Fatal(err)
	}
	argv, err := e.Render(base)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(argv, " "), "-severity critical,high") {
		t.Fatalf("severity not rendered: %v", argv)
	}
	bad := testutil.Mutate(func(a *action.Action) {
		a.Instrument = "nuclei"
		a.Kind = action.KindScan
		a.Params = map[string]any{"tags": "cve 2024"}
	})
	if _, err := e.Render(bad); err == nil {
		t.Fatal("tags containing a space must be refused")
	}
}

func TestHydraRequiresItsListsAndPort(t *testing.T) {
	e, err := instrument.Lookup("hydra", action.KindCredential)
	if err != nil {
		t.Fatal(err)
	}
	noService := testutil.Mutate(func(a *action.Action) {
		a.Instrument = "hydra"
		a.Kind = action.KindCredential
		a.Params = map[string]any{}
	})
	if _, err := e.Render(noService); err == nil {
		t.Fatal("hydra without a service must be refused")
	}
	noLists := testutil.Mutate(func(a *action.Action) {
		a.Instrument = "hydra"
		a.Kind = action.KindCredential
		a.Params = map[string]any{"service": "ssh", "userlist": "u"}
	})
	if _, err := e.Render(noLists); err == nil {
		t.Fatal("hydra without both lists must be refused")
	}
	noPort := testutil.Mutate(func(a *action.Action) {
		a.Instrument = "hydra"
		a.Kind = action.KindCredential
		a.Params = map[string]any{"service": "ssh", "userlist": "u", "passlist": "p"}
		a.Target = action.Target{Host: "app.acme.test"}
	})
	if _, err := e.Render(noPort); err == nil {
		t.Fatal("hydra without a port must be refused")
	}
	ok := testutil.Mutate(func(a *action.Action) {
		a.Instrument = "hydra"
		a.Kind = action.KindCredential
		a.Params = map[string]any{"service": "ssh", "userlist": "u", "passlist": "p", "tasks": float64(2)}
		a.Target = action.Target{Host: "app.acme.test", Port: 2222}
	})
	argv, err := e.Render(ok)
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(argv, " ")
	if !strings.Contains(joined, "-t 2") || !strings.Contains(joined, "-s 2222") || !strings.Contains(joined, "-f") {
		t.Fatalf("argv = %v", argv)
	}
}

func TestHydraArgvHasNoVerboseFlag(t *testing.T) {
	// -V prints every attempted password, and the evidence store keeps the
	// raw stream. The renderer must stay on hydra's default output.
	e, err := instrument.Lookup("hydra", action.KindCredential)
	if err != nil {
		t.Fatal(err)
	}
	a := testutil.Mutate(func(a *action.Action) {
		a.Instrument = "hydra"
		a.Kind = action.KindCredential
		a.Params = map[string]any{"service": "http-get", "userlist": "u", "passlist": "p"}
		a.Target = action.Target{Host: "10.0.0.5", Port: 80}
	})
	argv, err := e.Render(a)
	if err != nil {
		t.Fatal(err)
	}
	for _, arg := range argv {
		if arg == "-V" {
			t.Fatalf("hydra argv must not contain -V: %v", argv)
		}
	}
	if strings.Contains(strings.Join(argv, " "), " -V") {
		t.Fatalf("hydra argv must not contain a verbose flag: %v", argv)
	}
}

func TestHttpxBracketsAnIPv6LiteralWithoutAPort(t *testing.T) {
	a := testutil.Mutate(func(a *action.Action) {
		a.Instrument = "httpx"
		a.Kind = action.KindProbe
		a.Params = map[string]any{}
		a.Target = action.Target{Host: "2001:db8::1", Scheme: "https"}
	})
	e, err := instrument.Lookup("httpx", action.KindProbe)
	if err != nil {
		t.Fatal(err)
	}
	argv, err := e.Render(a)
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(argv, " ")
	if !strings.Contains(joined, "https://[2001:db8::1]") {
		t.Fatalf("an IPv6 literal must be bracketed even without a port: %v", argv)
	}
}

func TestHttpxUsesTheJudgedIP(t *testing.T) {
	a := testutil.Mutate(func(a *action.Action) {
		a.Instrument = "httpx"
		a.Kind = action.KindProbe
		a.Params = map[string]any{}
		a.Target = action.Target{Host: "app.acme.test", IP: "10.20.0.10", Port: 443, Scheme: "https"}
	})
	e, err := instrument.Lookup("httpx", action.KindProbe)
	if err != nil {
		t.Fatal(err)
	}
	argv, err := e.Render(a)
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(argv, " ")
	if !strings.Contains(joined, "https://10.20.0.10:443") {
		t.Fatalf("the judged IP must win over a resolvable name: %v", argv)
	}
}

func TestManifestURLBracketsAnIPv6Literal(t *testing.T) {
	m := instrument.Manifest{
		Name: "curl-url", Kinds: []string{"probe"}, Reversibility: "read",
		Params: map[string]instrument.ManifestParam{},
		Argv:   []string{"curl", "{url}"},
	}
	e, err := m.Compile()
	if err != nil {
		t.Fatal(err)
	}
	a := testutil.Mutate(func(a *action.Action) {
		a.Instrument = "curl-url"
		a.Kind = action.KindProbe
		a.Params = map[string]any{}
		a.Target = action.Target{IP: "2001:db8::1"}
	})
	argv, err := e.Render(a)
	if err != nil {
		t.Fatal(err)
	}
	if argv[len(argv)-1] != "https://[2001:db8::1]" {
		t.Fatalf("url = %q", argv[len(argv)-1])
	}
}

func TestIntParamsCarryARange(t *testing.T) {
	e, err := instrument.Lookup("hydra", action.KindCredential)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		tasks int
		ok    bool
	}{
		{0, false},
		{1, true},
		{8, true},
		{65, false},
	} {
		a := testutil.Mutate(func(a *action.Action) {
			a.Instrument = "hydra"
			a.Kind = action.KindCredential
			a.Params = map[string]any{"service": "ssh", "tasks": float64(tc.tasks)}
		})
		err := e.ValidateParams(a)
		if tc.ok && err != nil {
			t.Errorf("tasks=%d should be accepted: %v", tc.tasks, err)
		}
		if !tc.ok && err == nil {
			t.Errorf("tasks=%d should be refused", tc.tasks)
		}
	}
}

func TestBuiltInStringBoundsDoNotTruncateAPayload(t *testing.T) {
	e, err := instrument.Lookup("nuclei", action.KindScan)
	if err != nil {
		t.Fatal(err)
	}
	long := strings.Repeat("a", 4096)
	a := testutil.Mutate(func(a *action.Action) {
		a.Instrument = "nuclei"
		a.Kind = action.KindScan
		a.Params = map[string]any{"severity": "high", "tags": long}
	})
	if err := e.ValidateParams(a); err != nil {
		t.Fatalf("a 4 KB tag list must fit the default bound: %v", err)
	}
}

func TestPortSpecsAcceptedByNmap(t *testing.T) {
	e, err := instrument.Lookup("nmap", action.KindProbe)
	if err != nil {
		t.Fatal(err)
	}
	render := func(spec string) error {
		a := testutil.Mutate(func(a *action.Action) {
			a.Instrument = "nmap"
			a.Kind = action.KindProbe
			a.Params = map[string]any{"ports": spec}
		})
		_, err := e.Render(a)
		return err
	}
	for _, s := range []string{"80", "80,443", "1-1024", "22,80-90,443"} {
		if err := render(s); err != nil {
			t.Errorf("%q should be a valid port spec: %v", s, err)
		}
	}
	for _, s := range []string{",", "80,", "0", "65536", "80-", "-80", "a", "80;id"} {
		if err := render(s); err == nil {
			t.Errorf("%q should be refused", s)
		}
	}
}
