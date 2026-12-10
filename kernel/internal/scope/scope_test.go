package scope_test

import (
	"net"
	"testing"

	"medjed.dev/kernel/internal/scope"
)

func mustCompile(t *testing.T, s string) scope.Matcher {
	t.Helper()
	m, err := scope.Compile(s)
	if err != nil {
		t.Fatalf("compile %q: %v", s, err)
	}
	return m
}

func TestDomainMatchesOnlyAtALabelBoundary(t *testing.T) {
	m := mustCompile(t, "acme.test")
	cases := []struct {
		host string
		want bool
	}{
		{"acme.test", true},
		{"app.acme.test", true},
		{"deep.app.acme.test", true},
		{"notacme.test", false},
		{"acme.test.evil.example", false},
		{"evil-acme.test", false},
		{"ACME.TEST", true},
		{"app.acme.test.", true},
		{"", false},
	}
	for _, tc := range cases {
		if got := m.MatchName(tc.host); got != tc.want {
			t.Errorf("MatchName(%q) = %v, want %v", tc.host, got, tc.want)
		}
	}
}

func TestCIDRMatchesAddresses(t *testing.T) {
	m := mustCompile(t, "10.20.0.0/24")
	if !m.MatchIP(net.ParseIP("10.20.0.10")) {
		t.Fatal("an address inside the CIDR must match")
	}
	if m.MatchIP(net.ParseIP("10.20.1.10")) {
		t.Fatal("an address outside the CIDR must not match")
	}
	if m.MatchIP(nil) {
		t.Fatal("nil must not match")
	}
}

func TestSingleIPMatchesExactly(t *testing.T) {
	m := mustCompile(t, "10.20.0.9")
	if !m.MatchIP(net.ParseIP("10.20.0.9")) {
		t.Fatal("the exact address must match")
	}
	if m.MatchIP(net.ParseIP("10.20.0.10")) {
		t.Fatal("a different address must not match")
	}
}

func TestDomainSaysNothingAboutABareAddress(t *testing.T) {
	m := mustCompile(t, "acme.test")
	if m.MatchIP(net.ParseIP("10.20.0.10")) {
		t.Fatal("a domain entry must not launder an address that no name vouches for")
	}
}

func TestCompileRefusesEntriesItCannotEvaluate(t *testing.T) {
	for _, s := range []string{"", "asn:AS15169", "localhost", "http://acme.test", "acme.test/path", "10.0.0.0/33"} {
		if _, err := scope.Compile(s); err == nil {
			t.Errorf("%q should be refused at compile time, not silently never match", s)
		}
	}
}

func TestEvaluateRequiresTheNameAndTheAddressToBeCovered(t *testing.T) {
	include := []scope.Matcher{mustCompile(t, "10.20.0.0/24"), mustCompile(t, "acme.test")}
	v := scope.Evaluate(include, nil, "app.acme.test", net.ParseIP("192.0.2.7"))
	if v.Allowed {
		t.Fatal("a name in scope resolving to an address outside it must be refused")
	}
	v = scope.Evaluate(include, nil, "app.acme.test", net.ParseIP("10.20.0.10"))
	if !v.Allowed {
		t.Fatalf("both halves covered should allow, got %s", v.Reason)
	}
}

func TestEvaluateRefusesWhenNothingIsCovered(t *testing.T) {
	include := []scope.Matcher{mustCompile(t, "10.20.0.0/24")}
	v := scope.Evaluate(include, nil, "evil.example", net.ParseIP("10.20.0.10"))
	if v.Allowed {
		t.Fatal("an out-of-scope name must not ride an in-scope address")
	}
}

func TestExcludeWinsOverInclude(t *testing.T) {
	include := []scope.Matcher{mustCompile(t, "10.20.0.0/24")}
	exclude := []scope.Matcher{mustCompile(t, "10.20.0.9")}
	v := scope.Evaluate(include, exclude, "", net.ParseIP("10.20.0.9"))
	if v.Allowed {
		t.Fatal("an excluded address must be refused even when included")
	}
	if v.Rule != "10.20.0.9" {
		t.Fatalf("the verdict should name the exclude rule, got %q", v.Rule)
	}
}

func TestExcludeMatchesNamesToo(t *testing.T) {
	include := []scope.Matcher{mustCompile(t, "acme.test")}
	exclude := []scope.Matcher{mustCompile(t, "billing.acme.test")}
	v := scope.Evaluate(include, exclude, "billing.acme.test", nil)
	if v.Allowed {
		t.Fatal("an excluded hostname must be refused")
	}
}

func TestEvaluateWithNoDestinationIsRefused(t *testing.T) {
	v := scope.Evaluate(nil, nil, "", nil)
	if v.Allowed {
		t.Fatal("no destination cannot be allowed")
	}
}
