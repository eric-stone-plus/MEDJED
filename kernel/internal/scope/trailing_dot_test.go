package scope_test

import (
	"testing"

	"medjed.dev/kernel/internal/scope"
)

func TestDomainMatchesEveryTrailingDot(t *testing.T) {
	m := mustCompile(t, "acme.test")
	for _, host := range []string{"acme.test", "acme.test.", "acme.test..", "acme.test...", "app.acme.test.."} {
		if !m.MatchName(host) {
			t.Errorf("MatchName(%q) = false, want true", host)
		}
	}
}

func TestMatchNameRejectsEmptyLabels(t *testing.T) {
	m := mustCompile(t, "acme.test")
	for _, host := range []string{"", ".", "..", "app..acme.test", "..acme.test", "acme..test"} {
		if m.MatchName(host) {
			t.Errorf("MatchName(%q) = true, want false for an empty label", host)
		}
	}
}

func TestCompileNormalizesTrailingDotsAndRejectsEmptyLabels(t *testing.T) {
	for _, entry := range []string{"acme.test.", "acme.test..", ".acme.test"} {
		if _, err := scope.Compile(entry); err != nil {
			t.Fatalf("%q should compile after normalization: %v", entry, err)
		}
	}
	for _, entry := range []string{"acme..test", "..acme.test", "."} {
		if _, err := scope.Compile(entry); err == nil {
			t.Errorf("%q should be refused for an empty label", entry)
		}
	}
}

func TestExcludeMatchesEveryTrailingDot(t *testing.T) {
	include := []scope.Matcher{mustCompile(t, "acme.test")}
	exclude := []scope.Matcher{mustCompile(t, "billing.acme.test")}
	v := scope.Evaluate(include, exclude, "billing.acme.test..", nil)
	if v.Allowed {
		t.Fatal("an excluded name with extra trailing dots must be refused")
	}
}
