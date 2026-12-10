package approval_test

import (
	"path/filepath"
	"testing"
	"time"

	"medjed.dev/kernel/internal/approval"
)

var now = time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)

func store(t *testing.T) *approval.Store {
	t.Helper()
	s, err := approval.Open(filepath.Join(t.TempDir(), "approvals.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func actionGrant(digest string) approval.Grant {
	return approval.Grant{
		Engagement: "acme-q4", Scope: approval.ScopeAction, ActionID: "act-001", ActionDigest: digest,
		By: "operator", At: now, ExpiresAt: now.Add(time.Hour), Note: "ok",
	}
}

func classGrant(kind string) approval.Grant {
	return approval.Grant{
		Engagement: "acme-q4", Scope: approval.ScopeClass, Kind: kind,
		By: "operator", At: now, ExpiresAt: now.Add(time.Hour), Note: "class",
	}
}

func TestActionGrantIsFoundForItsExactAction(t *testing.T) {
	s := store(t)
	if err := s.Add(actionGrant("d1")); err != nil {
		t.Fatal(err)
	}
	g, ok := s.Find("acme-q4", "act-001", "d1", "probe", "app.acme.test", now.Add(time.Minute))
	if !ok {
		t.Fatal("the grant should be found")
	}
	if g.By != "operator" {
		t.Fatalf("approver = %q", g.By)
	}
}

func TestActionGrantDoesNotCoverADifferentDigest(t *testing.T) {
	s := store(t)
	if err := s.Add(actionGrant("d1")); err != nil {
		t.Fatal(err)
	}
	if _, ok := s.Find("acme-q4", "act-001", "d2", "probe", "app.acme.test", now); ok {
		t.Fatal("a grant for different content must not match")
	}
}

func TestActionGrantDoesNotCoverADifferentEngagement(t *testing.T) {
	s := store(t)
	if err := s.Add(actionGrant("d1")); err != nil {
		t.Fatal(err)
	}
	if _, ok := s.Find("other", "act-001", "d1", "probe", "app.acme.test", now); ok {
		t.Fatal("a grant must be scoped to its engagement")
	}
}

func TestClassGrantCoversEveryActionOfThatKind(t *testing.T) {
	s := store(t)
	if err := s.Add(classGrant("exploit")); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"act-001", "act-002", "act-999"} {
		if _, ok := s.Find("acme-q4", id, "whatever-"+id, "exploit", "app.acme.test", now); !ok {
			t.Fatalf("a class grant should cover %s", id)
		}
	}
}

func TestClassGrantDoesNotCoverAnotherKind(t *testing.T) {
	s := store(t)
	if err := s.Add(classGrant("exploit")); err != nil {
		t.Fatal(err)
	}
	if _, ok := s.Find("acme-q4", "act-001", "d1", "credential", "app.acme.test", now); ok {
		t.Fatal("a class grant must not leak into another technique class")
	}
}

func TestClassGrantCanBeRestrictedToAHost(t *testing.T) {
	s := store(t)
	g := classGrant("exploit")
	g.Host = "app.acme.test"
	if err := s.Add(g); err != nil {
		t.Fatal(err)
	}
	if _, ok := s.Find("acme-q4", "a", "d", "exploit", "app.acme.test", now); !ok {
		t.Fatal("the granted host should match")
	}
	if _, ok := s.Find("acme-q4", "a", "d", "exploit", "db.acme.test", now); ok {
		t.Fatal("another host must not be covered")
	}
}

func TestGrantsExpire(t *testing.T) {
	s := store(t)
	if err := s.Add(classGrant("exploit")); err != nil {
		t.Fatal(err)
	}
	if _, ok := s.Find("acme-q4", "a", "d", "exploit", "app.acme.test", now.Add(2*time.Hour)); ok {
		t.Fatal("an expired grant must not match")
	}
}

func TestLaterGrantSupersedesEarlier(t *testing.T) {
	s := store(t)
	if err := s.Add(classGrant("exploit")); err != nil {
		t.Fatal(err)
	}
	second := classGrant("exploit")
	second.By = "operator-2"
	if err := s.Add(second); err != nil {
		t.Fatal(err)
	}
	g, ok := s.Find("acme-q4", "a", "d", "exploit", "app.acme.test", now)
	if !ok || g.By != "operator-2" {
		t.Fatalf("the later grant should win, got %+v ok=%v", g, ok)
	}
}

func TestAddRefusesAnAnonymousGrant(t *testing.T) {
	s := store(t)
	g := classGrant("exploit")
	g.By = ""
	if err := s.Add(g); err == nil {
		t.Fatal("a grant without an approver must be refused")
	}
}

func TestAddRefusesAnActionGrantWithoutADigest(t *testing.T) {
	s := store(t)
	if err := s.Add(actionGrant("")); err == nil {
		t.Fatal("an action grant that names no content must be refused")
	}
}

func TestAddRefusesAClassGrantWithoutAKind(t *testing.T) {
	s := store(t)
	if err := s.Add(classGrant("")); err == nil {
		t.Fatal("a class grant that names no class must be refused")
	}
}

func TestAddRefusesAnUnknownScope(t *testing.T) {
	s := store(t)
	g := classGrant("exploit")
	g.Scope = approval.Scope("everything")
	if err := s.Add(g); err == nil {
		t.Fatal("an unknown scope must be refused")
	}
}

func TestAddRefusesAnAlreadyExpiredGrant(t *testing.T) {
	s := store(t)
	g := classGrant("exploit")
	g.ExpiresAt = g.At
	if err := s.Add(g); err == nil {
		t.Fatal("a grant that expires when it is created must be refused")
	}
}

func TestEmptyScopeDefaultsToAction(t *testing.T) {
	s := store(t)
	g := actionGrant("d1")
	g.Scope = ""
	if err := s.Add(g); err != nil {
		t.Fatalf("an unset scope should default to action: %v", err)
	}
	if _, ok := s.Find("acme-q4", "act-001", "d1", "probe", "app.acme.test", now); !ok {
		t.Fatal("the grant should be findable")
	}
}
