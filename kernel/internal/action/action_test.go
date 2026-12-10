package action_test

import (
	"encoding/json"
	"strings"
	"testing"

	"medjed.dev/kernel/internal/action"
	"medjed.dev/kernel/internal/testutil"
)

func TestDecodeAcceptsACompleteAction(t *testing.T) {
	a, err := action.Decode(testutil.Bytes(t, testutil.Action()))
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if a.ID != "act-001" || a.Engagement != "acme-q4" || a.Instrument != "nmap" {
		t.Fatalf("decoded action lost fields: %+v", a)
	}
}

func TestDecodeRefusesUnknownFields(t *testing.T) {
	raw := map[string]any{
		"id": "act-001", "engagement": "acme-q4", "instrument": "nmap",
		"kind": "probe", "target": map[string]any{"host": "app.acme.test"},
		"requested_by": "agent", "args": "--script vuln",
	}
	_, err := action.Decode(testutil.Bytes(t, raw))
	if err == nil {
		t.Fatal("a free-form args field must be refused, not ignored")
	}
	if !strings.Contains(err.Error(), "unknown field") {
		t.Fatalf("error should name the unknown field, got %v", err)
	}
}

func TestDecodeRefusesMissingRequiredFields(t *testing.T) {
	cases := []struct {
		name   string
		break_ func(*action.Action)
		want   string
	}{
		{"id", func(a *action.Action) { a.ID = "" }, "action id"},
		{"engagement", func(a *action.Action) { a.Engagement = "" }, "engagement is required"},
		{"instrument", func(a *action.Action) { a.Instrument = "" }, "instrument is required"},
		{"requested_by", func(a *action.Action) { a.RequestedBy = "" }, "requested_by is required"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a := testutil.Mutate(tc.break_)
			_, err := action.Decode(testutil.Bytes(t, a))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("want error containing %q, got %v", tc.want, err)
			}
		})
	}
}

func TestValidateRefusesMalformedIdentifiers(t *testing.T) {
	cases := []struct {
		name string
		id   string
	}{
		{"uppercase", "ACT-001"},
		{"too short", "ab"},
		{"leading dot", ".act"},
		{"space", "act 001"},
		{"slash", "act/001"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a := testutil.Mutate(func(a *action.Action) { a.ID = tc.id })
			if err := a.Validate(); err == nil {
				t.Fatalf("id %q should be refused", tc.id)
			}
		})
	}
}

func TestValidateRefusesKindsOutsideTheVocabulary(t *testing.T) {
	a := testutil.Mutate(func(a *action.Action) { a.Kind = action.Kind("rce") })
	if err := a.Validate(); err == nil || !strings.Contains(err.Error(), "closed vocabulary") {
		t.Fatalf("an invented kind must be refused, got %v", err)
	}
}

func TestValidateRefusesAnEngagementThatIsNotAFileName(t *testing.T) {
	bad := []string{"", "a/b", "../x", "a\\b", "..", ".hidden", "a b", "a:b"}
	for _, e := range bad {
		a := testutil.Mutate(func(a *action.Action) { a.Engagement = e })
		if err := a.Validate(); err == nil {
			t.Errorf("engagement %q must be refused: the ledger path is derived from it", e)
		}
	}
	for _, e := range []string{"acme-q4", "range-lab", "A.b_c-1"} {
		a := testutil.Mutate(func(a *action.Action) { a.Engagement = e })
		if err := a.Validate(); err != nil {
			t.Errorf("engagement %q should be accepted: %v", e, err)
		}
	}
}

func TestTargetValidation(t *testing.T) {
	cases := []struct {
		name   string
		target action.Target
		ok     bool
	}{
		{"host only", action.Target{Host: "a.acme.test"}, true},
		{"ip only", action.Target{IP: "10.20.0.10"}, true},
		{"port bounds low", action.Target{Host: "a", Port: -1}, false},
		{"port bounds high", action.Target{Host: "a", Port: 65536}, false},
		{"host with slash", action.Target{Host: "a/b"}, false},
		{"host with space", action.Target{Host: "a b"}, false},
		{"bad scheme", action.Target{Host: "a", Scheme: "gopher"}, false},
		{"empty", action.Target{}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.target.Validate()
			if tc.ok && err != nil {
				t.Fatalf("want valid, got %v", err)
			}
			if !tc.ok && err == nil {
				t.Fatal("want refusal, got nil")
			}
		})
	}
}

func TestTargetNamePrefersHost(t *testing.T) {
	tg := action.Target{Host: "app.acme.test", IP: "10.20.0.10"}
	if tg.Name() != "app.acme.test" {
		t.Fatalf("Name() = %q, want the host", tg.Name())
	}
	tg.Host = ""
	if tg.Name() != "10.20.0.10" {
		t.Fatalf("Name() = %q, want the ip when no host is set", tg.Name())
	}
}

func TestDigestIsStableAcrossParameterOrder(t *testing.T) {
	a := testutil.Action()
	b := testutil.Action()
	b.Params = map[string]any{"profile": "top100"}
	if a.Digest() != b.Digest() {
		t.Fatal("the same content must produce the same digest")
	}
}

func TestDigestChangesWhenContentChanges(t *testing.T) {
	a := testutil.Action()
	before := a.Digest()
	a.Params["profile"] = "top1000"
	if a.Digest() == before {
		t.Fatal("changing a parameter must change the digest, or approvals do not bind")
	}
}

func TestPrincipalRefusesSeparators(t *testing.T) {
	a := testutil.Mutate(func(a *action.Action) { a.Principal = "DOMAIN\\user" })
	if err := a.Validate(); err == nil {
		t.Fatal("a principal with a path separator must be refused")
	}
}

func TestDecodeRejectsTrailingGarbage(t *testing.T) {
	raw := append(testutil.Bytes(t, testutil.Action()), []byte(" {}")...)
	if _, err := action.Decode(raw); err == nil {
		t.Fatal("two JSON documents in one action must be refused")
	}
}

func TestDecodeIsStrictAboutTypes(t *testing.T) {
	var m map[string]any
	if err := json.Unmarshal(testutil.Bytes(t, testutil.Action()), &m); err != nil {
		t.Fatal(err)
	}
	m["target"] = map[string]any{"host": "app.acme.test", "port": "443"}
	if _, err := action.Decode(testutil.Bytes(t, m)); err == nil {
		t.Fatal("a string port must be refused")
	}
}

func TestStdinRoundTripsAndChangesTheDigest(t *testing.T) {
	a := testutil.Action()
	a.Stdin = []byte("GET / HTTP/1.1\r\nHost: app.acme.test\r\n\r\n")
	got, err := action.Decode(testutil.Bytes(t, a))
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if string(got.Stdin) != string(a.Stdin) {
		t.Fatalf("stdin lost in the round trip: %q", got.Stdin)
	}
	plain := testutil.Action()
	if plain.Digest() == got.Digest() {
		t.Fatal("changing the payload must change the digest, or approvals do not bind")
	}
}

func TestStdinCarriesBinaryBytes(t *testing.T) {
	a := testutil.Action()
	a.Stdin = []byte{0x00, 0xff, 0x10, '\r', '\n'}
	got, err := action.Decode(testutil.Bytes(t, a))
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if string(got.Stdin) != string(a.Stdin) {
		t.Fatalf("binary payload lost: %v", got.Stdin)
	}
}

func TestStdinSizeIsBounded(t *testing.T) {
	a := testutil.Action()
	a.Stdin = make([]byte, action.MaxStdin+1)
	if err := a.Validate(); err == nil {
		t.Fatal("an oversized payload must be refused")
	}
}
