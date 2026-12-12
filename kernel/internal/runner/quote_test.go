package runner

import "testing"

// TestQuoteSBPL covers the paths the sandbox-exec backend accepts: spaces, plus,
// at-signs, and non-ASCII components are legitimate scratch paths and must not
// be rejected. The quote and backslash are escaped; a control character or a
// relative path is refused.
func TestQuoteSBPL(t *testing.T) {
	for _, path := range []string{
		"/tmp/scratch",
		"/Volumes/My Drive/scratch",
		"/tmp/a+b",
		"/tmp/a@b",
		"/tmp/scratch-ü",
	} {
		quoted, err := quoteSBPL(path)
		if err != nil {
			t.Fatalf("quoteSBPL(%q): %v", path, err)
		}
		if quoted != `"`+path+`"` {
			t.Fatalf("quoteSBPL(%q) = %q", path, quoted)
		}
	}
	quoted, err := quoteSBPL(`/tmp/quote"name`)
	if err != nil {
		t.Fatalf("quoteSBPL with a quote: %v", err)
	}
	if quoted != `"/tmp/quote\"name"` {
		t.Fatalf("quoted = %q, want the quote escaped", quoted)
	}
	if _, err := quoteSBPL("relative/path"); err == nil {
		t.Fatal("expected a relative path to be rejected")
	}
	if _, err := quoteSBPL("/tmp/new\nline"); err == nil {
		t.Fatal("expected a control character to be rejected")
	}
}
