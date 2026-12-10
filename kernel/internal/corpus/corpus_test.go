package corpus_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"medjed.dev/kernel/internal/corpus"
)

const cveJSONL = `{"cve":"CVE-2024-4577","title":"PHP CGI RCE","product":"PHP","severity":"高危","score":"9.8","primary":true,"source":"CVE/2024/a.md"}
{"cve":"CVE-2024-4577","title":"Another advisory mentioning it","product":"PHP","primary":false,"source":"CVE/2024/b.md"}
{"cve":"CVE-2020-23342","title":"Anchor CMS CSRF","product":"Anchor","severity":"中危","primary":true,"source":"CVE/2020/c.md"}
`

const pocJSONL = `{"title":"Anchor CMS 0.12.7 CSRF","cves":["CVE-2020-23342"],"category":"CMS漏洞","fofa_query":"\"Anchor CMS\" && body=\"themes/default\"","code_fences":2,"source":"Awesome-POC/CMS/anchor.md"}
{"title":"WordPress plugin upload","cves":["CVE-2021-1"],"category":"CMS漏洞","fofa_query":"body=\"wp-content\"","code_fences":5,"source":"Awesome-POC/CMS/wp.md"}
`

const techniquesJSONL = `{"name":"Command Injection","title":"Command Injection","files":1,"code_fences":64,"source":"PayloadsAllTheThings/Command Injection"}
`

const lawsJSONL = `{"title":"网络安全法","url":"https://example.test/law"}
`

func fixture(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	files := map[string]string{
		"cve-index.jsonl":  cveJSONL,
		"poc-index.jsonl":  pocJSONL,
		"techniques.jsonl": techniquesJSONL,
		"laws.jsonl":       lawsJSONL,
		"manifest.json":    `{"version":"1","counts":{"cve":3}}`,
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o640); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestOpenAndStats(t *testing.T) {
	idx, err := corpus.Open(fixture(t))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	stats := idx.Stats()
	if stats["cve"] != 3 || stats["poc"] != 2 || stats["techniques"] != 1 || stats["laws"] != 1 {
		t.Fatalf("stats = %v", stats)
	}
	if idx.Manifest.Version != "1" {
		t.Fatalf("manifest = %+v", idx.Manifest)
	}
}

func TestCVEsAreExactAndPrimaryFirst(t *testing.T) {
	idx, err := corpus.Open(fixture(t))
	if err != nil {
		t.Fatal(err)
	}
	rows := idx.CVEs("cve-2024-4577")
	if len(rows) != 2 {
		t.Fatalf("got %d rows", len(rows))
	}
	if !rows[0].Primary {
		t.Fatal("the primary advisory must come first")
	}
	if rows[0].Score != "9.8" {
		t.Fatalf("score = %q", rows[0].Score)
	}
	if got := idx.CVEs("CVE-2024"); len(got) != 0 {
		t.Fatal("a partial id must not match")
	}
}

func TestPOCSearchCoversTitleCategoryAndCVE(t *testing.T) {
	idx, err := corpus.Open(fixture(t))
	if err != nil {
		t.Fatal(err)
	}
	if got := idx.POCs("anchor", 0); len(got) != 1 {
		t.Fatalf("title match = %d", len(got))
	}
	if got := idx.POCs("CMS漏洞", 0); len(got) != 2 {
		t.Fatalf("category match = %d", len(got))
	}
	if got := idx.POCs("CVE-2021-1", 0); len(got) != 1 {
		t.Fatalf("cve match = %d", len(got))
	}
	if got := idx.POCs("nothing", 0); len(got) != 0 {
		t.Fatalf("no match = %d", len(got))
	}
}

func TestFingerprintsMatchTheShippedQuery(t *testing.T) {
	idx, err := corpus.Open(fixture(t))
	if err != nil {
		t.Fatal(err)
	}
	if got := idx.Fingerprints("Anchor CMS", 0); len(got) != 1 {
		t.Fatalf("fingerprint match = %d", len(got))
	}
	if got := idx.Fingerprints("wp-content", 0); len(got) != 1 {
		t.Fatalf("fingerprint match = %d", len(got))
	}
	if got := idx.Fingerprints("nginx", 0); len(got) != 0 {
		t.Fatalf("no match = %d", len(got))
	}
}

func TestTechniquesAndLaws(t *testing.T) {
	idx, err := corpus.Open(fixture(t))
	if err != nil {
		t.Fatal(err)
	}
	if got := idx.TechniquesNamed("command", 0); len(got) != 1 {
		t.Fatalf("technique match = %d", len(got))
	}
	if got := idx.LawsMatching("网络安全", 0); len(got) != 1 {
		t.Fatalf("law match = %d", len(got))
	}
}

func TestLookupIsUnifiedAndCapped(t *testing.T) {
	idx, err := corpus.Open(fixture(t))
	if err != nil {
		t.Fatal(err)
	}
	hits := idx.Lookup("CVE-2020-23342", 20)
	if len(hits) == 0 {
		t.Fatal("a CVE id should hit both the advisory and the document")
	}
	kinds := map[string]bool{}
	for _, h := range hits {
		kinds[h.Kind] = true
		if h.Source == "" && h.Kind != "law" {
			t.Errorf("hit %q has no source", h.Title)
		}
	}
	if !kinds["cve"] || !kinds["poc"] {
		t.Fatalf("kinds = %v", kinds)
	}
	if got := idx.Lookup("CVE", 2); len(got) > 2 {
		t.Fatalf("limit ignored: %d", len(got))
	}
}

func TestAMissingIndexIsEmptyRatherThanAnError(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "cve-index.jsonl"), []byte(cveJSONL), 0o640); err != nil {
		t.Fatal(err)
	}
	idx, err := corpus.Open(dir)
	if err != nil {
		t.Fatalf("a partial corpus should load: %v", err)
	}
	if len(idx.POC) != 0 || len(idx.CVE) != 3 {
		t.Fatalf("index = %+v", idx.Stats())
	}
}

func TestAMalformedLineIsAnError(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "cve-index.jsonl"), []byte("{not json}\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err := corpus.Open(dir); err == nil {
		t.Fatal("silently skipping a malformed row would make a lookup lie")
	} else if !strings.Contains(err.Error(), "cve-index.jsonl:1") {
		t.Fatalf("the error should name the line: %v", err)
	}
}

func TestOpenRefusesAnEmptyDirectoryArgument(t *testing.T) {
	if _, err := corpus.Open(""); err == nil {
		t.Fatal("no corpus directory must be an error, not an empty index")
	}
}

func TestSlug(t *testing.T) {
	cases := map[string]string{
		"Command Injection":         "command-injection",
		"AWS Amazon Bucket S3":      "aws-amazon-bucket-s3",
		"API Key Leaks":             "api-key-leaks",
		"  Leading  spaces  ":       "leading-spaces",
		"XSS Injection (Reflected)": "xss-injection-reflected",
	}
	for in, want := range cases {
		if got := corpus.Slug(in); got != want {
			t.Errorf("Slug(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestBodyReturnsTheVendoredPage(t *testing.T) {
	dir := fixture(t)
	payloads := filepath.Join(dir, "payloads")
	if err := os.MkdirAll(payloads, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(payloads, "command-injection.md"), []byte("# Command Injection\n\n`; id`\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	idx, err := corpus.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	body, err := idx.Body("Command Injection")
	if err != nil {
		t.Fatalf("body: %v", err)
	}
	if !strings.Contains(body, "; id") {
		t.Fatalf("body = %q", body)
	}
	if _, err := idx.Body("Not A Technique"); err == nil {
		t.Fatal("an unknown technique must be an error")
	}
}

func TestBodyRefusesASymlinkedPage(t *testing.T) {
	dir := fixture(t)
	payloads := filepath.Join(dir, "payloads")
	if err := os.MkdirAll(payloads, 0o750); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(t.TempDir(), "secret.md")
	if err := os.WriteFile(target, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(payloads, "command-injection.md")); err != nil {
		t.Skipf("symlink unsupported: %v", err)
	}
	idx, err := corpus.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := idx.Body("Command Injection"); err == nil {
		t.Fatal("a symlinked payload page must be refused")
	}
}
