package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// These tests run the real parser over small fixtures. They are the reason the
// corpus counts can be trusted: the production corpus is the same code applied
// to a much larger tree.

func write(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o640); err != nil {
		t.Fatal(err)
	}
}

func TestAbsorbCVEPrefersTheAdvisoryWrittenForTheID(t *testing.T) {
	root := t.TempDir()
	write(t, filepath.Join(root, "CVE", "2024", "CVE-2023-51467：Apache OFBiz 代码执行漏洞.md"), `# Apache OFBiz 漏洞：Apache OFBiz 代码执行漏洞

漏洞编号：`+"`CVE-2023-51467`"+`
漏洞等级：`+"`严重`"+`
漏洞评分：`+"`9.8`"+`
报告编号：`+"`B6-2024-0001`"+`
更新日期：`+"`2024-01-02`"+`

该文档还提到 CVE-2023-49070。
`)
	write(t, filepath.Join(root, "CVE", "2024", "CVE-2024-9999：某产品 拒绝服务漏洞.md"), `# 另一个漏洞：某产品 拒绝服务漏洞

漏洞编号：`+"`CVE-2024-9999`"+`

参考 CVE-2023-51467。
`)
	got, err := absorbCVE(filepath.Join(root, "CVE"), root)
	if err != nil {
		t.Fatal(err)
	}
	byID := map[string]cveEntry{}
	for _, e := range got {
		byID[e.CVE] = e
	}
	primary := byID["CVE-2023-51467"]
	if !primary.Primary {
		t.Fatalf("the filename match must win: %+v", primary)
	}
	if primary.Product != "Apache" || primary.Score != "9.8" || primary.Severity != "严重" {
		t.Fatalf("fields not parsed: %+v", primary)
	}
	if primary.ReportID != "B6-2024-0001" || primary.Published != "2024-01-02" {
		t.Fatalf("report fields not parsed: %+v", primary)
	}
	// A mention in another advisory is kept, but not as primary.
	if byID["CVE-2023-51467"].Source != "CVE/2024/CVE-2023-51467：Apache OFBiz 代码执行漏洞.md" {
		t.Fatalf("source = %s", byID["CVE-2023-51467"].Source)
	}
	mention := byID["CVE-2024-9999"]
	if !mention.Primary {
		t.Fatal("the advisory's own id is primary")
	}
}

func TestAbsorbPOCKeepsTheFingerprint(t *testing.T) {
	root := t.TempDir()
	write(t, filepath.Join(root, "Awesome-POC", "CMS漏洞", "anchor.md"), "# Anchor CMS CSRF CVE-2020-23342\n\n## 网络测绘\n\n```\n\"Anchor CMS\" && body=\"favicon.png\"\n```\n\n```http\nGET / HTTP/1.1\n```\n")
	got, err := absorbPOC(filepath.Join(root, "Awesome-POC"), root)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 {
		t.Fatalf("rows = %d", len(got))
	}
	e := got[0]
	if e.Category != "CMS漏洞" {
		t.Fatalf("category = %q", e.Category)
	}
	if e.FofaQuery != `"Anchor CMS" && body="favicon.png"` {
		t.Fatalf("fofa = %q", e.FofaQuery)
	}
	if len(e.CVEs) != 1 || e.CVEs[0] != "CVE-2020-23342" {
		t.Fatalf("cves = %v", e.CVEs)
	}
	if e.CodeFences != 2 {
		t.Fatalf("fences = %d", e.CodeFences)
	}
}

func TestAbsorbTechniquesVendorsOnlyTheMITReadmes(t *testing.T) {
	root := t.TempDir()
	src := filepath.Join(root, "PayloadsAllTheThings")
	write(t, filepath.Join(src, "Command Injection", "README.md"), "# Command Injection\n\n```bash\n; id\n```\n")
	write(t, filepath.Join(src, "Command Injection", "Intruder.txt"), "payload\n")
	write(t, filepath.Join(src, "No Readme", "data.txt"), "x\n")
	write(t, filepath.Join(src, "LICENSE"), "MIT License\n")
	out := t.TempDir()
	got, err := absorbTechniques(src, root, out)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 {
		t.Fatalf("only directories with a README are techniques: %v", got)
	}
	if got[0].Name != "Command Injection" || got[0].Files != 2 || got[0].CodeFences != 1 {
		t.Fatalf("row = %+v", got[0])
	}
	body, err := os.ReadFile(filepath.Join(out, "payloads", "command-injection.md"))
	if err != nil {
		t.Fatalf("the README must be vendored: %v", err)
	}
	if !strings.Contains(string(body), "; id") {
		t.Fatalf("body = %q", body)
	}
	if _, err := os.Stat(filepath.Join(out, "payloads", "LICENSE")); err != nil {
		t.Fatalf("the upstream licence must travel with the pages: %v", err)
	}
}

func TestAbsorbLawsDedupesAndToleratesAMissingFile(t *testing.T) {
	dir := t.TempDir()
	write(t, filepath.Join(dir, "README.md"), "- [网络安全法](https://example.test/law)\n- [重复](https://example.test/law)\n- [等保](https://example.test/gb)\n- [空标题]()\n")
	got, err := absorbLaws(filepath.Join(dir, "README.md"))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("rows = %+v", got)
	}
	if got, err := absorbLaws(filepath.Join(dir, "absent.md")); err != nil || got != nil {
		t.Fatalf("a missing index is empty, not an error: %v %v", got, err)
	}
}

func TestFofaQuery(t *testing.T) {
	cases := map[string]string{
		"## 网络测绘\n\n```\napp=\"x\"\n```\n":     `app="x"`,
		"## 网络测绘\n\n```\n```\n":                "",
		"## 网络测绘\n\nno fence here\n":           "",
		"nothing relevant":                     "",
		"## 网络测绘\n\n```\nfirst\nsecond\n```\n": "first",
	}
	for in, want := range cases {
		if got := fofaQuery(in); got != want {
			t.Errorf("fofaQuery(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestSmallHelpers(t *testing.T) {
	if got := firstHeading("intro\n\n# Title here \n"); got != "Title here" {
		t.Fatalf("firstHeading = %q", got)
	}
	if got := firstHeading("no heading"); got != "" {
		t.Fatalf("firstHeading = %q", got)
	}
	if got := productFromTitle("某漏洞：Apache OFBiz 代码执行"); got != "Apache" {
		t.Fatalf("product = %q", got)
	}
	if got := productFromTitle("no separator"); got != "" {
		t.Fatalf("product = %q", got)
	}
	if got := unique([]string{"a", "b", "a"}); len(got) != 2 || got[0] != "a" || got[1] != "b" {
		t.Fatalf("unique = %v", got)
	}
	if got := slug("Command Injection"); got != "command-injection" {
		t.Fatalf("slug = %q", got)
	}
}

func TestRunIsDeterministicApartFromTheTimestamp(t *testing.T) {
	root := t.TempDir()
	write(t, filepath.Join(root, "CVE", "2024", "B6-2024-0001.md"), "# X 漏洞：Acme 代码执行\n\n漏洞编号：`CVE-2024-0001`\n")
	write(t, filepath.Join(root, "Awesome-POC", "Web", "poc.md"), "# POC CVE-2024-0001\n\n## 网络测绘\n\n```\napp=\"acme\"\n```\n")
	write(t, filepath.Join(root, "PayloadsAllTheThings", "XSS", "README.md"), "# XSS\n\n```\n<script>\n```\n")
	write(t, filepath.Join(root, "PayloadsAllTheThings", "LICENSE"), "MIT\n")
	write(t, filepath.Join(root, "Awesome-Laws", "README.md"), "- [法](https://example.test)\n")

	first := t.TempDir()
	if err := run(root, first); err != nil {
		t.Fatal(err)
	}
	second := t.TempDir()
	if err := run(root, second); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"cve-index.jsonl", "poc-index.jsonl", "techniques.jsonl", "laws.jsonl"} {
		a, err := os.ReadFile(filepath.Join(first, name))
		if err != nil {
			t.Fatal(err)
		}
		b, err := os.ReadFile(filepath.Join(second, name))
		if err != nil {
			t.Fatal(err)
		}
		if string(a) != string(b) {
			t.Fatalf("%s differs between runs", name)
		}
	}
	var m1, m2 manifest
	b1, _ := os.ReadFile(filepath.Join(first, "manifest.json"))
	b2, _ := os.ReadFile(filepath.Join(second, "manifest.json"))
	if err := json.Unmarshal(b1, &m1); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b2, &m2); err != nil {
		t.Fatal(err)
	}
	if m1.Counts["cve"] != 1 || m1.Counts["poc"] != 1 || m1.Counts["technique"] != 1 || m1.Counts["law"] != 1 {
		t.Fatalf("counts = %v", m1.Counts)
	}
	if m1.SourceRoot != root {
		t.Fatalf("source_root = %q", m1.SourceRoot)
	}
}

func TestWriteJSONLRefusesAnUnknownRowType(t *testing.T) {
	if err := writeJSONL(filepath.Join(t.TempDir(), "x.jsonl"), []int{1}); err == nil {
		t.Fatal("an unsupported row type must be an error")
	}
}
