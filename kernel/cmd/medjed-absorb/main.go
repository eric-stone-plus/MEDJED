// Command medjed-absorb turns a research corpus into the derived indexes the
// intel layer reads.
//
// It exists so absorption is reproducible rather than a one-off script: the
// corpus can be re-derived from its source tree at any time, and the output is
// deterministic. It extracts facts and pointers, never bulk content, because
// most of the source corpora carry no licence that would allow redistribution.
// What it does take is the part that changes a decision: CVE identity, severity,
// the FOFA fingerprint a PoC ships with, and the technique taxonomy.
package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

// Version is stamped into the manifest.
const Version = "1"

var (
	cveRe    = regexp.MustCompile(`CVE-\d{4}-\d{4,7}`)
	scoreRe  = regexp.MustCompile("漏洞评分：`([0-9.]+)`")
	levelRe  = regexp.MustCompile("漏洞等级：`([^`]+)`")
	reportRe = regexp.MustCompile("报告编号：`?([A-Za-z0-9-]+)`?")
	dateRe   = regexp.MustCompile("更新日期：`?([0-9-]+)`?")
	linkRe   = regexp.MustCompile(`\[([^\]]+)\]\((https?://[^)]+)\)`)
)

type cveEntry struct {
	CVE       string `json:"cve"`
	Title     string `json:"title"`
	Product   string `json:"product,omitempty"`
	Severity  string `json:"severity,omitempty"`
	Score     string `json:"score,omitempty"`
	ReportID  string `json:"report_id,omitempty"`
	Published string `json:"published,omitempty"`
	// Primary is true when the id appears in the document's filename, which is
	// the advisory written for that CVE rather than one that mentions it.
	Primary bool   `json:"primary"`
	Source  string `json:"source"`
}

type pocEntry struct {
	Title      string   `json:"title"`
	CVEs       []string `json:"cves,omitempty"`
	Category   string   `json:"category"`
	FofaQuery  string   `json:"fofa_query,omitempty"`
	CodeFences int      `json:"code_fences"`
	Source     string   `json:"source"`
}

type techniqueEntry struct {
	Name       string `json:"name"`
	Title      string `json:"title"`
	Files      int    `json:"files"`
	CodeFences int    `json:"code_fences"`
	Source     string `json:"source"`
}

type lawEntry struct {
	Title string `json:"title"`
	URL   string `json:"url"`
}

type manifest struct {
	Version     string         `json:"version"`
	GeneratedAt string         `json:"generated_at"`
	SourceRoot  string         `json:"source_root"`
	Counts      map[string]int `json:"counts"`
}

func main() {
	source := flag.String("source", "", "research corpus root")
	out := flag.String("out", "", "output directory for the derived indexes")
	flag.Parse()
	if *source == "" || *out == "" {
		fmt.Fprintln(os.Stderr, "usage: medjed-absorb --source RESEARCH_DIR --out CORPUS_DIR")
		os.Exit(2)
	}
	if err := run(*source, *out); err != nil {
		fmt.Fprintln(os.Stderr, "medjed-absorb:", err)
		os.Exit(1)
	}
}

func run(source, out string) error {
	if err := os.MkdirAll(out, 0o750); err != nil {
		return err
	}
	counts := map[string]int{}

	cves, err := absorbCVE(filepath.Join(source, "CVE"), source)
	if err != nil {
		return err
	}
	counts["cve"] = len(cves)
	if err := writeJSONL(filepath.Join(out, "cve-index.jsonl"), cves); err != nil {
		return err
	}

	pocs, err := absorbPOC(filepath.Join(source, "Awesome-POC"), source)
	if err != nil {
		return err
	}
	counts["poc"] = len(pocs)
	if err := writeJSONL(filepath.Join(out, "poc-index.jsonl"), pocs); err != nil {
		return err
	}

	tech, err := absorbTechniques(filepath.Join(source, "PayloadsAllTheThings"), source, out)
	if err != nil {
		return err
	}
	counts["technique"] = len(tech)
	if err := writeJSONL(filepath.Join(out, "techniques.jsonl"), tech); err != nil {
		return err
	}

	laws, err := absorbLaws(filepath.Join(source, "Awesome-Laws", "README.md"))
	if err != nil {
		return err
	}
	counts["law"] = len(laws)
	if err := writeJSONL(filepath.Join(out, "laws.jsonl"), laws); err != nil {
		return err
	}

	m := manifest{
		Version:     Version,
		GeneratedAt: time.Now().UTC().Format(time.RFC3339),
		SourceRoot:  source,
		Counts:      counts,
	}
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(out, "manifest.json"), append(b, '\n'), 0o640)
}

// absorbCVE reads the 360CERT advisories: one record per CVE id mentioned in a
// document, with the severity and score the advisory itself states. An advisory
// often references other CVEs, so a document whose filename carries the id wins
// over one that merely mentions it.
func absorbCVE(dir, root string) ([]cveEntry, error) {
	type doc struct {
		ids     []string
		title   string
		product string
		level   string
		score   string
		report  string
		date    string
		rel     string
		base    string
	}
	var docs []doc
	err := walkMarkdown(dir, func(path string) error {
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		text := string(b)
		rel, _ := filepath.Rel(root, path)
		title := firstHeading(text)
		if title == "" {
			title = strings.TrimSuffix(filepath.Base(path), ".md")
		}
		docs = append(docs, doc{
			ids:     unique(cveRe.FindAllString(text, -1)),
			title:   title,
			product: productFromTitle(title),
			level:   firstGroup(levelRe, text),
			score:   firstGroup(scoreRe, text),
			report:  firstGroup(reportRe, text),
			date:    firstGroup(dateRe, text),
			rel:     rel,
			base:    filepath.Base(path),
		})
		return nil
	})
	if err != nil {
		return nil, err
	}
	best := map[string]cveEntry{}
	for _, d := range docs {
		for _, id := range d.ids {
			primary := strings.Contains(d.base, id)
			cur, exists := best[id]
			if exists && (cur.Primary || !primary) {
				continue
			}
			best[id] = cveEntry{
				CVE: id, Title: d.title, Product: d.product,
				Severity: d.level, Score: d.score, ReportID: d.report,
				Published: d.date, Primary: primary, Source: d.rel,
			}
		}
	}
	out := make([]cveEntry, 0, len(best))
	for _, e := range best {
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CVE < out[j].CVE })
	return out, nil
}

// absorbPOC reads the reproduction documents: title, CVE ids, the FOFA
// fingerprint query the document ships, and how much code it contains.
func absorbPOC(dir, root string) ([]pocEntry, error) {
	var out []pocEntry
	err := walkMarkdown(dir, func(path string) error {
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		text := string(b)
		rel, _ := filepath.Rel(root, path)
		title := firstHeading(text)
		if title == "" {
			title = strings.TrimSuffix(filepath.Base(path), ".md")
		}
		category := ""
		if parts := strings.Split(filepath.ToSlash(rel), "/"); len(parts) > 2 {
			category = parts[1]
		}
		out = append(out, pocEntry{
			Title:      title,
			CVEs:       unique(cveRe.FindAllString(text, -1)),
			Category:   category,
			FofaQuery:  fofaQuery(text),
			CodeFences: strings.Count(text, "```") / 2,
			Source:     rel,
		})
		return nil
	})
	sort.Slice(out, func(i, j int) bool { return out[i].Source < out[j].Source })
	return out, err
}

// absorbTechniques reads PayloadsAllTheThings as a technique taxonomy: one
// record per directory that has a README, with its size and code density. The
// README itself is vendored under payloads/ because that corpus is MIT — it is
// the one body of technique knowledge this repository may redistribute, and a
// model that lost it can read it back from here.
func absorbTechniques(dir, root, outDir string) ([]techniqueEntry, error) {
	rows := []techniqueEntry{}
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	payloadDir := filepath.Join(outDir, "payloads")
	if err := os.MkdirAll(payloadDir, 0o750); err != nil {
		return nil, err
	}
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		sub := filepath.Join(dir, e.Name())
		readme := filepath.Join(sub, "README.md")
		b, err := os.ReadFile(readme)
		if err != nil {
			continue
		}
		files := 0
		code := 0
		_ = filepath.WalkDir(sub, func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return nil
			}
			files++
			if strings.HasSuffix(p, ".md") || strings.HasSuffix(p, ".txt") || strings.HasSuffix(p, ".py") {
				if data, err := os.ReadFile(p); err == nil {
					code += strings.Count(string(data), "```") / 2
				}
			}
			return nil
		})
		rel, _ := filepath.Rel(root, sub)
		rows = append(rows, techniqueEntry{
			Name:       e.Name(),
			Title:      firstHeading(string(b)),
			Files:      files,
			CodeFences: code,
			Source:     rel,
		})
		name := slug(e.Name())
		if name == "" {
			name = "technique"
		}
		if err := os.WriteFile(filepath.Join(payloadDir, name+".md"), b, 0o640); err != nil {
			return nil, err
		}
	}
	if lic, err := os.ReadFile(filepath.Join(dir, "LICENSE")); err == nil {
		if err := os.WriteFile(filepath.Join(payloadDir, "LICENSE"), lic, 0o640); err != nil {
			return nil, err
		}
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].Name < rows[j].Name })
	return rows, nil
}

// slug is the file name a technique page is stored under. It matches
// corpus.Slug so the reader and the writer cannot drift.
func slug(name string) string {
	var b strings.Builder
	dash := false
	for _, r := range strings.ToLower(name) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			b.WriteRune(r)
			dash = false
		default:
			if !dash && b.Len() > 0 {
				b.WriteByte('-')
				dash = true
			}
		}
	}
	return strings.TrimRight(b.String(), "-")
}

// absorbLaws keeps only the link index: titles and URLs are facts, and the
// source README is not redistributable.
func absorbLaws(path string) ([]lawEntry, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	seen := map[string]bool{}
	var out []lawEntry
	for _, m := range linkRe.FindAllStringSubmatch(string(b), -1) {
		title, url := strings.TrimSpace(m[1]), m[2]
		if title == "" || seen[url] {
			continue
		}
		seen[url] = true
		out = append(out, lawEntry{Title: title, URL: url})
	}
	return out, nil
}

func walkMarkdown(dir string, fn func(path string) error) error {
	return filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if d.Name() == ".git" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".md") {
			return nil
		}
		return fn(path)
	})
}

func firstHeading(text string) string {
	sc := bufio.NewScanner(strings.NewReader(text))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if strings.HasPrefix(line, "# ") {
			return strings.TrimSpace(strings.TrimPrefix(line, "# "))
		}
	}
	return ""
}

func firstGroup(re *regexp.Regexp, text string) string {
	if m := re.FindStringSubmatch(text); len(m) > 1 {
		return m[1]
	}
	return ""
}

// fofaQuery returns the first line of the fenced block under 网络测绘.
func fofaQuery(text string) string {
	lines := strings.Split(text, "\n")
	for i, line := range lines {
		if strings.Contains(line, "网络测绘") {
			for j := i + 1; j < len(lines); j++ {
				l := strings.TrimSpace(lines[j])
				if strings.HasPrefix(l, "```") {
					for k := j + 1; k < len(lines); k++ {
						q := strings.TrimSpace(lines[k])
						if strings.HasPrefix(q, "```") {
							return ""
						}
						if q != "" {
							return q
						}
					}
				}
			}
		}
	}
	return ""
}

// productFromTitle takes the vendor token between the CVE id and the first
// space of the Chinese description.
func productFromTitle(title string) string {
	if i := strings.Index(title, "："); i >= 0 {
		rest := title[i+len("："):]
		if f := strings.Fields(rest); len(f) > 0 {
			return f[0]
		}
	}
	return ""
}

func unique(in []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, s := range in {
		if seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}

func writeJSONL(path string, rows any) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()
	w := bufio.NewWriter(f)
	switch v := rows.(type) {
	case []cveEntry:
		for _, r := range v {
			if err := encode(w, r); err != nil {
				return err
			}
		}
	case []pocEntry:
		for _, r := range v {
			if err := encode(w, r); err != nil {
				return err
			}
		}
	case []techniqueEntry:
		for _, r := range v {
			if err := encode(w, r); err != nil {
				return err
			}
		}
	case []lawEntry:
		for _, r := range v {
			if err := encode(w, r); err != nil {
				return err
			}
		}
	default:
		return fmt.Errorf("writeJSONL: unsupported %T", rows)
	}
	return w.Flush()
}

func encode(w *bufio.Writer, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if _, err := w.Write(append(b, '\n')); err != nil {
		return err
	}
	return nil
}
