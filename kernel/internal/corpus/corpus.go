// Package corpus reads the derived indexes produced by medjed-absorb.
//
// The indexes are facts plus pointers: CVE identity and severity, the FOFA
// fingerprint a reproduction document ships, and the technique taxonomy. This
// package makes them queryable from the same binary that runs the gate, so a
// session that sees a banner can go from banner to fingerprint to document
// without leaving the toolkit.
//
// Nothing here fetches anything. A hit names a source path; reading that source
// is a separate, recorded action.
package corpus

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// CVEEntry is one advisory row.
type CVEEntry struct {
	CVE       string `json:"cve"`
	Title     string `json:"title"`
	Product   string `json:"product,omitempty"`
	Severity  string `json:"severity,omitempty"`
	Score     string `json:"score,omitempty"`
	ReportID  string `json:"report_id,omitempty"`
	Published string `json:"published,omitempty"`
	Primary   bool   `json:"primary"`
	Source    string `json:"source"`
}

// POCEntry is one reproduction document row.
type POCEntry struct {
	Title      string   `json:"title"`
	CVEs       []string `json:"cves,omitempty"`
	Category   string   `json:"category"`
	FofaQuery  string   `json:"fofa_query,omitempty"`
	CodeFences int      `json:"code_fences"`
	Source     string   `json:"source"`
}

// Technique is one payload-corpus directory.
type Technique struct {
	Name       string `json:"name"`
	Title      string `json:"title"`
	Files      int    `json:"files"`
	CodeFences int    `json:"code_fences"`
	Source     string `json:"source"`
}

// Law is one citation in the regulatory index.
type Law struct {
	Title string `json:"title"`
	URL   string `json:"url"`
}

// Manifest describes how the indexes were generated.
type Manifest struct {
	Version     string         `json:"version"`
	GeneratedAt string         `json:"generated_at"`
	SourceRoot  string         `json:"source_root"`
	Counts      map[string]int `json:"counts"`
}

// Index is a loaded corpus.
type Index struct {
	Dir        string
	CVE        []CVEEntry
	POC        []POCEntry
	Techniques []Technique
	Laws       []Law
	Manifest   Manifest
}

// Open loads every index in dir. A missing index file is empty rather than an
// error, so a partial corpus still works; a malformed line is an error, because
// silently skipping rows would make a lookup lie.
func Open(dir string) (*Index, error) {
	if dir == "" {
		return nil, fmt.Errorf("corpus: no corpus directory configured")
	}
	idx := &Index{Dir: dir}
	if err := readJSONL(filepath.Join(dir, "cve-index.jsonl"), &idx.CVE); err != nil {
		return nil, err
	}
	if err := readJSONL(filepath.Join(dir, "poc-index.jsonl"), &idx.POC); err != nil {
		return nil, err
	}
	if err := readJSONL(filepath.Join(dir, "techniques.jsonl"), &idx.Techniques); err != nil {
		return nil, err
	}
	if err := readJSONL(filepath.Join(dir, "laws.jsonl"), &idx.Laws); err != nil {
		return nil, err
	}
	b, err := os.ReadFile(filepath.Join(dir, "manifest.json"))
	if err == nil {
		if err := json.Unmarshal(b, &idx.Manifest); err != nil {
			return nil, fmt.Errorf("corpus: manifest.json: %w", err)
		}
	} else if !os.IsNotExist(err) {
		return nil, fmt.Errorf("corpus: %w", err)
	}
	return idx, nil
}

// Stats reports how many rows each index holds.
func (i *Index) Stats() map[string]int {
	return map[string]int{
		"cve":        len(i.CVE),
		"poc":        len(i.POC),
		"techniques": len(i.Techniques),
		"laws":       len(i.Laws),
	}
}

// CVEs returns every row for an id, primary rows first.
func (i *Index) CVEs(id string) []CVEEntry {
	id = strings.ToUpper(strings.TrimSpace(id))
	var out []CVEEntry
	for _, e := range i.CVE {
		if strings.ToUpper(e.CVE) == id {
			out = append(out, e)
		}
	}
	sort.SliceStable(out, func(a, b int) bool { return out[a].Primary && !out[b].Primary })
	return out
}

// POCs searches titles, categories and CVE ids.
func (i *Index) POCs(term string, limit int) []POCEntry {
	term = strings.ToLower(strings.TrimSpace(term))
	if term == "" {
		return nil
	}
	var out []POCEntry
	for _, e := range i.POC {
		if strings.Contains(strings.ToLower(e.Title), term) ||
			strings.Contains(strings.ToLower(e.Category), term) ||
			containsFold(e.CVEs, term) {
			out = append(out, e)
			if limit > 0 && len(out) >= limit {
				break
			}
		}
	}
	return out
}

// Fingerprints matches a banner against the FOFA queries the corpus ships.
// This is the cheapest bridge from "what is this service" to "what is known
// about it": the queries are already local and already paired with a document.
func (i *Index) Fingerprints(term string, limit int) []POCEntry {
	term = strings.ToLower(strings.TrimSpace(term))
	if term == "" {
		return nil
	}
	var out []POCEntry
	for _, e := range i.POC {
		if e.FofaQuery == "" {
			continue
		}
		if strings.Contains(strings.ToLower(e.FofaQuery), term) {
			out = append(out, e)
			if limit > 0 && len(out) >= limit {
				break
			}
		}
	}
	return out
}

// TechniquesNamed matches a technique directory by name or title.
func (i *Index) TechniquesNamed(term string, limit int) []Technique {
	term = strings.ToLower(strings.TrimSpace(term))
	if term == "" {
		return nil
	}
	var out []Technique
	for _, e := range i.Techniques {
		if strings.Contains(strings.ToLower(e.Name), term) || strings.Contains(strings.ToLower(e.Title), term) {
			out = append(out, e)
			if limit > 0 && len(out) >= limit {
				break
			}
		}
	}
	return out
}

// LawsMatching matches the citation index.
func (i *Index) LawsMatching(term string, limit int) []Law {
	term = strings.ToLower(strings.TrimSpace(term))
	if term == "" {
		return nil
	}
	var out []Law
	for _, e := range i.Laws {
		if strings.Contains(strings.ToLower(e.Title), term) || strings.Contains(strings.ToLower(e.URL), term) {
			out = append(out, e)
			if limit > 0 && len(out) >= limit {
				break
			}
		}
	}
	return out
}

// Hit is one unified lookup result.
type Hit struct {
	Kind string `json:"kind"`
	// Title is the human-readable name.
	Title string `json:"title"`
	// Detail carries the decision-relevant fields, flattened for display.
	Detail string `json:"detail,omitempty"`
	Source string `json:"source,omitempty"`
}

// Lookup runs every matcher and returns a capped, kind-ordered list. It is the
// one call a host needs: give it a banner, a CVE id, or a product name.
func (i *Index) Lookup(term string, limit int) []Hit {
	var out []Hit
	for _, e := range i.CVEs(term) {
		out = append(out, Hit{Kind: "cve", Title: e.CVE + " " + e.Title, Detail: cveDetail(e), Source: e.Source})
	}
	for _, e := range i.POCs(term, limit) {
		out = append(out, Hit{Kind: "poc", Title: e.Title, Detail: pocDetail(e), Source: e.Source})
	}
	for _, e := range i.Fingerprints(term, limit) {
		out = append(out, Hit{Kind: "fingerprint", Title: e.Title, Detail: e.FofaQuery, Source: e.Source})
	}
	for _, e := range i.TechniquesNamed(term, limit) {
		out = append(out, Hit{Kind: "technique", Title: e.Name, Detail: fmt.Sprintf("%d files, %d code blocks", e.Files, e.CodeFences), Source: e.Source})
	}
	for _, e := range i.LawsMatching(term, limit) {
		out = append(out, Hit{Kind: "law", Title: e.Title, Detail: e.URL})
	}
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out
}

// Body returns the vendored page for a technique, if the corpus shipped one.
// Only the MIT corpus is vendored; a technique with no body returns an error
// rather than an empty string, so a caller can tell "not absorbed" from "empty".
func (i *Index) Body(name string) (string, error) {
	for _, t := range i.Techniques {
		if strings.EqualFold(t.Name, name) || strings.EqualFold(t.Title, name) {
			path := filepath.Join(i.Dir, "payloads", Slug(t.Name)+".md")
			info, err := os.Lstat(path)
			if err != nil {
				return "", fmt.Errorf("corpus: %w", err)
			}
			// The corpus is vendored data; a symlink in payloads/ would turn
			// --full into an arbitrary-file read. Only a regular file is a page.
			if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
				return "", fmt.Errorf("corpus: %s is not a regular file", path)
			}
			b, err := os.ReadFile(path)
			if err != nil {
				return "", fmt.Errorf("corpus: %w", err)
			}
			return string(b), nil
		}
	}
	return "", fmt.Errorf("corpus: no technique named %q", name)
}

// Slug turns a technique name into the file name its page is stored under.
func Slug(name string) string {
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

func cveDetail(e CVEEntry) string {
	parts := make([]string, 0, 4)
	if e.Product != "" {
		parts = append(parts, "product="+e.Product)
	}
	if e.Severity != "" {
		parts = append(parts, "severity="+e.Severity)
	}
	if e.Score != "" {
		parts = append(parts, "score="+e.Score)
	}
	if !e.Primary {
		parts = append(parts, "cross-reference")
	}
	return strings.Join(parts, " ")
}

func pocDetail(e POCEntry) string {
	parts := make([]string, 0, 3)
	if e.Category != "" {
		parts = append(parts, e.Category)
	}
	if len(e.CVEs) > 0 {
		parts = append(parts, strings.Join(e.CVEs, ","))
	}
	if e.FofaQuery != "" {
		parts = append(parts, "fofa="+e.FofaQuery)
	}
	return strings.Join(parts, " ")
}

func containsFold(list []string, term string) bool {
	for _, s := range list {
		if strings.Contains(strings.ToLower(s), term) {
			return true
		}
	}
	return false
}

func readJSONL[T any](path string, dst *[]T) error {
	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("corpus: %w", err)
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	line := 0
	for sc.Scan() {
		line++
		if len(sc.Bytes()) == 0 {
			continue
		}
		var v T
		if err := json.Unmarshal(sc.Bytes(), &v); err != nil {
			return fmt.Errorf("corpus: %s:%d: %w", filepath.Base(path), line, err)
		}
		*dst = append(*dst, v)
	}
	return sc.Err()
}
