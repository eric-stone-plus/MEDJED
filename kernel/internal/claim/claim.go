// Package claim is the finding schema.
//
// A scanner emits findings. A deep-dive report emits claims, and the difference
// is falsifiability: every claim names the observation that would kill it, the
// tier its evidence comes from, and the instant the evidence was taken. The
// three operator-authored investigations in the research corpus independently
// converged on this schema; encoding it here means the engine produces reports
// that can be audited rather than counted.
package claim

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// Tier is where the evidence came from.
type Tier string

const (
	// ToolOutput is a deterministic instrument's result.
	ToolOutput Tier = "tool_output"
	// ManualObservation is something a human saw and recorded.
	ManualObservation Tier = "manual_observation"
	// ThirdParty is a vendor advisory or another party's report.
	ThirdParty Tier = "third_party"
	// Inference is reasoning from other claims, with no direct observation.
	Inference Tier = "inference"
)

// Valid reports whether the tier is known.
func (t Tier) Valid() bool {
	switch t {
	case ToolOutput, ManualObservation, ThirdParty, Inference:
		return true
	}
	return false
}

// Status is what survived.
type Status string

const (
	// Confirmed survived its own re-test.
	Confirmed Status = "confirmed"
	// Weakened survived but with a narrower scope than first stated.
	Weakened Status = "weakened"
	// Killed was refuted by an observation.
	Killed Status = "killed"
	// SingleSource has one source and no independent confirmation yet.
	SingleSource Status = "single_source"
)

// Valid reports whether the status is known.
func (s Status) Valid() bool {
	switch s {
	case Confirmed, Weakened, Killed, SingleSource:
		return true
	}
	return false
}

// Receipt grounds a claim in recorded evidence: it names a stored blob and a
// literal excerpt that must occur in it. A claim that cites evidence without a
// receipt is still valid, but a receipt that does not match is a refusal —
// that is the difference between a report and a story.
type Receipt struct {
	// Evidence is the digest (or path) the excerpt was taken from.
	Evidence string `json:"evidence"`
	// Excerpt must occur verbatim in the evidence blob.
	Excerpt string `json:"excerpt"`
}

// Claim is one assertion with its falsifier.
type Claim struct {
	ID string `json:"id"`
	// Statement is the assertion in one sentence.
	Statement string `json:"statement"`
	Tier      Tier   `json:"source_tier"`
	Status    Status `json:"status"`
	// KillCondition is the observation that would falsify the statement. A
	// claim without one is an opinion.
	KillCondition string `json:"kill_condition"`
	// SnapshotAt is when the evidence was taken.
	SnapshotAt time.Time `json:"snapshot_at"`
	// Evidence is a list of evidence digests or paths.
	Evidence []string `json:"evidence,omitempty"`
	// Receipts ground the claim in stored bytes.
	Receipts []Receipt `json:"receipts,omitempty"`
	// Notes is free prose, never used for ranking.
	Notes string `json:"notes,omitempty"`
	// Digest identifies the claim's content.
	Digest string `json:"digest"`
}

// Seal fills the digest.
func (c *Claim) Seal() {
	b, err := json.Marshal(struct {
		ID            string    `json:"id"`
		Statement     string    `json:"statement"`
		Tier          Tier      `json:"source_tier"`
		Status        Status    `json:"status"`
		KillCondition string    `json:"kill_condition"`
		SnapshotAt    time.Time `json:"snapshot_at"`
		Evidence      []string  `json:"evidence,omitempty"`
		Receipts      []Receipt `json:"receipts,omitempty"`
	}{c.ID, c.Statement, c.Tier, c.Status, c.KillCondition, c.SnapshotAt.UTC(), c.Evidence, c.Receipts})
	if err != nil {
		c.Digest = ""
		return
	}
	sum := sha256.Sum256(b)
	c.Digest = hex.EncodeToString(sum[:])
}

// Validate enforces the schema. A claim that cannot be falsified is refused.
func (c Claim) Validate() error {
	if strings.TrimSpace(c.ID) == "" {
		return fmt.Errorf("claim: id is required")
	}
	if strings.TrimSpace(c.Statement) == "" {
		return fmt.Errorf("claim %s: statement is required", c.ID)
	}
	if !c.Tier.Valid() {
		return fmt.Errorf("claim %s: unknown source_tier %q", c.ID, c.Tier)
	}
	if !c.Status.Valid() {
		return fmt.Errorf("claim %s: unknown status %q", c.ID, c.Status)
	}
	if strings.TrimSpace(c.KillCondition) == "" {
		return fmt.Errorf("claim %s: kill_condition is required — a claim without a falsifier is an opinion", c.ID)
	}
	if c.SnapshotAt.IsZero() {
		return fmt.Errorf("claim %s: snapshot_at is required", c.ID)
	}
	for i, r := range c.Receipts {
		if strings.TrimSpace(r.Evidence) == "" {
			return fmt.Errorf("claim %s: receipt %d names no evidence", c.ID, i)
		}
		if strings.TrimSpace(r.Excerpt) == "" {
			return fmt.Errorf("claim %s: receipt %d has an empty excerpt", c.ID, i)
		}
	}
	return nil
}

// VerifyReceipts checks every excerpt occurs verbatim in its evidence blob. The
// caller supplies the lookup so the claim package does not depend on a storage
// layout; the kernel passes the content-addressed store's Get.
func (c Claim) VerifyReceipts(get func(string) ([]byte, error)) error {
	for i, r := range c.Receipts {
		b, err := get(r.Evidence)
		if err != nil {
			return fmt.Errorf("claim %s: receipt %d: %w", c.ID, i, err)
		}
		if !bytes.Contains(b, []byte(r.Excerpt)) {
			return fmt.Errorf("claim %s: receipt %d: excerpt does not occur in %s", c.ID, i, r.Evidence)
		}
	}
	return nil
}

// Store is an append-only claim file.
type Store struct{ path string }

// Open prepares the store's directory.
func Open(path string) (*Store, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return nil, fmt.Errorf("claim: %w", err)
	}
	return &Store{path: path}, nil
}

// Add validates and appends a claim.
func (s *Store) Add(c Claim) (Claim, error) {
	if err := c.Validate(); err != nil {
		return Claim{}, err
	}
	c.SnapshotAt = c.SnapshotAt.UTC()
	c.Seal()
	b, err := json.Marshal(c)
	if err != nil {
		return Claim{}, fmt.Errorf("claim: %w", err)
	}
	f, err := os.OpenFile(s.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o640)
	if err != nil {
		return Claim{}, fmt.Errorf("claim: %w", err)
	}
	defer f.Close()
	if _, err := f.Write(append(b, '\n')); err != nil {
		return Claim{}, fmt.Errorf("claim: %w", err)
	}
	return c, nil
}

// All reads every claim.
func (s *Store) All() ([]Claim, error) {
	f, err := os.Open(s.path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("claim: %w", err)
	}
	defer f.Close()
	var out []Claim
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for sc.Scan() {
		if len(sc.Bytes()) == 0 {
			continue
		}
		var c Claim
		if err := json.Unmarshal(sc.Bytes(), &c); err != nil {
			return nil, fmt.Errorf("claim: %w", err)
		}
		out = append(out, c)
	}
	return out, sc.Err()
}

// Summary counts claims by status and tier.
type Summary struct {
	Total    int            `json:"total"`
	ByStatus map[Status]int `json:"by_status"`
	ByTier   map[Tier]int   `json:"by_tier"`
}

// Summarize folds a claim list.
func Summarize(claims []Claim) Summary {
	s := Summary{Total: len(claims), ByStatus: map[Status]int{}, ByTier: map[Tier]int{}}
	for _, c := range claims {
		s.ByStatus[c.Status]++
		s.ByTier[c.Tier]++
	}
	return s
}

// Markdown renders the ledger as the report table. Killed claims stay in the
// table: a report that hides what it refuted is not showing the work.
func Markdown(claims []Claim) string {
	sorted := append([]Claim(nil), claims...)
	sort.SliceStable(sorted, func(i, j int) bool {
		if sorted[i].Status != sorted[j].Status {
			return sorted[i].Status < sorted[j].Status
		}
		return sorted[i].ID < sorted[j].ID
	})
	var b strings.Builder
	b.WriteString("| ID | Claim | Tier | Status | Kill condition | Snapshot |\n")
	b.WriteString("|---|---|---|---|---|---|\n")
	for _, c := range sorted {
		fmt.Fprintf(&b, "| %s | %s | %s | %s | %s | %s |\n",
			escape(c.ID), escape(c.Statement), c.Tier, c.Status,
			escape(c.KillCondition), c.SnapshotAt.Format(time.RFC3339))
	}
	return b.String()
}

func escape(s string) string {
	return strings.ReplaceAll(strings.ReplaceAll(s, "|", "\\|"), "\n", " ")
}
