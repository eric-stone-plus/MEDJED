package claim_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"medjed.dev/kernel/internal/claim"
)

var at = time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)

func valid() claim.Claim {
	return claim.Claim{
		ID:            "c-001",
		Statement:     "The edge gateway leaks its internal hostname in the 404 body.",
		Tier:          claim.ToolOutput,
		Status:        claim.Confirmed,
		KillCondition: "A second request from a different source IP returns the stock 404.",
		SnapshotAt:    at,
		Evidence:      []string{"sha256:abc"},
	}
}

func store(t *testing.T) *claim.Store {
	t.Helper()
	s, err := claim.Open(filepath.Join(t.TempDir(), "claims.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestAddAndReadBack(t *testing.T) {
	s := store(t)
	got, err := s.Add(valid())
	if err != nil {
		t.Fatalf("add: %v", err)
	}
	if len(got.Digest) != 64 {
		t.Fatalf("digest = %q", got.Digest)
	}
	all, err := s.All()
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 1 || all[0].ID != "c-001" {
		t.Fatalf("read back %+v", all)
	}
}

func TestAClaimWithoutAKillConditionIsRefused(t *testing.T) {
	s := store(t)
	c := valid()
	c.KillCondition = ""
	if _, err := s.Add(c); err == nil {
		t.Fatal("a claim that cannot be falsified must be refused")
	}
}

func TestValidationMatrix(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*claim.Claim)
		want   string
	}{
		{"no id", func(c *claim.Claim) { c.ID = "" }, "id is required"},
		{"no statement", func(c *claim.Claim) { c.Statement = " " }, "statement is required"},
		{"bad tier", func(c *claim.Claim) { c.Tier = "blog" }, "unknown source_tier"},
		{"bad status", func(c *claim.Claim) { c.Status = "probably" }, "unknown status"},
		{"no snapshot", func(c *claim.Claim) { c.SnapshotAt = time.Time{} }, "snapshot_at is required"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := valid()
			tc.mutate(&c)
			err := c.Validate()
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("want %q, got %v", tc.want, err)
			}
		})
	}
}

func TestDigestChangesWithContent(t *testing.T) {
	a := valid()
	a.Seal()
	b := valid()
	b.Statement += " (revised)"
	b.Seal()
	if a.Digest == b.Digest {
		t.Fatal("changing the statement must change the digest")
	}
}

func TestDigestIgnoresNotes(t *testing.T) {
	a := valid()
	a.Seal()
	b := valid()
	b.Notes = "an aside that does not change the claim"
	b.Seal()
	if a.Digest != b.Digest {
		t.Fatal("notes are prose and must not change the claim identity")
	}
}

func TestSummarizeCountsStatusAndTier(t *testing.T) {
	claims := []claim.Claim{
		{Status: claim.Confirmed, Tier: claim.ToolOutput},
		{Status: claim.Killed, Tier: claim.ManualObservation},
		{Status: claim.SingleSource, Tier: claim.ThirdParty},
		{Status: claim.Confirmed, Tier: claim.Inference},
	}
	s := claim.Summarize(claims)
	if s.Total != 4 {
		t.Fatalf("total = %d", s.Total)
	}
	if s.ByStatus[claim.Confirmed] != 2 || s.ByStatus[claim.Killed] != 1 {
		t.Fatalf("status counts = %v", s.ByStatus)
	}
	if s.ByTier[claim.ToolOutput] != 1 || s.ByTier[claim.Inference] != 1 {
		t.Fatalf("tier counts = %v", s.ByTier)
	}
}

func TestMarkdownKeepsKilledClaimsAndEscapesPipes(t *testing.T) {
	claims := []claim.Claim{
		{ID: "c-1", Statement: "a | b", Tier: claim.ToolOutput, Status: claim.Confirmed, KillCondition: "x", SnapshotAt: at},
		{ID: "c-2", Statement: "refuted", Tier: claim.ManualObservation, Status: claim.Killed, KillCondition: "y", SnapshotAt: at},
	}
	md := claim.Markdown(claims)
	if !strings.Contains(md, "killed") {
		t.Fatal("a refuted claim must stay in the report")
	}
	if strings.Contains(md, "a | b") {
		t.Fatal("a pipe in a statement must be escaped")
	}
	if !strings.Contains(md, `a \| b`) {
		t.Fatalf("escaped statement missing:\n%s", md)
	}
}

func TestAllOnAMissingStoreIsEmpty(t *testing.T) {
	s, err := claim.Open(filepath.Join(t.TempDir(), "absent.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	all, err := s.All()
	if err != nil || len(all) != 0 {
		t.Fatalf("all = %v, err = %v", all, err)
	}
}

func TestReceiptsMustBeWellFormed(t *testing.T) {
	c := valid()
	c.Receipts = []claim.Receipt{{Evidence: "sha256:abc"}}
	if err := c.Validate(); err == nil {
		t.Fatal("a receipt without an excerpt must be refused")
	}
	c.Receipts = []claim.Receipt{{Excerpt: "200 OK"}}
	if err := c.Validate(); err == nil {
		t.Fatal("a receipt without evidence must be refused")
	}
}

func TestVerifyReceiptsAcceptsAVerbatimExcerpt(t *testing.T) {
	c := valid()
	c.Receipts = []claim.Receipt{{Evidence: "d1", Excerpt: "200 OK"}}
	blobs := map[string]string{"d1": "HTTP/1.1 200 OK\r\nServer: nginx\r\n"}
	err := c.VerifyReceipts(func(key string) ([]byte, error) {
		v, ok := blobs[key]
		if !ok {
			return nil, os.ErrNotExist
		}
		return []byte(v), nil
	})
	if err != nil {
		t.Fatalf("a verbatim excerpt should verify: %v", err)
	}
}

func TestVerifyReceiptsRefusesAFabricatedExcerpt(t *testing.T) {
	c := valid()
	c.Receipts = []claim.Receipt{{Evidence: "d1", Excerpt: "root:x:0:0"}}
	err := c.VerifyReceipts(func(string) ([]byte, error) { return []byte("HTTP/1.1 404 Not Found"), nil })
	if err == nil {
		t.Fatal("an excerpt that does not occur must be refused")
	}
}

func TestVerifyReceiptsRefusesMissingEvidence(t *testing.T) {
	c := valid()
	c.Receipts = []claim.Receipt{{Evidence: "absent", Excerpt: "x"}}
	err := c.VerifyReceipts(func(string) ([]byte, error) { return nil, os.ErrNotExist })
	if err == nil {
		t.Fatal("a receipt naming absent evidence must be refused")
	}
}

func TestDigestCoversReceipts(t *testing.T) {
	a := valid()
	a.Seal()
	b := valid()
	b.Receipts = []claim.Receipt{{Evidence: "d1", Excerpt: "200 OK"}}
	b.Seal()
	if a.Digest == b.Digest {
		t.Fatal("receipts are part of the claim's identity")
	}
}
