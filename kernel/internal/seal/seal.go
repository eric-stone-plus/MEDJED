// Package seal turns a ledger into a verifiable manifest.
//
// A seal answers one question: were these bytes the bytes that produced this
// claim? It records the ledger's digest, its record count, its final chain hash
// and the RoE digest the decisions were made under. Verification recomputes all
// of it, so a seal that was edited, or a ledger that was appended to after
// sealing, fails.
package seal

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"medjed.dev/kernel/internal/buildinfo"
	"medjed.dev/kernel/internal/ledger"
)

// Manifest is the sealed claim.
type Manifest struct {
	Ledger     string `json:"ledger"`
	Digest     string `json:"sha256"`
	Records    int64  `json:"records"`
	LastHash   string `json:"last_hash"`
	Engagement string `json:"engagement"`
	RoeDigest  string `json:"roe_digest"`
	// ProxyIndex is the whole-file digest of the proxy index when the
	// engagement used the proxy. The index is append-only by convention, not
	// a hash chain; this digest is what makes an edit or a clean truncation of
	// it detectable by seal verify.
	ProxyIndex string    `json:"proxy_index_sha256,omitempty"`
	SealedAt   time.Time `json:"sealed_at"`
	Kernel     string    `json:"kernel"`
	// MetaDigest binds the fields above to each other. It is not a signature:
	// a deliberate forger can recompute it. It makes an edit that does not
	// recompute the manifest visible, and the engagement is additionally
	// checked against every record.
	MetaDigest string `json:"meta_digest"`
}

// metaDigest hashes the manifest's own fields in a fixed order.
func metaDigest(m Manifest) string {
	b, err := json.Marshal(struct {
		Ledger     string    `json:"ledger"`
		Digest     string    `json:"sha256"`
		Records    int64     `json:"records"`
		LastHash   string    `json:"last_hash"`
		Engagement string    `json:"engagement"`
		RoeDigest  string    `json:"roe_digest"`
		ProxyIndex string    `json:"proxy_index_sha256,omitempty"`
		SealedAt   time.Time `json:"sealed_at"`
		Kernel     string    `json:"kernel"`
	}{m.Ledger, m.Digest, m.Records, m.LastHash, m.Engagement, m.RoeDigest, m.ProxyIndex, m.SealedAt, m.Kernel})
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// Create builds a manifest for a ledger. An optional proxy index path binds
// the engagement's traffic record to the same seal.
func Create(ledgerPath, engagement, roeDigest string, proxyIndex ...string) (Manifest, error) {
	return CreateWithOptions(ledgerPath, engagement, roeDigest, ledger.Options{}, proxyIndex...)
}

// CreateWithOptions is Create with an explicit exception for pre-anchor
// ledgers. The zero Options value is strict.
func CreateWithOptions(ledgerPath, engagement, roeDigest string, opts ledger.Options, proxyIndex ...string) (Manifest, error) {
	if engagement == "" || roeDigest == "" {
		return Manifest{}, fmt.Errorf("seal: an engagement and an RoE digest are required")
	}
	b, err := os.ReadFile(ledgerPath)
	if err != nil {
		return Manifest{}, fmt.Errorf("seal: %w", err)
	}
	recs, err := ledger.Read(ledgerPath)
	if err != nil {
		return Manifest{}, err
	}
	if len(recs) == 0 {
		return Manifest{}, fmt.Errorf("seal: the ledger has no records; an empty seal proves nothing")
	}
	// VerifyFile also checks the external head anchor, so sealing a ledger
	// that was truncated to a clean prefix is refused rather than blessed.
	sum, err := ledger.VerifyFileWithOptions(ledgerPath, opts)
	if err != nil {
		return Manifest{}, err
	}
	for _, r := range recs {
		if r.Engagement != engagement {
			return Manifest{}, fmt.Errorf("seal: ledger holds records for %q, not %q", r.Engagement, engagement)
		}
	}
	whole := sha256.Sum256(b)
	m := Manifest{
		Ledger:     filepath.Base(ledgerPath),
		Digest:     hex.EncodeToString(whole[:]),
		Records:    sum.Records,
		LastHash:   sum.LastHash,
		Engagement: engagement,
		RoeDigest:  roeDigest,
		SealedAt:   time.Now().UTC().Truncate(time.Second),
		Kernel:     buildinfo.String(),
	}
	if len(proxyIndex) > 0 && proxyIndex[0] != "" {
		b, err := os.ReadFile(proxyIndex[0])
		if err != nil {
			return Manifest{}, fmt.Errorf("seal: proxy index: %w", err)
		}
		if len(b) == 0 {
			return Manifest{}, fmt.Errorf("seal: proxy index is empty; an empty index proves nothing")
		}
		sum := sha256.Sum256(b)
		m.ProxyIndex = hex.EncodeToString(sum[:])
	}
	m.MetaDigest = metaDigest(m)
	return m, nil
}

// Write stores a manifest.
func Write(path string, m Manifest) error {
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return fmt.Errorf("seal: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return fmt.Errorf("seal: %w", err)
	}
	return os.WriteFile(path, append(b, '\n'), 0o640)
}

// Read loads a manifest.
func Read(path string) (Manifest, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return Manifest{}, fmt.Errorf("seal: %w", err)
	}
	var m Manifest
	if err := json.Unmarshal(b, &m); err != nil {
		return Manifest{}, fmt.Errorf("seal: %w", err)
	}
	return m, nil
}

// Verify re-checks a manifest against its ledger. Any difference in bytes,
// record count or chain tail is a failure. The ledger's external head anchor is
// checked too, so a manifest made over a truncated ledger cannot verify. When
// the manifest covers a proxy index, the index path is required, it must not be
// empty, and its bytes must match.
func Verify(m Manifest, ledgerPath string, proxyIndex ...string) error {
	return VerifyWithOptions(m, ledgerPath, ledger.Options{}, proxyIndex...)
}

// VerifyWithOptions is Verify with an explicit exception for pre-anchor
// ledgers. The zero Options value is strict.
func VerifyWithOptions(m Manifest, ledgerPath string, opts ledger.Options, proxyIndex ...string) error {
	if m.Engagement == "" || m.RoeDigest == "" {
		return fmt.Errorf("seal: manifest has no engagement or RoE digest")
	}
	if m.MetaDigest == "" || metaDigest(m) != m.MetaDigest {
		return fmt.Errorf("seal: manifest metadata was edited")
	}
	b, err := os.ReadFile(ledgerPath)
	if err != nil {
		return fmt.Errorf("seal: %w", err)
	}
	whole := sha256.Sum256(b)
	if hex.EncodeToString(whole[:]) != m.Digest {
		return fmt.Errorf("seal: ledger bytes differ from the sealed digest")
	}
	recs, err := ledger.Read(ledgerPath)
	if err != nil {
		return err
	}
	sum, err := ledger.VerifyFileWithOptions(ledgerPath, opts)
	if err != nil {
		return err
	}
	if sum.Records != m.Records {
		return fmt.Errorf("seal: ledger has %d records, seal says %d", sum.Records, m.Records)
	}
	if sum.LastHash != m.LastHash {
		return fmt.Errorf("seal: ledger tail %s does not match sealed tail %s", sum.LastHash, m.LastHash)
	}
	for _, r := range recs {
		if r.Engagement != m.Engagement {
			return fmt.Errorf("seal: ledger holds records for %q, seal names %q", r.Engagement, m.Engagement)
		}
	}
	if m.ProxyIndex == "" {
		if len(proxyIndex) > 0 && proxyIndex[0] != "" {
			return fmt.Errorf("seal: this manifest does not cover a proxy index")
		}
		return nil
	}
	if len(proxyIndex) == 0 || proxyIndex[0] == "" {
		return fmt.Errorf("seal: the manifest covers a proxy index; pass it to verify")
	}
	b, err = os.ReadFile(proxyIndex[0])
	if err != nil {
		return fmt.Errorf("seal: proxy index: %w", err)
	}
	if len(b) == 0 {
		return fmt.Errorf("seal: proxy index is empty; an empty index proves nothing")
	}
	whole = sha256.Sum256(b)
	if hex.EncodeToString(whole[:]) != m.ProxyIndex {
		return fmt.Errorf("seal: proxy index bytes differ from the sealed digest")
	}
	return nil
}
