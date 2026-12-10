// Package evidence stores captured bytes by digest.
//
// Evidence is content-addressed so a record can name exactly the bytes it is
// talking about. Nothing here interprets the content: a request, a response, a
// screenshot and a JSON dump are all opaque blobs with a digest and a size.
// That is the point — the store must not be able to lie about what was seen.
package evidence

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
)

// Ref names one stored blob.
type Ref struct {
	Digest string `json:"digest"`
	Size   int    `json:"size"`
	Path   string `json:"path"`
}

// Store is a content-addressed directory.
type Store struct{ root string }

// Open prepares a store root.
func Open(root string) (*Store, error) {
	if err := os.MkdirAll(root, 0o750); err != nil {
		return nil, fmt.Errorf("evidence: %w", err)
	}
	return &Store{root: root}, nil
}

// Put stores b and returns its reference. Storing the same bytes twice is
// idempotent, which is what makes re-running a capture safe.
func (s *Store) Put(b []byte) (Ref, error) {
	sum := sha256.Sum256(b)
	digest := hex.EncodeToString(sum[:])
	dir := filepath.Join(s.root, digest[:2])
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return Ref{}, fmt.Errorf("evidence: %w", err)
	}
	path := filepath.Join(dir, digest)
	if _, err := os.Stat(path); err == nil {
		return Ref{Digest: digest, Size: len(b), Path: path}, nil
	}
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return Ref{}, fmt.Errorf("evidence: %w", err)
	}
	name := tmp.Name()
	defer os.Remove(name)
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		return Ref{}, fmt.Errorf("evidence: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return Ref{}, fmt.Errorf("evidence: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return Ref{}, fmt.Errorf("evidence: %w", err)
	}
	if err := os.Rename(name, path); err != nil {
		return Ref{}, fmt.Errorf("evidence: %w", err)
	}
	return Ref{Digest: digest, Size: len(b), Path: path}, nil
}

// Get reads a blob back and re-checks its digest, so a corrupted store is
// detected on read rather than trusted.
func (s *Store) Get(digest string) ([]byte, error) {
	if len(digest) != 64 {
		return nil, fmt.Errorf("evidence: %q is not a sha256 digest", digest)
	}
	path := filepath.Join(s.root, digest[:2], digest)
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("evidence: %w", err)
	}
	sum := sha256.Sum256(b)
	if hex.EncodeToString(sum[:]) != digest {
		return nil, fmt.Errorf("evidence: %s does not match its digest", digest)
	}
	return b, nil
}
