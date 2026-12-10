package evidence_test

import (
	"os"
	"path/filepath"
	"testing"

	"medjed.dev/kernel/internal/evidence"
)

func TestPutAndGetRoundTrip(t *testing.T) {
	s, err := evidence.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	ref, err := s.Put([]byte("GET / HTTP/1.1\r\n\r\n"))
	if err != nil {
		t.Fatal(err)
	}
	if len(ref.Digest) != 64 || ref.Size == 0 {
		t.Fatalf("ref = %+v", ref)
	}
	got, err := s.Get(ref.Digest)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "GET / HTTP/1.1\r\n\r\n" {
		t.Fatalf("round trip lost bytes: %q", got)
	}
}

func TestPutIsIdempotent(t *testing.T) {
	s, err := evidence.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	a, err := s.Put([]byte("same"))
	if err != nil {
		t.Fatal(err)
	}
	b, err := s.Put([]byte("same"))
	if err != nil {
		t.Fatal(err)
	}
	if a.Digest != b.Digest || a.Path != b.Path {
		t.Fatalf("storing the same bytes twice must be idempotent: %+v vs %+v", a, b)
	}
}

func TestGetDetectsTampering(t *testing.T) {
	root := t.TempDir()
	s, err := evidence.Open(root)
	if err != nil {
		t.Fatal(err)
	}
	ref, err := s.Put([]byte("original"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(ref.Path, []byte("tampered"), 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Get(ref.Digest); err == nil {
		t.Fatal("a blob that no longer matches its digest must be refused")
	}
}

func TestGetRefusesNonDigestKeys(t *testing.T) {
	s, err := evidence.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"", "abc", "../../etc/passwd", filepath.Join("a", "b")} {
		if _, err := s.Get(key); err == nil {
			t.Errorf("key %q must be refused", key)
		}
	}
}

func TestDistinctContentGetsDistinctPaths(t *testing.T) {
	s, err := evidence.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	a, err := s.Put([]byte("one"))
	if err != nil {
		t.Fatal(err)
	}
	b, err := s.Put([]byte("two"))
	if err != nil {
		t.Fatal(err)
	}
	if a.Path == b.Path {
		t.Fatal("different content must not share a path")
	}
}
