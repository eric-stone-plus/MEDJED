//go:build unix

package proxy_test

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"medjed.dev/kernel/internal/proxy"
	"medjed.dev/kernel/internal/testutil"
)

// failingSink returns a path that opens for writing but rejects the next
// write. Linux's /dev/full is not portable; a FIFO with a reader that closes
// after proxy.New gives the same runtime failure on every unix host.
func failingSink(t *testing.T) (string, func()) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "sink")
	if err := syscall.Mkfifo(path, 0o600); err != nil {
		t.Fatalf("mkfifo: %v", err)
	}
	reader, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		t.Fatalf("open fifo reader: %v", err)
	}
	var once sync.Once
	release := func() { once.Do(func() { _ = reader.Close() }) }
	t.Cleanup(release)
	return path, release
}

// A forwarding intent must be durable before the target sees the request, so a
// crash or a full index cannot leave traffic the record does not name.
func TestForwardingIntentIsWrittenBeforeTheTargetSeesTheRequest(t *testing.T) {
	var walPath string
	var atTarget atomic.Value
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, err := os.ReadFile(walPath)
		if err != nil {
			atTarget.Store("read error: " + err.Error())
		} else {
			atTarget.Store(string(b))
		}
		io.WriteString(w, "ok")
	}))
	defer target.Close()

	dir := t.TempDir()
	walPath = filepath.Join(dir, "index.jsonl.wal")
	srv, err := proxy.New(proxy.Config{
		Policy:      testPolicy(t, mustPort(t, target.URL)),
		EvidenceDir: filepath.Join(dir, "evidence"),
		IndexPath:   filepath.Join(dir, "index.jsonl"),
		WALPath:     walPath,
		MaxBody:     1 << 20,
		Now:         func() time.Time { return testutil.Now },
	})
	if err != nil {
		t.Fatalf("proxy.New: %v", err)
	}
	defer srv.Close()
	front := startFront(t, srv)
	client := proxyClient(t, front.URL)

	resp, err := client.Get(target.URL + "/intent")
	if err != nil {
		t.Fatalf("client.Get: %v", err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()

	seen, _ := atTarget.Load().(string)
	if !strings.Contains(seen, `"verdict":"intent"`) {
		t.Fatalf("the target saw the request before the intent was durable: %q", seen)
	}
	if !strings.Contains(seen, `"url":"`+target.URL+`/intent"`) {
		t.Errorf("intent does not name the request: %q", seen)
	}
}

// A WAL that cannot accept the intent must stop the request before it is
// forwarded: no unrecordable traffic leaves the proxy.
func TestUnwritableIntentRefusesForwarding(t *testing.T) {
	var hits atomic.Int64
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		io.WriteString(w, "ok")
	}))
	defer target.Close()

	dir := t.TempDir()
	walPath, release := failingSink(t)
	srv, err := proxy.New(proxy.Config{
		Policy:      testPolicy(t, mustPort(t, target.URL)),
		EvidenceDir: filepath.Join(dir, "evidence"),
		IndexPath:   filepath.Join(dir, "index.jsonl"),
		WALPath:     walPath,
		MaxBody:     1 << 20,
		Now:         func() time.Time { return testutil.Now },
	})
	if err != nil {
		t.Fatalf("proxy.New: %v", err)
	}
	defer srv.Close()
	release()
	front := startFront(t, srv)
	client := proxyClient(t, front.URL)

	resp, err := client.Get(target.URL + "/blocked")
	if err != nil {
		t.Fatalf("client.Get: %v", err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500 when the intent cannot be recorded", resp.StatusCode)
	}
	if hits.Load() != 0 {
		t.Fatalf("target was hit %d times, want 0", hits.Load())
	}
	if b, err := os.ReadFile(filepath.Join(dir, "index.jsonl")); err == nil && len(strings.TrimSpace(string(b))) > 0 {
		t.Fatalf("index has records for a request that was never forwarded: %s", b)
	}
}

// If the index write fails after forwarding, the intent still proves the
// traffic happened. The client must see an error, not a clean success.
func TestIndexFailureLeavesTheIntent(t *testing.T) {
	var hits atomic.Int64
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		io.WriteString(w, "ok")
	}))
	defer target.Close()

	dir := t.TempDir()
	walPath := filepath.Join(dir, "index.jsonl.wal")
	indexPath, release := failingSink(t)
	srv, err := proxy.New(proxy.Config{
		Policy:      testPolicy(t, mustPort(t, target.URL)),
		EvidenceDir: filepath.Join(dir, "evidence"),
		IndexPath:   indexPath,
		WALPath:     walPath,
		MaxBody:     1 << 20,
		Now:         func() time.Time { return testutil.Now },
	})
	if err != nil {
		t.Fatalf("proxy.New: %v", err)
	}
	defer srv.Close()
	release()
	front := startFront(t, srv)
	client := proxyClient(t, front.URL)

	resp, err := client.Get(target.URL + "/lost-index")
	if err != nil {
		t.Fatalf("client.Get: %v", err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500 when the index cannot be written", resp.StatusCode)
	}
	if hits.Load() != 1 {
		t.Fatalf("target was hit %d times, want 1", hits.Load())
	}
	b, err := os.ReadFile(walPath)
	if err != nil {
		t.Fatalf("read WAL: %v", err)
	}
	if !strings.Contains(string(b), `"verdict":"intent"`) || !strings.Contains(string(b), "/lost-index") {
		t.Fatalf("the WAL does not name the forwarded request: %s", b)
	}
}
