package proxy_test

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"medjed.dev/kernel/internal/proxy"
	"medjed.dev/kernel/internal/roe"
	"medjed.dev/kernel/internal/testutil"
)

// fakeResolver is the DNS surface a test controls. ips is consulted once per
// LookupIPAddr call so a rebinding test can answer differently on the second
// lookup.
type fakeResolver struct {
	mu      sync.Mutex
	ips     func(host string, nth int) ([]net.IP, error)
	cname   func(host string) (string, error)
	ipCalls map[string]int
}

func (f *fakeResolver) LookupIPAddr(_ context.Context, host string) ([]net.IPAddr, error) {
	f.mu.Lock()
	if f.ipCalls == nil {
		f.ipCalls = map[string]int{}
	}
	f.ipCalls[host]++
	nth := f.ipCalls[host]
	f.mu.Unlock()
	ips, err := f.ips(host, nth)
	if err != nil {
		return nil, err
	}
	out := make([]net.IPAddr, 0, len(ips))
	for _, ip := range ips {
		out = append(out, net.IPAddr{IP: ip})
	}
	return out, nil
}

func (f *fakeResolver) LookupCNAME(_ context.Context, host string) (string, error) {
	if f.cname == nil {
		return host + ".", nil
	}
	return f.cname(host)
}

func (f *fakeResolver) callCount(host string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.ipCalls[host]
}

// An included address must not launder a hostname that is not in the include
// list. The gate requires both halves; the proxy must use the same rule.
func TestHostnameMustBeIncludedByNameNotOnlyByAddress(t *testing.T) {
	var hits atomic.Int64
	var seenHost atomic.Value
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		seenHost.Store(r.Host)
		io.WriteString(w, "target-ok")
	}))
	defer target.Close()
	port := mustPort(t, target.URL)

	resolver := &fakeResolver{ips: func(host string, _ int) ([]net.IP, error) {
		if host == "good.test" || host == "evil.test" {
			return []net.IP{net.IPv4(127, 0, 0, 1)}, nil
		}
		return nil, fmt.Errorf("unexpected lookup %q", host)
	}}
	pol := testutil.Policy(t, func(d *roe.Document) {
		d.Scope.Include = []string{"127.0.0.1", "good.test"}
		d.Scope.Exclude = nil
		d.Scope.Ports = roe.PortPolicy{Allow: []int{port}, DenyAllElse: true}
	})
	tp := newTestProxyWithResolver(t, pol, 1<<20, resolver)
	front := startFront(t, tp.srv)
	client := proxyClient(t, front.URL)

	resp, err := client.Get(fmt.Sprintf("http://evil.test:%d/name-bypass", port))
	if err != nil {
		t.Fatalf("client.Get evil.test: %v", err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("evil.test status = %d, want 403", resp.StatusCode)
	}
	if hits.Load() != 0 {
		t.Fatal("a hostname outside the include list reached the target")
	}
	recs := tp.records(t)
	if len(recs) != 1 || recs[0].Verdict != "deny" {
		t.Fatalf("records = %+v, want one denial", recs)
	}
	if !strings.Contains(recs[0].Reason, "not covered") {
		t.Fatalf("denial reason = %q, want a name-scope reason", recs[0].Reason)
	}

	resp, err = client.Get(fmt.Sprintf("http://good.test:%d/", port))
	if err != nil {
		t.Fatalf("client.Get good.test: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "target-ok" {
		t.Fatalf("good.test status/body = %d/%q, want 200/target-ok", resp.StatusCode, body)
	}
	if hits.Load() != 1 {
		t.Fatalf("good.test hits = %d, want 1", hits.Load())
	}
	if got, _ := seenHost.Load().(string); got != fmt.Sprintf("good.test:%d", port) {
		t.Fatalf("target saw Host %q, want the original name and port", got)
	}
}

// A CNAME target is a second name for the same destination. It must be
// included and must not be excluded, even when the requested name is both.
func TestCNAMEChainIsJudged(t *testing.T) {
	var hits atomic.Int64
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		io.WriteString(w, "target-ok")
	}))
	defer target.Close()
	port := mustPort(t, target.URL)

	resolver := &fakeResolver{
		ips: func(host string, _ int) ([]net.IP, error) {
			if host == "alias.test" || host == "secret.test" {
				return []net.IP{net.IPv4(127, 0, 0, 1)}, nil
			}
			return nil, fmt.Errorf("unexpected lookup %q", host)
		},
		cname: func(host string) (string, error) {
			if host == "alias.test" {
				return "secret.test.", nil
			}
			return host + ".", nil
		},
	}

	excluded := testutil.Policy(t, func(d *roe.Document) {
		d.Scope.Include = []string{"127.0.0.1", "alias.test", "secret.test"}
		d.Scope.Exclude = []string{"secret.test"}
		d.Scope.Ports = roe.PortPolicy{Allow: []int{port}, DenyAllElse: true}
	})
	tp := newTestProxyWithResolver(t, excluded, 1<<20, resolver)
	front := startFront(t, tp.srv)
	client := proxyClient(t, front.URL)
	resp, err := client.Get(fmt.Sprintf("http://alias.test:%d/cname", port))
	if err != nil {
		t.Fatalf("client.Get excluded CNAME: %v", err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("excluded CNAME status = %d, want 403", resp.StatusCode)
	}
	if hits.Load() != 0 {
		t.Fatal("an excluded CNAME target reached the target")
	}
	recs := tp.records(t)
	if len(recs) != 1 || !strings.Contains(recs[0].Reason, "exclude") {
		t.Fatalf("records = %+v, want an exclude denial", recs)
	}

	unlisted := testutil.Policy(t, func(d *roe.Document) {
		d.Scope.Include = []string{"127.0.0.1", "alias.test"}
		d.Scope.Exclude = nil
		d.Scope.Ports = roe.PortPolicy{Allow: []int{port}, DenyAllElse: true}
	})
	tp2 := newTestProxyWithResolver(t, unlisted, 1<<20, resolver)
	front2 := startFront(t, tp2.srv)
	client2 := proxyClient(t, front2.URL)
	resp, err = client2.Get(fmt.Sprintf("http://alias.test:%d/cname-unlisted", port))
	if err != nil {
		t.Fatalf("client.Get unlisted CNAME: %v", err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("unlisted CNAME status = %d, want 403", resp.StatusCode)
	}
	if hits.Load() != 0 {
		t.Fatal("a CNAME target outside the include list reached the target")
	}
}

// Every trailing dot is stripped before the name is judged, so an extra dot
// cannot create a spelling that bypasses an exclude entry.
func TestProxyTrimsEveryTrailingDot(t *testing.T) {
	var hits atomic.Int64
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		io.WriteString(w, "target-ok")
	}))
	defer target.Close()
	port := mustPort(t, target.URL)

	resolver := &fakeResolver{ips: func(host string, _ int) ([]net.IP, error) {
		if host == "good.test" || host == "secret.test" {
			return []net.IP{net.IPv4(127, 0, 0, 1)}, nil
		}
		return nil, fmt.Errorf("unexpected lookup %q", host)
	}}
	pol := testutil.Policy(t, func(d *roe.Document) {
		d.Scope.Include = []string{"127.0.0.1", "good.test"}
		d.Scope.Exclude = []string{"secret.test"}
		d.Scope.Ports = roe.PortPolicy{Allow: []int{port}, DenyAllElse: true}
	})
	tp := newTestProxyWithResolver(t, pol, 1<<20, resolver)
	front := startFront(t, tp.srv)
	client := proxyClient(t, front.URL)

	resp, err := client.Get(fmt.Sprintf("http://good.test..:%d/dots", port))
	if err != nil {
		t.Fatalf("client.Get good.test..: %v", err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("good.test.. status = %d, want 200", resp.StatusCode)
	}
	for _, name := range []string{"secret.test.", "secret.test..", "secret.test..."} {
		resp, err = client.Get(fmt.Sprintf("http://%s:%d/dots", name, port))
		if err != nil {
			t.Fatalf("client.Get %s: %v", name, err)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("%s status = %d, want 403", name, resp.StatusCode)
		}
	}
	if hits.Load() != 1 {
		t.Fatalf("target hits = %d, want only the included name", hits.Load())
	}
}

// A response that is still streaming when ends_at arrives must be cut. The
// client may see the first bytes or a proxy error, but it must not see the
// byte the target writes after the window.
func TestHTTPResponseIsCutAtEndsAt(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "A")
		w.(http.Flusher).Flush()
		time.Sleep(2 * time.Second)
		io.WriteString(w, "B")
		w.(http.Flusher).Flush()
	}))
	defer target.Close()
	port := mustPort(t, target.URL)

	pol := testutil.Policy(t, func(d *roe.Document) {
		d.Scope.Include = []string{"127.0.0.1"}
		d.Scope.Exclude = nil
		d.Scope.Ports = roe.PortPolicy{Allow: []int{port}, DenyAllElse: true}
		d.Engagement.StartsAt = testutil.Now.Add(-time.Minute)
		d.Engagement.EndsAt = testutil.Now.Add(time.Second)
	})
	tp := newTestProxy(t, pol, 1<<20)
	front := startFront(t, tp.srv)
	client := proxyClient(t, front.URL)

	start := time.Now()
	resp, err := client.Get(target.URL + "/slow")
	elapsed := time.Since(start)
	if err == nil {
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if strings.Contains(string(body), "B") {
			t.Fatalf("client received the post-window byte: %q", body)
		}
	}
	if elapsed > 1800*time.Millisecond {
		t.Fatalf("response ran for %s, want it cut near ends_at", elapsed.Round(time.Millisecond))
	}
	recs := tp.waitRecords(t, 1)
	hit := false
	for _, rec := range recs {
		if rec.DeadlineHit {
			hit = true
		}
	}
	if !hit {
		t.Fatalf("no record marks deadline_hit: %+v", recs)
	}
}

// A body that starts before ends_at and continues after it is cut mid-stream.
// The response head is read and forwarded, then the copy stops at the window;
// the index gets a second record naming the cut.
func TestHTTPStreamingBodyIsCutAtEndsAt(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "AB")
		w.(http.Flusher).Flush()
		time.Sleep(2 * time.Second)
		io.WriteString(w, "C")
		w.(http.Flusher).Flush()
	}))
	defer target.Close()
	port := mustPort(t, target.URL)

	pol := testutil.Policy(t, func(d *roe.Document) {
		d.Scope.Include = []string{"127.0.0.1"}
		d.Scope.Exclude = nil
		d.Scope.Ports = roe.PortPolicy{Allow: []int{port}, DenyAllElse: true}
		d.Engagement.StartsAt = testutil.Now.Add(-time.Minute)
		d.Engagement.EndsAt = testutil.Now.Add(time.Second)
	})
	// maxBody=1 makes readHead return as soon as "AB" arrives, so the copy
	// path streams the rest instead of blocking in readHead.
	tp := newTestProxy(t, pol, 1)
	front := startFront(t, tp.srv)
	client := proxyClient(t, front.URL)

	start := time.Now()
	resp, err := client.Get(target.URL + "/stream")
	if err != nil {
		t.Fatalf("client.Get: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	elapsed := time.Since(start)
	if strings.Contains(string(body), "C") {
		t.Fatalf("client received the post-window byte: %q", body)
	}
	if !strings.Contains(string(body), "AB") {
		t.Fatalf("client did not receive the pre-window bytes: %q", body)
	}
	if elapsed > 1800*time.Millisecond {
		t.Fatalf("stream ran for %s, want it cut near ends_at", elapsed.Round(time.Millisecond))
	}
	recs := tp.waitRecords(t, 2)
	cut := false
	for _, rec := range recs {
		if rec.DeadlineHit {
			cut = true
		}
	}
	if !cut {
		t.Fatalf("no record marks the streaming cut: %+v", recs)
	}
}

// The record names the address the scope check judged, and the request is
// dialed to that address. Without pinning, the dialer's second lookup could
// answer a different in-scope address and the record would be a lie.
func TestHTTPDialsTheAddressItJudged(t *testing.T) {
	var firstHits, secondHits atomic.Int64
	first := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		firstHits.Add(1)
		io.WriteString(w, "first")
	}))
	defer first.Close()
	port := mustPort(t, first.URL)

	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.2:%d", port))
	if err != nil {
		t.Skipf("127.0.0.2:%d is unavailable: %v", port, err)
	}
	second := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		secondHits.Add(1)
		io.WriteString(w, "second")
	})}
	go second.Serve(ln)
	defer second.Close()

	resolver := &fakeResolver{ips: func(host string, nth int) ([]net.IP, error) {
		if host != "rebind.test" {
			return nil, fmt.Errorf("unexpected lookup %q", host)
		}
		if nth == 1 {
			return []net.IP{net.IPv4(127, 0, 0, 1)}, nil
		}
		return []net.IP{net.IPv4(127, 0, 0, 2)}, nil
	}}
	pol := testutil.Policy(t, func(d *roe.Document) {
		d.Scope.Include = []string{"127.0.0.0/8", "rebind.test"}
		d.Scope.Exclude = nil
		d.Scope.Ports = roe.PortPolicy{Allow: []int{port}, DenyAllElse: true}
	})
	tp := newTestProxyWithResolver(t, pol, 1<<20, resolver)
	front := startFront(t, tp.srv)
	client := proxyClient(t, front.URL)

	resp, err := client.Get(fmt.Sprintf("http://rebind.test:%d/pin", port))
	if err != nil {
		t.Fatalf("client.Get: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "first" {
		t.Fatalf("status/body = %d/%q, want 200/first", resp.StatusCode, body)
	}
	if firstHits.Load() != 1 || secondHits.Load() != 0 {
		t.Fatalf("first/second hits = %d/%d, want 1/0", firstHits.Load(), secondHits.Load())
	}
	recs := tp.records(t)
	if len(recs) != 1 || recs[0].ResolvedIP != "127.0.0.1" {
		t.Fatalf("records = %+v, want resolved_ip 127.0.0.1", recs)
	}
	if got := resolver.callCount("rebind.test"); got != 1 {
		t.Fatalf("resolver consulted %d times, want 1: the request was not pinned", got)
	}
}

// The upstream would fetch the target itself and bypass the connect-time
// address check, so plain HTTP is refused while --upstream is set.
func TestUpstreamIsRefusedForPlainHTTP(t *testing.T) {
	var hits atomic.Int64
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		io.WriteString(w, "should not happen")
	}))
	defer target.Close()
	port := mustPort(t, target.URL)

	upstream, err := url.Parse("http://127.0.0.1:1")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	index := filepath.Join(dir, "index.jsonl")
	srv, err := proxy.New(proxy.Config{
		Policy:      testPolicy(t, port),
		EvidenceDir: filepath.Join(dir, "evidence"),
		IndexPath:   index,
		MaxBody:     1 << 20,
		Upstream:    upstream,
		Now:         func() time.Time { return testutil.Now },
	})
	if err != nil {
		t.Fatalf("proxy.New: %v", err)
	}
	t.Cleanup(func() { srv.Close() })
	front := startFront(t, srv)
	client := proxyClient(t, front.URL)

	resp, err := client.Get(target.URL + "/upstream")
	if err != nil {
		t.Fatalf("client.Get: %v", err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotImplemented {
		t.Fatalf("status = %d, want 501 while an upstream is configured", resp.StatusCode)
	}
	if hits.Load() != 0 {
		t.Fatal("the target was reached through the upstream")
	}
	tp := &testProxy{srv: srv, index: index}
	recs := tp.records(t)
	if len(recs) != 1 || recs[0].Verdict != "deny" || !strings.Contains(recs[0].Reason, "upstream") {
		t.Fatalf("records = %+v, want one upstream denial", recs)
	}
}
