package proxy_test

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"medjed.dev/kernel/internal/evidence"
	"medjed.dev/kernel/internal/proxy"
	"medjed.dev/kernel/internal/roe"
	"medjed.dev/kernel/internal/testutil"
)

type testProxy struct {
	srv      *proxy.Server
	index    string
	evidence string
}

func newTestProxy(t *testing.T, pol *roe.Policy, maxBody int64) *testProxy {
	t.Helper()
	return newTestProxyWithResolver(t, pol, maxBody, nil)
}

func newTestProxyWithResolver(t *testing.T, pol *roe.Policy, maxBody int64, resolver proxy.Resolver) *testProxy {
	t.Helper()
	dir := t.TempDir()
	tp := &testProxy{
		index:    filepath.Join(dir, "index.jsonl"),
		evidence: filepath.Join(dir, "evidence"),
	}
	srv, err := proxy.New(proxy.Config{
		Policy:      pol,
		EvidenceDir: tp.evidence,
		IndexPath:   tp.index,
		MaxBody:     maxBody,
		Resolver:    resolver,
		Now:         func() time.Time { return testutil.Now },
	})
	if err != nil {
		t.Fatalf("proxy.New: %v", err)
	}
	tp.srv = srv
	t.Cleanup(func() {
		if err := srv.Close(); err != nil {
			t.Errorf("close proxy: %v", err)
		}
	})
	return tp
}

func (tp *testProxy) records(t *testing.T) []proxy.Record {
	t.Helper()
	b, err := os.ReadFile(tp.index)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		t.Fatalf("read index: %v", err)
	}
	var out []proxy.Record
	for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		if line == "" {
			continue
		}
		var rec proxy.Record
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("index line is not JSON: %v\n%s", err, line)
		}
		out = append(out, rec)
	}
	return out
}

func (tp *testProxy) waitRecords(t *testing.T, n int) []proxy.Record {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for {
		recs := tp.records(t)
		if len(recs) >= n {
			return recs
		}
		if time.Now().After(deadline) {
			t.Fatalf("waited for %d index records, got %d", n, len(recs))
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func testPolicy(t *testing.T, port int) *roe.Policy {
	t.Helper()
	return testutil.Policy(t, func(d *roe.Document) {
		d.Scope.Include = []string{"127.0.0.1"}
		d.Scope.Exclude = nil
		d.Scope.Ports = roe.PortPolicy{Allow: []int{port}, DenyAllElse: true}
	})
}

func startFront(t *testing.T, srv *proxy.Server) *httptest.Server {
	t.Helper()
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return ts
}

func proxyClient(t *testing.T, frontURL string) *http.Client {
	t.Helper()
	u, err := url.Parse(frontURL)
	if err != nil {
		t.Fatalf("parse front URL: %v", err)
	}
	tr := &http.Transport{Proxy: http.ProxyURL(u)}
	t.Cleanup(tr.CloseIdleConnections)
	return &http.Client{Transport: tr}
}

func mustPort(t *testing.T, raw string) int {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatalf("parse %q: %v", raw, err)
	}
	p, err := strconv.Atoi(u.Port())
	if err != nil {
		t.Fatalf("port in %q: %v", raw, err)
	}
	return p
}

func TestHTTPForwardsAndRecords(t *testing.T) {
	var seen struct {
		mu     sync.Mutex
		method string
		uri    string
		auth   string
		cookie string
		body   string
	}
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		seen.mu.Lock()
		seen.method = r.Method
		seen.uri = r.URL.RequestURI()
		seen.auth = r.Header.Get("Authorization")
		seen.cookie = r.Header.Get("Cookie")
		seen.body = string(body)
		seen.mu.Unlock()
		w.Header().Set("Set-Cookie", "server=secret")
		w.Header().Set("X-Reply", "ok")
		w.WriteHeader(http.StatusCreated)
		io.WriteString(w, "pong-body")
	}))
	defer target.Close()

	port := mustPort(t, target.URL)
	tp := newTestProxy(t, testPolicy(t, port), 1<<20)
	front := startFront(t, tp.srv)
	client := proxyClient(t, front.URL)

	req, err := http.NewRequest(http.MethodPost, target.URL+"/hello?x=1", strings.NewReader("ping-body"))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer super-secret")
	req.Header.Set("Cookie", "session=secret")
	req.Header.Set("X-Test", "yes")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("client.Do: %v", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("status = %d, want %d", resp.StatusCode, http.StatusCreated)
	}
	if string(body) != "pong-body" {
		t.Fatalf("response body = %q, want %q", body, "pong-body")
	}
	if got := resp.Header.Get("Set-Cookie"); got != "server=secret" {
		t.Fatalf("response Set-Cookie = %q, want the real value forwarded", got)
	}

	seen.mu.Lock()
	if seen.method != http.MethodPost || seen.uri != "/hello?x=1" || seen.body != "ping-body" {
		t.Errorf("target saw %s %s body %q", seen.method, seen.uri, seen.body)
	}
	if seen.auth != "Bearer super-secret" {
		t.Errorf("target saw Authorization %q, want the real value", seen.auth)
	}
	if seen.cookie != "session=secret" {
		t.Errorf("target saw Cookie %q, want the real value", seen.cookie)
	}
	seen.mu.Unlock()

	recs := tp.records(t)
	if len(recs) != 1 {
		t.Fatalf("index has %d records, want 1", len(recs))
	}
	rec := recs[0]
	if rec.Kind != "http" || rec.Verdict != "allow" {
		t.Fatalf("record kind/verdict = %q/%q, want http/allow", rec.Kind, rec.Verdict)
	}
	if rec.Method != http.MethodPost || rec.URL != target.URL+"/hello?x=1" {
		t.Errorf("record request = %s %s", rec.Method, rec.URL)
	}
	if rec.Host != "127.0.0.1" || rec.Port != port {
		t.Errorf("record host/port = %s/%d, want 127.0.0.1/%d", rec.Host, rec.Port, port)
	}
	if rec.Status != http.StatusCreated {
		t.Errorf("record status = %d, want %d", rec.Status, http.StatusCreated)
	}
	if rec.Request == nil || rec.Response == nil {
		t.Fatalf("record is missing a message: %+v", rec)
	}
	if got := rec.Request.Headers.Get("Authorization"); got != "[redacted]" {
		t.Errorf("index Authorization = %q, want [redacted]", got)
	}
	if got := rec.Request.Headers.Get("Cookie"); got != "[redacted]" {
		t.Errorf("index Cookie = %q, want [redacted]", got)
	}
	if got := rec.Request.Headers.Get("X-Test"); got != "yes" {
		t.Errorf("index X-Test = %q, want yes", got)
	}
	if got := rec.Response.Headers.Get("Set-Cookie"); got != "[redacted]" {
		t.Errorf("index Set-Cookie = %q, want [redacted]", got)
	}

	wantReq := sha256.Sum256([]byte("ping-body"))
	if rec.Request.Digest != hex.EncodeToString(wantReq[:]) {
		t.Errorf("request digest = %s, want sha256 of the body", rec.Request.Digest)
	}
	if rec.Request.Size != len("ping-body") || rec.Request.Truncated {
		t.Errorf("request message = size %d truncated %v", rec.Request.Size, rec.Request.Truncated)
	}
	wantResp := sha256.Sum256([]byte("pong-body"))
	if rec.Response.Digest != hex.EncodeToString(wantResp[:]) {
		t.Errorf("response digest = %s, want sha256 of the body", rec.Response.Digest)
	}
	if rec.Response.Size != len("pong-body") || rec.Response.Truncated {
		t.Errorf("response message = size %d truncated %v", rec.Response.Size, rec.Response.Truncated)
	}

	store, err := evidence.Open(tp.evidence)
	if err != nil {
		t.Fatal(err)
	}
	gotReq, err := store.Get(rec.Request.Digest)
	if err != nil {
		t.Fatalf("read request evidence: %v", err)
	}
	if string(gotReq) != "ping-body" {
		t.Errorf("request evidence = %q", gotReq)
	}
	gotResp, err := store.Get(rec.Response.Digest)
	if err != nil {
		t.Fatalf("read response evidence: %v", err)
	}
	if string(gotResp) != "pong-body" {
		t.Errorf("response evidence = %q", gotResp)
	}
}

func TestOutOfScopeHostIsDenied(t *testing.T) {
	var hits atomic.Int64
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		io.WriteString(w, "should not happen")
	}))
	defer target.Close()

	pol := testutil.Policy(t, func(d *roe.Document) {
		d.Scope.Include = []string{"in-scope.test"}
		d.Scope.Exclude = nil
		d.Scope.Ports = roe.PortPolicy{}
	})
	tp := newTestProxy(t, pol, 1<<20)
	front := startFront(t, tp.srv)
	client := proxyClient(t, front.URL)

	resp, err := client.Get(target.URL + "/nope")
	if err != nil {
		t.Fatalf("client.Get: %v", err)
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, resp.Body)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", resp.StatusCode)
	}
	if hits.Load() != 0 {
		t.Fatal("an out-of-scope request reached the target")
	}

	recs := tp.records(t)
	if len(recs) != 1 {
		t.Fatalf("index has %d records, want 1 denial", len(recs))
	}
	rec := recs[0]
	if rec.Kind != "http" || rec.Verdict != "deny" {
		t.Fatalf("record kind/verdict = %q/%q, want http/deny", rec.Kind, rec.Verdict)
	}
	if rec.Status != http.StatusForbidden {
		t.Errorf("record status = %d, want 403", rec.Status)
	}
	if rec.Method != http.MethodGet || rec.URL != target.URL+"/nope" {
		t.Errorf("record request = %s %s", rec.Method, rec.URL)
	}
	if !strings.Contains(rec.Reason, "not covered") {
		t.Errorf("record reason = %q, want a scope reason", rec.Reason)
	}
}

func TestDeniedPortIsRefused(t *testing.T) {
	var hits atomic.Int64
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		io.WriteString(w, "should not happen")
	}))
	defer target.Close()

	pol := testutil.Policy(t, func(d *roe.Document) {
		d.Scope.Include = []string{"127.0.0.1"}
		d.Scope.Exclude = nil
		d.Scope.Ports = roe.PortPolicy{Allow: []int{1}, DenyAllElse: true}
	})
	tp := newTestProxy(t, pol, 1<<20)
	front := startFront(t, tp.srv)
	client := proxyClient(t, front.URL)

	resp, err := client.Get(target.URL + "/")
	if err != nil {
		t.Fatalf("client.Get: %v", err)
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, resp.Body)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", resp.StatusCode)
	}
	if hits.Load() != 0 {
		t.Fatal("a request to a denied port reached the target")
	}

	recs := tp.records(t)
	if len(recs) != 1 {
		t.Fatalf("index has %d records, want 1 denial", len(recs))
	}
	if !strings.Contains(recs[0].Reason, "port") {
		t.Errorf("record reason = %q, want a port reason", recs[0].Reason)
	}
}

func TestExpiredEngagementIsDenied(t *testing.T) {
	var hits atomic.Int64
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		io.WriteString(w, "should not happen")
	}))
	defer target.Close()

	pol := testutil.Policy(t, func(d *roe.Document) {
		d.Scope.Include = []string{"127.0.0.1"}
		d.Scope.Exclude = nil
		d.Scope.Ports = roe.PortPolicy{}
		d.Engagement.StartsAt = testutil.Now.Add(-48 * time.Hour)
		d.Engagement.EndsAt = testutil.Now.Add(-24 * time.Hour)
	})
	tp := newTestProxy(t, pol, 1<<20)
	front := startFront(t, tp.srv)
	client := proxyClient(t, front.URL)

	resp, err := client.Get(target.URL + "/")
	if err != nil {
		t.Fatalf("client.Get: %v", err)
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, resp.Body)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", resp.StatusCode)
	}
	if hits.Load() != 0 {
		t.Fatal("a request outside the engagement window reached the target")
	}

	recs := tp.records(t)
	if len(recs) != 1 {
		t.Fatalf("index has %d records, want 1 denial", len(recs))
	}
	if !strings.Contains(recs[0].Reason, "ended") {
		t.Errorf("record reason = %q, want an expired-window reason", recs[0].Reason)
	}
}

func TestConnectTunnelsAndRecords(t *testing.T) {
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { echoLn.Close() })
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				io.Copy(c, c)
			}(c)
		}
	}()

	port := echoLn.Addr().(*net.TCPAddr).Port
	tp := newTestProxy(t, testPolicy(t, port), 1<<20)
	front := startFront(t, tp.srv)

	conn, err := net.Dial("tcp", front.Listener.Addr().String())
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer conn.Close()
	authority := echoLn.Addr().String()
	if _, err := fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", authority, authority); err != nil {
		t.Fatalf("write CONNECT: %v", err)
	}
	br := bufio.NewReader(conn)
	status, err := br.ReadString('\n')
	if err != nil {
		t.Fatalf("read CONNECT status: %v", err)
	}
	if !strings.Contains(status, "200") {
		t.Fatalf("CONNECT status = %q, want 200", strings.TrimSpace(status))
	}
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			t.Fatalf("read CONNECT header: %v", err)
		}
		if line == "\r\n" {
			break
		}
	}

	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatalf("write tunnel: %v", err)
	}
	echo := make([]byte, 4)
	if _, err := io.ReadFull(br, echo); err != nil {
		t.Fatalf("read tunnel echo: %v", err)
	}
	if string(echo) != "ping" {
		t.Fatalf("tunnel echo = %q, want ping", echo)
	}
	conn.Close()

	recs := tp.waitRecords(t, 1)
	rec := recs[0]
	if rec.Kind != "connect" || rec.Verdict != "allow" {
		t.Fatalf("record kind/verdict = %q/%q, want connect/allow", rec.Kind, rec.Verdict)
	}
	if rec.Host != "127.0.0.1" || rec.Port != port {
		t.Errorf("record host/port = %s/%d, want 127.0.0.1/%d", rec.Host, rec.Port, port)
	}
	if rec.Status != http.StatusOK || rec.Tunnel != "established" {
		t.Errorf("record status/tunnel = %d/%q", rec.Status, rec.Tunnel)
	}
	if rec.BytesUp < 4 || rec.BytesDown < 4 {
		t.Errorf("record byte counts = up %d down %d, want at least 4 each", rec.BytesUp, rec.BytesDown)
	}
}

func TestBodiesAreTruncatedAtMaxBody(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if string(body) != "0123456789" {
			t.Errorf("target body = %q, want the full body", body)
		}
		io.WriteString(w, "abcdefghij")
	}))
	defer target.Close()

	port := mustPort(t, target.URL)
	tp := newTestProxy(t, testPolicy(t, port), 4)
	front := startFront(t, tp.srv)
	client := proxyClient(t, front.URL)

	resp, err := client.Post(target.URL, "text/plain", strings.NewReader("0123456789"))
	if err != nil {
		t.Fatalf("client.Post: %v", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if string(body) != "abcdefghij" {
		t.Fatalf("client body = %q, want the full response", body)
	}

	recs := tp.records(t)
	if len(recs) != 1 {
		t.Fatalf("index has %d records, want 1", len(recs))
	}
	rec := recs[0]
	if !rec.Request.Truncated || rec.Request.Size != 4 {
		t.Errorf("request message = truncated %v size %d, want true/4", rec.Request.Truncated, rec.Request.Size)
	}
	if !rec.Response.Truncated || rec.Response.Size != 4 {
		t.Errorf("response message = truncated %v size %d, want true/4", rec.Response.Truncated, rec.Response.Size)
	}

	store, err := evidence.Open(tp.evidence)
	if err != nil {
		t.Fatal(err)
	}
	gotReq, err := store.Get(rec.Request.Digest)
	if err != nil {
		t.Fatalf("read request evidence: %v", err)
	}
	if string(gotReq) != "0123" {
		t.Errorf("request evidence = %q, want the first 4 bytes", gotReq)
	}
	gotResp, err := store.Get(rec.Response.Digest)
	if err != nil {
		t.Fatalf("read response evidence: %v", err)
	}
	if string(gotResp) != "abcd" {
		t.Errorf("response evidence = %q, want the first 4 bytes", gotResp)
	}
}

func TestOriginFormIsRejected(t *testing.T) {
	tp := newTestProxy(t, testPolicy(t, 80), 1<<20)
	front := startFront(t, tp.srv)
	tr := &http.Transport{}
	t.Cleanup(tr.CloseIdleConnections)
	client := &http.Client{Transport: tr}

	resp, err := client.Get(front.URL + "/")
	if err != nil {
		t.Fatalf("client.Get: %v", err)
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, resp.Body)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", resp.StatusCode)
	}

	recs := tp.records(t)
	if len(recs) != 1 {
		t.Fatalf("index has %d records, want 1", len(recs))
	}
	rec := recs[0]
	if rec.Verdict != "deny" || rec.Status != http.StatusBadRequest {
		t.Errorf("record verdict/status = %q/%d, want deny/400", rec.Verdict, rec.Status)
	}
	if !strings.Contains(rec.Reason, "absolute-form") {
		t.Errorf("record reason = %q, want an absolute-form reason", rec.Reason)
	}
}
