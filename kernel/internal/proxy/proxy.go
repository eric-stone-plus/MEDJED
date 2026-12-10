// Package proxy is the recording HTTP forward proxy.
//
// Every plain-HTTP request is judged against the engagement's authorization
// window, scope and port policy before a socket is opened, then forwarded and
// recorded: the bodies go to the content-addressed evidence store and one JSON
// line goes to the index. The index redacts Authorization, Proxy-Authorization,
// Cookie and Set-Cookie values; every other header, URL and body is recorded
// verbatim, so both the index and the evidence store are sensitive artifacts.
//
// HTTPS is tunneled with CONNECT and only its metadata and byte counts are
// recorded; decrypting it would need a trusted certificate and would turn the
// recorder into a man in the middle, which this version deliberately does not
// do. A CONNECT record is written when the tunnel ends, because the byte
// counts are only known then. To keep a crash mid-tunnel from erasing the
// establishment, both paths write an intent record to a write-ahead log
// before any byte leaves the proxy; the index then records the outcome.
package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"medjed.dev/kernel/internal/evidence"
	"medjed.dev/kernel/internal/roe"
	"medjed.dev/kernel/internal/scope"
)

// Defaults keep a recorder safe to start without tuning.
const (
	DefaultListen  = "127.0.0.1:8080"
	DefaultMaxBody = 1 << 20
	// MaxBodyLimit bounds the configured cap. The cap exists to keep recording
	// bounded; a typo that asks for a terabyte would defeat it.
	MaxBodyLimit = 64 << 20
)

// Resolver is the DNS surface the proxy needs. *net.Resolver implements it;
// tests supply a fake so scope and CNAME checks run without touching the
// network.
type Resolver interface {
	LookupIPAddr(ctx context.Context, host string) ([]net.IPAddr, error)
	LookupCNAME(ctx context.Context, host string) (string, error)
}

// Config is how a proxy is built. A non-nil Policy is used as-is; otherwise
// Roe is loaded. One of them is required.
type Config struct {
	// Roe is the path to the engagement document.
	Roe string
	// Policy is an already-compiled document. Tests and embedders use it to
	// avoid re-reading the file.
	Policy *roe.Policy
	// Listen is the address Listen binds. Empty means DefaultListen.
	Listen string
	// EvidenceDir is the content-addressed blob store.
	EvidenceDir string
	// IndexPath is the append-only JSONL index.
	IndexPath string
	// WALPath is the write-ahead log of forwarding intents. Empty selects
	// IndexPath + ".wal". The intent line is synced before any byte is
	// forwarded, so traffic the index cannot name still leaves a record.
	WALPath string
	// MaxBody is the number of bytes of each body kept in evidence. A value
	// at or below zero selects DefaultMaxBody. The cap bounds the recording,
	// not the forwarded body: the rest is streamed to the peer.
	MaxBody int64
	// Upstream is an optional HTTP proxy. It is accepted for configuration
	// compatibility but both plain HTTP and CONNECT are refused while it is
	// set: the upstream would dial the target itself, outside the scope check
	// and the dial-time re-check this proxy performs.
	Upstream *url.URL
	// Resolver resolves hostnames for scope and CNAME checks. Nil uses
	// net.DefaultResolver.
	Resolver Resolver
	// Now supplies the clock for the engagement window. Nil uses time.Now.
	Now func() time.Time
	// Log receives operational errors. Nil discards them.
	Log io.Writer
}

// Message is the recorded half of an exchange.
type Message struct {
	// Digest names the stored prefix in the evidence store. Empty when the
	// body was empty.
	Digest string `json:"digest,omitempty"`
	// Size is the number of bytes stored, not the number on the wire.
	Size int `json:"size"`
	// Truncated says the wire body continued past MaxBody.
	Truncated bool `json:"truncated,omitempty"`
	// Headers are the wire headers with the four redacted credential fields
	// replaced by "[redacted]"; other fields are verbatim.
	Headers http.Header `json:"headers,omitempty"`
}

// Record is one line of the index. It is metadata about an exchange: bodies
// live in the evidence store and are named by digest. A denial is a record
// too, because a refusal is part of the engagement's history.
type Record struct {
	At         time.Time `json:"at"`
	Kind       string    `json:"kind"`    // "http" or "connect"
	Verdict    string    `json:"verdict"` // "allow", "deny" or "error"
	Engagement string    `json:"engagement,omitempty"`
	RoeDigest  string    `json:"roe_digest,omitempty"`
	Method     string    `json:"method,omitempty"`
	URL        string    `json:"url,omitempty"`
	Host       string    `json:"host,omitempty"`
	// ResolvedIP is the address the scope decision judged for a hostname. For
	// plain HTTP the outbound URL is pinned to this address, so it is also the
	// address the proxy dialed; CONNECT dials it directly. It is recorded so an
	// audit can tell which address the proxy was allowed to reach, even when
	// DNS answers differently later.
	ResolvedIP string `json:"resolved_ip,omitempty"`
	Port       int    `json:"port,omitempty"`
	Scheme     string `json:"scheme,omitempty"`
	// Status is the target's response status for an allowed HTTP exchange,
	// the proxy's own status for a denial, and 200 for an established CONNECT.
	Status     int      `json:"status,omitempty"`
	Reason     string   `json:"reason,omitempty"`
	DurationMS int64    `json:"duration_ms,omitempty"`
	Request    *Message `json:"request,omitempty"`
	Response   *Message `json:"response,omitempty"`
	// BytesUp and BytesDown count a CONNECT tunnel: client to target and
	// target to client.
	BytesUp   int64  `json:"bytes_up,omitempty"`
	BytesDown int64  `json:"bytes_down,omitempty"`
	Tunnel    string `json:"tunnel,omitempty"`
	// DeadlineHit says the exchange was cut by the engagement's ends_at rather
	// than by either peer: a CONNECT tunnel, or an HTTP response that was still
	// streaming when the window closed. It makes an enforced window visible in
	// the record.
	DeadlineHit bool `json:"deadline_hit,omitempty"`
}

// Server is a recording forward proxy.
type Server struct {
	cfg       Config
	policy    *roe.Policy
	store     *evidence.Store
	transport *http.Transport
	dialer    *net.Dialer
	resolver  Resolver
	http      *http.Server

	mu    sync.Mutex
	index *os.File
	wal   *os.File
}

// New prepares the evidence store, the index and the upstream transport. It
// does not open a listener.
func New(cfg Config) (*Server, error) {
	if cfg.Policy == nil {
		if cfg.Roe == "" {
			return nil, fmt.Errorf("proxy: a Roe path or a compiled policy is required")
		}
		pol, err := roe.Load(cfg.Roe)
		if err != nil {
			return nil, err
		}
		cfg.Policy = pol
	}
	if cfg.EvidenceDir == "" {
		return nil, fmt.Errorf("proxy: evidence directory is required")
	}
	if cfg.IndexPath == "" {
		return nil, fmt.Errorf("proxy: index path is required")
	}
	if cfg.MaxBody <= 0 {
		cfg.MaxBody = DefaultMaxBody
	}
	if cfg.MaxBody > MaxBodyLimit {
		return nil, fmt.Errorf("proxy: max body %d exceeds the %d byte limit", cfg.MaxBody, MaxBodyLimit)
	}
	if cfg.Upstream != nil {
		switch cfg.Upstream.Scheme {
		case "http", "https":
		default:
			return nil, fmt.Errorf("proxy: upstream %q must be an http or https URL", cfg.Upstream)
		}
		if cfg.Upstream.Host == "" {
			return nil, fmt.Errorf("proxy: upstream %q has no host", cfg.Upstream)
		}
	}
	if cfg.Resolver == nil {
		cfg.Resolver = net.DefaultResolver
	}
	store, err := evidence.Open(cfg.EvidenceDir)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(cfg.IndexPath), 0o750); err != nil {
		return nil, fmt.Errorf("proxy: %w", err)
	}
	index, err := os.OpenFile(cfg.IndexPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o640)
	if err != nil {
		return nil, fmt.Errorf("proxy: %w", err)
	}
	if cfg.WALPath == "" {
		cfg.WALPath = cfg.IndexPath + ".wal"
	}
	wal, err := os.OpenFile(cfg.WALPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o640)
	if err != nil {
		index.Close()
		return nil, fmt.Errorf("proxy: %w", err)
	}
	dialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	var s *Server
	tr := &http.Transport{
		// The engagement's egress is explicit: do not inherit an environment
		// proxy the RoE never authorized.
		Proxy: nil,
		// DialContext re-judges the destination at connect time and dials the
		// address the check returned, so a DNS answer that changes between the
		// request check and the connect cannot move the connection.
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return s.dialContext(ctx, network, addr)
		},
		ForceAttemptHTTP2:     false,
		MaxIdleConns:          100,
		IdleConnTimeout:       90 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		// An https upstream proxy needs a bounded handshake; plain HTTP never
		// uses this field.
		TLSHandshakeTimeout: 10 * time.Second,
		// Record the bytes that crossed the wire. Transparent gzip would
		// rewrite them and hide Content-Encoding from the evidence.
		DisableCompression: true,
	}
	if cfg.Upstream != nil {
		tr.Proxy = http.ProxyURL(cfg.Upstream)
	}
	s = &Server{
		cfg:       cfg,
		policy:    cfg.Policy,
		store:     store,
		transport: tr,
		dialer:    dialer,
		resolver:  cfg.Resolver,
		index:     index,
		wal:       wal,
	}
	s.http = &http.Server{
		Handler:           s,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}
	return s, nil
}

// Handler is the proxy as an http.Handler. It lets a test or an embedding
// server own the listener.
func (s *Server) Handler() http.Handler { return s }

// Listen binds the configured address.
func (s *Server) Listen() (net.Listener, error) {
	addr := s.cfg.Listen
	if addr == "" {
		addr = DefaultListen
	}
	return net.Listen("tcp", addr)
}

// Serve runs the proxy on ln until Shutdown.
func (s *Server) Serve(ln net.Listener) error {
	err := s.http.Serve(ln)
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// Shutdown stops accepting and waits for active HTTP handlers. Hijacked
// CONNECT tunnels are not tracked by http.Server and end with the process.
func (s *Server) Shutdown(ctx context.Context) error {
	return s.http.Shutdown(ctx)
}

// Close releases the index and idle upstream connections.
func (s *Server) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.transport.CloseIdleConnections()
	var errs []error
	if s.wal != nil {
		if err := s.wal.Close(); err != nil {
			errs = append(errs, err)
		}
		s.wal = nil
	}
	if s.index != nil {
		if err := s.index.Close(); err != nil {
			errs = append(errs, err)
		}
		s.index = nil
	}
	return errors.Join(errs...)
}

// ServeHTTP dispatches CONNECT to the tunnel and everything else to the
// recording HTTP path.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		s.handleConnect(w, r)
		return
	}
	s.handleHTTP(w, r)
}

func (s *Server) handleHTTP(w http.ResponseWriter, r *http.Request) {
	started := time.Now()
	if !r.URL.IsAbs() {
		rec := s.newRecord("http", r, started)
		rec.Verdict = "deny"
		s.reply(w, rec, http.StatusBadRequest, "request must be in absolute-form")
		return
	}
	if r.URL.Scheme != "http" {
		rec := s.newRecord("http", r, started)
		rec.Verdict = "deny"
		s.reply(w, rec, http.StatusBadRequest, "only http absolute-form is proxied; use CONNECT for https")
		return
	}
	host := normalizeHost(r.URL.Hostname())
	if host == "" {
		rec := s.newRecord("http", r, started)
		rec.Verdict = "deny"
		s.reply(w, rec, http.StatusBadRequest, "request URL has no host")
		return
	}
	port, err := destinationPort(r.URL)
	if err != nil {
		rec := s.newRecord("http", r, started)
		rec.Verdict = "deny"
		rec.Host = host
		s.reply(w, rec, http.StatusBadRequest, err.Error())
		return
	}
	verdict, resolved := s.check(host, port)
	if !verdict.Allowed {
		rec := s.newRecord("http", r, started)
		rec.Verdict = "deny"
		rec.Host = host
		rec.Port = port
		if resolved != nil {
			rec.ResolvedIP = resolved.String()
		}
		s.reply(w, rec, http.StatusForbidden, verdict.Reason)
		return
	}

	// The upstream fetches the target itself, so its dial bypasses the
	// address check this proxy performs at connect time. CONNECT already
	// refuses an upstream; plain HTTP must refuse it for the same reason.
	if s.cfg.Upstream != nil {
		rec := s.newRecord("http", r, started)
		rec.Verdict = "deny"
		rec.Host = host
		rec.Port = port
		if resolved != nil {
			rec.ResolvedIP = resolved.String()
		}
		s.reply(w, rec, http.StatusNotImplemented,
			"plain HTTP is not chained through --upstream in this version")
		return
	}

	// The window is enforced on the response too: the outbound context is cut
	// at ends_at, and the client write deadline stops a body that is still
	// streaming when the window closes. Both use the server clock offset the
	// CONNECT path uses, so a pinned test clock behaves the same way.
	remaining := s.policy.Doc.Engagement.EndsAt.Sub(s.now())
	if remaining < 0 {
		remaining = 0
	}
	deadline := time.Now().Add(remaining)
	rc := http.NewResponseController(w)
	if err := rc.SetWriteDeadline(deadline); err != nil {
		s.logf("response write deadline: %v", err)
	}
	defer func() { _ = rc.SetWriteDeadline(time.Time{}) }()

	reqHead, err := readHead(r.Body, s.cfg.MaxBody)
	if err != nil {
		rec := s.newRecord("http", r, started)
		rec.Verdict = "error"
		rec.Host = host
		rec.Port = port
		rec.DeadlineHit = !time.Now().Before(deadline)
		s.reply(w, rec, http.StatusBadRequest, "cannot read the request body")
		return
	}
	reqMsg, err := s.captureMessage(reqHead, r.Header)
	if err != nil {
		rec := s.newRecord("http", r, started)
		rec.Verdict = "error"
		rec.Host = host
		rec.Port = port
		rec.DeadlineHit = !time.Now().Before(deadline)
		s.reply(w, rec, http.StatusInternalServerError, "cannot store the request body")
		return
	}

	intent := s.newRecord("http", r, started)
	intent.Verdict = "intent"
	intent.Host = host
	intent.Port = port
	if resolved != nil {
		intent.ResolvedIP = resolved.String()
	}
	intent.Request = reqMsg
	if err := s.intend(intent); err != nil {
		s.logf("record intent: %v", err)
		http.Error(w, "medjed proxy: cannot record the forwarding intent", http.StatusInternalServerError)
		return
	}

	out := s.outbound(r, reqHead)
	// Pin the request to the address the scope check judged, so the dialer
	// cannot resolve the name a second time and reach a different in-scope
	// address than the one recorded. The Host header keeps the name.
	if resolved != nil && net.ParseIP(host) == nil {
		out.Host = r.Host
		if out.Host == "" {
			out.Host = r.URL.Host
		}
		out.URL.Host = net.JoinHostPort(resolved.String(), strconv.Itoa(port))
	}
	ctx, cancel := context.WithDeadline(out.Context(), deadline)
	defer cancel()
	out = out.WithContext(ctx)
	resp, err := s.transport.RoundTrip(out)
	if err != nil {
		rec := s.newRecord("http", r, started)
		rec.Verdict = "error"
		rec.Host = host
		rec.Port = port
		rec.Request = reqMsg
		rec.DeadlineHit = !time.Now().Before(deadline)
		s.reply(w, rec, http.StatusBadGateway, "upstream: "+err.Error())
		return
	}
	defer resp.Body.Close()
	respHead, err := readHead(resp.Body, s.cfg.MaxBody)
	if err != nil {
		rec := s.newRecord("http", r, started)
		rec.Verdict = "error"
		rec.Host = host
		rec.Port = port
		rec.Request = reqMsg
		rec.DeadlineHit = !time.Now().Before(deadline)
		s.reply(w, rec, http.StatusBadGateway, "cannot read the upstream response")
		return
	}
	respMsg, err := s.captureMessage(respHead, resp.Header)
	if err != nil {
		rec := s.newRecord("http", r, started)
		rec.Verdict = "error"
		rec.Host = host
		rec.Port = port
		rec.Request = reqMsg
		rec.DeadlineHit = !time.Now().Before(deadline)
		s.reply(w, rec, http.StatusInternalServerError, "cannot store the response body")
		return
	}

	rec := s.newRecord("http", r, started)
	rec.Verdict = "allow"
	rec.Host = host
	rec.Port = port
	if resolved != nil {
		rec.ResolvedIP = resolved.String()
	}
	rec.Status = resp.StatusCode
	rec.Request = reqMsg
	rec.Response = respMsg
	rec.DeadlineHit = !time.Now().Before(deadline)
	rec.DurationMS = time.Since(started).Milliseconds()
	if err := s.appendRecord(rec); err != nil {
		s.logf("record HTTP exchange: %v", err)
		http.Error(w, "medjed proxy: cannot record the exchange", http.StatusInternalServerError)
		return
	}

	headers := resp.Header.Clone()
	removeHopByHop(headers)
	copyHeaders(w.Header(), headers)
	w.WriteHeader(resp.StatusCode)
	if _, err := io.Copy(w, io.MultiReader(bytes.NewReader(respHead), resp.Body)); err != nil {
		s.logf("write response: %v", err)
	}
	// The allow record was synced before the body so a client cannot see
	// bytes the index does not name. If the window closed while the body was
	// streaming, append the cut as its own durable fact rather than rewriting
	// the record.
	if !rec.DeadlineHit && !time.Now().Before(deadline) {
		cut := s.newRecord("http", r, started)
		cut.Verdict = "allow"
		cut.Host = host
		cut.Port = port
		if resolved != nil {
			cut.ResolvedIP = resolved.String()
		}
		cut.Status = resp.StatusCode
		cut.DeadlineHit = true
		cut.Reason = "response cut at the engagement window"
		cut.DurationMS = time.Since(started).Milliseconds()
		if err := s.appendRecord(cut); err != nil {
			s.logf("record HTTP deadline: %v", err)
		}
	}
}

// handleConnect is the blind HTTPS tunnel. The record is written after the
// tunnel ends because BytesUp and BytesDown are only known then; a crash in
// the middle of a tunnel loses that one record.
func (s *Server) handleConnect(w http.ResponseWriter, r *http.Request) {
	started := time.Now()
	rec := s.newRecord("connect", r, started)
	authority := r.Host
	if authority == "" && r.URL != nil {
		authority = r.URL.Host
	}
	rec.URL = authority

	host, portText, err := net.SplitHostPort(authority)
	if err != nil {
		rec.Verdict = "deny"
		s.reply(w, rec, http.StatusBadRequest, "CONNECT needs a host:port authority")
		return
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 {
		rec.Verdict = "deny"
		s.reply(w, rec, http.StatusBadRequest, "CONNECT port is not a valid destination port")
		return
	}
	host = normalizeHost(host)
	rec.Host = host
	rec.Port = port
	verdict, resolved := s.check(host, port)
	if !verdict.Allowed {
		rec.Verdict = "deny"
		if resolved != nil {
			rec.ResolvedIP = resolved.String()
		}
		s.reply(w, rec, http.StatusForbidden, verdict.Reason)
		return
	}
	if resolved != nil {
		rec.ResolvedIP = resolved.String()
	}
	if s.cfg.Upstream != nil {
		rec.Verdict = "deny"
		s.reply(w, rec, http.StatusNotImplemented,
			"CONNECT is not chained through --upstream in this version")
		return
	}

	intent := rec
	intent.Verdict = "intent"
	intent.Tunnel = "connecting"
	if err := s.intend(intent); err != nil {
		s.logf("record intent: %v", err)
		http.Error(w, "medjed proxy: cannot record the forwarding intent", http.StatusInternalServerError)
		return
	}

	dialHost := host
	if resolved != nil {
		dialHost = resolved.String()
	}
	target, err := s.dialer.DialContext(r.Context(), "tcp", net.JoinHostPort(dialHost, strconv.Itoa(port)))
	if err != nil {
		rec.Verdict = "error"
		s.reply(w, rec, http.StatusBadGateway, "dial: "+err.Error())
		return
	}
	defer target.Close()

	hijacker, ok := w.(http.Hijacker)
	if !ok {
		rec.Verdict = "error"
		s.reply(w, rec, http.StatusInternalServerError, "connection cannot be hijacked")
		return
	}
	client, buffered, err := hijacker.Hijack()
	if err != nil {
		rec.Verdict = "error"
		s.reply(w, rec, http.StatusInternalServerError, "hijack: "+err.Error())
		return
	}
	defer client.Close()

	// A tunnel established inside the window must not outlive it. Both sides
	// get a deadline at ends_at; a read after that instant fails and the copy
	// loop ends, so a long-lived CONNECT cannot carry traffic past the RoE.
	// The remaining time is measured against the server clock (which tests
	// replace), then applied as an offset from the wall clock the sockets use.
	remaining := s.policy.Doc.Engagement.EndsAt.Sub(s.now())
	if remaining < 0 {
		remaining = 0
	}
	deadline := time.Now().Add(remaining)
	if err := client.SetDeadline(deadline); err != nil {
		s.logf("connect deadline: %v", err)
	}
	if err := target.SetDeadline(deadline); err != nil {
		s.logf("connect deadline: %v", err)
	}
	// The ResponseWriter is unusable after Hijack; the tunnel's 200 is written
	// to the raw connection. The buffered reader may already hold bytes the
	// client sent early, so it is the client side of the copy.
	if _, err := client.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
		rec.Verdict = "error"
		rec.Reason = "write 200: " + err.Error()
		if err := s.appendRecord(rec); err != nil {
			s.logf("record CONNECT: %v", err)
		}
		return
	}
	rec.Verdict = "allow"
	rec.Status = http.StatusOK
	rec.Tunnel = "established"
	rec.BytesUp, rec.BytesDown = tunnel(client, buffered, target)
	rec.DurationMS = time.Since(started).Milliseconds()
	// The deadline is what ended the tunnel when it fired at the window edge;
	// the intent record already survives a crash, so this only classifies it.
	// Comparing to the computed deadline (not the wall clock at ends_at) keeps
	// the flag honest when the dial shortened the remaining window.
	rec.DeadlineHit = !time.Now().Before(deadline)
	if err := s.appendRecord(rec); err != nil {
		s.logf("record CONNECT: %v", err)
	}
}

// tunnel copies both directions until both end. CloseWrite, not a full close,
// lets a client that half-closes still read the target's answer.
func tunnel(client net.Conn, clientReader io.Reader, target net.Conn) (up, down int64) {
	upc := make(chan int64, 1)
	downc := make(chan int64, 1)
	go func() {
		n, _ := io.Copy(target, clientReader)
		closeWrite(target)
		upc <- n
	}()
	go func() {
		n, _ := io.Copy(client, target)
		closeWrite(client)
		downc <- n
	}()
	return <-upc, <-downc
}

func closeWrite(c net.Conn) {
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	}
}

// outbound builds the request that goes to the target. head is the prefix
// already read for evidence; the original body follows it, so the target
// receives every byte even when the recorded prefix was capped.
func (s *Server) outbound(r *http.Request, head []byte) *http.Request {
	out := r.Clone(r.Context())
	out.RequestURI = ""
	body := r.Body
	if body == nil {
		body = http.NoBody
	}
	out.Body = io.NopCloser(io.MultiReader(bytes.NewReader(head), body))
	out.GetBody = nil
	out.Close = false
	if out.URL.User != nil {
		user := out.URL.User.Username()
		pass, _ := out.URL.User.Password()
		out.URL.User = nil
		if out.Header.Get("Authorization") == "" {
			out.SetBasicAuth(user, pass)
		}
	}
	removeHopByHop(out.Header)
	return out
}

// captureMessage stores the recorded prefix and returns the index-side
// description. The digest names the prefix, not the full wire body; Truncated
// says the rest was forwarded but not kept.
func (s *Server) captureMessage(head []byte, headers http.Header) (*Message, error) {
	stored := head
	truncated := int64(len(head)) > s.cfg.MaxBody
	if truncated {
		stored = head[:int(s.cfg.MaxBody)]
	}
	msg := &Message{
		Size:      len(stored),
		Truncated: truncated,
		Headers:   redactHeaders(headers),
	}
	if len(stored) == 0 {
		return msg, nil
	}
	ref, err := s.store.Put(stored)
	if err != nil {
		return nil, err
	}
	msg.Digest = ref.Digest
	return msg, nil
}

// readHead reads at most max+1 bytes. The extra byte is how truncation is
// detected without draining the body: len(head) > max means the wire body
// continued past the cap. The caller forwards head and then the original
// reader, so the full body still reaches the peer. A streaming body is
// therefore buffered up to the cap before its first byte is forwarded; the cap
// bounds both memory and that delay.
func readHead(r io.Reader, max int64) ([]byte, error) {
	buf := make([]byte, max+1)
	n, err := io.ReadFull(r, buf)
	switch err {
	case nil:
		return buf[:n], nil
	case io.EOF, io.ErrUnexpectedEOF:
		return buf[:n], nil
	default:
		return buf[:n], err
	}
}

// newRecord is the part of a record that is known before the exchange ends.
func (s *Server) newRecord(kind string, r *http.Request, started time.Time) Record {
	rec := Record{
		At:         started.UTC().Truncate(time.Millisecond),
		Kind:       kind,
		Engagement: s.policy.Doc.Engagement.ID,
		RoeDigest:  s.policy.Digest,
		Method:     r.Method,
		Request:    &Message{Headers: redactHeaders(r.Header)},
	}
	if r.URL != nil {
		rec.URL = sanitizeURL(r.URL)
		rec.Scheme = r.URL.Scheme
	}
	return rec
}

// reply records a refusal or failure and answers the client. The record is
// written before the status line, so a refusal is never invisible.
func (s *Server) reply(w http.ResponseWriter, rec Record, status int, reason string) {
	rec.Status = status
	rec.Reason = reason
	rec.DurationMS = time.Since(rec.At).Milliseconds()
	if err := s.appendRecord(rec); err != nil {
		// A refusal that cannot be recorded is itself an error: the decision
		// still denies the request, but the caller must not read a normal 403
		// as "recorded and denied".
		s.logf("record refusal: %v", err)
		http.Error(w, "medjed proxy: cannot record the decision", http.StatusInternalServerError)
		return
	}
	http.Error(w, "medjed proxy: "+reason, status)
}

// intend appends a forwarding-intent record to the write-ahead log and syncs
// it. It runs before any byte leaves the proxy: when it fails, the request is
// refused, so there is no forwarded traffic the index cannot name. The index
// still gets exactly one record per exchange; the WAL is the crash anchor.
func (s *Server) intend(rec Record) error {
	b, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	b = append(b, '\n')
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.wal == nil {
		return fmt.Errorf("proxy: write-ahead log is closed")
	}
	if _, err := s.wal.Write(b); err != nil {
		return err
	}
	return s.wal.Sync()
}

// appendRecord writes one JSON line and syncs it. The sync is deliberate: the
// HTTP path records before it releases the response, so a client cannot see
// bytes the index does not name.
func (s *Server) appendRecord(rec Record) error {
	b, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	b = append(b, '\n')
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.index == nil {
		return fmt.Errorf("proxy: index is closed")
	}
	if _, err := s.index.Write(b); err != nil {
		return err
	}
	return s.index.Sync()
}

// check applies the engagement's authorization window, scope and port policy
// to a destination. The order mirrors the gate: the window is decided before
// scope, and scope before ports. A literal address is judged by both name and
// address. A hostname is resolved and every answer is judged: a name inside
// scope must not launder an address the RoE excludes. The dialer re-checks at
// connect time and connects to the judged address.
func (s *Server) check(host string, port int) (scope.Verdict, net.IP) {
	now := s.now()
	e := s.policy.Doc.Engagement
	if now.Before(e.StartsAt) {
		return scope.Verdict{
			Allowed: false,
			Rule:    "authorization.window",
			Reason: fmt.Sprintf("engagement starts at %s, now is %s",
				e.StartsAt.Format(time.RFC3339), now.Format(time.RFC3339)),
		}, nil
	}
	if !now.Before(e.EndsAt) {
		return scope.Verdict{
			Allowed: false,
			Rule:    "authorization.window",
			Reason: fmt.Sprintf("engagement ended at %s, now is %s",
				e.EndsAt.Format(time.RFC3339), now.Format(time.RFC3339)),
		}, nil
	}
	var ip net.IP
	if parsed := net.ParseIP(host); parsed != nil {
		ip = parsed
		v := scope.Evaluate(s.policy.Include, s.policy.Exclude, host, ip)
		if !v.Allowed {
			return v, nil
		}
	} else {
		// A hostname must be covered by name as well as by every address it
		// resolves to: an included IP does not launder an out-of-scope name.
		// The CNAME targets are judged the same way, so an included name
		// cannot point at an excluded or unlisted one.
		addresses, err := s.resolve(host)
		if err != nil {
			return scope.Verdict{
				Allowed: false,
				Rule:    "authorization.scope",
				Reason:  fmt.Sprintf("cannot resolve %s: %v", host, err),
			}, nil
		}
		names, err := s.cnameChain(host)
		if err != nil {
			return scope.Verdict{
				Allowed: false,
				Rule:    "authorization.scope",
				Reason:  fmt.Sprintf("cannot resolve the CNAME chain for %s: %v", host, err),
			}, nil
		}
		for _, candidate := range addresses {
			for _, name := range names {
				v := scope.Evaluate(s.policy.Include, s.policy.Exclude, name, candidate)
				if !v.Allowed {
					return v, candidate
				}
			}
		}
		ip = addresses[0]
	}
	if !s.policy.PortAllowed(port) {
		return scope.Verdict{
			Allowed: false,
			Rule:    "ports",
			Reason:  fmt.Sprintf("port %d is not permitted by the RoE port policy", port),
		}, ip
	}
	return scope.Verdict{Allowed: true, Reason: "inside scope"}, ip
}

// dialContext is the transport's dialer. It re-runs the scope and port check
// at connect time and connects to the address the check judged, never to a
// name the resolver may answer differently on the second lookup.
func (s *Server) dialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	host, portText, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		return nil, fmt.Errorf("proxy: invalid port %q", portText)
	}
	verdict, resolved := s.check(normalizeHost(host), port)
	if !verdict.Allowed {
		return nil, fmt.Errorf("proxy: %s", verdict.Reason)
	}
	target := addr
	if resolved != nil && net.ParseIP(host) == nil {
		target = net.JoinHostPort(resolved.String(), portText)
	}
	return s.dialer.DialContext(ctx, network, target)
}

// resolve asks the resolver for every address of a host. The timeout keeps a
// slow resolver from holding the proxy request open.
func (s *Server) resolve(host string) ([]net.IP, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	answers, err := s.resolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, err
	}
	if len(answers) == 0 {
		return nil, fmt.Errorf("no addresses")
	}
	out := make([]net.IP, 0, len(answers))
	for _, answer := range answers {
		out = append(out, answer.IP)
	}
	return out, nil
}

// cnameChain returns the host followed by each CNAME target the resolver
// reports. Every name in the chain must be inside scope: a name that is
// included but points at an excluded (or unlisted) target is not a destination
// the RoE covers. The hop bound stops a resolver that returns a loop.
func (s *Server) cnameChain(host string) ([]string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	names := []string{host}
	current := host
	for i := 0; i < 8; i++ {
		target, err := s.resolver.LookupCNAME(ctx, current)
		if err != nil {
			return nil, err
		}
		target = normalizeHost(target)
		if target == "" {
			return nil, fmt.Errorf("empty CNAME target")
		}
		if target == current {
			return names, nil
		}
		for _, seen := range names {
			if seen == target {
				return names, nil
			}
		}
		names = append(names, target)
		current = target
	}
	return nil, fmt.Errorf("CNAME chain for %s is longer than 8 hops", host)
}

// now is the clock the authorization window is judged against. Tests pin it;
// production uses the wall clock.
func (s *Server) now() time.Time {
	if s.cfg.Now != nil {
		return s.cfg.Now().UTC()
	}
	return time.Now().UTC()
}

func (s *Server) logf(format string, args ...any) {
	if s.cfg.Log == nil {
		return
	}
	fmt.Fprintf(s.cfg.Log, "proxy: %s\n", fmt.Sprintf(format, args...))
}

// normalizeHost lowercases a host and removes every trailing dot. Trimming
// only one would leave "secret.test.." as a different spelling of a name the
// scope matcher has already decided, and a resolver that collapses the extra
// dots would then reach it.
func normalizeHost(host string) string {
	return strings.TrimRight(strings.ToLower(host), ".")
}

func destinationPort(u *url.URL) (int, error) {
	p := u.Port()
	if p == "" {
		return 80, nil
	}
	n, err := strconv.Atoi(p)
	if err != nil || n < 1 || n > 65535 {
		return 0, fmt.Errorf("port %q is not a valid destination port", p)
	}
	return n, nil
}

// sensitiveHeaders are the four headers whose values never enter the index.
// Redaction is chosen over hashing because a hash of a low-entropy secret is
// still an oracle, and the operator needs to know a header was present, not
// what it was. The redaction is deliberately narrow: a custom authentication
// header, a Referer, a token in a URL query, and every body are recorded
// verbatim, so the index and the evidence store are both sensitive artifacts.
var sensitiveHeaders = map[string]bool{
	"Authorization":       true,
	"Proxy-Authorization": true,
	"Cookie":              true,
	"Set-Cookie":          true,
}

func redactHeaders(h http.Header) http.Header {
	if len(h) == 0 {
		return nil
	}
	out := h.Clone()
	for k := range out {
		if sensitiveHeaders[http.CanonicalHeaderKey(k)] {
			out[k] = []string{"[redacted]"}
		}
	}
	return out
}

// sanitizeURL removes userinfo so a credential embedded in the URL cannot
// reach the index. It stays visible that userinfo was present.
func sanitizeURL(u *url.URL) string {
	c := *u
	if c.User != nil {
		c.User = url.User("redacted")
	}
	return c.String()
}

// hopHeaders are the fields a proxy must not forward. Connection also names
// additional fields to strip; removeHopByHop honours that list.
var hopHeaders = []string{
	"Connection",
	"Proxy-Connection",
	"Keep-Alive",
	"Proxy-Authenticate",
	"Proxy-Authorization",
	"Te",
	"Trailer",
	"Transfer-Encoding",
	"Upgrade",
}

func removeHopByHop(h http.Header) {
	for _, value := range h.Values("Connection") {
		for _, name := range strings.Split(value, ",") {
			if name = strings.TrimSpace(name); name != "" {
				h.Del(name)
			}
		}
	}
	for _, name := range hopHeaders {
		h.Del(name)
	}
}

func copyHeaders(dst, src http.Header) {
	for name, values := range src {
		for _, value := range values {
			dst.Add(name, value)
		}
	}
}
