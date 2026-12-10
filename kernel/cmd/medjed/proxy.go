package main

import (
	"context"
	"flag"
	"fmt"
	"net/url"
	"os"
	"os/signal"
	"syscall"
	"time"

	"medjed.dev/kernel/internal/proxy"
)

// cmdProxy runs the recording forward proxy.
//
// --ledger is accepted for parity with the other commands but is not used: a
// proxied request is not a gated action, so it does not belong in the action
// ledger. The proxy's own append-only index is the record.
func cmdProxy(args []string) (int, error) {
	fs := flag.NewFlagSet("proxy", flag.ContinueOnError)
	roePath := fs.String("roe", "", "path to the RoE document")
	listen := fs.String("listen", proxy.DefaultListen, "listen address")
	_ = fs.String("ledger", "var/ledger", "deprecated and ignored; the proxy records to --index, not the action ledger")
	evidenceDir := fs.String("evidence", "var/evidence", "content-addressed evidence directory")
	indexPath := fs.String("index", "var/proxy/index.jsonl", "append-only JSONL index of proxied exchanges")
	upstream := fs.String("upstream", "", "unsupported: plain HTTP and CONNECT are refused while set (the upstream would dial outside the scope re-check)")
	maxBody := fs.Int64("max-body", proxy.DefaultMaxBody, "bytes of each body kept in evidence")
	if err := fs.Parse(args); err != nil {
		return exitUsage, err
	}
	if *roePath == "" {
		return exitUsage, fmt.Errorf("proxy needs --roe")
	}
	var upstreamURL *url.URL
	if *upstream != "" {
		u, err := url.Parse(*upstream)
		if err != nil {
			return exitUsage, fmt.Errorf("--upstream: %w", err)
		}
		if u.Scheme != "http" && u.Scheme != "https" {
			return exitUsage, fmt.Errorf("--upstream must be an http or https URL")
		}
		if u.Host == "" {
			return exitUsage, fmt.Errorf("--upstream %q has no host", *upstream)
		}
		upstreamURL = u
	}

	srv, err := proxy.New(proxy.Config{
		Roe:         *roePath,
		Listen:      *listen,
		EvidenceDir: *evidenceDir,
		IndexPath:   *indexPath,
		MaxBody:     *maxBody,
		Upstream:    upstreamURL,
		Log:         os.Stderr,
	})
	if err != nil {
		return exitError, err
	}
	defer srv.Close()

	ln, err := srv.Listen()
	if err != nil {
		return exitError, err
	}
	fmt.Fprintf(os.Stderr, "medjed proxy listening on %s\n", ln.Addr())

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	errc := make(chan error, 1)
	go func() { errc <- srv.Serve(ln) }()

	select {
	case err := <-errc:
		if err != nil {
			return exitError, err
		}
		return exitOK, nil
	case <-ctx.Done():
		// Restore the default handlers so a second signal can terminate a
		// shutdown that is waiting on a slow handler.
		stop()
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := srv.Shutdown(shutCtx); err != nil {
			return exitError, err
		}
		if err := <-errc; err != nil {
			return exitError, err
		}
		return exitOK, nil
	}
}
