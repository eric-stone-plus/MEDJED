package egress

import (
	"bufio"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// serve answers every connection with one reply and returns the requests it
// saw. It is a protocol double, not a mock: the client under test opens a real
// unix socket and parses a real line.
func serve(t *testing.T, socket string, reply string) <-chan string {
	t.Helper()
	ln, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(socket, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	seen := make(chan string, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		line, err := bufio.NewReader(conn).ReadString('\n')
		if err != nil {
			return
		}
		seen <- line
		_, _ = conn.Write([]byte(reply + "\n"))
	}()
	return seen
}

// shortDir keeps a unix socket path under Darwin's 104-byte sun_path limit.
// t.TempDir() embeds the test name under /var/folders and can exceed it.
func shortDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "mjeg-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

func TestDoRoundTrip(t *testing.T) {
	dir := shortDir(t)
	socket := filepath.Join(dir, "control.sock")
	seen := serve(t, socket, `{"ok":true,"status":{"class":"web","node":"n1"}}`)
	reply, err := Do(socket, Request{Cmd: "status", Class: "web"}, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if !reply.OK {
		t.Fatalf("reply not ok: %+v", reply)
	}
	if len(reply.Status) == 0 {
		t.Fatal("status payload missing")
	}
	select {
	case line := <-seen:
		if line == "" {
			t.Fatal("empty request line")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("server saw no request")
	}
}

func TestDoRefusesGroupAccessibleSocket(t *testing.T) {
	dir := shortDir(t)
	socket := filepath.Join(dir, "control.sock")
	serve(t, socket, `{"ok":true}`)
	if err := os.Chmod(socket, 0o666); err != nil {
		t.Fatal(err)
	}
	if _, err := Do(socket, Request{Cmd: "ping"}, time.Second); err == nil {
		t.Fatal("Do accepted a world-writable control socket")
	}
}

func TestDoMissingSocket(t *testing.T) {
	_, err := Do(filepath.Join(t.TempDir(), "absent.sock"), Request{Cmd: "ping"}, time.Second)
	if err == nil {
		t.Fatal("Do accepted a missing socket")
	}
}

func TestPingReportsRefusal(t *testing.T) {
	dir := shortDir(t)
	socket := filepath.Join(dir, "control.sock")
	serve(t, socket, `{"ok":false,"error":"not elected"}`)
	err := Ping(socket, 2*time.Second)
	if err == nil {
		t.Fatal("Ping accepted a refused reply")
	}
	if want := "not elected"; !strings.Contains(err.Error(), want) {
		t.Fatalf("Ping error %q does not mention %q", err, want)
	}
}
