//go:build linux || darwin

package egress

import (
	"net"
	"os"
	"path/filepath"
	"testing"
)

// TestPeerUID proves the platform helper reports the uid on the other end of
// a real unix-domain socket. Both ends belong to this process, so the answer
// must be our effective uid.
func TestPeerUID(t *testing.T) {
	socket := filepath.Join(t.TempDir(), "peer.sock")
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: socket, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	client, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: socket, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	server, err := ln.AcceptUnix()
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()

	raw, err := server.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var uid int
	var ok bool
	if err := raw.Control(func(fd uintptr) { uid, ok = peerUID(fd) }); err != nil {
		t.Fatal(err)
	}
	if !ok {
		t.Fatal("peerUID could not read the peer credential")
	}
	if uid != os.Geteuid() {
		t.Fatalf("peerUID = %d, want %d", uid, os.Geteuid())
	}
}
