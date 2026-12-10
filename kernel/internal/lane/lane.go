// Package lane reports whether the egress plane is usable.
//
// The kernel does not own the egress plane and must not pretend to: CAUSEWAY
// owns it, and the only honest test of "can traffic leave through it" is to
// reach its control socket. A missing socket means the lane is unavailable,
// which makes an engagement that requires the lane fail closed rather than fall
// back to the operator's direct route.
package lane

import (
	"net"
	"os"
	"time"
)

// Socket is a CAUSEWAY-style unix control socket.
type Socket struct {
	Path string
}

// Available dials the socket. The class argument is recorded by callers but not
// yet used to select a listener; CAUSEWAY exposes one control socket for all
// classes, so reachability is the only fact the kernel can establish here.
func (s Socket) Available(class string) bool {
	_ = class
	if s.Path == "" {
		return false
	}
	if _, err := os.Stat(s.Path); err != nil {
		return false
	}
	conn, err := net.DialTimeout("unix", s.Path, 2*time.Second)
	if err != nil {
		return false
	}
	conn.Close()
	return true
}
