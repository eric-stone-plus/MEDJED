//go:build linux

package egress

import "syscall"

// peerUID returns the effective uid of the process on the other end of a
// unix-domain socket. SO_PEERCRED is the Linux answer; a failure means the
// caller cannot prove the peer, so it fails closed.
func peerUID(fd uintptr) (int, bool) {
	cred, err := syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	if err != nil || cred == nil {
		return 0, false
	}
	return int(cred.Uid), true
}
