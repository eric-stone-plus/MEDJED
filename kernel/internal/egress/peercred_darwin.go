//go:build darwin

package egress

import (
	"syscall"
	"unsafe"
)

// xucred mirrors struct xucred from <sys/ucred.h>. The kernel fills
// cr_uid with the peer's effective uid for a unix-domain socket.
type xucred struct {
	version uint32
	uid     uint32
	ngroups int16
	_       [2]byte
	groups  [16]uint32
}

// peerUID returns the effective uid of the process on the other end of a
// unix-domain socket. Darwin has no SO_PEERCRED; LOCAL_PEERCRED returns the
// same fact as a struct xucred. A failure means the caller cannot prove the
// peer, so it fails closed.
func peerUID(fd uintptr) (int, bool) {
	cred := xucred{}
	size := uint32(unsafe.Sizeof(cred))
	_, _, errno := syscall.Syscall6(
		syscall.SYS_GETSOCKOPT,
		fd,
		0,     // SOL_LOCAL
		0x001, // LOCAL_PEERCRED
		uintptr(unsafe.Pointer(&cred)),
		uintptr(unsafe.Pointer(&size)),
		0,
	)
	if errno != 0 {
		return 0, false
	}
	return int(cred.uid), true
}
