//go:build !linux && !darwin

package egress

// peerUID is unavailable on this platform. Returning ok=false makes the
// caller refuse the connection rather than trust an unproven peer.
func peerUID(uintptr) (int, bool) {
	return 0, false
}
