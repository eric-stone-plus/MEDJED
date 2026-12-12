//go:build !linux

package main

import "errors"

// processIdentity is unavailable on this platform. Returning an error makes
// `egress stop` refuse to signal a pid whose identity it cannot prove.
func processIdentity(pid int) (name, exe string, err error) {
	return "", "", errors.New("process identity is unavailable on this platform")
}
