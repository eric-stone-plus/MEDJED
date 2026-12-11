//go:build linux

package main

import (
	"fmt"
	"os"
	"strings"
)

// processIdentity returns the kernel-recorded command name and the executable
// behind pid. Linux exposes both through /proc; an unreadable /proc fails
// closed so a stale pid file can never signal a recycled pid.
func processIdentity(pid int) (name, exe string, err error) {
	comm, err := os.ReadFile(fmt.Sprintf("/proc/%d/comm", pid))
	if err != nil {
		return "", "", err
	}
	exe, err = os.Readlink(fmt.Sprintf("/proc/%d/exe", pid))
	if err != nil {
		return "", "", err
	}
	return strings.TrimSpace(string(comm)), exe, nil
}
