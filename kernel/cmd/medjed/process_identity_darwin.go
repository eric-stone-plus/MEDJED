//go:build darwin

package main

import (
	"fmt"
	"os/exec"
	"strconv"
	"strings"
)

// processIdentity returns the command name and the executable behind pid.
// Darwin has no /proc, so ps supplies the same two facts: ucomm is the
// kernel-recorded executable name (ps COMM), comm is the full path. A failed
// ps fails closed so a stale pid file can never signal a recycled pid.
func processIdentity(pid int) (name, exe string, err error) {
	name, err = psField(pid, "ucomm=")
	if err != nil {
		return "", "", err
	}
	exe, err = psField(pid, "comm=")
	if err != nil {
		return "", "", err
	}
	return name, exe, nil
}

func psField(pid int, format string) (string, error) {
	out, err := exec.Command("ps", "-p", strconv.Itoa(pid), "-o", format).Output()
	if err != nil {
		return "", fmt.Errorf("ps -p %d -o %s: %w", pid, format, err)
	}
	value := strings.TrimSpace(string(out))
	if value == "" {
		return "", fmt.Errorf("ps -p %d -o %s returned nothing", pid, format)
	}
	return value, nil
}
