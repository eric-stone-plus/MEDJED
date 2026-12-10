package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSystemdRunArgvKeepsTheDaemonUnderSystemd(t *testing.T) {
	argv := systemdRunArgv("/opt/causeway", "/etc/causeway.toml", "/tmp/causeway.log")
	joined := strings.Join(argv, " ")
	for _, want := range []string{
		"systemd-run --user",
		"--unit=medjed-causeway",
		"--property=Restart=always",
		"--property=KillMode=control-group",
		"--property=StandardOutput=append:/tmp/causeway.log",
		"/opt/causeway run --config /etc/causeway.toml",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("argv %v lacks %q", argv, want)
		}
	}
	if argv[len(argv)-1] != "/etc/causeway.toml" {
		t.Fatalf("config must be the last argument: %v", argv)
	}
}

func TestWaitForSocketGoneTracksTheSocketFile(t *testing.T) {
	socket := filepath.Join(t.TempDir(), "control.sock")
	if err := os.WriteFile(socket, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := waitForSocketGone(socket, 100*time.Millisecond); err == nil {
		t.Fatal("a socket that is still present must time out")
	}
	if err := os.Remove(socket); err != nil {
		t.Fatal(err)
	}
	if err := waitForSocketGone(socket, 100*time.Millisecond); err != nil {
		t.Fatalf("a removed socket must be gone: %v", err)
	}
}
