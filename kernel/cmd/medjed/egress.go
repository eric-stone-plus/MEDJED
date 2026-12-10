package main

import (
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"medjed.dev/kernel/internal/egress"
	"medjed.dev/kernel/internal/tool"
)

func cmdEgress(args []string) (int, error) {
	if len(args) == 0 {
		return exitUsage, fmt.Errorf("usage: medjed egress status|switch|reload|probe|probe-now|events|start|stop")
	}
	verb := args[0]
	fs := flag.NewFlagSet("egress "+verb, flag.ContinueOnError)
	socket := fs.String("socket", defaultEgressSocket(), "CAUSEWAY control socket")
	class := fs.String("class", "", "traffic class")
	node := fs.String("node", "", "node to switch to")
	name := fs.String("name", "", "subscription profile name")
	site := fs.String("site", "", "site name")
	config := fs.String("config", defaultCausewayConfig(), "CAUSEWAY config file (start)")
	causeway := fs.String("causeway", "", "CAUSEWAY binary (start)")
	pidFile := fs.String("pid-file", defaultEgressPID(), "pid file (start/stop)")
	timeout := fs.Duration("timeout", 15*time.Second, "control timeout")
	if err := fs.Parse(args[1:]); err != nil {
		return exitUsage, err
	}

	switch verb {
	case "start":
		return egressStart(*causeway, *config, *socket, *pidFile, *timeout)
	case "stop":
		return egressStop(*pidFile, *socket, *timeout)
	}

	// `probe` is the historical spelling; the daemon verb is `probe-now`.
	// Accepting the alias keeps the documented CLI working instead of
	// rejecting a verb the usage line advertises.
	if verb == "probe" {
		verb = "probe-now"
	}
	req := egress.Request{Cmd: verb, Class: *class, Node: *node, Name: *name, Site: *site}
	switch verb {
	case "status", "switch", "probe-now":
		if *class == "" {
			return exitUsage, fmt.Errorf("egress %s needs --class", verb)
		}
		if verb == "switch" && *node == "" {
			return exitUsage, fmt.Errorf("egress switch needs --node")
		}
	case "switch-subscription":
		if *name == "" {
			return exitUsage, fmt.Errorf("egress switch-subscription needs --name")
		}
	case "switch-for-site", "site-probe":
		if *site == "" {
			return exitUsage, fmt.Errorf("egress %s needs --site", verb)
		}
	case "reload", "events", "site-status", "ping":
		// no extra fields
	default:
		return exitUsage, fmt.Errorf("unknown egress verb %q", verb)
	}

	reply, err := egress.Do(*socket, req, *timeout)
	if err != nil {
		return exitError, err
	}
	if code, err := printJSON(payload(reply)); err != nil {
		return code, err
	}
	if !reply.OK {
		if reply.Error == "" {
			return exitError, fmt.Errorf("egress %s refused", verb)
		}
		return exitError, fmt.Errorf("egress %s refused: %s", verb, reply.Error)
	}
	return exitOK, nil
}

func payload(r egress.Reply) any {
	switch {
	case len(r.Status) > 0:
		return r.Status
	case len(r.Switch) > 0:
		return r.Switch
	case len(r.SubscriptionSwitch) > 0:
		return r.SubscriptionSwitch
	case len(r.Probe) > 0:
		return r.Probe
	case len(r.Events) > 0:
		return r.Events
	case len(r.SiteMatrix) > 0:
		return r.SiteMatrix
	case len(r.SiteSwitch) > 0:
		return r.SiteSwitch
	case r.Message != "":
		return map[string]any{"ok": r.OK, "message": r.Message}
	default:
		return r
	}
}

func defaultEgressSocket() string {
	if v := os.Getenv("MEDJED_EGRESS_SOCKET"); v != "" {
		return v
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return filepath.Join(home, ".local", "share", "causeway", "run", "control.sock")
}

func defaultCausewayConfig() string {
	if v := os.Getenv("MEDJED_CAUSEWAY_CONFIG"); v != "" {
		return v
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return filepath.Join(home, ".config", "causeway", "config.toml")
}

func defaultEgressPID() string {
	if v := os.Getenv("MEDJED_CAUSEWAY_PID"); v != "" {
		return v
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return filepath.Join(home, ".local", "share", "medjed", "causeway.pid")
}

func causewayBinary(flagValue string) (string, error) {
	if flagValue != "" {
		return flagValue, nil
	}
	if v := os.Getenv("MEDJED_CAUSEWAY"); v != "" {
		return v, nil
	}
	if home, err := tool.FindHome(); err == nil {
		for _, candidate := range []string{
			filepath.Join(home, "bin", "causeway"),
			filepath.Join(home, "egress", "target", "release", "causeway"),
		} {
			if _, err := os.Stat(candidate); err == nil {
				return candidate, nil
			}
		}
	}
	return exec.LookPath("causeway")
}

// causewayUnit is the transient systemd user unit that owns the daemon when a
// user manager is available. A plain child process dies with the process
// group that started it (unattended runners reap their cgroup on exit), which
// silently removes the egress plane between actions; systemd keeps it alive.
const causewayUnit = "medjed-causeway"

func systemdRunArgv(bin, config, logPath string) []string {
	return []string{
		"systemd-run", "--user",
		"--unit=" + causewayUnit,
		"--collect",
		"--property=Restart=always",
		"--property=RestartSec=3",
		"--property=KillMode=control-group",
		"--property=TimeoutStopSec=180",
		"--property=StandardOutput=append:" + logPath,
		"--property=StandardError=append:" + logPath,
		bin, "run", "--config", config,
	}
}

func systemdUserReady() bool {
	if _, err := exec.LookPath("systemd-run"); err != nil {
		return false
	}
	if _, err := exec.LookPath("systemctl"); err != nil {
		return false
	}
	return exec.Command("systemctl", "--user", "show", "--property=Version", "--value").Run() == nil
}

func systemdUnitActive() bool {
	return exec.Command("systemctl", "--user", "is-active", "--quiet", causewayUnit).Run() == nil
}

func systemdMainPID() int {
	out, err := exec.Command("systemctl", "--user", "show", "-p", "MainPID", "--value", causewayUnit).Output()
	if err != nil {
		return 0
	}
	pid, _ := strconv.Atoi(strings.TrimSpace(string(out)))
	return pid
}

func egressStart(binary, config, socket, pidFile string, timeout time.Duration) (int, error) {
	bin, err := causewayBinary(binary)
	if err != nil {
		return exitError, fmt.Errorf("egress start: %w", err)
	}
	if _, err := os.Stat(config); err != nil {
		return exitError, fmt.Errorf("egress start: config %s: %w", config, err)
	}
	if err := os.MkdirAll(filepath.Dir(pidFile), 0o700); err != nil {
		return exitError, fmt.Errorf("egress start: %w", err)
	}
	logPath := strings.TrimSuffix(pidFile, filepath.Ext(pidFile)) + ".log"
	if systemdUserReady() {
		return egressStartSystemd(bin, config, socket, pidFile, logPath, timeout)
	}
	return egressStartChild(bin, config, socket, pidFile, logPath, timeout)
}

func egressStartSystemd(bin, config, socket, pidFile, logPath string, timeout time.Duration) (int, error) {
	started := false
	if !systemdUnitActive() {
		argv := systemdRunArgv(bin, config, logPath)
		if out, err := exec.Command(argv[0], argv[1:]...).CombinedOutput(); err != nil {
			return exitError, fmt.Errorf("egress start: systemd-run: %w: %s", err, strings.TrimSpace(string(out)))
		}
		started = true
	}
	if err := waitForSocket(socket, timeout); err != nil {
		// Only stop what this call started: a wrong --socket must not take
		// down an already-healthy unit.
		if started {
			_ = exec.Command("systemctl", "--user", "stop", causewayUnit).Run()
		}
		_ = os.Remove(pidFile)
		return exitError, fmt.Errorf("egress start: %w (log %s)", err, logPath)
	}
	pid := systemdMainPID()
	if pid > 0 {
		if err := os.WriteFile(pidFile, []byte(strconv.Itoa(pid)+"\n"), 0o600); err != nil {
			return exitError, fmt.Errorf("egress start: pid file: %w", err)
		}
	} else {
		_ = os.Remove(pidFile)
	}
	return printJSON(map[string]any{"ok": true, "pid": pid, "unit": causewayUnit + ".service", "socket": socket, "config": config, "log": logPath})
}

func egressStartChild(bin, config, socket, pidFile, logPath string, timeout time.Duration) (int, error) {
	log, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return exitError, fmt.Errorf("egress start: log: %w", err)
	}
	defer log.Close()
	cmd := exec.Command(bin, "run", "--config", config)
	cmd.Stdout = log
	cmd.Stderr = log
	// Without a user manager the daemon must still leave the caller's process
	// group, or the runner that spawned it takes it down on exit.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		return exitError, fmt.Errorf("egress start: %w", err)
	}
	pid := cmd.Process.Pid
	if err := os.WriteFile(pidFile, []byte(strconv.Itoa(pid)+"\n"), 0o600); err != nil {
		_ = cmd.Process.Kill()
		return exitError, fmt.Errorf("egress start: pid file: %w", err)
	}
	if err := waitForSocket(socket, timeout); err != nil {
		_ = cmd.Process.Kill()
		_ = os.Remove(pidFile)
		return exitError, fmt.Errorf("egress start: %w (log %s)", err, logPath)
	}
	// Release only after the daemon answers: the handle is the only way to
	// kill a child that failed its startup, and Release may invalidate it.
	_ = cmd.Process.Release()
	return printJSON(map[string]any{"ok": true, "pid": pid, "socket": socket, "config": config, "log": logPath})
}

func waitForSocket(socket string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for {
		if err := egress.Ping(socket, time.Second); err == nil {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("socket %s did not answer within %s", socket, timeout)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

func egressStop(pidFile, socket string, timeout time.Duration) (int, error) {
	if systemdUserReady() && systemdUnitActive() {
		if out, err := exec.Command("systemctl", "--user", "stop", causewayUnit).CombinedOutput(); err != nil {
			return exitError, fmt.Errorf("egress stop: systemctl stop %s: %w: %s", causewayUnit, err, strings.TrimSpace(string(out)))
		}
		if err := waitForSocketGone(socket, timeout); err != nil {
			return exitError, fmt.Errorf("egress stop: %w", err)
		}
		_ = os.Remove(pidFile)
		return printJSON(map[string]any{"ok": true, "stopped": true, "unit": causewayUnit + ".service"})
	}
	b, err := os.ReadFile(pidFile)
	if err != nil {
		if os.IsNotExist(err) {
			return printJSON(map[string]any{"ok": true, "stopped": false, "detail": "no pid file"})
		}
		return exitError, fmt.Errorf("egress stop: %w", err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(b)))
	if err != nil || pid <= 0 {
		return exitError, fmt.Errorf("egress stop: invalid pid file %s", pidFile)
	}
	proc, err := os.FindProcess(pid)
	if err != nil {
		return exitError, fmt.Errorf("egress stop: %w", err)
	}
	// A stale pid file must never signal a recycled pid: comm plus the
	// executable behind /proc/<pid>/exe are the identity checks before the
	// signal. An unreadable /proc fails closed.
	comm, err := os.ReadFile(fmt.Sprintf("/proc/%d/comm", pid))
	if err != nil {
		return exitError, fmt.Errorf("egress stop: cannot verify pid %d identity: %w", pid, err)
	}
	if name := strings.TrimSpace(string(comm)); name != "causeway" {
		return exitError, fmt.Errorf("egress stop: pid %d is %q, not causeway; refusing to signal", pid, name)
	}
	exe, err := os.Readlink(fmt.Sprintf("/proc/%d/exe", pid))
	if err != nil {
		return exitError, fmt.Errorf("egress stop: cannot verify pid %d executable: %w", pid, err)
	}
	if filepath.Base(exe) != "causeway" {
		return exitError, fmt.Errorf("egress stop: pid %d runs %q, not causeway; refusing to signal", pid, exe)
	}
	// SIGINT is the portable graceful signal; CAUSEWAY's supervisor handles it
	// and drains the control server before exiting.
	if err := proc.Signal(os.Interrupt); err != nil {
		return exitError, fmt.Errorf("egress stop: signal %d: %w", pid, err)
	}
	if err := waitForSocketGone(socket, timeout); err != nil {
		return exitError, fmt.Errorf("egress stop: %w", err)
	}
	if err := os.Remove(pidFile); err != nil && !os.IsNotExist(err) {
		return exitError, fmt.Errorf("egress stop: %w", err)
	}
	return printJSON(map[string]any{"ok": true, "stopped": true, "pid": pid})
}

func waitForSocketGone(socket string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for {
		if _, err := os.Stat(socket); os.IsNotExist(err) {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("socket %s still present after %s", socket, timeout)
		}
		time.Sleep(200 * time.Millisecond)
	}
}
