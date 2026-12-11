// Package egress speaks CAUSEWAY's control protocol.
//
// The data plane is CAUSEWAY's; the kernel only asks it questions and requests
// switches. One connection carries one newline-delimited JSON request and one
// reply, which is the protocol the daemon implements. The client refuses a
// socket that other users can open: a control socket that can rotate egress is
// a credential, not a convenience.
package egress

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"syscall"
	"time"
)

// Request is one CAUSEWAY control verb. The field names match the daemon's
// serde-tagged enum; an unknown verb is the daemon's refusal, not ours.
type Request struct {
	Cmd   string `json:"cmd"`
	Class string `json:"class,omitempty"`
	Node  string `json:"node,omitempty"`
	Name  string `json:"name,omitempty"`
	Site  string `json:"site,omitempty"`
}

// Reply is the daemon's answer. The payload fields are kept raw so the CLI can
// print exactly what the daemon said without this package tracking every new
// snapshot field.
type Reply struct {
	OK                 bool            `json:"ok"`
	Error              string          `json:"error,omitempty"`
	Status             json.RawMessage `json:"status,omitempty"`
	Switch             json.RawMessage `json:"switch,omitempty"`
	SubscriptionSwitch json.RawMessage `json:"subscription_switch,omitempty"`
	Probe              json.RawMessage `json:"probe,omitempty"`
	Events             json.RawMessage `json:"events,omitempty"`
	SiteMatrix         json.RawMessage `json:"site_matrix,omitempty"`
	SiteSwitch         json.RawMessage `json:"site_switch,omitempty"`
	Message            string          `json:"message,omitempty"`
}

// Do sends one request and reads one reply.
func Do(socket string, req Request, timeout time.Duration) (Reply, error) {
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	info, err := os.Lstat(socket)
	if err != nil {
		return Reply{}, fmt.Errorf("egress: control socket %s: %w", socket, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return Reply{}, fmt.Errorf("egress: control socket %s is a symlink", socket)
	}
	if info.Mode()&os.ModeSocket == 0 {
		return Reply{}, fmt.Errorf("egress: control path %s is not a socket", socket)
	}
	if info.Mode().Perm() != 0o600 {
		return Reply{}, fmt.Errorf("egress: control socket %s must be 0600 (mode %04o)", socket, info.Mode().Perm())
	}
	if stat, ok := info.Sys().(*syscall.Stat_t); ok && int(stat.Uid) != os.Geteuid() {
		return Reply{}, fmt.Errorf("egress: control socket %s is owned by uid %d, not %d", socket, stat.Uid, os.Geteuid())
	}
	conn, err := net.DialTimeout("unix", socket, timeout)
	if err != nil {
		return Reply{}, fmt.Errorf("egress: connect %s: %w", socket, err)
	}
	defer conn.Close()
	// The path check above is TOCTOU-prone; the peer credential proves the
	// process on the other end of this connection is our uid even if the path
	// was swapped. The platform helper fails closed when it cannot answer.
	unixConn, ok := conn.(*net.UnixConn)
	if !ok {
		return Reply{}, fmt.Errorf("egress: control socket %s is not a unix connection", socket)
	}
	raw, err := unixConn.SyscallConn()
	if err != nil {
		return Reply{}, fmt.Errorf("egress: control socket %s: %w", socket, err)
	}
	var peer int
	var checked bool
	if err := raw.Control(func(fd uintptr) { peer, checked = peerUID(fd) }); err != nil {
		return Reply{}, fmt.Errorf("egress: control socket %s peer: %w", socket, err)
	}
	if !checked || peer != os.Geteuid() {
		return Reply{}, fmt.Errorf("egress: control socket %s peer is not uid %d", socket, os.Geteuid())
	}
	if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
		return Reply{}, fmt.Errorf("egress: deadline: %w", err)
	}
	line, err := json.Marshal(req)
	if err != nil {
		return Reply{}, fmt.Errorf("egress: encode request: %w", err)
	}
	if _, err := conn.Write(append(line, '\n')); err != nil {
		return Reply{}, fmt.Errorf("egress: write request: %w", err)
	}
	// A reply is a single line; cap it so a broken or hostile daemon cannot
	// make the client buffer without bound.
	reply, err := bufio.NewReader(io.LimitReader(conn, 1<<20)).ReadBytes('\n')
	if err != nil {
		return Reply{}, fmt.Errorf("egress: read reply: %w", err)
	}
	var out Reply
	if err := json.Unmarshal(reply, &out); err != nil {
		return Reply{}, fmt.Errorf("egress: decode reply: %w", err)
	}
	if err := out.validate(req); err != nil {
		return Reply{}, err
	}
	return out, nil
}

// validate rejects a well-formed reply that answers a different verb. The
// daemon returns one payload shape per command; accepting a status object for
// a switch (or an empty object for a status) would report success for work
// that never happened.
func (r Reply) validate(req Request) error {
	if !r.OK {
		return nil
	}
	want := map[string]bool{
		"status":              len(r.Status) > 0,
		"switch":              len(r.Switch) > 0,
		"switch-subscription": len(r.SubscriptionSwitch) > 0,
		"probe-now":           len(r.Probe) > 0,
		"events":              len(r.Events) > 0,
		"site-status":         len(r.SiteMatrix) > 0,
		"site-probe":          len(r.SiteMatrix) > 0,
		"switch-for-site":     len(r.SiteSwitch) > 0,
	}
	if required, known := want[req.Cmd]; known && !required {
		return fmt.Errorf("egress: %s reply carried no %s payload", req.Cmd, req.Cmd)
	}
	return nil
}

// Ping is the liveness check the doctor and the lane gate both use.
func Ping(socket string, timeout time.Duration) error {
	reply, err := Do(socket, Request{Cmd: "ping"}, timeout)
	if err != nil {
		return err
	}
	if !reply.OK {
		if reply.Error == "" {
			return fmt.Errorf("egress: ping refused")
		}
		return fmt.Errorf("egress: ping refused: %s", reply.Error)
	}
	return nil
}
