// Package action is the only thing an agent may ask the kernel to do.
//
// The schema is deliberately narrow. There is no field that carries a shell
// string, no "extra args", and no free-form command line: an instrument is
// named, its parameters are typed, and the kernel renders argv itself. The
// reason is not tidiness. A gate can only enforce on a field it can see, and
// an opaque argument blob is a hole every scope check falls through.
package action

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"strings"
)

// Kind is the closed vocabulary of techniques. A kind that is not here cannot
// be requested, and adding one is a code change that a reviewer sees.
type Kind string

const (
	KindProbe      Kind = "probe"
	KindScan       Kind = "scan"
	KindVerify     Kind = "verify"
	KindExploit    Kind = "exploit"
	KindCredential Kind = "credential"
	KindLateral    Kind = "lateral"
	KindExfiltrate Kind = "exfiltrate"
	KindPrivesc    Kind = "privesc"
)

// kinds is the closed set, in increasing order of consequence.
var kinds = []Kind{
	KindProbe, KindScan, KindVerify,
	KindCredential, KindExploit, KindPrivesc, KindLateral, KindExfiltrate,
}

// Kinds returns the closed vocabulary.
func Kinds() []Kind { return append([]Kind(nil), kinds...) }

// Valid reports whether k is in the vocabulary.
func (k Kind) Valid() bool {
	for _, c := range kinds {
		if c == k {
			return true
		}
	}
	return false
}

// Target is a structured destination. Every field is inspectable; none is a URL
// blob that hides a host.
type Target struct {
	Host   string `json:"host"`
	IP     string `json:"ip,omitempty"`
	Port   int    `json:"port,omitempty"`
	Scheme string `json:"scheme,omitempty"`
	Path   string `json:"path,omitempty"`
}

// Validate checks the target is complete enough to be judged.
func (t Target) Validate() error {
	if strings.TrimSpace(t.Host) == "" && strings.TrimSpace(t.IP) == "" {
		return fmt.Errorf("target needs host or ip")
	}
	if t.Port < 0 || t.Port > 65535 {
		return fmt.Errorf("target port %d out of range", t.Port)
	}
	if t.Host != "" && strings.ContainsAny(t.Host, " /\\") {
		return fmt.Errorf("target host %q must not contain spaces or path separators", t.Host)
	}
	if t.Scheme != "" && t.Scheme != "http" && t.Scheme != "https" && t.Scheme != "tcp" && t.Scheme != "udp" &&
		t.Scheme != "ldap" && t.Scheme != "ldaps" && t.Scheme != "ftp" && t.Scheme != "smb" &&
		t.Scheme != "ws" && t.Scheme != "wss" {
		return fmt.Errorf("target scheme %q not in {http,https,tcp,udp,ldap,ldaps,ftp,smb,ws,wss}", t.Scheme)
	}
	return nil
}

// Name is the identity a scope check matches on: the host if present, else the IP.
func (t Target) Name() string {
	if t.Host != "" {
		return t.Host
	}
	return t.IP
}

// Action is one request to the kernel.
type Action struct {
	ID         string `json:"id"`
	Engagement string `json:"engagement"`
	Instrument string `json:"instrument"`
	Kind       Kind   `json:"kind"`
	Target     Target `json:"target"`
	// Params are the instrument's typed parameters. The kernel validates them
	// against the instrument's declared schema; an unknown key is a refusal.
	Params map[string]any `json:"params,omitempty"`
	// Stdin is raw bytes fed to the instrument on standard input. It carries
	// what a range actually needs — a raw HTTP request, a POST body, a binary
	// blob — without ever becoming part of argv. The digest covers it, so an
	// approval cannot be moved to different bytes.
	Stdin []byte `json:"stdin,omitempty"`
	// RequestedBy names the caller ("agent", "operator", "recon"). It is
	// recorded, never trusted: authority comes from the chain, not the caller.
	RequestedBy string `json:"requested_by"`
	// DestructiveClass is required when the instrument declares a destructive
	// reversibility. It must match an entry the RoE allows.
	DestructiveClass string `json:"destructive_class,omitempty"`
	// Principal names the account a credential action targets. It is what the
	// per-principal budget counts, and it is empty for non-credential work.
	Principal string `json:"principal,omitempty"`
	// Note is operator prose for the record. It never affects the verdict.
	Note string `json:"note,omitempty"`
}

var (
	idPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{2,63}$`)
	// engagementPattern keeps the engagement usable as a file name: the ledger
	// path is derived from it, so a slash or a dot-dot would escape the ledger
	// directory. It is also what stops a caller from inventing a second
	// engagement name to reset every per-engagement budget.
	engagementPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{1,63}$`)
)

// Decode reads an action with unknown fields refused. A typo in a field name is
// a refusal, not a silently ignored key: a gate that ignores what it does not
// understand is a gate that can be walked past.
func Decode(r []byte) (Action, error) {
	var a Action
	dec := json.NewDecoder(strings.NewReader(string(r)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&a); err != nil {
		return Action{}, fmt.Errorf("action: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return Action{}, fmt.Errorf("action: trailing data after the document")
	}
	if err := a.Validate(); err != nil {
		return Action{}, err
	}
	return a, nil
}

// Validate enforces the shape.
func (a Action) Validate() error {
	if !idPattern.MatchString(a.ID) {
		return fmt.Errorf("action id %q must match %s", a.ID, idPattern)
	}
	if strings.TrimSpace(a.Engagement) == "" {
		return fmt.Errorf("action %s: engagement is required", a.ID)
	}
	if !engagementPattern.MatchString(a.Engagement) {
		return fmt.Errorf("action %s: engagement %q must match %s", a.ID, a.Engagement, engagementPattern)
	}
	if strings.TrimSpace(a.Instrument) == "" {
		return fmt.Errorf("action %s: instrument is required", a.ID)
	}
	if !a.Kind.Valid() {
		return fmt.Errorf("action %s: kind %q is not in the closed vocabulary", a.ID, a.Kind)
	}
	if err := a.Target.Validate(); err != nil {
		return fmt.Errorf("action %s: %w", a.ID, err)
	}
	if strings.TrimSpace(a.RequestedBy) == "" {
		return fmt.Errorf("action %s: requested_by is required", a.ID)
	}
	for k := range a.Params {
		if strings.TrimSpace(k) == "" {
			return fmt.Errorf("action %s: empty parameter name", a.ID)
		}
	}
	if len(a.Stdin) > MaxStdin {
		return fmt.Errorf("action %s: stdin is %d bytes, limit is %d", a.ID, len(a.Stdin), MaxStdin)
	}
	if a.Principal != "" && strings.ContainsAny(a.Principal, " \t/\\") {
		return fmt.Errorf("action %s: principal %q must not contain spaces or path separators", a.ID, a.Principal)
	}
	return nil
}

// MaxStdin bounds the raw bytes an action may carry. Eight megabytes holds any
// request a range sends and still refuses an accidental gigabyte.
const MaxStdin = 8 << 20

// Digest is the identity of the action's content. Approvals bind to it, and the
// ledger records it, so swapping the payload after an approval is visible.
func (a Action) Digest() string {
	b, err := json.Marshal(a)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
