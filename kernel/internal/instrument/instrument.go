// Package instrument is the closed registry of things the kernel can run.
//
// Two properties matter. First, argv is rendered here and nowhere else, from
// typed fields, so no caller can smuggle a flag. Second, every entry declares
// its reversibility and the kinds it serves; an unknown instrument, an
// unsupported kind, or an undeclared parameter is a refusal. The registry is
// the contract between the gate and the outside world, and it is deliberately
// short: three instruments at v0 is enough to prove the shape.
package instrument

import (
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"

	"medjed.dev/kernel/internal/action"
)

// Reversibility is how much of the target an action can change.
type Reversibility string

const (
	// Read leaves the target unchanged. Safe to fan out.
	Read Reversibility = "read"
	// Write changes target state but is recoverable (a login attempt, a
	// replayed request that creates a row).
	Write Reversibility = "write"
	// Destructive can remove or break state. Single-threaded, always gated.
	Destructive Reversibility = "destructive"
)

// Rank orders reversibility; higher is worse.
func (r Reversibility) Rank() int {
	switch r {
	case Read:
		return 0
	case Write:
		return 1
	case Destructive:
		return 2
	}
	return 3 // unknown ranks worst, so an unset value fails closed
}

// Valid reports whether r is a known class.
func (r Reversibility) Valid() bool {
	return r == Read || r == Write || r == Destructive
}

// ParamKind is the type a declared parameter accepts.
type ParamKind string

const (
	ParamString ParamKind = "string"
	ParamBool   ParamKind = "bool"
	ParamInt    ParamKind = "int"
	ParamEnum   ParamKind = "enum"
	// ParamLines is a newline-separated list rendered as repeated flag/value
	// pairs. It exists for headers and cookies: a request usually needs more
	// than one, and a manifest cannot repeat a placeholder.
	ParamLines ParamKind = "lines"
)

// Param declares one accepted parameter.
type Param struct {
	Kind     ParamKind
	Values   []string // for ParamEnum
	MaxLen   int
	Min, Max int // for ParamInt; zero means unbounded on that side
	Required bool
	// Destination marks a parameter whose value is itself a URL the tool
	// will contact. The gate judges it against the same scope and port policy
	// as the action target, so a manifest cannot add a second, unchecked
	// destination.
	Destination bool
}

// Entry is one runnable instrument.
type Entry struct {
	Name string
	// Kinds are the action kinds this instrument may serve.
	Kinds []action.Kind
	// Reversibility is the worst effect any invocation can have.
	Reversibility Reversibility
	// Params is the closed set of accepted parameter names.
	Params map[string]Param
	// PrefersLane means the instrument is most useful through the egress
	// plane. It is reported and recorded, but it never gates on its own: only
	// the RoE can require a lane. A lab session with no egress plane must keep
	// its whole toolkit, otherwise egress becomes a capability ceiling.
	PrefersLane bool
	// Render builds argv from validated parameters. It must never interpolate
	// an unvalidated value.
	Render func(a action.Action) ([]string, error)
}

// Registry is the closed set.
var Registry = map[string]Entry{
	"nmap": {
		Name:          "nmap",
		Kinds:         []action.Kind{action.KindProbe, action.KindScan},
		Reversibility: Read,
		PrefersLane:   false,
		Params: map[string]Param{
			"profile": {Kind: ParamEnum, Values: []string{"top100", "top1000", "full-tcp", "service"}},
			"ports":   {Kind: ParamString},
		},
		Render: renderNmap,
	},
	"httpx": {
		Name:          "httpx",
		Kinds:         []action.Kind{action.KindProbe},
		Reversibility: Read,
		PrefersLane:   true,
		Params: map[string]Param{
			"status_code": {Kind: ParamBool},
			"tech_detect": {Kind: ParamBool},
			"title":       {Kind: ParamBool},
		},
		Render: renderHttpx,
	},
	"nuclei": {
		Name:          "nuclei",
		Kinds:         []action.Kind{action.KindScan, action.KindVerify},
		Reversibility: Write,
		PrefersLane:   true,
		Params: map[string]Param{
			"severity": {Kind: ParamEnum, Values: []string{"info", "low", "medium", "high", "critical"}},
			"tags":     {Kind: ParamString},
		},
		Render: renderNuclei,
	},
	"hydra": {
		Name:          "hydra",
		Kinds:         []action.Kind{action.KindCredential},
		Reversibility: Write,
		PrefersLane:   true,
		Params: map[string]Param{
			"service":    {Kind: ParamEnum, Values: []string{"http-get", "http-post-form", "ssh", "rdp", "ftp"}},
			"userlist":   {Kind: ParamString},
			"passlist":   {Kind: ParamString},
			"tasks":      {Kind: ParamInt, Min: 1, Max: 64},
			"stop_first": {Kind: ParamBool},
		},
		Render: renderHydra,
	},
}

// Lookup resolves an instrument and validates that it serves this kind.
func Lookup(name string, k action.Kind) (Entry, error) {
	e, ok := Registry[name]
	if !ok {
		return Entry{}, fmt.Errorf("instrument %q is not in the registry", name)
	}
	for _, allowed := range e.Kinds {
		if allowed == k {
			return e, nil
		}
	}
	return Entry{}, fmt.Errorf("instrument %q does not serve kind %q", name, k)
}

// ValidateParams refuses any key the entry does not declare, and any value the
// declaration does not accept.
func (e Entry) ValidateParams(a action.Action) error {
	keys := make([]string, 0, len(a.Params))
	for k := range a.Params {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		p, ok := e.Params[k]
		if !ok {
			return fmt.Errorf("instrument %q does not accept parameter %q", e.Name, k)
		}
		if err := checkParam(k, p, a.Params[k]); err != nil {
			return fmt.Errorf("instrument %q: %w", e.Name, err)
		}
	}
	for name, p := range e.Params {
		if !p.Required {
			continue
		}
		if _, ok := a.Params[name]; !ok {
			return fmt.Errorf("instrument %q requires parameter %q", e.Name, name)
		}
	}
	return nil
}

func checkParam(name string, p Param, v any) error {
	switch p.Kind {
	case ParamBool:
		if _, ok := v.(bool); !ok {
			return fmt.Errorf("parameter %q must be a bool", name)
		}
	case ParamInt:
		f, ok := v.(float64) // JSON numbers
		if !ok || f != float64(int(f)) {
			return fmt.Errorf("parameter %q must be an integer", name)
		}
		n := int(f)
		if p.Min != 0 && n < p.Min {
			return fmt.Errorf("parameter %q must be at least %d", name, p.Min)
		}
		if p.Max != 0 && n > p.Max {
			return fmt.Errorf("parameter %q must be at most %d", name, p.Max)
		}
	case ParamString:
		s, ok := v.(string)
		if !ok {
			return fmt.Errorf("parameter %q must be a string", name)
		}
		max := p.MaxLen
		if max == 0 {
			max = 8192
		}
		if len(s) > max {
			return fmt.Errorf("parameter %q longer than %d bytes", name, max)
		}
		if strings.ContainsRune(s, 0) {
			return fmt.Errorf("parameter %q contains a NUL byte", name)
		}
	case ParamLines:
		s, ok := v.(string)
		if !ok {
			return fmt.Errorf("parameter %q must be a newline-separated string", name)
		}
		max := p.MaxLen
		if max == 0 {
			max = 8192
		}
		if len(s) > max {
			return fmt.Errorf("parameter %q longer than %d bytes", name, max)
		}
		if strings.ContainsRune(s, 0) {
			return fmt.Errorf("parameter %q contains a NUL byte", name)
		}
	case ParamEnum:
		s, ok := v.(string)
		if !ok {
			return fmt.Errorf("parameter %q must be a string", name)
		}
		for _, allowed := range p.Values {
			if s == allowed {
				return nil
			}
		}
		return fmt.Errorf("parameter %q value %q not in %v", name, s, p.Values)
	default:
		return fmt.Errorf("parameter %q has an unknown declaration", name)
	}
	return nil
}

// String returns a string parameter or a default.
func String(a action.Action, key, def string) string {
	if v, ok := a.Params[key]; ok {
		if s, ok := v.(string); ok {
			return s
		}
	}
	return def
}

// Bool returns a bool parameter or a default.
func Bool(a action.Action, key string, def bool) bool {
	if v, ok := a.Params[key]; ok {
		if b, ok := v.(bool); ok {
			return b
		}
	}
	return def
}

// Int returns an int parameter or a default.
func Int(a action.Action, key string, def int) int {
	if v, ok := a.Params[key]; ok {
		if f, ok := v.(float64); ok {
			return int(f)
		}
	}
	return def
}

// dest is the host the tool should be pointed at, preferring an explicit IP so
// the resolver cannot be used to reach a different address than the one judged.
func dest(a action.Action) string {
	if a.Target.IP != "" {
		return a.Target.IP
	}
	return a.Target.Host
}

func renderNmap(a action.Action) ([]string, error) {
	argv := []string{"nmap", "-n", "-oX", "-"}
	switch String(a, "profile", "top100") {
	case "top100":
		argv = append(argv, "--top-ports", "100")
	case "top1000":
		argv = append(argv, "--top-ports", "1000")
	case "full-tcp":
		argv = append(argv, "-p", "1-65535", "-T3")
	case "service":
		argv = append(argv, "-sV", "--version-light")
	}
	if p := String(a, "ports", ""); p != "" {
		if !validPortSpec(p) {
			return nil, fmt.Errorf("ports %q is not a port specification", p)
		}
		argv = append(argv, "-p", p)
	}
	return append(argv, dest(a)), nil
}

// authority renders a host and an optional port for a URL. An IPv6 literal must
// be bracketed even with no port, or the URL parses as host plus an invalid
// port.
func authority(host string, port int) string {
	if strings.Contains(host, ":") {
		if port == 0 {
			return "[" + host + "]"
		}
		return net.JoinHostPort(host, strconv.Itoa(port))
	}
	if port == 0 {
		return host
	}
	return host + ":" + strconv.Itoa(port)
}

func renderHttpx(a action.Action) ([]string, error) {
	argv := []string{"httpx", "-silent", "-no-color", "-json"}
	if Bool(a, "status_code", true) {
		argv = append(argv, "-status-code")
	}
	if Bool(a, "tech_detect", false) {
		argv = append(argv, "-tech-detect")
	}
	if Bool(a, "title", true) {
		argv = append(argv, "-title")
	}
	// Point the tool at the address the gate judged, not at a name a resolver
	// can move afterwards. urlFor appends the judged path, so an actuator or
	// API endpoint is addressable without a second URL field.
	return append(argv, "-u", urlFor(a)), nil
}

func renderNuclei(a action.Action) ([]string, error) {
	argv := []string{"nuclei", "-silent", "-no-color", "-jsonl"}
	if s := String(a, "severity", ""); s != "" {
		argv = append(argv, "-severity", s)
	}
	if t := String(a, "tags", ""); t != "" {
		if strings.ContainsAny(t, " \t") {
			return nil, fmt.Errorf("tags %q must be comma separated without spaces", t)
		}
		argv = append(argv, "-tags", t)
	}
	return append(argv, "-u", urlFor(a)), nil
}

func renderHydra(a action.Action) ([]string, error) {
	svc := String(a, "service", "")
	if svc == "" {
		return nil, fmt.Errorf("hydra requires a service")
	}
	userlist := String(a, "userlist", "")
	passlist := String(a, "passlist", "")
	if userlist == "" || passlist == "" {
		return nil, fmt.Errorf("hydra requires userlist and passlist")
	}
	// No -V: verbose output echoes every attempted password to stdout, which
	// the evidence store keeps verbatim. The parser reads found and lockout
	// lines from the default output instead.
	argv := []string{"hydra", "-t", strconv.Itoa(Int(a, "tasks", 4))}
	if Bool(a, "stop_first", true) {
		argv = append(argv, "-f")
	}
	port := a.Target.Port
	if port == 0 {
		return nil, fmt.Errorf("hydra requires an explicit target port")
	}
	argv = append(argv, "-L", userlist, "-P", passlist, "-s", strconv.Itoa(port), dest(a), svc)
	return argv, nil
}

// validPortSpec accepts "80", "80,443", "1-1024", and comma-joined mixes.
func validPortSpec(s string) bool {
	if s == "" {
		return false
	}
	for _, part := range strings.Split(s, ",") {
		if part == "" {
			return false
		}
		if strings.Contains(part, "-") {
			lo, hi, ok := strings.Cut(part, "-")
			if !ok {
				return false
			}
			l, err1 := strconv.Atoi(lo)
			h, err2 := strconv.Atoi(hi)
			if err1 != nil || err2 != nil || l < 1 || h > 65535 || l > h {
				return false
			}
			continue
		}
		n, err := strconv.Atoi(part)
		if err != nil || n < 1 || n > 65535 {
			return false
		}
	}
	return true
}
