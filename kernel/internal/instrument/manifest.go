package instrument

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"medjed.dev/kernel/internal/action"
)

// Manifest is a tool declared as data.
//
// The registry exists so the kernel can render argv from typed fields, and a
// hard-coded registry makes every new tool a code change — which is a
// capability ceiling, not a safety property. A manifest keeps the same
// guarantee (no caller-supplied argv, every parameter typed and bounded) while
// letting an engagement add a tool by dropping a JSON file in the instruments
// directory.
type Manifest struct {
	Name          string                   `json:"name"`
	Kinds         []string                 `json:"kinds"`
	Reversibility string                   `json:"reversibility"`
	PrefersLane   bool                     `json:"prefers_lane"`
	RequiresPort  bool                     `json:"requires_port"`
	Params        map[string]ManifestParam `json:"params"`
	Argv          []string                 `json:"argv"`
}

// ManifestParam is one accepted parameter.
type ManifestParam struct {
	Kind   string   `json:"kind"` // string | bool | int | enum | lines
	Values []string `json:"values,omitempty"`
	MaxLen int      `json:"max_len,omitempty"`
	// Min and Max bound an int; zero means unbounded on that side.
	Min int `json:"min,omitempty"`
	Max int `json:"max,omitempty"`
	// Flag is prepended to the value. Empty means the value is positional.
	Flag string `json:"flag,omitempty"`
	// Required refuses the render when the parameter is absent.
	Required bool `json:"required,omitempty"`
	// Destination marks a URL parameter the tool will contact. The gate
	// judges it against scope and port policy in addition to the target.
	Destination bool `json:"destination,omitempty"`
}

// LoadDir compiles every *.json manifest in dir and merges it over the built-in
// registry. A manifest that cannot be compiled refuses the whole load: a
// half-loaded toolkit silently missing a tool is worse than a loud failure.
func LoadDir(dir string) (map[string]Entry, error) {
	out := make(map[string]Entry, len(Registry))
	for k, v := range Registry {
		out[k] = v
	}
	if dir == "" {
		return out, nil
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("instrument: %w", err)
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		names = append(names, e.Name())
	}
	sort.Strings(names)
	for _, name := range names {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			return nil, fmt.Errorf("instrument: %w", err)
		}
		var m Manifest
		dec := json.NewDecoder(strings.NewReader(string(b)))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&m); err != nil {
			return nil, fmt.Errorf("instrument: %s: %w", name, err)
		}
		e, err := m.Compile()
		if err != nil {
			return nil, fmt.Errorf("instrument: %s: %w", name, err)
		}
		if _, exists := out[e.Name]; exists {
			return nil, fmt.Errorf("instrument: %s redefines %q", name, e.Name)
		}
		out[e.Name] = e
	}
	return out, nil
}

// Compile turns a manifest into a registry entry.
func (m Manifest) Compile() (Entry, error) {
	if strings.TrimSpace(m.Name) == "" {
		return Entry{}, fmt.Errorf("manifest has no name")
	}
	if len(m.Kinds) == 0 {
		return Entry{}, fmt.Errorf("%s: manifest declares no kinds", m.Name)
	}
	kinds := make([]action.Kind, 0, len(m.Kinds))
	for _, k := range m.Kinds {
		kind := action.Kind(k)
		if !kind.Valid() {
			return Entry{}, fmt.Errorf("%s: unknown kind %q", m.Name, k)
		}
		kinds = append(kinds, kind)
	}
	rev := Reversibility(m.Reversibility)
	if !rev.Valid() {
		return Entry{}, fmt.Errorf("%s: unknown reversibility %q", m.Name, m.Reversibility)
	}
	if len(m.Argv) == 0 {
		return Entry{}, fmt.Errorf("%s: manifest has no argv", m.Name)
	}
	params := make(map[string]Param, len(m.Params))
	for name, p := range m.Params {
		kind := ParamKind(p.Kind)
		switch kind {
		case ParamString, ParamBool, ParamInt, ParamLines:
		case ParamEnum:
			if len(p.Values) == 0 {
				return Entry{}, fmt.Errorf("%s: enum parameter %q has no values", m.Name, name)
			}
		default:
			return Entry{}, fmt.Errorf("%s: parameter %q has unknown kind %q", m.Name, name, p.Kind)
		}
		params[name] = Param{
			Kind:        kind,
			Values:      p.Values,
			MaxLen:      p.MaxLen,
			Min:         p.Min,
			Max:         p.Max,
			Required:    p.Required,
			Destination: p.Destination,
		}
	}
	// Every placeholder must name a declared parameter or a built-in.
	for _, tok := range m.Argv {
		if !strings.HasPrefix(tok, "{") || !strings.HasSuffix(tok, "}") {
			continue
		}
		name := tok[1 : len(tok)-1]
		if name == "target" || name == "url" || name == "port" {
			continue
		}
		if _, ok := m.Params[name]; !ok {
			return Entry{}, fmt.Errorf("%s: argv references undeclared parameter %q", m.Name, name)
		}
	}
	return Entry{
		Name:          m.Name,
		Kinds:         kinds,
		Reversibility: rev,
		PrefersLane:   m.PrefersLane,
		Params:        params,
		Render:        m.render,
	}, nil
}

func (m Manifest) render(a action.Action) ([]string, error) {
	out := make([]string, 0, len(m.Argv)+2)
	for _, tok := range m.Argv {
		switch {
		case tok == "{target}":
			if m.RequiresPort && a.Target.Port == 0 {
				return nil, fmt.Errorf("%s requires an explicit target port", m.Name)
			}
			out = append(out, targetFor(a))
		case tok == "{port}":
			if a.Target.Port == 0 {
				return nil, fmt.Errorf("%s requires an explicit target port", m.Name)
			}
			out = append(out, strconv.Itoa(a.Target.Port))
		case tok == "{url}":
			out = append(out, urlFor(a))
		case strings.HasPrefix(tok, "{") && strings.HasSuffix(tok, "}"):
			name := tok[1 : len(tok)-1]
			p, ok := m.Params[name]
			if !ok {
				return nil, fmt.Errorf("%s: argv references undeclared parameter %q", m.Name, name)
			}
			raw, present := a.Params[name]
			if !present {
				if p.Required {
					return nil, fmt.Errorf("%s requires parameter %q", m.Name, name)
				}
				continue
			}
			switch ParamKind(p.Kind) {
			case ParamBool:
				b, _ := raw.(bool)
				if b && p.Flag != "" {
					out = append(out, p.Flag)
				}
			case ParamInt:
				f, _ := raw.(float64)
				if p.Flag != "" {
					out = append(out, p.Flag)
				}
				out = append(out, strconv.Itoa(int(f)))
			case ParamLines:
				s, _ := raw.(string)
				for _, line := range strings.Split(s, "\n") {
					if line == "" {
						continue
					}
					if p.Flag != "" {
						out = append(out, p.Flag)
					}
					out = append(out, line)
				}
			default:
				s, _ := raw.(string)
				if p.Flag != "" {
					out = append(out, p.Flag)
				}
				out = append(out, s)
			}
		default:
			out = append(out, tok)
		}
	}
	return out, nil
}

// targetFor is the host a tool should be pointed at. An explicit IP wins, so a
// resolver cannot move the request after the scope check.
func targetFor(a action.Action) string {
	if a.Target.IP != "" {
		return a.Target.IP
	}
	return a.Target.Host
}

// urlFor renders scheme://target:port plus the judged path. The path is a
// separate structured field, so a URL cannot smuggle a different host past the
// scope check; appending it here is what lets a recon rule address
// `/actuator/env` or `/?q=1` without a free-form URL parameter.
func urlFor(a action.Action) string {
	scheme := a.Target.Scheme
	if scheme == "" {
		scheme = "https"
	}
	u := scheme + "://" + authority(targetFor(a), a.Target.Port)
	if p := a.Target.Path; p != "" {
		if !strings.HasPrefix(p, "/") {
			u += "/"
		}
		u += p
	}
	return u
}

// Resolve looks an instrument up in a loaded set.
func Resolve(reg map[string]Entry, name string, k action.Kind) (Entry, error) {
	e, ok := reg[name]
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
