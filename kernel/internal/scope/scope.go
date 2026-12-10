// Package scope answers one question: is this destination inside the
// engagement?
//
// Three rules make the answer trustworthy. Domain matching happens at a label
// boundary, so "example.com" never matches "notexample.com". An IP is checked
// against CIDRs directly, and when a name is present the name must also match —
// a resolved address that lands in scope does not launder an out-of-scope name.
// A matcher that cannot be evaluated is a compile-time error, not a silent
// never-match, because a scope entry that quietly matches nothing looks like
// protection and is not.
package scope

import (
	"fmt"
	"net"
	"strings"
)

// Kind is how a matcher decides.
type Kind string

const (
	KindCIDR   Kind = "cidr"
	KindDomain Kind = "domain"
	KindIP     Kind = "ip"
)

// Matcher is one compiled scope entry.
type Matcher struct {
	Source string
	Kind   Kind
	net    *net.IPNet
	ip     net.IP
	domain string // lower-case, no leading dot
}

// Compile turns a scope entry into a matcher.
func Compile(s string) (Matcher, error) {
	raw := strings.TrimSpace(s)
	if raw == "" {
		return Matcher{}, fmt.Errorf("empty scope entry")
	}
	low := strings.ToLower(raw)
	if strings.HasPrefix(low, "asn:") {
		return Matcher{}, fmt.Errorf("ASN scope entries are not implemented at v0; list the CIDRs instead")
	}
	if strings.Contains(raw, "/") {
		_, n, err := net.ParseCIDR(raw)
		if err != nil {
			return Matcher{}, fmt.Errorf("%q is not a CIDR: %w", raw, err)
		}
		return Matcher{Source: raw, Kind: KindCIDR, net: n}, nil
	}
	if ip := net.ParseIP(raw); ip != nil {
		return Matcher{Source: raw, Kind: KindIP, ip: ip}, nil
	}
	if strings.ContainsAny(raw, " :/\\") {
		return Matcher{}, fmt.Errorf("%q is neither an IP, a CIDR, nor a hostname", raw)
	}
	domain, ok := normalizeName(strings.TrimPrefix(low, "."))
	if !ok {
		return Matcher{}, fmt.Errorf("%q has an empty label", raw)
	}
	if !strings.Contains(domain, ".") {
		return Matcher{}, fmt.Errorf("%q is not a fully qualified hostname", raw)
	}
	return Matcher{Source: raw, Kind: KindDomain, domain: domain}, nil
}

// normalizeName lowercases a hostname and removes every trailing dot. It
// reports false when the result is empty or contains an empty label: a name
// like "a..example.com" is not a spelling the matcher should accept, because
// some resolvers collapse repeated dots.
func normalizeName(name string) (string, bool) {
	host := strings.ToLower(strings.TrimRight(name, "."))
	if host == "" {
		return "", false
	}
	for _, label := range strings.Split(host, ".") {
		if label == "" {
			return "", false
		}
	}
	return host, true
}

// MatchName reports whether a hostname is inside this matcher.
func (m Matcher) MatchName(name string) bool {
	host, ok := normalizeName(name)
	if !ok {
		return false
	}
	switch m.Kind {
	case KindDomain:
		if host == m.domain {
			return true
		}
		// Label boundary: require a dot before the suffix.
		return strings.HasSuffix(host, "."+m.domain)
	case KindIP:
		ip := net.ParseIP(host)
		return ip != nil && m.ip != nil && ip.Equal(m.ip)
	case KindCIDR:
		ip := net.ParseIP(host)
		return ip != nil && m.net != nil && m.net.Contains(ip)
	}
	return false
}

// MatchIP reports whether an address is inside this matcher.
func (m Matcher) MatchIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	switch m.Kind {
	case KindCIDR:
		return m.net != nil && m.net.Contains(ip)
	case KindIP:
		return m.ip != nil && m.ip.Equal(ip)
	case KindDomain:
		// A domain entry says nothing about a bare address. Refusing is the
		// safe answer: an address that no name vouches for is not in scope.
		return false
	}
	return false
}

// Verdict is the result of evaluating a destination.
type Verdict struct {
	Allowed bool
	// Rule is the entry that decided.
	Rule string
	// Reason is a short sentence.
	Reason string
}

// Evaluate decides a destination against include and exclude sets.
//
// Both the name and the address must be covered by some include entry, and
// neither may be covered by an exclude entry. Requiring both is what stops a
// DNS answer from moving a request out of scope after the judgement.
func Evaluate(include, exclude []Matcher, name string, ip net.IP) Verdict {
	nameCovered := false
	for _, m := range include {
		if m.MatchName(name) {
			nameCovered = true
			break
		}
	}
	ipCovered := false
	if ip != nil {
		for _, m := range include {
			if m.MatchIP(ip) {
				ipCovered = true
				break
			}
		}
	}
	// A name that parses as an IP is covered by the IP path; require the
	// matching half only when it is meaningful.
	nameIsIP := name != "" && net.ParseIP(name) != nil
	switch {
	case name == "" && ip == nil:
		return Verdict{Allowed: false, Reason: "no destination to judge"}
	case name == "":
		if !ipCovered {
			return Verdict{Allowed: false, Reason: "address is not covered by any include entry"}
		}
	case nameIsIP:
		if !ipCovered {
			return Verdict{Allowed: false, Reason: "address is not covered by any include entry"}
		}
	default:
		if !nameCovered {
			return Verdict{Allowed: false, Rule: name, Reason: "host is not covered by any include entry"}
		}
		if ip != nil && !ipCovered {
			return Verdict{Allowed: false, Rule: name, Reason: "host resolves to an address no include entry covers"}
		}
	}

	for _, m := range exclude {
		if m.MatchName(name) {
			return Verdict{Allowed: false, Rule: m.Source, Reason: "host matches an exclude entry"}
		}
		if ip != nil && m.MatchIP(ip) {
			return Verdict{Allowed: false, Rule: m.Source, Reason: "address matches an exclude entry"}
		}
	}
	return Verdict{Allowed: true, Reason: "inside scope"}
}
