// Package approval records a human's consent.
//
// Two scopes exist because approval must not become the bottleneck that stops
// the work. An action grant is bound to one action's digest, so swapping the
// payload after approval is visible. A class grant covers a technique class for
// a time window — "exploitation is approved for this engagement until 18:00" —
// which is how a real engagement is authorized: by capability, not by
// keystroke. Both are recorded with an approver and an expiry, so neither is
// anonymous and neither is permanent.
package approval

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// Scope is what a grant covers.
type Scope string

const (
	// ScopeAction covers exactly one action, bound to its digest.
	ScopeAction Scope = "action"
	// ScopeClass covers a technique class for the engagement until it expires.
	ScopeClass Scope = "class"
)

// Grant is one recorded approval.
type Grant struct {
	Engagement   string    `json:"engagement"`
	Scope        Scope     `json:"scope"`
	ActionID     string    `json:"action_id,omitempty"`
	ActionDigest string    `json:"action_digest,omitempty"`
	Kind         string    `json:"kind,omitempty"`
	Host         string    `json:"host,omitempty"`
	By           string    `json:"by"`
	At           time.Time `json:"at"`
	ExpiresAt    time.Time `json:"expires_at"`
	Note         string    `json:"note,omitempty"`
}

// Store is an append-only grant file.
type Store struct{ path string }

// Open prepares the grant file's directory.
func Open(path string) (*Store, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return nil, fmt.Errorf("approval: %w", err)
	}
	return &Store{path: path}, nil
}

// Add appends a grant. The caller is responsible for having a real person
// behind By; the kernel can only record the claim, not verify the human.
func (s *Store) Add(g Grant) error {
	if g.By == "" {
		return fmt.Errorf("approval: a grant needs an approver")
	}
	if g.Scope == "" {
		g.Scope = ScopeAction
	}
	switch g.Scope {
	case ScopeAction:
		if g.ActionDigest == "" {
			return fmt.Errorf("approval: an action grant must name the action digest it approves")
		}
	case ScopeClass:
		if g.Kind == "" {
			return fmt.Errorf("approval: a class grant must name the technique class it approves")
		}
	default:
		return fmt.Errorf("approval: unknown scope %q", g.Scope)
	}
	if !g.ExpiresAt.After(g.At) {
		return fmt.Errorf("approval: expiry must be after the grant time")
	}
	b, err := json.Marshal(g)
	if err != nil {
		return fmt.Errorf("approval: %w", err)
	}
	f, err := os.OpenFile(s.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return fmt.Errorf("approval: %w", err)
	}
	defer f.Close()
	if _, err := f.Write(append(b, '\n')); err != nil {
		return fmt.Errorf("approval: %w", err)
	}
	return f.Sync()
}

// Find returns the last valid grant covering this action, or false.
func (s *Store) Find(engagement, actionID, digest, kind, host string, now time.Time) (Grant, bool) {
	f, err := os.Open(s.path)
	if err != nil {
		return Grant{}, false
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 16*1024), 1024*1024)
	var best Grant
	found := false
	for sc.Scan() {
		if len(sc.Bytes()) == 0 {
			continue
		}
		var g Grant
		if err := json.Unmarshal(sc.Bytes(), &g); err != nil {
			continue
		}
		if g.Engagement != engagement {
			continue
		}
		if !now.Before(g.ExpiresAt) {
			continue
		}
		switch g.Scope {
		case ScopeClass:
			if g.Kind != kind {
				continue
			}
			if g.Host != "" && g.Host != host {
				continue
			}
		default:
			if g.ActionID != actionID || g.ActionDigest != digest {
				continue
			}
		}
		best, found = g, true
	}
	return best, found
}
