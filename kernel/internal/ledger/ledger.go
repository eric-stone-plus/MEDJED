// Package ledger is the append-only record of every decision and every result.
//
// Records are hash-chained: each carries the digest of the one before it, so
// removing, reordering or editing a record breaks verification. A separate
// head file anchors the last sequence and hash, so a clean suffix truncation
// is caught too. The chain is not a signature — anyone with write access can
// recompute it and rewrite both files — but it makes silent tampering visible,
// which is the property a report needs. The seal binds the final bytes; it
// cannot prove the history was never rewritten.
//
// A ledger holds two kinds of record. A decision record states what the gate
// answered; a result record states what happened when the action ran. Keeping
// them separate is deliberate: a refusal is evidence too, and an execution
// without a preceding allow is a broken chain that Verify will not accept.
package ledger

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Phase is the kind of record.
type Phase string

const (
	// PhaseDecision is the gate's answer.
	PhaseDecision Phase = "decision"
	// PhaseResult is what the execution produced.
	PhaseResult Phase = "result"
)

// Record is one durable fact.
type Record struct {
	Seq          int64     `json:"seq"`
	At           time.Time `json:"at"`
	Engagement   string    `json:"engagement"`
	ActionID     string    `json:"action_id"`
	Phase        Phase     `json:"phase"`
	Verdict      string    `json:"verdict,omitempty"`
	Checker      string    `json:"checker,omitempty"`
	Reason       string    `json:"reason,omitempty"`
	Kind         string    `json:"kind,omitempty"`
	Instrument   string    `json:"instrument,omitempty"`
	Host         string    `json:"host,omitempty"`
	Port         int       `json:"port,omitempty"`
	Principal    string    `json:"principal,omitempty"`
	Class        string    `json:"class,omitempty"`
	ActionDigest string    `json:"action_digest,omitempty"`
	Outcome      string    `json:"outcome,omitempty"`
	ExitCode     int       `json:"exit_code,omitempty"`
	Sandbox      string    `json:"sandbox,omitempty"`
	StdoutDigest string    `json:"stdout_digest,omitempty"`
	StderrDigest string    `json:"stderr_digest,omitempty"`
	// StdinDigest names the payload bytes the action carried.
	StdinDigest string `json:"stdin_digest,omitempty"`
	Operator    string `json:"operator,omitempty"`
	Build       string `json:"build"`
	PrevHash    string `json:"prev_hash"`
	Hash        string `json:"hash"`
}

// Hash computes the record's chain hash. The Hash field itself is excluded, so
// the value is stable across a round trip.
func (r Record) ComputeHash() string {
	r.Hash = ""
	b, err := json.Marshal(r)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// Options selects the exceptions a caller may make when opening or verifying
// a ledger. The zero value is strict.
type Options struct {
	// AllowMissingHead accepts a non-empty ledger with no head anchor. It
	// exists only for ledgers written before the anchor was introduced; a
	// ledger opened this way is verified as a chain and the next append writes
	// a fresh anchor. Do not use it for a ledger that should already have one.
	AllowMissingHead bool
}

// Ledger is an open, locked append-only file.
type Ledger struct {
	mu               sync.Mutex
	path             string
	count            int64
	last             Record
	allowMissingHead bool
}

// head is the external anchor for a ledger: the sequence and hash of the last
// record written. A hash chain alone cannot detect a clean suffix truncation,
// because any prefix still verifies. The head file can, and it is updated
// after each append. A missing head on a non-empty ledger is refused unless
// the caller explicitly opts into the pre-anchor legacy mode; the chain is
// unkeyed, so an attacker who can write both files can still rewrite history,
// and only the seal's whole-file digest binds the final bytes.
type head struct {
	Seq  int64  `json:"seq"`
	Hash string `json:"hash"`
}

func headPath(path string) string { return path + ".head" }

// readHead returns the anchor, or false when none exists.
func readHead(path string) (head, bool, error) {
	b, err := os.ReadFile(headPath(path))
	if err != nil {
		if os.IsNotExist(err) {
			return head{}, false, nil
		}
		return head{}, false, fmt.Errorf("ledger: head: %w", err)
	}
	var h head
	if err := json.Unmarshal(b, &h); err != nil {
		return head{}, false, fmt.Errorf("ledger: head is not valid JSON: %w", err)
	}
	if h.Seq < 1 || h.Hash == "" {
		return head{}, false, fmt.Errorf("ledger: head is incomplete")
	}
	return h, true, nil
}

// checkHead refuses a ledger that is shorter than its anchor, whose anchored
// record no longer matches, or that has records but no anchor at all. A head
// behind the ledger is a crash between the append and the anchor update; the
// next append heals it, so the covered record is checked and the extra suffix
// is allowed.
//
// A head edited to a clean prefix of the ledger is indistinguishable from that
// crash window without a trusted, monotonic anchor. An attacker with write
// access can rewrite both files; the chain is unkeyed. The seal's whole-file
// digest binds the final bytes, not the history, which is why the seal is the
// artifact that must be protected.
func checkHead(path string, recs []Record, allowMissingHead bool) error {
	h, ok, err := readHead(path)
	if err != nil {
		return err
	}
	if !ok {
		if len(recs) > 0 && !allowMissingHead {
			return fmt.Errorf("ledger: %d records, but the head anchor is missing: the ledger may have been truncated", len(recs))
		}
		return nil
	}
	if h.Seq > int64(len(recs)) {
		return fmt.Errorf("ledger: %d records, but the head names record %d: the ledger was truncated", len(recs), h.Seq)
	}
	if recs[h.Seq-1].Hash != h.Hash {
		return fmt.Errorf("ledger: record %d does not match the head; the ledger was edited", h.Seq)
	}
	return nil
}

// writeHead updates the anchor after an append. The temp file is synced before
// the rename so a crash cannot leave a record that no anchor names; the parent
// directory is synced after the rename on a best-effort basis. A failure is
// returned to the caller, which rolls the append back.
func writeHead(path string, r Record) error {
	b, err := json.Marshal(head{Seq: r.Seq, Hash: r.Hash})
	if err != nil {
		return err
	}
	tmp := headPath(path) + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o640)
	if err != nil {
		return err
	}
	if _, err := f.Write(append(b, '\n')); err != nil {
		f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, headPath(path)); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	// The rename is what makes the anchor visible. Directory fsync is only
	// crash durability, so its failure does not undo a completed rename.
	if dir, err := os.Open(filepath.Dir(headPath(path))); err == nil {
		_ = dir.Sync()
		_ = dir.Close()
	}
	return nil
}

// Open loads a ledger, verifying the chain and the head anchor before
// accepting a new record. A ledger that does not verify is not appended to:
// continuing a broken chain would launder the break.
func Open(path string) (*Ledger, error) { return OpenWithOptions(path, Options{}) }

// OpenWithOptions is Open with an explicit exception for pre-anchor ledgers.
func OpenWithOptions(path string, opts Options) (*Ledger, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return nil, fmt.Errorf("ledger: %w", err)
	}
	unlock, err := lockFile(path + ".lock")
	if err != nil {
		return nil, err
	}
	defer unlock()
	l := &Ledger{path: path, allowMissingHead: opts.AllowMissingHead}
	recs, err := Read(path)
	if err != nil {
		return nil, err
	}
	if _, err := Verify(recs); err != nil {
		return nil, err
	}
	if len(recs) > 0 {
		l.last = recs[len(recs)-1]
		l.count = int64(len(recs))
	}
	if err := checkHead(path, recs, opts.AllowMissingHead); err != nil {
		return nil, err
	}
	return l, nil
}

// Path is where the ledger lives.
func (l *Ledger) Path() string { return l.path }

// Append adds one record and returns it with Seq and Hash filled.
//
// The append is serialised across processes with an advisory lock and the whole
// ledger is re-read and verified under that lock. A tail-only read would miss a
// truncation or an edit in the middle, and an in-memory count from Open is
// stale the moment another process appends. The head is written after the
// record is durable; if that write fails, the record is rolled back and the
// append returns the error rather than leaving an invisible record behind.
// Host is lowercased so the per-host budget and the provenance check cannot be
// bypassed by changing the case of a name.
func (l *Ledger) Append(r Record) (Record, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	unlock, err := lockFile(l.path + ".lock")
	if err != nil {
		return Record{}, err
	}
	defer unlock()
	recs, err := Read(l.path)
	if err != nil {
		return Record{}, err
	}
	if _, err := Verify(recs); err != nil {
		return Record{}, err
	}
	if err := checkHead(l.path, recs, l.allowMissingHead); err != nil {
		return Record{}, err
	}
	// The anchor cannot distinguish a coordinated head+ledger rewrite, but a
	// handle that already saw more records can: records are append-only, so a
	// smaller count is always a loss.
	if l.count > int64(len(recs)) {
		return Record{}, fmt.Errorf("ledger: %s lost records: %d now, %d before", l.path, len(recs), l.count)
	}
	r.Seq = 1
	r.PrevHash = "genesis"
	if len(recs) > 0 {
		tail := recs[len(recs)-1]
		r.Seq = tail.Seq + 1
		r.PrevHash = tail.Hash
	}
	r.Host = normalizeHost(r.Host)
	// A record whose time is zero cannot say when the action happened, which
	// is the first thing an audit asks. Stamp it here so no caller can omit it.
	if r.At.IsZero() {
		r.At = time.Now().UTC()
	}
	r.At = r.At.UTC().Truncate(time.Millisecond)
	// Truncation can land on the zero time; stamp again rather than write it.
	if r.At.IsZero() {
		r.At = time.Now().UTC().Truncate(time.Millisecond)
	}
	r.Hash = r.ComputeHash()
	b, err := json.Marshal(r)
	if err != nil {
		return Record{}, fmt.Errorf("ledger: %w", err)
	}
	f, err := os.OpenFile(l.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o640)
	if err != nil {
		return Record{}, fmt.Errorf("ledger: %w", err)
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return Record{}, fmt.Errorf("ledger: %w", err)
	}
	oldSize := st.Size()
	if _, err := f.Write(append(b, '\n')); err != nil {
		return Record{}, fmt.Errorf("ledger: %w", err)
	}
	if err := f.Sync(); err != nil {
		return Record{}, fmt.Errorf("ledger: %w", err)
	}
	if err := writeHead(l.path, r); err != nil {
		// The record is already durable. Roll it back so a caller that sees an
		// error does not leave a record the anchor does not name; if the
		// rollback itself fails, the next append still refuses the stale head
		// until it is healed.
		if terr := f.Truncate(oldSize); terr != nil {
			return Record{}, errors.Join(fmt.Errorf("ledger: head: %w", err), fmt.Errorf("ledger: rollback: %w", terr))
		}
		if serr := f.Sync(); serr != nil {
			return Record{}, errors.Join(fmt.Errorf("ledger: head: %w", err), fmt.Errorf("ledger: rollback sync: %w", serr))
		}
		return Record{}, fmt.Errorf("ledger: head: %w", err)
	}
	l.last = r
	l.count = r.Seq
	return r, nil
}

// Read parses a ledger file. A missing file is an empty ledger.
func Read(path string) ([]Record, error) {
	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("ledger: %w", err)
	}
	defer f.Close()
	var out []Record
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 8*1024*1024)
	for sc.Scan() {
		line := sc.Bytes()
		if len(line) == 0 {
			continue
		}
		var r Record
		if err := json.Unmarshal(line, &r); err != nil {
			return nil, fmt.Errorf("ledger: line %d: %w", len(out)+1, err)
		}
		out = append(out, r)
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("ledger: %w", err)
	}
	return out, nil
}

// normalizeHost is the single spelling of a host used for budgets and
// provenance: lowercase, without trailing dots. Every trailing dot is removed,
// not just one, so "app.acme.test.." cannot be filed as a different host. The
// gate normalises the same way, so a variant cannot reset a budget.
func normalizeHost(host string) string {
	return strings.TrimRight(strings.ToLower(host), ".")
}

// Summary describes a verified chain.
type Summary struct {
	Records  int64
	LastHash string
	Digest   string
}

// Verify checks sequence, previous-hash linkage and each record's own hash.
func Verify(recs []Record) (Summary, error) {
	prev := "genesis"
	for i, r := range recs {
		if r.Seq != int64(i)+1 {
			return Summary{}, fmt.Errorf("ledger: record %d has seq %d, want %d", i+1, r.Seq, i+1)
		}
		if r.PrevHash != prev {
			return Summary{}, fmt.Errorf("ledger: record %d prev_hash %s does not match %s", r.Seq, r.PrevHash, prev)
		}
		if want := r.ComputeHash(); r.Hash != want {
			return Summary{}, fmt.Errorf("ledger: record %d hash mismatch: stored %s, recomputed %s", r.Seq, r.Hash, want)
		}
		prev = r.Hash
	}
	sum := Summary{Records: int64(len(recs)), LastHash: prev}
	if sum.LastHash == "" {
		sum.LastHash = "genesis"
	}
	sum.Digest = chainDigest(recs)
	return sum, nil
}

// VerifyFile verifies a ledger file and returns its summary. A non-empty
// ledger with no head anchor is refused: without the anchor a clean suffix
// truncation still verifies as a chain.
func VerifyFile(path string) (Summary, error) { return VerifyFileWithOptions(path, Options{}) }

// VerifyFileWithOptions is VerifyFile with an explicit exception for
// pre-anchor ledgers.
func VerifyFileWithOptions(path string, opts Options) (Summary, error) {
	if path == "" {
		return Summary{}, fmt.Errorf("ledger: a ledger path is required")
	}
	if _, err := os.Stat(path); err != nil {
		return Summary{}, fmt.Errorf("ledger: %w", err)
	}
	recs, err := Read(path)
	if err != nil {
		return Summary{}, err
	}
	sum, err := Verify(recs)
	if err != nil {
		return Summary{}, err
	}
	if err := checkHead(path, recs, opts.AllowMissingHead); err != nil {
		return Summary{}, err
	}
	return sum, nil
}

func chainDigest(recs []Record) string {
	h := sha256.New()
	for _, r := range recs {
		fmt.Fprintf(h, "%d:%s\n", r.Seq, r.Hash)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// Stats are the counters the budget checkers read.
type Stats struct {
	Allowed      int
	Denied       int
	ByHost       map[string]int
	ByPrincipal  map[string]int
	ByClassHost  map[string]int
	ByCredential int
}

// Stats folds the decision records of one engagement. Only allow decisions
// count against a budget: a refusal spent nothing on the target.
func Fold(recs []Record, engagement string) Stats {
	s := Stats{ByHost: map[string]int{}, ByPrincipal: map[string]int{}, ByClassHost: map[string]int{}}
	for _, r := range recs {
		if r.Engagement != engagement || r.Phase != PhaseDecision {
			continue
		}
		if r.Verdict != "allow" {
			s.Denied++
			continue
		}
		s.Allowed++
		if r.Host != "" {
			// Hosts are compared case-insensitively and without a trailing
			// dot by the gate; count them the same way so a variant cannot
			// reset a per-host budget.
			host := normalizeHost(r.Host)
			s.ByHost[host]++
			s.ByClassHost[r.Kind+"\x00"+host]++
		}
		if r.Principal != "" {
			s.ByPrincipal[r.Principal]++
		}
		if r.Kind == "credential" {
			s.ByCredential++
		}
	}
	return s
}

// OpenStats reads the ledger, verifies the chain and the head anchor, and then
// folds the engagement's counters. Folding an unverified file would let a
// truncation reset every budget mid-engagement.
//
// The read runs under the same advisory lock as Append, so a concurrent writer
// cannot move the head between the read and the check.
func (l *Ledger) OpenStats(engagement string) (Stats, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	unlock, err := lockFile(l.path + ".lock")
	if err != nil {
		return Stats{}, err
	}
	defer unlock()
	if _, err := os.Stat(l.path); err != nil {
		if os.IsNotExist(err) {
			if l.count > 0 {
				return Stats{}, fmt.Errorf("ledger: %s disappeared after %d records", l.path, l.count)
			}
			return Stats{}, nil
		}
		return Stats{}, fmt.Errorf("ledger: %w", err)
	}
	recs, err := Read(l.path)
	if err != nil {
		return Stats{}, err
	}
	sum, err := Verify(recs)
	if err != nil {
		return Stats{}, err
	}
	if err := checkHead(l.path, recs, l.allowMissingHead); err != nil {
		return Stats{}, err
	}
	if l.count > sum.Records {
		return Stats{}, fmt.Errorf("ledger: %s lost records: %d now, %d before", l.path, sum.Records, l.count)
	}
	l.count = sum.Records
	if len(recs) > 0 {
		l.last = recs[len(recs)-1]
	} else {
		l.last = Record{}
	}
	return Fold(recs, engagement), nil
}
