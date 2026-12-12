# Architecture

Medjed is a governed action engine for authorized security testing. Every
target action passes one gate before it runs, and every decision and result is
written to a hash-chained ledger that a third party can re-verify. The scanning
and exploitation work is done by commodity instruments; medjed supplies the
authorization boundary and the record around them. It does not ship an
autonomous agent loop: the calling session owns the loop and the human decision,
while medjed owns the gate, the typed boundary, the runner, the ledger, the
seal, and the recording proxy.

## 1. Trust boundary

The kernel is the only component that loads the rules of engagement (RoE),
evaluates the gate, renders argv, starts a target-facing process, writes the
ledger and seal, and runs the proxy. Everything else is outside that boundary
by construction, including the calling agent. A request that claims
`requested_by: "operator"` is recorded, not believed.
```
 host agent ── CLI JSON / MCP ──► medjed kernel (Go, stdlib only)
                                  RoE → gate → argv → sandbox runner
                                   │       │           │
                                   │       └─► ledger ─┴─► seal
                                   └─ proxy (HTTP/CONNECT) ─┐
 Python engines ── exec ───────────┘                        │
 instrument child ◄─────────────────────────── Causeway ────┘
```

The command surface includes `roe validate`, `check`, `exec`, `grant`, `ledger
verify`, `seal`, `seal verify`, `proxy`, the four engines, `claim`, `egress`,
`mcp`, and `doctor`. Exit codes are part of the contract: `0` allow/success, `1`
kernel or instrument error, `2` usage, `3` denied, `4` approval required. A
denial is a decision, not a crash, and it is recorded.

## 2. The typed action

An action names an engagement, an instrument, one kind from the closed
vocabulary (`probe`, `scan`, `verify`, `credential`, `exploit`, `privesc`,
`lateral`, `exfiltrate`), a structured target, typed parameters, optional stdin,
the caller, an optional destructive class, and an optional principal. Unknown
JSON fields are refused, so a typo cannot silently disable a check.

There is no field for a shell string, `extra_args`, or a free-form command
line. Parameters are typed (`string`, `bool`, `int`, `enum`, `lines`) and
bounded; the kernel renders argv itself. Raw bytes that an instrument needs — a
request, a body, a binary blob — travel on stdin, never in argv, up to 8 MiB.
The action digest covers the typed fields and the stdin bytes, so an approval
cannot be moved to a different payload.

The target is structured, not a URL blob. A URL parameter declared with
`destination: true` is judged against the same scope and port policy as the
target. The gate does not resolve DNS: a hostname action must carry the resolved
address in `target.ip`, so the address that was judged is the one the action
names.

## 3. The gate chain

`medjed exec` loads the RoE, decodes the action, resolves the instrument,
validates parameters, renders argv, opens the ledger, and runs the chain in this
order: ledger present; authorization window; scope for the target and every
destination parameter; technique enabled and under its per-host cap; provenance
(recorded `verify` before exploit/privesc/lateral, when required); port allowed;
destructive class allowed; action, host, and principal budgets; concurrency
slots; identity lane; approval. A later checker may only narrow what an earlier
one allowed, never widen it.

Deny dominates: the first denial is returned even if a later checker would have
asked for approval. Approval is last because it is the most expensive human step
and should not be requested for an action that already fails scope or budget.
Budgets and caps are read from the ledger, not process memory, so a retry, a
resumed session, or a second process sees the same spend. Concurrency is
enforced by acquiring a per-engagement slot before execution and releasing it
when the process exits.

## 4. Rules of engagement

An RoE is a JSON document, schema version 1, compiled once per invocation and
identified by its SHA-256 digest. It contains the engagement (id, client,
authorization reference, operator, time window, timezone; the id names the
ledger file); scope (CIDR, single-IP, or fully qualified hostname includes and
excludes, matched at a label boundary so `example.test` does not match
`notexample.test`, with exclusions winning; ASN entries are refused at v0; port
policy supports allow, deny, and `deny_all_else`; redirect and crawl-depth limits
also live here); techniques (per-kind `enabled`, `requires_approval`,
`max_per_host`, `require_prior_verify`, with a missing kind disabled); budgets
(total actions, requests per host, credential attempts per principal, concurrent
actions, lockout awareness); destructive classes (`default_deny`, allowed,
denied); identity (`require_lane`, lane classes — the kernel tests whether the
control socket answers, not the route a tool's traffic takes); evidence capture,
retention, and seal expectations (retention is a policy field, not an automatic
deletion job); approvals (who, channel, TTL; a grant is bound to one action
digest or covers a technique class for a host and window); and append-only
amendments with author, time, and reason.

The document cannot change itself. The kernel loads it once, compiles it, keeps
the digest, and records that digest in the seal. A change after the fact is a
different document and a different digest.

## 5. Instruments

An instrument is declared as data. A manifest names the instrument, the kinds it
serves, its reversibility (`read`, `write`, or `destructive`), whether it prefers
the egress lane, whether it requires an explicit port, its typed parameters, and
its argv template. Placeholders may reference only declared parameters or the
built-in `target`, `url`, and `port` values. A manifest that references an
undeclared parameter, an unknown kind, or a duplicate name refuses the whole
load: a half-loaded toolkit that silently lacks a tool is worse than a loud
failure.

The shipped set is 63 JSON manifests plus four compiled-in entries (`nmap`,
`httpx`, `nuclei`, `hydra`), for 67 instrument names. Manifests add tuned
variants under distinct names; a manifest may not redefine a built-in. Medjed
ships manifests, not tool binaries, and does not relicense upstream tools. See
`INSTRUMENTS.md`. `prefers_lane` is advice recorded in the decision and result;
it never gates on its own, because only the RoE can require the egress plane.

## 6. Ledger and seal

The ledger is append-only JSONL, one file per engagement. It holds decision
records (what the gate answered, with checker, reason, action digest, instrument,
host, port, principal, class, and build) and result records (outcome, exit code,
sandbox, and content-addressed digests for stdin, stdout, and stderr). Each
record carries a sequence number, the previous record's hash, and its own
SHA-256 chain hash.

A separate `.head` file anchors the last sequence and hash. The head detects a
clean suffix truncation: a prefix of a valid chain still verifies on its own, but
it no longer matches the anchor. An append re-reads and verifies the whole chain
under an advisory file lock, writes the record, fsyncs it, then updates the head
atomically; if the head write fails, the record is rolled back. A refusal is
evidence too: the kernel appends the decision record before it runs an action,
but ledger verification checks the hash chain and head anchor, not
decision/result ordering; a result without a decision is a writer defect, not a
verification failure.

The seal is a manifest over the final ledger bytes. It records the ledger
basename, whole-file SHA-256, record count, final chain hash, engagement, RoE
digest, optional proxy-index digest, seal time, kernel build, and a metadata
digest over those fields. Verification recomputes the file digest, re-verifies
the chain and head, checks the count and tail, checks that every record belongs
to the named engagement, and checks the proxy index when one is bound. A ledger
appended to after sealing, an edited manifest, or a truncated ledger fails. The
chain and seal are tamper-evident, not signed: an attacker who can rewrite the
ledger and head can recompute the chain; the seal binds final bytes, not history.

## 7. Sandboxed runner

The runner executes an already-approved argv and never decides anything. It
builds a minimal environment (`PATH`, a scratch `HOME`, `TMPDIR`, `LANG`), runs
in a scratch directory, and captures each stream with a 16 MiB cap. Truncation
is recorded rather than hidden. Zero timeout means no deadline, because a
full-range scan may legitimately run for hours. When `bwrap` is available, the
runner uses bubblewrap with `--die-with-parent`, `--new-session`, `--unshare-pid`,
`--unshare-ipc`, `--unshare-uts`, a read-only bind of `/`, a tmpfs `/tmp`, a
writable bind of the scratch directory, `--proc`, and `--dev`. This isolates the
filesystem view and the process/IPC/UTS namespaces. It does not create a network
namespace, because instruments need target access; network reachability is
governed by the gate and, when configured, the egress plane. The runner records
`sandbox: "bwrap"` or `"none"` in every result (and `"sandbox-exec"` on macOS,
below), and an unsandboxed run requires an explicit opt-in.

On macOS, where bubblewrap does not exist, the runner falls back to
`sandbox-exec` with a generated SBPL profile that is default-allow and denies
`file-write*` everywhere except the scratch directory and `/dev`. Reads, process
execution, network access, and `mach-lookup` (needed for TLS trust evaluation)
stay available. That is write containment, not the namespace isolation
bubblewrap provides: the process keeps the host PID and IPC view. macOS is
not a supported platform; the fallback is kept in the tree without a support
commitment. The result records `sandbox: "sandbox-exec"` so a reader can tell
the two apart, and an explicit internal bwrap request still fails on a host
without bubblewrap rather than silently downgrading.

## 8. Recording proxy

**Plain HTTP** accepts absolute-form `http://` requests only. It judges the
engagement window, the hostname by name, every resolved address, every CNAME
target in the chain (up to eight hops), and the port policy before opening a
socket. It then dials the address it judged, not a name that DNS might answer
differently on a second lookup, and preserves the original `Host` header.
**HTTPS** uses `CONNECT`: the same scope and port rules are judged, the judged
address is dialed, and only metadata and byte counts are recorded. TLS is not
decrypted and the proxy is not a man-in-the-middle. Every exchange writes an
intent to a write-ahead log before any byte leaves the proxy, then one JSON line
to the append-only index. Bodies go to the content-addressed evidence store; the
index names them by digest. The index redacts `Authorization`,
`Proxy-Authorization`, `Cookie`, and `Set-Cookie` values and records every other
header, URL, and body verbatim, so the index and the evidence store are sensitive
artifacts. The engagement's `ends_at` cuts an in-flight response or tunnel and
marks `deadline_hit`. An `--upstream` proxy is refused for both paths: the
upstream would dial the target itself, outside the scope check and the dial-time
re-check. Denials are recorded with their reason.

## 9. Python engines

The four engines are Python 3.11+ packages that use only the standard library.
They never open a target socket and never build argv. Recon, spend, and
deep-dive call
`medjed exec --roe ROE --action - --ledger DIR --evidence DIR` (plus optional
approval, lane, and timeout flags) with a typed action document and treat the
exit contract as authoritative. The action JSON goes to stdin. Exit `3`/`4` is a
denial or an unmet approval and is surfaced as a typed error. Exit `1` with a
valid result means the instrument failed; the engine records an oracle failure
rather than pretending the action did not happen. Intel is read-only and does
not call `medjed exec`.

**Recon** is the breadth engine: 48 rules, 30 parsers, and a six-beat loop of
observe, merge, verify, replan, gate, and report. Rules render typed actions, the
kernel executes them, parsers turn stdout into assets, services, findings, and
hypotheses, and the graph is checkpointed so a crash can resume without repeating
an observation. Ordering is stable by rule id, asset key, and priority; redaction
runs before state, findings, and reports are written. Redirect following is
confined to fixed-argv instruments; the kernel does not enforce `max_redirects`
for a custom instrument that declares its own redirect flag.

**Spend** is a credential planner, not a brute-force loop. It removes pairs
already recorded, caps each principal at the rule's budget, and emits
`spend-hydra` actions. Hits and lockout phrases are parsed as evidence; an HTTP
clean summary is `unknown`, not a miss, because a blocked or rate-limited service
looks like an exhausted one. State is keyed with HMAC-SHA-256 using a per-state
0600 key; private list files are written 0600 for one execution and
zero-overwritten and unlinked afterwards.

**Intel** is read-only with respect to targets. It queries local JSONL indexes
for CVE, PoC, technique, fingerprint, and law lookups and exposes five MCP tools:
`lookup_product`, `cve_get`, `exploit_search`, `prioritize`, and
`advisory_search`. Live mode can query public vulnerability feeds and a local
`searchsploit`; offline is the default and a constructor-level ceiling cannot be
overridden per call. It does not call `medjed exec`.

**Deep-dive** is a deterministic phase machine over a reviewed template corpus.
It matches templates against the current topology, renders one typed action per
template, executes through `medjed exec`, extracts the oracle, and emits only
documented topology fields. It never calls an LLM. `DEEPDIVE.md` describes the
phases, the six closed benchmark nodes, the template contract, and `advise`.

## 10. Egress

Causeway is vendored under `egress/` as the optional data plane: a separate Rust
project with its own MIT license and NOTICE, kept as a vendored tree rather than
reimplemented. The kernel talks to its Unix control socket for status, switch,
probe, reload, and event queries. The RoE's identity section decides whether an
engagement requires the lane; the kernel records the lane check, not the exit
address, because a reachable control socket is the only fact it can establish.

## 11. Benchmark lab

The benchmark is a disposable, deliberately vulnerable two-network range. A
foothold host is reachable from the attacker host; a victim host is reachable
only through the foothold. The runner installs a scoped nftables guard so the
host cannot reach the inner subnet directly, brings the case up with rootful
Podman, runs `medjed deepdive`, and scores a node only when three facts agree:
the engine report has an `oracle_ok` step for that node; the ledger has an
executed result for the action id; and the record's `stdout_digest` resolves to
an evidence blob whose bytes hash back to the digest. A names-only or fabricated
stdout claim scores zero. The runner asserts every expected node, verifies the
ledger, creates a seal, and verifies it. Coverage is reported as declared
templates versus templates validated by an oracle-confirmed lab episode; the two
counts are never merged. `DEEPDIVE.md` describes the lab, the cases, and the
scoring rules. The ledger is the durable state, so a process can be retried, a
session resumed, and a different session can pick up the same engagement:
budgets, provenance, and history come from the ledger, not process memory.
`IMPLEMENTATION.md` lists the shipped-versus-known-limits matrix. Medjed is
licensed under AGPL-3.0. The vendored egress tree and the vendored payload
corpus keep their own upstream licenses; see `ABSORPTION.md` and
`INSTRUMENTS.md`.
