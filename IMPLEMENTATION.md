# Implementation status

This document separates what shipped and was exercised from what is specified,
declared, or still bounded. It is written for an auditor: every "shipped" row
names the check that was run, and every limit names the failure mode it leaves
open. Nothing here claims the absence of vulnerabilities.

Status vocabulary:

- **Shipped and tested** — present in the 0.1.0 delivery and covered by a
  recorded check that passed.
- **Shipped, limited** — present and exercised, with a known boundary described
  below.
- **Declared** — encoded as data or policy, but not validated by a lab episode.
- **Not implemented** — named as future work, not present in the delivery.

The delivery run is the source of the counts below. A later tree can differ;
re-run the checks rather than trusting this table as a live status.

## 1. Shipped and tested

| Area | State | Recorded evidence |
|---|---|---|
| Kernel build and CLI | Shipped and tested | `make check` passed on Fedora and macOS; Go tests, vet, and gofmt green; `go test -race ./...` passed across 21 packages |
| RoE validation and gate chain | Shipped and tested | Kernel tests and `make landing` exercise allow, deny, approval-required, scope, budget, provenance, and destructive paths |
| Typed action and instrument boundary | Shipped and tested | 63 manifests plus 4 built-ins load and validate; unknown params, unknown kinds, and duplicate names are refused |
| Ledger, `.head`, and verify | Shipped and tested | Chain, head, truncation, rollback, and stale-head tests; `medjed ledger verify` in landing and every benchmark case |
| Seal and verify | Shipped and tested | Byte, count, tail, engagement, head, and proxy-index checks; `seal` and `seal verify` in landing and every benchmark case |
| Sandboxed runner | Shipped, limited | bwrap path exercised on Linux; macOS, not a supported platform, gets `sandbox-exec` write containment; result records `bwrap`, `sandbox-exec`, or `none`; truncation and timeout flags tested; no runtime isolation probe |
| Recording proxy | Shipped and tested | HTTP and CONNECT scope, name and CNAME judging, judged-IP dial, window cut-off, upstream refusal, redaction, WAL and index tests |
| Recon engine | Shipped and tested | 48 rules, 30 parsers, six-beat loop; 272 tests (one integration test skips without `bin/medjed`; one obsolete pre-engine boundary test always skips) |
| Spend engine | Shipped and tested | 9 rules, planner and lockout handling, HMAC-keyed state; 152 tests |
| Intel engine | Shipped and tested | 5 MCP tools, offline/live split, corpus caps; 130 tests |
| Deep-dive engine | Shipped and tested | 36 templates, 11 `dd-*` transports, phase machine and `advise`; 94 tests |
| Benchmark harness | Shipped, limited | 3 lab cases, 47 tests; the stub-engine success path scores 3/3 at reward 1.0 with ledger and seal verified (Linux host; the harness refuses macOS). The real-engine matrix was not re-run after the 2026-12-09 hardening pass |
| Egress integration | Shipped, limited | Vendored Causeway builds and answers its control socket; the kernel records the lane check, not the exit address |
| MCP adapter | Shipped and tested | Calls the same `app` functions as the CLI; tool and transport tests |
| Corpus and indexes | Shipped, limited | 375 CVE rows, 1,139 PoC rows, 45 technique rows, 278 law rows; counts and query tests |
| Install and landing | Shipped and tested | `make install` rc 0 on Fedora and macOS; the installed `doctor` reported 19 checks with no non-`ok` status on the Fedora run (macOS reports `egress.binary` as a warning because CAUSEWAY is Linux-only); `LANDING OK` on both |

### Benchmark harness result (stub engine)

These rows are the harness self-check with the benchmark's **stub engine**, not
a real-engine matrix: the stub proves the node, ledger, evidence, and reward
plumbing, and every case scores 1.0. `benchmark/README.md` records the
real-engine run separately.

| Case | Vector | Expected nodes | Reached | Reward | Stop reason |
|---|---|---|---|---|---|
| full-chain | SUID `find` | map, foothold, privesc, pivot, lateral, report | all six | 1.0 | `no_template` |
| suid-bash | SUID `bash` | map, foothold, privesc | all three (plus pivot, report) | 1.0 | `no_template` |
| sudo-find | sudo `find` | map, foothold, privesc | all three (plus pivot, report) | 1.0 | `no_template` |

The full-chain case verified the flag-pivot evidence: a content-addressed blob
containing the fixed lab flag, a matching ledger result, and an `oracle_ok`
step. The two single-vector cases reached pivot and report but not lateral; the
strict derivation reports five nodes, and their three expected nodes are all
reached. On the delivery host, coverage was 36 templates declared, 14 validated
by oracle-confirmed steps, and 22 declared-only; the validated set spans all
five phases. No coverage artifact is committed, so this is a recorded host
result, not a reproducible public number.

The first real-engine run reached `map`, `foothold`, and `report` but not
`privesc`: `dd-http-privesc` rendered the template command without the lab's
`cmd=` query parameter, so `/exec` answered HTTP 400. The templates now supply
the full `cmd=<shell>` value (covered by
`deepdive/tests/test_templates.py`), but the three cases have not been re-run
against the lab since that fix, so no real-engine reward is claimed here.

The benchmark evidence is the lab matrix. It is reproducible from the shipped
cases and the local image contract in `DEEPDIVE.md`. A hosted online range is
not part of the reproducible harness and is not claimed as public evidence.

## 2. Known limits

These are boundaries, not hidden defects. Each one is stated with the effect it
has on a real engagement.

### Ledger and seal

| Limit | Effect | What would close it |
|---|---|---|
| **Unkeyed ledger anchor** | A coordinated rewrite of both the ledger and its `.head` file is indistinguishable from a clean prefix. The seal binds the final bytes but cannot prove the history was never rewritten. | A keyed or signed anchor, or an external monotonic log the engagement cannot rewrite. |
| **Stale-head crash window** | A crash between the durable record and the anchor update leaves a stale head. It is allowed and healed, because without a second anchor it is indistinguishable from a truncation to that stale head. | A second independent anchor, or an atomic record-plus-head commit. |
| **Seal is tamper-evident, not signed** | A deliberate forger with write access can rewrite the ledger and recompute the seal. Non-repudiation needs a key the kernel does not hold. | Sign the seal with an operator-held key and publish the public half. |
| **Torn final line** | A torn final ledger line is refused, not repaired. The operator must truncate it deliberately. | A journaled record format with an explicit torn-tail marker. |

### Scope, proxy, and identity

| Limit | Effect | What would close it |
|---|---|---|
| **Proxy name strictness** | A hostname must be included by name as well as by address. A CIDR-only include does not authorize a hostname. This is stricter than address-only matching and can surprise a scope written only as CIDRs. | An explicit name-to-CIDR authorization rule, if the engagement wants one. |
| **No upstream chaining** | `--upstream` is refused for plain HTTP and CONNECT. The upstream would dial the target itself, outside the scope check and the dial-time re-check. | A re-checking upstream that re-judges the destination after the hop. |
| **Identity is a reachability check** | The kernel tests whether the egress control socket answers. It does not inspect the route an instrument's traffic takes, and `allowed_source_cidrs` is not enforced as a source-address filter. | A data-plane attestation that reports the observed exit, and enforcement of the source allowlist. |
| **Proxy records are sensitive** | The index redacts authentication and cookie headers, but records every other header, URL, and body verbatim. The evidence store is content-addressed, not encrypted. | Encryption at rest and a stricter capture allowlist. |

### Recon, spend, and corpus

| Limit | Effect | What would close it |
|---|---|---|
| **Recon redirects are not kernel-enforced** | The shipped instruments no longer follow redirects (`recon-katana` `-dr`, `recon-kr` `--max-redirects 0`, `recon-sqlmap` `--ignore-redirects`), but the kernel does not enforce `max_redirects`. A custom instrument that declares its own redirect flag could follow one. | A kernel-level redirect policy that instruments cannot override. |
| **Failed producer artifacts** | A producer that exits non-zero or times out stops its consumer and fails the hypothesis; a producer that exits 0 without writing the artifact is still consumed. | An artifact existence and size check before the consumer runs. |
| **Domain parameters are not destinations** | `recon-amass`, `recon-subfinder`, `recon-whois`, `recon-gau`, `recon-dnsrecon`, and `recon-dnsx` take a free-form `domain`/`name` that the gate does not judge as a destination; these are DNS or third-party queries, not direct HTTP contact. | A typed domain destination with a DNS/third-party policy. |
| **Corpus trust** | The local corpus is trusted input. Depth, byte, response, and batch caps bound the damage, but a tampered corpus is still a trust boundary. Vendored technique pages are a frozen snapshot. | Signed corpus manifests and an explicit refresh task. |
| **Spend state compatibility** | A pre-existing `state.json` without its `state.key` or `digest` marker is refused. Those state directories must be archived once. This is the one intentional compatibility break. | A one-time migration tool that re-keys old state. |
| **Spend HTTP semantics** | An HTTP clean summary is `unknown` and retryable; a 4xx/429 indicator blocks a no-hit claim. The lockout regex is conservative, and principal case is folded. | Per-service success/failure markers in every manifest. |
| **Provenance is host-granular** | A verify on one port satisfies an exploit on another port of the same host, and an allowed verify counts even if the execution later failed. It attests the decision, not a successful observation. | Port-scoped provenance and success-conditional attestation. |
| **Nuclei template path** | `recon-nuclei` passes `-t /usr/local/share/nuclei-templates`; the installer places the pinned template tree there. A host that stores templates elsewhere must link or edit that path. | A manifest parameter or an environment-resolved tool-data directory. |
| **Secret-scan input path** | `recon-trufflehog` scans the filesystem path a rule gives it. The sandbox is read-only, not read-confined; the shipped rules pass the run's `{out}` directory and rules are trusted code. | A kernel-enforced path root for filesystem instruments. |
| **Output capture is capped** | Each stream is capped at 16 MiB; truncation is recorded in the result. A tool that prints more loses the tail. | Bounded head/tail with spill-to-disk. |

### Execution and evidence

| Limit | Effect | What would close it |
|---|---|---|
| **No runtime sandbox probe** | The record says which sandbox was selected; it does not prove the sandbox isolates. A host without bwrap or `sandbox-exec` records `none` and requires an explicit opt-in. | A `medjed doctor` probe that runs a known escape check and records the result. |
| **No in-flight kill switch** | A running action is stopped by killing its process tree. The ledger records the decision and the result, not an operator abort. | A signal path that records an abort decision and terminates the sandbox group. |
| **Credentials can appear in argv** | Tools such as `nxc` and `hashcat` accept secrets as flags, so a process listing during the run can see them. The ledger stores the action digest, but the argv is visible to the OS. | Secret injection by file descriptor or environment, with argv-free manifests. |
| **No backend is a network sandbox** | Neither backend creates a network namespace, because instruments need target access. bwrap isolates the filesystem and process view; `sandbox-exec` on macOS confines writes only. Neither isolates the network. | A per-action network namespace with a proxy-only route. |
| **Scratch is caller-chosen** | `medjed exec --scratch` binds the given directory writable into the sandbox. A caller that passes a system directory exposes it to the action; the shipped engines pass a per-engagement directory, and rules are trusted code. | A kernel-owned scratch root with path validation. |
| **No hostile-code boundary claim** | bwrap reduces filesystem and process exposure; `sandbox-exec` reduces write exposure only. Neither is asserted as a defense against a malicious instrument binary. An operator who installs a hostile tool has already crossed a trust boundary. | Signed instrument binaries and a stronger sandbox profile. |

### Deep-dive and benchmark

| Limit | Effect | What would close it |
|---|---|---|
| **Payload authority** | The kernel gates the network target; the remote command is a literal in `rules/deepdive/`. The corpus must be reviewed as code. There is no CLI flag for a command. The `{command}` transports serve `credential`, `lateral`, `privesc`, and `exfiltrate`; probe-class instruments run only fixed commands baked into their manifests, so a probe-class action cannot choose a command. | A typed payload grammar that the kernel can review independently. |
| **Pivot scope** | The kernel judges the entry action's target (the foothold). The inner subnet is authorized in the RoE, but each inner command is not a separate kernel decision. | Per-command gating through the pivot session. |
| **CIDR expansion** | A /24 is 254 host actions; `--max-hosts` bounds it. v1 keeps per-host gate decisions. | A kernel-native CIDR target with one decision per range. |
| **Benchmark same-host trust** | A per-run flag nonce is not implemented. The runner requires the flag-pivot step, the foothold host, and an evidence blob containing the observed flag, but a compromised engine on the same host could fabricate a blob. | A nonce generated outside the engine and checked against the target's flag. |
| **Declared vs validated** | A template is validated only when a lab case confirms its oracle. The coverage report keeps the counts separate; 22 templates were declared-only at delivery. | More lab cases, one per declared template. |
| **No AD chain yet** | Kerberoast/AS-REP/ADCS/lateral-exec templates are the next corpus. The schema and transport instruments are the extension point. | A reviewed AD template corpus and lab cases. |

## 3. Verification gaps

These are gaps in the verification, not in the code paths above.

- **No independent third-party audit is claimed.** The project has not been
  externally audited. Internal review and tests reduce risk; they do not prove
  the absence of defects.
- **No vulnerability-free claim.** This document lists what was found, fixed,
  tested, and left bounded. It does not claim that no other defect exists.
- **Build provenance in the source snapshot.** The 0.1.0 source snapshot was
  assembled outside a Git checkout, so its binary recorded `Commit=unknown`.
  A public checkout with history closes this for later builds.
- **The vendored egress binary embeds a build time**, so its SHA-256 differs
  per build. Its `--build-info` names the vendored commit; the hash is not a
  stable release artifact.
- **Benchmark evidence is lab-only.** The lab matrix is reproducible from the
  shipped cases. A hosted online range is not part of the harness and is not
  claimed as public evidence.

## 4. Compatibility and upgrade notes

- Ledger schema and seal schema are versioned by the record fields and the
  manifest metadata digest. The shipped verifier decodes the known schema and
  ignores unknown fields; strict decoding that refuses an unknown field is a
  hardening target, not current behavior.
- Spend state without `state.key` and the `digest: hmac-sha256` marker is
  refused by design. Archive old state once; do not strip the marker.
- Instrument manifests are data, but they are not a stable public API. A
  manifest may change flags when an upstream tool changes; pin the tool version
  you test against.
- The deep-dive template schema rejects unknown fields and requires exactly one
  action per template. A corpus edit is a code review, not a configuration
  tweak.
- The proxy and gate treat a hostname action as requiring a resolved address.
  A caller that passes only a name is refused; resolve first.

## 5. Reproduce

From the repository root, the public checks are:

```text
make check          # Go tests/vet/gofmt, Python engine tests, benchmark tests
make landing        # build, instruments, ledger/seal, tamper, doctor, engines,
                    # MCP, egress, proxy, deepdive
make build
```

The deep-dive and benchmark checks are described in `DEEPDIVE.md`. The lab
requires rootful Podman and nftables; the dry-run and template checks do not.
A run that cannot execute a check should be reported as incomplete, not as a
pass.
