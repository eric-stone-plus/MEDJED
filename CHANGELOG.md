# Changelog

Notable changes to this public repository. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). The version is the `VERSION` file; the kernel, engines, rules, instruments, and documentation are released together.

## [Unreleased]

## [0.1.0] - 2026-12-10

First public snapshot.

### Added

- **Kernel** (`kernel/`, module `medjed.dev/kernel`, Go 1.26): fail-closed RoE gate, hash-chained ledger with a head anchor, seal/verify, approval store, claims with evidence receipts, bubblewrap sandbox runner, MCP server, Causeway control client, recording HTTP/CONNECT proxy, and the `medjed` CLI.
- **Recon engine** (`recon/`): Python 3.11+ stdlib breadth engine with 48 rules, 30 parsers, and the six-beat loop; 272 tests (two skipped).
- **Spend engine** (`spend/`): Python 3.11+ stdlib credential planner with 9 rules, flat budgets, lockout handling, and keyed state; 152 tests.
- **Intel engine** (`intel/`): Python 3.11+ stdlib local CVE/PoC/technique/law indexes, live lookups, and five MCP tools; 130 tests.
- **Deep-dive engine** (`deepdive/`): Python 3.11+ stdlib deterministic template engine with 36 templates across map, access, escalate, pivot, and lateral; the report phase writes `report.json` and `report.md`; 93 tests.
- **Instruments**: 63 typed JSON manifests plus 4 built-ins (67 listed), including 11 `dd-*` deep-dive instruments.
- **Proxy**: built-in recording HTTP/CONNECT proxy with name and address scope checks, CNAME-chain judgement, dial-time re-check, and a sealable proxy index.
- **Egress**: vendored CAUSEWAY source (MIT, commit `fde6203`) behind `medjed egress`, with health-scored failover and a control socket.
- **Benchmark**: six-node lab benchmark (map, foothold, privesc, pivot, lateral, report), three cases, oracle/ledger/evidence cross-check, coverage and trajectory artifacts; 47 tests.
- **Corpus**: derived indexes for 375 CVE rows, 1,139 PoC rows, 45 technique rows, and 278 law rows; vendored PayloadsAllTheThings pages under MIT.
- **Documentation**: README, ARCHITECTURE, DEEPDIVE, INSTRUMENTS, IMPLEMENTATION, ABSORPTION, SECURITY, CONTRIBUTING, and this changelog.
- **CI**: `smoke` workflow for the Go and Python test suites and the CLI smoke checks.
- **Tests**: 694 Python tests at delivery (two skipped in recon), plus the Go test suites.
