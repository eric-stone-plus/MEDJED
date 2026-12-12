# Changelog

Notable changes to this public repository. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). The version is the `VERSION` file; the kernel, engines, rules, instruments, and documentation are released together.

## [Unreleased]

### Added

- **Project mark.** `logo/medjed-mark.png` is the MEDJED mark — the Egyptian
  god Medjed, a veiled figure with white eyes and a gold scalloped hem —
  extracted from the generated artwork with a transparent background.
  `logo/medjed-mark.svg` is the vector version traced from the PNG;
  `logo/medjed-mark-white.svg` and `logo/medjed-mark-white.png` are the white
  variant for dark backgrounds. The README and the project page select the
  dark or white figure with `<picture>` and `prefers-color-scheme`, and the
  site icon uses the same figure. The earlier vector glyph and lockup were
  removed from `logo/`; the Medjed mark is the only logo asset.

### Changed

- **README.** The README opens with a paragraph on what MEDJED is, states
  what the kernel enforces and what it only records, documents the environment
  variables that supply flag defaults, and carries a plain-language license
  summary and an FAQ. The platform notes in `AGENTS.md`, `SECURITY.md`, and
  `docs/PUBLIC-REPO.md` name Linux as the supported platform.
- **Project page identity.** The page pairs the theme-aware Medjed mark with a
  tracked MEDJED wordmark and a gold rule; the obsolete
  `web/medjed-wordmark.svg` is removed, and `web/favicon.svg` is the Medjed
  site icon.
- **Nuclei template root** moved from `/usr/share/nuclei-templates` to
  `/usr/local/share/nuclei-templates`, which is writable and conventional;
  the manifest, installer, and documentation agree.
- **Portable install and build.** The Makefile uses `install -d` plus
  `install -m 0755` instead of the GNU-only `install -Dm755`;
  `scripts/build-causeway.sh` installs portably and runs `cargo fetch` once when
  the offline build finds a cold crate cache.

### Fixed

- **Installer write surface.** `scripts/install-tools.sh` left two visible
  directories in the home directory. Go's checksum-database cache follows
  `GOPATH`, which was not pinned; the installer now pins it under
  `~/.local/share/go` beside the module and build caches, and takes `GOENV`
  from the path Go reports instead of a hard-coded one. nuclei installs the
  collection it keeps for itself under `~/nuclei-templates` on a first run and
  rewrites that directory whenever the collection is missing or outdated; the
  installer now points that root at a directory beside the nuclei
  configuration. The instruments are not affected, because every nuclei
  manifest passes `-t` and names the pinned tree, which is never used as the
  nuclei root. A root the operator chose is left alone. `--check` prints a
  note when the root is not where the installer puts it or a collection
  installed earlier is left behind; that configuration entry is the one write
  outside `~/.local`, and the script's header and usage text say so.
- **Installer exit code.** `scripts/install-tools.sh --check` printed "all
  tools present" and exited 0 while `smbclient` was missing, and an install
  run ended with `install complete` after a base package had failed. The exit
  code now follows the prerequisites the tools need as well as the provisioned
  tools; `cargo`, a fallback for rustscan, is reported but not required.
- **`smoke` hygiene job** could never pass: its own pattern line contained the
  archive name, the vendored PayloadsAllTheThings pages matched the home-path
  pattern, and a parser fixture matched an unanchored PEM pattern. The scan
  patterns now live in `scripts/hygiene-patterns.txt`, a data file the job does
  not scan and the review gate does not treat as code, so the detection rules
  never appear in the workflow; the job lists matching files instead of echoing
  the matching line, fails closed on a grep error, and the PEM header is
  anchored to end of line so a real key file still matches. The scan also
  refuses the maintainer's first name, the private planning-document name,
  agent-harness scratch paths, the operator's other project names, and absolute
  user-home paths. The workflow also no longer points `setup-go` at a
  nonexistent `kernel/go.sum`.
- **Deep-dive privesc transport.** All 14 `dd-http-privesc` templates passed a
  bare shell command, but the lab's `/exec` endpoint reads `?cmd=<shell>` and
  `dd-http-privesc` renders the value through `curl --get --data-urlencode`.
  Every template now supplies the full `cmd=<shell>` value, matching
  `dd-http-flag`; a corpus test enforces the convention.
- **Portable tests.** The egress control-socket tests use a short socket path;
  the proxy WAL/index failure tests use a FIFO with a closing reader; the spend
  doctor test resolves `true` through `PATH`.
- **Manifest/document drift.** `rules/recon/README.md` now names
  `enum4linux-ng`, matching the `recon-enum4linux` manifest, and
  `INSTRUMENTS.md` lists the same binary.
- **`docs/PUBLIC-REPO.md` verification note** now distinguishes the 19 readiness
  checks from the 48-entry instrument tool matrix.
- **Documentation accuracy.** `IMPLEMENTATION.md` labels the 3/3 benchmark
  matrix as the stub-engine harness check and records the real-engine status;
  `DEEPDIVE.md` states the full-chain run as an acceptance check rather than a
  delivered result; the online harness is
  described as outside this snapshot; `deepdive/README.md` and `DEEPDIVE.md`
  point at the root `DEEPDIVE.md`.
- **Public-tree hygiene.** The gate test fixture uses `operator` instead of the
  maintainer's first name; `scripts/landing.sh` and `benchmark/run.py` use the
  system temp directory instead of an agent-harness path; the recon CLI
  docstring no longer cites a private planning document; the vendored egress
  README no longer names the maintainer's other projects; `.gitignore` drops an
  internal review-artifact directory.
- **Installer coverage.** The Fedora package set now includes `bubblewrap`, so
  the sandbox the README requires is provisioned rather than assumed.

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
