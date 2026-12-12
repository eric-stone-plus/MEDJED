<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="logo/medjed-mark-white.svg">
    <img src="logo/medjed-mark.svg" width="200" alt="Medjed mark">
  </picture>
</p>

<p align="center">
  <a href=".github/workflows/smoke.yml"><img src="https://github.com/eric-stone-plus/MEDJED/actions/workflows/smoke.yml/badge.svg" alt="smoke"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-AGPL--3.0--or--later-blue" alt="license: AGPL-3.0-or-later"></a>
  <a href="kernel/go.mod"><img src="https://img.shields.io/badge/go-1.26%2B-blue" alt="go: 1.26+"></a>
  <a href="https://www.python.org/"><img src="https://img.shields.io/badge/python-3.11%2B-blue" alt="python: 3.11+"></a>
</p>

<h1 align="center">MEDJED</h1>

<p align="center"><strong>One governed action surface for authorized security testing.</strong></p>

medjed is a governed action toolkit for authorized security testing. Its one engineering claim is a **kernel-owned action boundary**: one Go kernel sits between the caller's intent and every tool process. The kernel checks the rules of engagement, renders argv from typed instrument manifests, runs the action under bubblewrap (or records an explicit unsandboxed run), and appends the decision and result to a hash-chained ledger. Four stdlib-only Python engines cover breadth recon, credential planning, local intel, and a deterministic deep-dive; a recording proxy and a vendored egress data plane carry and witness network traffic. The host session owns the loop; medjed supplies governed actions, not an agent runtime.

**Platform policy.** medjed is built for Linux. The sandboxed runner uses bubblewrap, the egress data plane is built there, and the lab needs rootful Podman, nftables, and systemd. Other platforms are not supported and are not a release requirement.

> **Authorized use only.** medjed is an offensive-security toolkit. Use it only against systems you own or have explicit written authorization to test. Unauthorized scanning, exploitation, or access is illegal in most jurisdictions and can carry criminal liability. The scope gate is a safety mechanism, not a license: an in-scope target, a green `medjed doctor` report, and an enabled RoE class are not authorization. The shipped `roe/range.json` is deliberately wide for the disposable lab and an authorized range; review it before use.
>
> **Before an engagement.** medjed drives third-party tools that keep their own licenses and terms; a deployment that installs them is responsible for each upstream license ([INSTRUMENTS.md](INSTRUMENTS.md)). Raw evidence can contain discovered secrets: the proxy index and the evidence store are sensitive artifacts, and the evidence store is not encrypted ([IMPLEMENTATION.md](IMPLEMENTATION.md)).

## What this is

- **One governed action toolkit.** A Go kernel (`kernel/`) is the only gate, ledger, seal, and sandbox path. Four Python 3.11+ stdlib-only engines sit behind it: `recon/` for breadth, `spend/` for credential planning, `intel/` for local indexes and MCP, and `deepdive/` for deterministic templates.
- **A kernel that owns the boundary.** The gate evaluates the RoE before an action runs; the runner renders argv from typed manifests and executes under `bwrap`; the ledger records the decision and result; `seal` binds the ledger to the RoE digest.
- **A proxy and an egress plane.** `medjed proxy` is an in-scope HTTP/CONNECT recording proxy. `egress/` is the vendored CAUSEWAY data plane behind `medjed egress`.
- **Templates, not a model loop.** The deep-dive engine matches reviewed templates against the topology, executes through `medjed exec`, extracts the oracle, and updates the graph. It never calls an LLM.
- **A host-owned loop.** Your session or orchestration layer decides what to do next. medjed has no built-in agent loop, planner, or model client.

Be precise about which half ships here. **The gate is kernel-side and fail-closed:** scope, the authorization window, technique class, provenance, ports, budgets, and the typed argv are checked before any process starts, and the decision is appended to the ledger whether it allows, refuses, or asks for approval. **The record is tamper-evident, not signed**, and **the kernel cannot verify the human behind an approval:** a grant names its approver, and the kernel records that name rather than confirming it. [IMPLEMENTATION.md](IMPLEMENTATION.md) lists every known limit; read it before assuming the kernel refuses something on its own.

### What this is not

- Not an agent framework, autonomous planner, or model runtime. The toolkit makes no model calls.
- Not a scanner distribution. Instrument binaries are deploy-host data; the repository ships typed manifests, not the tools.
- Not a monorepo of vendored instrument source trees, and not a general post-exploitation framework. The lab is a disposable fixture.
- Not an authorization grant. A green `medjed doctor`, an in-scope target, and an enabled RoE class do not replace written permission.

### Who it is for

- Professional pentest and red teams running authorized engagements.
- Consultancies that must hand clients verifiable evidence rather than a tool's self-report.
- Internal security teams that need an auditable, reproducible action trail.
- Researchers working on governed action, deterministic procedures, and evidence integrity.

It is not a point-and-shoot exploit product: the calling session owns the loop and the human decision ([ARCHITECTURE.md](ARCHITECTURE.md)).

## Features

- **Fail-closed RoE gate.** The gate is an ordered chain: authorization window, scope, technique class, provenance, ports, destructive actions, action/host/principal budgets, concurrency, identity, and approval. A later checker may narrow an earlier allow, never widen it; deny dominates; a missing ledger is a deny. (`kernel/internal/gate`)
- **Hash-chained ledger with a head anchor.** Every decision and result is appended to a hash chain, and a `.head` anchor pins the chain head. A non-empty ledger without its head is refused, truncation is refused, and `--allow-missing-head` is the explicit legacy path. (`kernel/internal/ledger`)
- **Seal and verify.** `medjed seal` binds the ledger — and optionally the proxy index — to the RoE digest, record count, and final chain hash. `medjed seal verify` recomputes all of it. The seal is tamper-evident, not a signature. (`kernel/internal/seal`)
- **Sandboxed runner.** When `bwrap` is installed, the action runs with a read-only bind of `/`, a private tmpfs on `/tmp`, unshared PID, IPC, and UTS namespaces, and one writable directory: the action's scratch. A missing sandbox is a refusal unless the caller explicitly records an unsandboxed run with `--unsafe-direct`. The selected backend (`bwrap` or `none`) is recorded in every result. No backend is a network sandbox, because instruments need to reach the target. (`kernel/internal/runner`)
- **Typed instruments, not shell strings.** 63 JSON manifests plus four built-ins (67 listed) declare typed parameters, bounds, and argv. No action field carries a free-form command line; payload bytes travel on stdin, up to 8 MiB. A new tool is a manifest, not a code change. (`instruments/`, `kernel/internal/instrument`)
- **Four Python 3.11+ stdlib engines.** `recon` (48 rules, 30 parsers, six beats), `spend` (9 rules, flat budgets, lockout handling, keyed state), `intel` (local CVE/PoC/technique/law indexes and five MCP tools), and `deepdive` (36 reviewed templates, six phases).
- **Deterministic deep-dive.** A template is one reviewed procedure: when it applies, the typed action, the oracle that confirms it, and the state it emits. The engine matches, executes through `medjed exec`, extracts the oracle, and updates the topology; it never calls an LLM. (`deepdive/`, `rules/deepdive/`, `instruments/dd-*.json`)
- **Falsifiable claims and receipts.** A claim without a `kill_condition` is refused. A receipt must name a stored blob and a literal excerpt; the excerpt is checked byte-for-byte against the content-addressed store before the claim is recorded. (`kernel/internal/claim`)
- **Six-node lab benchmark.** The lab scores `map → foothold → privesc → pivot → lateral → report`; a node counts only when an oracle-confirmed step, an executed ledger record, and a matching evidence digest agree. The harness generates coverage and trajectory artifacts; no results are committed. (`benchmark/`)
- **Five-node online-capable chain.** The lab mirrors the `map → foothold → privesc → pivot → lateral` node set of a real network route, and the same kernel and egress plane can drive it; the online harness itself is not part of this snapshot. The lab adds the `report` node and scores all six.
- **Recording proxy.** `medjed proxy` judges a hostname by name and address, walks the CNAME chain, re-checks the address it dials, cuts a response at the engagement end, and records every decision in a sealable index. (`kernel/internal/proxy`)
- **Vendored CAUSEWAY egress.** The `egress/` tree is CAUSEWAY behind `medjed egress`: health-scored failover and a control socket. The vendored source keeps its `LICENSE` and `NOTICE`; local adaptation lives in the kernel client.

## Architecture and layout

| Path | Content |
|---|---|
| `kernel/` | Go kernel (module `medjed.dev/kernel`, Go 1.26): gate, ledger, seal, approvals, claims, sandbox runner, MCP, egress control client, recording proxy, CLI |
| `recon/` | Python breadth engine: 48 rules, 30 parsers, six-beat loop |
| `spend/` | Python credential planner and drivers: 9 rules, flat budgets, lockout handling |
| `intel/` | Python local CVE/PoC/technique/law indexes, live lookups, MCP server |
| `deepdive/` | Python deterministic template engine: phases, parsers, oracles |
| `rules/` | Recon, spend, and deep-dive rule/template corpora |
| `instruments/` | Typed JSON tool manifests, including 11 `dd-*` deep-dive instruments |
| `roe/` | Range (wide) and engagement (narrow) profiles |
| `egress/` | Vendored CAUSEWAY source and its `LICENSE`/`NOTICE` |
| `benchmark/` | Disposable lab, cases, and runner; coverage and result artifacts are generated, not committed |
| `scripts/` | Build, tool provisioning, landing, and egress helpers |
| `contracts/` | Action, decision, and record JSON schemas |
| `corpus/` | Derived indexes and the MIT PayloadsAllTheThings pages |

The public documentation files named under [Documentation](#documentation) sit at the repository root.

## Install and quick start

Requirements: a Linux host with Go 1.26+, Python 3.11+, and bubblewrap for sandboxed execution. Building the vendored Causeway binary (`make egress`, which `make install` runs when the tree has none) additionally needs a Rust toolchain (1.89 or newer). `make build` builds the kernel; `make install` also installs the Python packages, rules, instruments, corpus, and RoE under `$PREFIX/share/medjed`, and `causeway` into `$PREFIX/bin`.

```sh
git clone https://github.com/eric-stone-plus/MEDJED.git
cd MEDJED
make build
make install
medjed doctor --json
medjed deepdive templates
medjed proxy --help
```

`make install` writes to `$HOME/.local` by default; set `PREFIX` to change it and put `$PREFIX/bin` on `PATH`. The Causeway build runs offline against the locked crates; when the local Cargo cache is cold the helper runs `cargo fetch` once and retries.

Every path is a flag; environment variables only supply flag defaults:

| Variable | Supplies the default for | When unset |
|---|---|---|
| `MEDJED_INSTRUMENTS` | `--instruments` | Only the four built-in instruments load |
| `MEDJED_CORPUS` | `--corpus` | `intel` refuses: no corpus directory is configured |
| `MEDJED_CLAIMS` | `--claims` | Pass the flag |
| `MEDJED_HOME` | The toolkit root | The executable's directories, then the working directory, then `~/.local/share/medjed`; a root without `recon/` is refused |
| `MEDJED_PYTHON` | The interpreter that runs the engines | `python3` |
| `MEDJED_EGRESS_SOCKET`, `MEDJED_CAUSEWAY_CONFIG`, `MEDJED_CAUSEWAY_PID` | `--socket`, `--config`, `--pid-file` of `egress` | `~/.local/share/causeway/run/control.sock`, `~/.config/causeway/config.toml`, `~/.local/share/medjed/causeway.pid` |

`MEDJED_CAUSEWAY` names the Causeway binary when `--causeway` is not given; otherwise `egress start` looks beside the kernel and on `PATH`.

`medjed doctor --json` is the preflight: it reports the home, Python, the four engines, the sandbox backend, the RoE profile, and the rule counts, among other checks. `medjed deepdive templates` lists the 36 reviewed templates. `medjed proxy --help` prints the proxy surface without opening a listener.

Instrument binaries are deploy-host data, not part of this repository or the install. `scripts/install-tools.sh --check` prints the prerequisite status and one row per tool in its provisioning list, and exits non-zero if any of them, or a prerequisite a tool needs, is missing; `scripts/install-tools.sh` provisions those tools on Fedora: the base packages, the 16 entries in its provisioning list (including `h2csmuggler` in an isolated Python environment), and the pinned nuclei template tree at `/usr/local/share/nuclei-templates`, which `recon-nuclei` passes with `-t`. Tools outside that list — the other instrument binaries in `INSTRUMENTS.md` — are the operator's install. The script never starts Causeway, scans a target, or reads credentials. Each tool keeps its own upstream license; see [INSTRUMENTS.md](INSTRUMENTS.md).

## Checks

```sh
make check       # Go tests, vet, gofmt, and every Python test suite
make race        # go test -race ./...
make landing     # end-to-end CLI check through the kernel
make benchmark   # lab matrix; Linux host with rootful Podman and the local image
```

The Python suites carry 695 tests at delivery; recon skips one integration test when `bin/medjed` is absent (run `make build` first to exercise it), and one obsolete pre-engine boundary test always skips. The Go suites run alongside them. `make benchmark` is a development harness and is not installed; it needs a Linux host with rootful Podman, nftables, and systemd. The lab is deliberately vulnerable and disposable; run it only on an isolated host.

## Documentation

| Document | What it covers |
|---|---|
| [ARCHITECTURE.md](ARCHITECTURE.md) | Kernel, engines, data flow, and trust boundaries |
| [DEEPDIVE.md](DEEPDIVE.md) | Template schema, six phases, and the benchmark contract |
| [INSTRUMENTS.md](INSTRUMENTS.md) | Manifest format, typed parameters, and external tool licenses |
| [IMPLEMENTATION.md](IMPLEMENTATION.md) | Implemented vs specified behavior and known limits |
| [ABSORPTION.md](ABSORPTION.md) | Corpus provenance, licensing, and exclusions |
| [SECURITY.md](SECURITY.md) | Private vulnerability reporting |
| [CONTRIBUTING.md](CONTRIBUTING.md) | Contributor contract and test commands |
| [CHANGELOG.md](CHANGELOG.md) | Release notes |

Contributor rules are in [AGENTS.md](AGENTS.md).

## CI

The `smoke` workflow ([.github/workflows/smoke.yml](.github/workflows/smoke.yml)) runs on every pull request and every push to `main`. On Linux (`ubuntu-latest` with bubblewrap installed) it builds the Go kernel, runs the Go and Python test suites, and smoke-checks the CLI surface (`medjed --help`, `medjed deepdive templates`, `medjed proxy --help`). A hygiene job greps for private paths and secret-shaped strings. The lab benchmark is not part of CI: it needs rootful Podman, fixed subnets, and a disposable host.

## Security

Report vulnerabilities through GitHub's private vulnerability reporting on this repository; see [SECURITY.md](SECURITY.md). Do not open a public issue for an unfixed vulnerability.

## License and commercial use

The repository as a whole is distributed under the [GNU Affero General Public License v3.0 or later](https://www.gnu.org/licenses/agpl-3.0.txt) (AGPL-3.0-or-later), with the Required Notice in [NOTICE](NOTICE). See [LICENSE](LICENSE).

The vendored CAUSEWAY source under `egress/` retains its upstream `LICENSE` and `NOTICE` there. The PayloadsAllTheThings pages under `corpus/payloads/` retain the upstream `LICENSE`; the other corpus indexes are derived facts and pointers. Instruments are typed manifests, not vendored source: each external tool keeps its own license and terms. The retained upstream notices apply to their respective vendored files; they do not change the repository's AGPL-3.0-or-later terms.

**Cannot be done to instruments:** medjed cannot relicense the tools its manifests describe. Naming a tool is not combining with it; each instrument keeps its own terms, including commercial use.

What the license asks of a deployment — a summary, not legal advice:

- **Internal use publishes nothing.** Running medjed inside one organization, unmodified, carries no source-offer duty. Engagements, ledgers, seals, and reports are your own work product.
- **Conveying copies triggers the source-offer duty** — modified or not. Distributing the toolkit outside your organization comes with the AGPL/GPL obligation to offer its Corresponding Source.
- **A modified network service triggers AGPL §13.** If users interact over a network with a version you modified, they must be offered the Corresponding Source of your modifications.
- **Client deliverables are your work product.** Delivering reports produced with medjed is fine; the line is offering a modified toolkit to clients as a network service.
- **Instruments keep their own terms.** A deployment that installs them is responsible for each upstream license, including any copyleft or source-offer obligation.

No separate commercial license is published today. If your organization's policy cannot accept AGPL-3.0-or-later, raise it with the maintainer ([github.com/eric-stone-plus/MEDJED](https://github.com/eric-stone-plus/MEDJED)).

### FAQ

**Does AGPL force us to publish an internal deployment?** No. Internal use of an unmodified copy publishes nothing; the source-offer duties attach when you convey copies, or when users interact with a modified version over a network (§13).

**Can we run paid client engagements with medjed?** Yes. Ledgers, seals, and reports are your work product. If you modify the toolkit and let clients interact with it over a network, §13 applies to your modifications.

**Does medjed bundle or download scanners?** No. Instrument binaries are deploy-host data; `medjed doctor` and `scripts/install-tools.sh --check` name what is missing, and each tool keeps its upstream license.

**How do we verify an engagement?** `medjed ledger verify --ledger FILE` recomputes the chain and checks the head anchor. `medjed seal verify --seal FILE --ledger FILE` recomputes the file digest, record count, final chain hash, RoE digest, and the proxy-index digest when one is bound. Both are tamper-evident checks, not signatures.

**Is a human approval enforced by the kernel?** Yes, as a gate. A technique class marked `requires_approval` returns `require_approval` (exit `4`) and nothing runs until a matching grant exists; a grant is bound to one action digest or covers a class for one host until it expires. What the kernel cannot do is confirm who granted it: the grant records the approver name the caller gives.
