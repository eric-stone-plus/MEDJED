# Public repository design note

This note records what the public snapshot contains, what it deliberately
leaves out, and the decisions a maintainer should confirm before the first
push. It is written to be safe to publish; remove it if the repository should
not carry its own release rationale.

## Snapshot

- Source version: `VERSION` 0.1.0.
- Contents: the Go kernel, the four Python engines, rules, instrument
  manifests, the vendored Causeway egress tree, example RoE profiles, the
  benchmark harness and lab, build and landing scripts, contracts, corpus
  indexes, documentation, CI, logo, and the static project page.
- The snapshot is a source repository, not a release archive: it contains no
  compiled binaries and no generated benchmark output.

## Included

| Path | Why it is public |
|---|---|
| `kernel/`, `recon/`, `spend/`, `intel/`, `deepdive/` | The implementation. |
| `rules/`, `instruments/`, `contracts/` | Reviewed data and the typed action boundary. |
| `egress/` | Causeway source with its upstream `LICENSE` and `NOTICE`. |
| `corpus/` | Derived indexes plus the MIT PayloadsAllTheThings pages. |
| `roe/` | Example profiles; identities and approvers are placeholders. |
| `benchmark/` | The disposable lab and harness, without run artifacts. |
| `scripts/` | Build, provisioning, landing, and egress helpers. |
| Root-level Markdown, `docs/` | Public architecture, implementation, and release documentation. |
| `.github/`, `logo/`, `web/` | CI, issue forms, identity, and the project page. |

## Excluded

| Path or category | Reason |
|---|---|
| `bin/`, `egress/target/` | Build outputs; reproduced by `make build` / `make egress`. |
| `var/`, ledger, evidence, proxy indexes | Runtime state and engagement data. |
| `benchmark/run/`, `benchmark/results/`, `benchmark/online/` | Generated results and an environment-specific online harness. |
| Internal delivery, audit, design, and planning notes | Contain operator workflow and review history, not public contract. |
| Operator-specific egress helper | Encodes one deployment's network path. |
| Review snapshots and caches | Local working artifacts. |

## Sanitization applied

- Example RoE files use `operator` for operator, approver, and requester
  fields; no personal identity is committed.
- The corpus manifest records an external source root as a placeholder; the
  generated indexes themselves are deterministic and contain no local paths.
- Internal archive names and investigation references were removed from the
  rules, corpus, and egress provenance notes.
- Kernel test fixtures use a placeholder operator name.
- The benchmark README describes the rootful-Podman fallback generically
  rather than as one host's configuration.

## Licensing

- Repository as a whole: AGPL-3.0-or-later, with the Required Notice in `NOTICE`.
- Causeway: vendored under `egress/`; its upstream `LICENSE` and `NOTICE` are
  retained.
- PayloadsAllTheThings pages: MIT, vendored under `corpus/payloads/`.
- Other corpus indexes: derived facts and pointers only.
- Instruments: typed manifests, not vendored source; each tool keeps its own
  license and terms.

## Decisions to confirm before the first push

1. **Remote identity.** Documentation links currently use
   `github.com/eric-stone-plus/MEDJED`. The repository has not been pushed yet,
   so those links (clone URL, badge, notice, advisory and Pages links) resolve
   only after the first push. Change them if the repository will live under a
   different owner or name.
2. **Copyright holder.** `NOTICE` says "the medjed contributors". Replace it
   with a legal entity or keep the collective form.
3. **Benchmark artifacts.** The snapshot omits all results. Publish a separate
   evidence bundle if the release needs reproducible scores.
4. **Online harness.** `benchmark/online/` is excluded because it encodes one
   environment's egress path. A generic version can be added later.
5. **This note.** Keep it as release rationale or remove it before publishing.
6. **Pages and release.** The `pages` workflow is present but the repository
   setting must enable GitHub Pages. Tag `v0.1.0` only after the first push and
   a green `smoke` run.

## Verification run for this snapshot

- `make check` — Go tests, vet, gofmt, and all Python suites.
- `make build` — kernel binary.
- `make landing` — end-to-end CLI path through the kernel.
- `scripts/install-tools.sh --check` — prerequisite status plus the 16 tools it
  provisions (the instrument matrix in `INSTRUMENTS.md` is larger).
- `medjed doctor` — 19 readiness checks (home, Python, the four engine
  packages, the sandbox backend, the RoE profile, rule and instrument counts,
  corpus counts, state directories, the egress binary and socket, the proxy, and
  a warm-up gate/exec round trip) plus the 48-entry instrument tool matrix. On
  the original Fedora host the matrix was 48/48; a fresh macOS host reports the
  tools `scripts/install-tools.sh` has not installed yet as warnings, not
  failures.

The original run was on Fedora Linux with bubblewrap. The macOS adaptation was
verified on macOS 15.8.3 x86_64: `make check` and `make landing` pass with
`sandbox-exec` as the runner backend, and `make egress` refuses because
CAUSEWAY's data plane is Linux-only.

macOS is a transitional platform and is planned for removal; the macOS record
above is kept for audit history and is not a commitment to future parity.
