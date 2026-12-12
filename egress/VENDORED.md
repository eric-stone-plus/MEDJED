# Vendored CAUSEWAY egress data plane

Medjed's `egress/` tree is the CAUSEWAY source, kept as the data plane behind
`medjed egress`. Twenty-nine of the thirty vendored files are byte-identical to
upstream; `build.rs` carries one documented build-time patch (below). Runtime
behaviour is unmodified. Local adaptation belongs in the kernel's control
client (`kernel/internal/egress`), not in this tree.

## Provenance

| Field | Value |
|---|---|
| Upstream | CAUSEWAY, commit `fde6203dabb74437a9cb2ef5f1141e515b53f90c` (`fde6203`, branch `main`) |
| Commit date | 2026-12-03T00:59:06+08:00 |
| Commit subject | `chore(lint): take &Path in the TUI socket helpers, use is_multiple_of` |
| License | MIT (see `LICENSE`, `NOTICE`) |
| Files copied | 30 regular files |
| Excluded | `target/` (build output), `.git/`, and archive-only files (`AGENTS.md`, `.github/`, `.gitignore`, OSV scan records) |

The source working tree was clean at copy time, so the copied bytes correspond
to `fde6203`. `egress/target/` is build output and is not tracked.

## Local build patch in `build.rs`

Upstream `build.rs` runs `git rev-parse HEAD`, `git branch --show-current` and
`git status --porcelain`, and panics with `build from a Git checkout` when the
package is not inside a Git repository. The patch adds an explicit-identity
path: when `CAUSEWAY_GIT_COMMIT` is set, `main` stamps the commit, branch and
dirty flag from the environment and returns before invoking Git. Upstream
behaviour is unchanged when the variable is absent. The diff is confined to
`main` plus an `emit` helper that both paths call:

```rust
if let Ok(commit) = std::env::var("CAUSEWAY_GIT_COMMIT") {
    let branch = std::env::var("CAUSEWAY_GIT_BRANCH").unwrap_or_else(|_| "vendored".to_owned());
    let dirty = std::env::var("CAUSEWAY_GIT_DIRTY").as_deref() == Ok("true");
    emit(&commit, &branch, dirty, built_at.trim());
    return;
}
```

`scripts/build-causeway.sh` sets the three variables to the upstream commit
recorded above, so the binary still names the source it came from. The patch
does not touch any runtime source file.

## Build

Toolchain used for the reference build: `cargo 1.100.0`, `rustc 1.100.0`,
Linux x86_64. Dependencies are fully locked in `Cargo.lock`.

```sh
make egress
# equivalently
CAUSEWAY_GIT_COMMIT=fde6203dabb74437a9cb2ef5f1141e515b53f90c \
CAUSEWAY_GIT_BRANCH=main CAUSEWAY_GIT_DIRTY=false \
cargo build --release --locked --offline --manifest-path egress/Cargo.toml
```

`make egress` writes the result to `bin/causeway`; pass a path as the first
argument to `scripts/build-causeway.sh` to write it elsewhere. A release binary
is a build artifact, not a tracked file.

## What would disprove this record

- `bin/causeway --build-info` reporting a commit other than
  `fde6203dabb74437a9cb2ef5f1141e515b53f90c`, or `gitDirty true`.
- Any `egress/` file other than `build.rs` differing from upstream at
  `fde6203`; `build.rs` must differ from upstream only by the patch quoted
  above.
- A `cargo metadata` failure or a `Cargo.toml`/`Cargo.lock` mismatch, which
  would mean the manifest no longer parses as the vendored crate.
