#!/usr/bin/env bash
# Build CAUSEWAY from the vendored source.
#
# Upstream build.rs insists on a Git checkout because it stamps the binary with
# its commit. This tree is not a Git repository, so the vendored build.rs has a
# documented local patch: when CAUSEWAY_GIT_COMMIT is set it stamps that
# identity instead of asking Git. The values below are the upstream commit
# recorded in egress/VENDORED.md, so --build-info still names the source the
# binary was built from.
set -euo pipefail

script_dir=$(dirname "${BASH_SOURCE[0]}")
root=$(realpath "$script_dir/..")
out="${1:-$root/bin/causeway}"

if [ "$(uname -s)" = "Darwin" ]; then
  echo "build-causeway: CAUSEWAY's dataplane is Linux-only (macOS link target unsupported)" >&2
  exit 2
fi

if [ ! -f "$root/egress/Cargo.toml" ]; then
  echo "build-causeway: $root/egress/Cargo.toml is missing" >&2
  exit 1
fi

build() {
  env CAUSEWAY_GIT_COMMIT=fde6203dabb74437a9cb2ef5f1141e515b53f90c \
      CAUSEWAY_GIT_BRANCH=main \
      CAUSEWAY_GIT_DIRTY=false \
      cargo build --release --locked "$@" --manifest-path "$root/egress/Cargo.toml"
}

# Prefer the locked offline build. A fresh host whose Cargo cache predates the
# lockfile fails resolution, so fetch once and retry online instead of making
# the operator decode a cargo error.
if ! build --offline; then
  echo "build-causeway: offline build failed; fetching locked crates and retrying online" >&2
  cargo fetch --locked --manifest-path "$root/egress/Cargo.toml"
  build
fi

mkdir -p "$(dirname "$out")"
install -m 0755 "$root/egress/target/release/causeway" "$out"
echo "build-causeway: $out"
