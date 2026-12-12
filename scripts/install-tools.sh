#!/usr/bin/env bash
# install-tools.sh — prepare the external toolchain medjed's deep-dive
# instruments call. Fedora and macOS (Homebrew), idempotent.
#
# Usage:
#   scripts/install-tools.sh --check   # report only; exit 1 if a tool is missing
#   scripts/install-tools.sh           # install what is missing
#
# System packages go through `sudo dnf` on Fedora or `brew` on macOS. Every
# other write stays under ~/.local or ~/.local/share. The script never starts
# Causeway, scans a target, or reads credentials.
#
# Pinned upstream sources (verified 2026-12-10):
#   enum4linux master commit 0a5b7d48a97bbda648aaf7ace47a9e4f736ef8d7
#     script sha256 afd9ed8ce5c4256fbb79f146a35ced1dfd08f5e98a68fd2030380cb8bfeb50ff
#   NetExec commit 06039968952c08042a91c05194c5fe4864b2436a
#   RustScan 2.4.1 x86_64 release zip (Linux and macOS assets)
#     Linux zip sha256 f3a4365d939e3b81f25ba8c37852ce9ac9e938c3cc882c5b3e6fff6152c740be
#     Linux binary sha256 8a507fbd1821746ce747dcce6c2c4cfa0c6aff9c4d1095967a4c2707db6d1b41
#     macOS zip sha256 fe31399b51c052279ac30038fb825947ed43dd81960ea3c97d4f201129e8553a
#     macOS binary sha256 43593af744081e164f4c6ef62bf0910306e1c23ef47833ee4f2fed13c6243b02
#   h2cSmuggler master commit 7ea573a9b13bfce6d0f5d4a96a82e637a9dafe2e
#     script sha256 9a9999fffd585878d9247817a2285cd7937d28b00458f4a7bd6bec2819ec7dee
#   nuclei-templates v10.5.4 tag zip (codeload)
#     zip sha256 eafbbda9fa5a59451860076a32896487006d93d794ffb39300b70f2dd9bfde12
set -euo pipefail

: "${HOME:?HOME is not set}"

# Capture this before prepending, so the closing note can tell the operator
# whether a new shell will resolve the tools we install.
case ":$PATH:" in
  *":$HOME/.local/bin:"*) LOCAL_BIN_ON_PATH=1 ;;
  *) LOCAL_BIN_ON_PATH=0 ;;
esac

export PATH="$HOME/.local/bin:$PATH"
export LC_ALL=C
export XDG_CACHE_HOME="$HOME/.local/share/cache"
export PIPX_HOME="$HOME/.local/share/pipx"
export PIPX_BIN_DIR="$HOME/.local/bin"
export PIP_CACHE_DIR="$HOME/.local/share/pip-cache"
export GEM_SPEC_CACHE="$HOME/.local/share/gem/specs"
export GOMODCACHE="$HOME/.local/share/go/pkg/mod"
export GOCACHE="$HOME/.local/share/go/cache"
export GOTMPDIR="$HOME/.local/share/go/tmp"
export CARGO_HOME="$HOME/.local/share/cargo"

umask 022

LOCAL_BIN="$HOME/.local/bin"
LOCAL_SHARE="$HOME/.local/share"
STAGE_DIR=""

ENUM4LINUX_COMMIT=0a5b7d48a97bbda648aaf7ace47a9e4f736ef8d7
ENUM4LINUX_SHA256=afd9ed8ce5c4256fbb79f146a35ced1dfd08f5e98a68fd2030380cb8bfeb50ff
ENUM4LINUX_URL="https://raw.githubusercontent.com/CiscoCXSecurity/enum4linux/${ENUM4LINUX_COMMIT}/enum4linux.pl"

NETEXEC_COMMIT=06039968952c08042a91c05194c5fe4864b2436a
NETEXEC_URL="git+https://github.com/Pennyw0rth/NetExec.git@${NETEXEC_COMMIT}"

ENUM4LINUX_NG_COMMIT=288826fd9ee89b61d846e59f17b77bae4fb671ee
ENUM4LINUX_NG_URL="git+https://github.com/cddmp/enum4linux-ng.git@${ENUM4LINUX_NG_COMMIT}"

H2CSMUGGLER_COMMIT=7ea573a9b13bfce6d0f5d4a96a82e637a9dafe2e
H2CSMUGGLER_SHA256=9a9999fffd585878d9247817a2285cd7937d28b00458f4a7bd6bec2819ec7dee
H2CSMUGGLER_URL="https://raw.githubusercontent.com/BishopFox/h2cSmuggler/${H2CSMUGGLER_COMMIT}/h2csmuggler.py"
H2CSMUGGLER_DIR="$LOCAL_SHARE/medjed-tools/h2csmuggler"

NUCLEI_TEMPLATES_VERSION=10.5.4
NUCLEI_TEMPLATES_SHA256=eafbbda9fa5a59451860076a32896487006d93d794ffb39300b70f2dd9bfde12
NUCLEI_TEMPLATES_URL="https://codeload.github.com/projectdiscovery/nuclei-templates/zip/refs/tags/v${NUCLEI_TEMPLATES_VERSION}"
NUCLEI_TEMPLATES_DIR=/usr/local/share/nuclei-templates

RUSTSCAN_VERSION=2.4.1
RUSTSCAN_ZIP_SHA256=f3a4365d939e3b81f25ba8c37852ce9ac9e938c3cc882c5b3e6fff6152c740be
RUSTSCAN_BIN_SHA256=8a507fbd1821746ce747dcce6c2c4cfa0c6aff9c4d1095967a4c2707db6d1b41
RUSTSCAN_URL="https://github.com/RustScan/RustScan/releases/download/${RUSTSCAN_VERSION}/x86_64-linux-rustscan.tar.gz.zip"
RUSTSCAN_MACOS_ZIP_SHA256=fe31399b51c052279ac30038fb825947ed43dd81960ea3c97d4f201129e8553a
RUSTSCAN_MACOS_BIN_SHA256=43593af744081e164f4c6ef62bf0910306e1c23ef47833ee4f2fed13c6243b02
RUSTSCAN_MACOS_URL="https://github.com/RustScan/RustScan/releases/download/${RUSTSCAN_VERSION}/x86_64-macos-rustscan.tar.gz.zip"

# name | provider | command names (comma separated)
TOOL_SPECS=(
  "hydra|dnf:hydra|hydra"
  "hashcat|dnf:hashcat|hashcat"
  "john|dnf:john|john"
  "ldapsearch|dnf:openldap-clients|ldapsearch"
  "gobuster|dnf:gobuster|gobuster"
  "nuclei|dnf:nuclei|nuclei"
  "redis-cli|dnf:valkey-compat-redis (or valkey)|redis-cli"
  "kerbrute|go install|kerbrute"
  "nxc|pipx:git+NetExec|nxc"
  "certipy|pipx:certipy-ad|certipy"
  "dnsrecon|pipx:dnsrecon|dnsrecon"
  "evil-winrm|gem:evil-winrm|evil-winrm"
  "enum4linux|pinned upstream script|enum4linux"
  "enum4linux-ng|pipx:git+enum4linux-ng|enum4linux-ng"
  "h2csmuggler|pinned upstream script|h2csmuggler"
  "rustscan|release binary or cargo|rustscan"
)

warn() { printf 'warning: %s\n' "$*" >&2; }
die() { printf 'error: %s\n' "$*" >&2; exit 1; }
have() { command -v "$1" >/dev/null 2>&1; }

case "$(uname -s)" in
  Darwin) PKG_MGR=brew ;;
  Linux)  PKG_MGR=dnf ;;
  *)      PKG_MGR="" ;;
esac

# The pipx tools need a modern interpreter. Prefer an explicit override, then
# the newest python3 the operator's PATH resolves; the version check keeps a
# system python3 older than 3.11 from being selected.
python_version_ok() {
  [ -n "$1" ] && "$1" -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)' >/dev/null 2>&1
}

if [ -n "${MEDJED_PYTHON:-}" ]; then
  if python_version_ok "$MEDJED_PYTHON"; then
    PYTHON_BIN=$MEDJED_PYTHON
  else
    warn "MEDJED_PYTHON is not a Python 3.11+ interpreter: $MEDJED_PYTHON"
    PYTHON_BIN=""
  fi
else
  PYTHON_BIN=""
  for candidate in python3.13 python3.12 python3.11 python3; do
    if have "$candidate"; then
      candidate_path=$(command -v "$candidate")
      if python_version_ok "$candidate_path"; then
        PYTHON_BIN=$candidate_path
        break
      fi
    fi
  done
fi

python_ok() {
  python_version_ok "$PYTHON_BIN"
}

usage() {
  printf '%s\n' \
    'usage: scripts/install-tools.sh [--check] [--help]' \
    '' \
    '  (no arguments)  install missing tools (Fedora dnf or macOS Homebrew)' \
    '  --check         report only; exit 1 if a tool or a prerequisite is missing' \
    '  --help          show this help' \
    '' \
    'System packages use sudo dnf on Fedora or brew on macOS. User-space' \
    'writes stay under ~/.local and ~/.local/share. The script never starts' \
    'Causeway, scans, or reads credentials.'
}

cleanup() {
  if [ -n "$STAGE_DIR" ] && [ -d "$STAGE_DIR" ]; then
    rm -rf -- "$STAGE_DIR"
  fi
}
trap cleanup EXIT

make_stage() {
  if [ -n "$STAGE_DIR" ]; then
    return 0
  fi
  if ! mkdir -p "$LOCAL_SHARE"; then
    warn "cannot create $LOCAL_SHARE"
    return 1
  fi
  if ! STAGE_DIR=$(mktemp -d "$LOCAL_SHARE/medjed-tools.XXXXXX"); then
    warn "cannot create a staging directory under $LOCAL_SHARE"
    STAGE_DIR=""
    return 1
  fi
}

hash_file() {
  if have sha256sum; then
    sha256sum "$1"
  else
    shasum -a 256 "$1"
  fi
}

verify_sha256() { # file expected label
  local actual
  if ! actual=$(hash_file "$1" 2>/dev/null); then
    warn "$3: cannot hash $1"
    return 1
  fi
  actual=${actual%% *}
  if [ "$actual" != "$2" ]; then
    warn "$3: checksum mismatch (expected $2, got $actual)"
    return 1
  fi
}

dnf_has_pkg() {
  have dnf || return 1
  dnf -q info "$1" </dev/null >/dev/null 2>&1
}

dnf_install() {
  if ! have dnf; then
    warn "dnf not found; cannot install: $*"
    return 1
  fi
  if ! have sudo; then
    warn "sudo not found; cannot install: $*"
    return 1
  fi
  sudo dnf install -y "$@"
}

ensure_local_dirs() {
  mkdir -p "$LOCAL_BIN" "$LOCAL_SHARE"
}

# Prints the prerequisite table and returns non-zero when one the provisioned
# tools need is missing, so that the exit code carries it. `cargo` is only a
# fallback for rustscan and is reported, not required.
report_prereqs() {
  local p detail status path
  local missing=0
  local prereqs="go pipx python3 ruby gem curl unzip tar perl smbclient git sudo cargo"
  if [ "$PKG_MGR" = "brew" ]; then
    prereqs="$prereqs brew"
  else
    prereqs="$prereqs dnf"
  fi
  printf 'PREREQUISITES\n'
  printf '%-14s %-9s %s\n' "TOOL" "STATUS" "DETAIL"
  printf '%-14s %-9s %s\n' "----" "------" "------"
  for p in $prereqs; do
    case "$p" in
      go) detail="kerbrute" ;;
      pipx|python3) detail="pipx tools (Python 3.11+)" ;;
      ruby|gem) detail="evil-winrm" ;;
      curl) detail="enum4linux/rustscan downloads" ;;
      unzip|tar) detail="rustscan release" ;;
      perl|smbclient) detail="enum4linux runtime" ;;
      git) detail="NetExec source" ;;
      sudo|dnf) detail="distro packages" ;;
      brew) detail="macOS packages" ;;
      cargo) detail="rustscan fallback (optional)" ;;
      *) detail="" ;;
    esac
    status="missing"
    path=""
    if [ "$p" = "python3" ]; then
      # `have python3` is true for the 3.9 that macOS ships; the pipx tools
      # need 3.11+, so report the interpreter the script will actually use.
      if python_ok; then
        status="present"
        path=$PYTHON_BIN
      fi
    elif have "$p"; then
      status="present"
      path=$(command -v "$p")
    fi
    printf '%-14s %-9s %s\n' "$p" "$status" "${path:-$detail}"
    if [ "$status" = "missing" ] && [ "$p" != "cargo" ]; then
      missing=$((missing + 1))
    fi
  done
  [ "$missing" -eq 0 ]
}

report_tools() { # strict: 1 = --check, 0 = install summary
  local strict=$1
  local spec name provider cmds cmd found status detail
  local missing_required=0 missing_optional=0 old_ifs
  printf 'TOOLS\n'
  printf '%-14s %-9s %s\n' "TOOL" "STATUS" "DETAIL"
  printf '%-14s %-9s %s\n' "----" "------" "------"
  for spec in "${TOOL_SPECS[@]}"; do
    name=${spec%%|*}
    spec=${spec#*|}
    provider=${spec%%|*}
    cmds=${spec#*|}
    found=""
    old_ifs=$IFS
    IFS=','
    for cmd in $cmds; do
      if have "$cmd"; then
        found=$(command -v "$cmd")
        break
      fi
    done
    IFS=$old_ifs
    if [ -n "$found" ]; then
      status="present"
      detail="$found"
      # A wrapper left by an older tool tree is on PATH but points at a
      # missing environment. Check the wrapper's target, not only that a file
      # with the tool's name exists.
      if [ "$name" = "h2csmuggler" ]; then
        if ! grep -qF "$H2CSMUGGLER_DIR" "$found" 2>/dev/null \
            || [ ! -x "$H2CSMUGGLER_DIR/venv/bin/python" ] \
            || [ ! -f "$H2CSMUGGLER_DIR/h2csmuggler.py" ] \
            || ! verify_sha256 "$H2CSMUGGLER_DIR/h2csmuggler.py" "$H2CSMUGGLER_SHA256" "h2csmuggler" >/dev/null 2>&1; then
          status="broken"
          detail="$found (wrapper target missing or script modified)"
          missing_required=1
        fi
      fi
    else
      status="missing"
      case "$provider" in
        dnf:*)
          if [ "$PKG_MGR" = "brew" ]; then
            case "$name" in
              john) detail="brew:john-jumbo" ;;
              redis-cli) detail="brew:redis (or valkey)" ;;
              *) detail="brew:${provider#dnf:}" ;;
            esac
          else
            detail="$provider"
          fi
          ;;
        *) detail="$provider" ;;
      esac
      if [ "$name" = "rustscan" ]; then
        status="missing*"
        missing_optional=1
      else
        missing_required=1
      fi
    fi
    printf '%-14s %-9s %s\n' "$name" "$status" "$detail"
  done
  if ! nuclei_templates_present; then
    printf '%-14s %-9s %s\n' "nuclei-templates" "missing" "$NUCLEI_TEMPLATES_DIR"
    missing_required=1
  fi
  if [ "$missing_optional" -eq 1 ]; then
    printf '\n* rustscan is best-effort: install mode continues without it; --check still fails.\n'
  fi
  if [ "$strict" -eq 1 ]; then
    [ "$missing_required" -eq 0 ] && [ "$missing_optional" -eq 0 ]
  else
    [ "$missing_required" -eq 0 ]
  fi
}

# Prints the status tables and returns non-zero when a provisioned tool or a
# prerequisite it needs is missing, so that the exit code says what the tables
# say.
report_status() { # strict: 1 = --check, 0 = install summary
  local ok=0
  report_prereqs || ok=1
  printf '\n'
  report_tools "$1" || ok=1
  report_notes
  return $ok
}

report_notes() {
  if [ "$LOCAL_BIN_ON_PATH" -eq 0 ]; then
    printf 'note: %s is not on PATH; add it to your shell profile.\n' "$LOCAL_BIN"
  fi
  if ! have pipx; then
    printf 'note: pipx is missing; install mode adds it via dnf or a private venv.\n'
  fi
  if ! have git && ! have nxc; then
    printf 'note: git is missing; NetExec (nxc) is installed from its Git repository.\n'
  fi
  if have enum4linux; then
    if ! have perl; then
      printf 'note: enum4linux needs perl; install the perl package.\n'
    fi
    if ! have smbclient; then
      printf 'note: enum4linux needs smbclient; install the samba-client package.\n'
    fi
  fi
}

link_redis_cli() {
  if [ -e "$LOCAL_BIN/redis-cli" ] && [ ! -L "$LOCAL_BIN/redis-cli" ]; then
    warn "$LOCAL_BIN/redis-cli exists and is not a symlink; leaving it"
    return 1
  fi
  if ! ln -sfn "$(command -v valkey-cli)" "$LOCAL_BIN/redis-cli"; then
    warn "cannot link $LOCAL_BIN/redis-cli to valkey-cli"
    return 1
  fi
  printf 'redis-cli: linked to %s\n' "$(command -v valkey-cli)"
}

install_base_packages() {
  if [ "$PKG_MGR" = "brew" ]; then
    if ! have brew; then
      warn "brew not found; skipping Homebrew packages"
      return 1
    fi
    # formula:command pairs. `john-jumbo` provides `john`; `samba` is keg-only,
    # so its command is linked below when needed.
    local specs=(
      "hydra:hydra"
      "hashcat:hashcat"
      "john-jumbo:john"
      "gobuster:gobuster"
      "nuclei:nuclei"
      "redis:redis-cli"
      "ruby:ruby"
      "samba:smbclient"
      "perl:perl"
    )
    local failed=()
    local spec formula cmd
    for spec in "${specs[@]}"; do
      formula=${spec%%:*}
      cmd=${spec#*:}
      if [ "$formula" = "ruby" ]; then
        if have ruby && have gem; then
          continue
        fi
      elif [ "$formula" = "john-jumbo" ]; then
        # A plain `john` from another source lacks the jumbo formats the
        # credential instrument expects, so require the Homebrew formula.
        if brew list --versions john-jumbo >/dev/null 2>&1; then
          continue
        fi
      elif [ "$formula" = "samba" ]; then
        # samba is keg-only, so `have smbclient` stays false until the link
        # below runs; check the formula instead of reinstalling it.
        if brew list --versions samba >/dev/null 2>&1; then
          continue
        fi
      elif have "$cmd"; then
        continue
      fi
      printf 'Homebrew: installing %s\n' "$formula"
      if ! brew install "$formula"; then
        warn "brew install $formula failed"
        failed+=("$formula")
      fi
    done
    # openldap and samba are keg-only on Homebrew; expose the commands the
    # installer and instruments expect without forcing a global link.
    if ! have ldapsearch && have brew; then
      local ldap_prefix
      ldap_prefix=$(brew --prefix openldap 2>/dev/null || true)
      if [ -n "$ldap_prefix" ] && [ -x "$ldap_prefix/bin/ldapsearch" ]; then
        if [ -e "$LOCAL_BIN/ldapsearch" ] && [ ! -L "$LOCAL_BIN/ldapsearch" ]; then
          warn "$LOCAL_BIN/ldapsearch exists and is not a symlink; leaving it"
        else
          ln -sfn "$ldap_prefix/bin/ldapsearch" "$LOCAL_BIN/ldapsearch"
        fi
      fi
    fi
    if ! have smbclient && have brew; then
      local samba_prefix
      samba_prefix=$(brew --prefix samba 2>/dev/null || true)
      if [ -n "$samba_prefix" ] && [ -x "$samba_prefix/bin/smbclient" ]; then
        if [ -e "$LOCAL_BIN/smbclient" ] && [ ! -L "$LOCAL_BIN/smbclient" ]; then
          warn "$LOCAL_BIN/smbclient exists and is not a symlink; leaving it"
        else
          ln -sfn "$samba_prefix/bin/smbclient" "$LOCAL_BIN/smbclient"
        fi
      fi
    fi
    if [ "${#failed[@]}" -gt 0 ]; then
      warn "Homebrew packages failed: ${failed[*]}"
      return 1
    fi
    return 0
  fi
  if ! have dnf || ! have sudo; then
    warn "dnf/sudo not available; skipping distro packages"
    return 1
  fi
  local packages=(hydra hashcat john openldap-clients gobuster nuclei pipx ruby python3.12 samba-client perl bubblewrap)
  local missing=()
  local pkg cmd
  for pkg in "${packages[@]}"; do
    if [ "$pkg" = "ruby" ]; then
      if have ruby && have gem; then
        continue
      fi
      missing+=("ruby")
      continue
    fi
    case "$pkg" in
      openldap-clients) cmd="ldapsearch" ;;
      samba-client) cmd="smbclient" ;;
      bubblewrap) cmd="bwrap" ;;
      *) cmd="$pkg" ;;
    esac
    if ! have "$cmd"; then
      missing+=("$pkg")
    fi
  done
  if [ "${#missing[@]}" -eq 0 ]; then
    printf 'distro packages: all present\n'
    return 0
  fi
  printf 'distro packages: installing %s\n' "${missing[*]}"
  if dnf_install "${missing[@]}"; then
    return 0
  fi
  warn "bulk dnf install failed; retrying one package at a time"
  for pkg in "${missing[@]}"; do
    dnf_install "$pkg" || warn "dnf install $pkg failed"
  done
  return 0
}

install_redis_cli() {
  if have redis-cli; then
    printf 'redis-cli: present (%s)\n' "$(command -v redis-cli)"
    return 0
  fi
  if have valkey-cli; then
    link_redis_cli || return 1
    return 0
  fi
  if [ "$PKG_MGR" = "brew" ] && have brew; then
    if brew install redis || brew install valkey; then
      if have redis-cli; then
        printf 'redis-cli: present (%s)\n' "$(command -v redis-cli)"
        return 0
      fi
      if have valkey-cli; then
        link_redis_cli || return 1
        return 0
      fi
    fi
    warn "redis-cli: brew install redis/valkey failed; install it manually"
    return 1
  fi
  if ! have dnf || ! have sudo; then
    warn "redis-cli: dnf/sudo not available; install valkey or redis-cli manually"
    return 1
  fi
  local pkg
  for pkg in redis-cli valkey-compat-redis valkey; do
    if ! dnf_has_pkg "$pkg"; then
      continue
    fi
    printf 'redis-cli: installing %s\n' "$pkg"
    if ! dnf_install "$pkg"; then
      warn "redis-cli: dnf install $pkg failed"
      continue
    fi
    if have redis-cli; then
      printf 'redis-cli: present (%s)\n' "$(command -v redis-cli)"
      return 0
    fi
    if have valkey-cli; then
      link_redis_cli || return 1
      return 0
    fi
    warn "redis-cli: $pkg installed but neither redis-cli nor valkey-cli is on PATH"
  done
  warn "redis-cli: no usable redis-cli/valkey package found; install valkey or redis-cli manually"
  return 1
}

install_go_tools() {
  if have kerbrute; then
    printf 'kerbrute: present (%s)\n' "$(command -v kerbrute)"
    return 0
  fi
  if ! have go; then
    warn "go not found; install Go 1.26+ and re-run (kerbrute skipped)"
    return 1
  fi
  if ! mkdir -p "$LOCAL_BIN" "$GOMODCACHE" "$GOCACHE" "$GOTMPDIR" "$LOCAL_SHARE/config"; then
    warn "cannot create Go cache directories under $LOCAL_SHARE"
    return 1
  fi
  printf 'kerbrute: go install github.com/ropnop/kerbrute@latest\n'
  # XDG_CONFIG_HOME is scoped to this command so Go's telemetry counters land
  # under ~/.local/share; GOENV keeps the operator's ~/.config/go/env settings.
  if ! GOBIN="$LOCAL_BIN" \
      GOPROXY="${GOPROXY:-https://goproxy.cn,direct}" \
      GOTOOLCHAIN=local \
      GOENV="${GOENV:-$HOME/.config/go/env}" \
      XDG_CONFIG_HOME="$LOCAL_SHARE/config" \
      go install github.com/ropnop/kerbrute@latest; then
    warn "go install kerbrute failed"
    return 1
  fi
  if ! have kerbrute; then
    warn "go install completed but kerbrute is not on PATH"
    return 1
  fi
  printf 'kerbrute: installed (%s)\n' "$(command -v kerbrute)"
}

ensure_pipx() {
  if have pipx; then
    return 0
  fi
  if [ "$PKG_MGR" != "brew" ] && dnf_has_pkg pipx; then
    dnf_install pipx || true
    if have pipx; then
      return 0
    fi
  fi
  # Fedora mirrors occasionally publish a pipx build that 404s, and macOS has
  # no Intel bottle for pipx. A private venv is a small, reliable fallback and
  # keeps the same PIPX_* layout.
  if python_ok; then
    local venv="$LOCAL_SHARE/pipx-venv"
    if [ ! -x "$venv/bin/pipx" ]; then
      printf 'pipx: no package available; bootstrapping %s\n' "$venv"
      "$PYTHON_BIN" -m venv "$venv" || return 1
      "$venv/bin/pip" install --upgrade pip >/dev/null 2>&1 || true
      "$venv/bin/pip" install pipx || return 1
    fi
    ln -sfn "$venv/bin/pipx" "$LOCAL_BIN/pipx" || return 1
    have pipx && return 0
  fi
  warn "pipx is unavailable; install it manually and re-run"
  return 1
}

install_netexec() {
  if have nxc; then
    printf 'nxc: present (%s)\n' "$(command -v nxc)"
    return 0
  fi
  if ! ensure_pipx; then
    return 1
  fi
  if ! python_ok; then
    warn "a Python 3.11+ interpreter is required; set MEDJED_PYTHON or install python3.12"
    return 1
  fi
  if ! have git; then
    warn "git not found; cannot install NetExec from its Git repository"
    return 1
  fi
  if ! mkdir -p "$PIPX_HOME" "$PIPX_BIN_DIR" "$PIP_CACHE_DIR"; then
    warn "cannot create pipx directories under $LOCAL_SHARE"
    return 1
  fi
  # NetExec is distributed from its Git repository, not from PyPI. The
  # pinned commit is the version verified on this host.
  printf 'nxc: pipx install NetExec@%s\n' "$NETEXEC_COMMIT"
  if [ -d "$PIPX_HOME/venvs/netexec" ]; then
    if ! pipx reinstall --python "$PYTHON_BIN" netexec; then
      if ! pipx install --force --python "$PYTHON_BIN" "$NETEXEC_URL"; then
        warn "pipx reinstall NetExec failed"
        return 1
      fi
    fi
  else
    if ! pipx install --python "$PYTHON_BIN" "$NETEXEC_URL"; then
      if ! pipx reinstall --python "$PYTHON_BIN" netexec; then
        warn "pipx install NetExec failed"
        return 1
      fi
    fi
  fi
  if ! have nxc; then
    warn "NetExec installed but nxc is not on PATH"
    return 1
  fi
  printf 'nxc: installed (%s)\n' "$(command -v nxc)"
}

install_pipx_tool() { # package binary
  local pkg=$1 bin=$2
  if have "$bin"; then
    printf '%s: present (%s)\n' "$bin" "$(command -v "$bin")"
    return 0
  fi
  if ! ensure_pipx; then
    warn "pipx not found; cannot install $pkg"
    return 1
  fi
  if ! python_ok; then
    warn "a Python 3.11+ interpreter is required; set MEDJED_PYTHON or install python3.12"
    return 1
  fi
  if ! mkdir -p "$PIPX_HOME" "$PIPX_BIN_DIR" "$PIP_CACHE_DIR"; then
    warn "cannot create pipx directories under $LOCAL_SHARE"
    return 1
  fi
  if [ -d "$PIPX_HOME/venvs/$pkg" ]; then
    printf '%s: reinstalling with %s\n' "$pkg" "$PYTHON_BIN"
    if ! pipx reinstall --python "$PYTHON_BIN" "$pkg"; then
      if ! pipx install --force --python "$PYTHON_BIN" "$pkg"; then
        warn "pipx reinstall $pkg failed"
        return 1
      fi
    fi
  else
    printf '%s: pipx install with %s\n' "$pkg" "$PYTHON_BIN"
    if ! pipx install --python "$PYTHON_BIN" "$pkg"; then
      if ! pipx reinstall --python "$PYTHON_BIN" "$pkg"; then
        warn "pipx install $pkg failed"
        return 1
      fi
    fi
  fi
  if ! have "$bin"; then
    warn "pipx install $pkg completed but $bin is not on PATH"
    return 1
  fi
  printf '%s: installed (%s)\n' "$bin" "$(command -v "$bin")"
}

install_evil_winrm() {
  if have evil-winrm; then
    printf 'evil-winrm: present (%s)\n' "$(command -v evil-winrm)"
    return 0
  fi
  if [ -x "$LOCAL_BIN/evil-winrm" ]; then
    printf 'evil-winrm: present (%s)\n' "$LOCAL_BIN/evil-winrm"
    return 0
  fi
  if ! have ruby || ! have gem; then
    warn "ruby/gem not found; evil-winrm skipped"
    return 1
  fi
  if ! mkdir -p "$LOCAL_BIN" "$GEM_SPEC_CACHE"; then
    warn "cannot create gem directories under $LOCAL_SHARE"
    return 1
  fi
  printf 'evil-winrm: gem install --user-install (bindir %s)\n' "$LOCAL_BIN"
  # --force also recreates the executable when the gem is present but its
  # bindir entry is missing; this branch only runs in that case.
  if ! gem install --user-install --no-document --bindir "$LOCAL_BIN" --force evil-winrm; then
    warn "gem install evil-winrm failed"
    return 1
  fi
  if [ ! -x "$LOCAL_BIN/evil-winrm" ]; then
    warn "gem install completed but $LOCAL_BIN/evil-winrm is missing"
    return 1
  fi
  printf 'evil-winrm: installed (%s)\n' "$LOCAL_BIN/evil-winrm"
}

install_enum4linux() {
  if have enum4linux; then
    printf 'enum4linux: present (%s)\n' "$(command -v enum4linux)"
    return 0
  fi
  if dnf_has_pkg enum4linux; then
    if dnf_install enum4linux; then
      if have enum4linux; then
        printf 'enum4linux: installed from dnf (%s)\n' "$(command -v enum4linux)"
        return 0
      fi
    else
      warn "enum4linux: dnf install failed; using the pinned upstream script"
    fi
  fi
  if ! have curl; then
    warn "curl not found; cannot fetch enum4linux"
    return 1
  fi
  if ! make_stage; then
    return 1
  fi
  local script="$STAGE_DIR/enum4linux.pl"
  printf 'enum4linux: fetching pinned %s\n' "$ENUM4LINUX_COMMIT"
  if ! curl -fsSL --proto '=https' --retry 3 --connect-timeout 15 --max-time 120 \
      -o "$script" "$ENUM4LINUX_URL"; then
    warn "enum4linux: download failed"
    return 1
  fi
  if ! verify_sha256 "$script" "$ENUM4LINUX_SHA256" "enum4linux"; then
    return 1
  fi
  if ! install -m 0755 "$script" "$LOCAL_BIN/enum4linux"; then
    warn "enum4linux: install failed"
    return 1
  fi
  if ! have enum4linux; then
    warn "enum4linux: installed but not on PATH"
    return 1
  fi
  if ! have perl; then
    warn "enum4linux: perl is missing; the script will not run"
  fi
  if ! have smbclient; then
    warn "enum4linux: smbclient is missing; install samba-client"
  fi
  printf 'enum4linux: installed (%s)\n' "$(command -v enum4linux)"
}

install_enum4linux_ng() {
  if have enum4linux-ng; then
    printf 'enum4linux-ng: present (%s)\n' "$(command -v enum4linux-ng)"
    return 0
  fi
  if ! ensure_pipx; then
    return 1
  fi
  if ! python_ok; then
    warn "a Python 3.11+ interpreter is required; set MEDJED_PYTHON or install python3.12"
    return 1
  fi
  if ! have git; then
    warn "git not found; cannot install enum4linux-ng from its Git repository"
    return 1
  fi
  # enum4linux-ng is distributed from its Git repository, not from PyPI.
  printf 'enum4linux-ng: pipx install enum4linux-ng@%s\n' "$ENUM4LINUX_NG_COMMIT"
  if ! pipx install --python "$PYTHON_BIN" "$ENUM4LINUX_NG_URL"; then
    warn "pipx install enum4linux-ng failed"
    return 1
  fi
  if ! have enum4linux-ng; then
    warn "enum4linux-ng installed but not on PATH"
    return 1
  fi
  printf 'enum4linux-ng: installed (%s)\n' "$(command -v enum4linux-ng)"
}

nuclei_templates_present() {
  [ -d "$NUCLEI_TEMPLATES_DIR/http" ] \
    && [ -f "$NUCLEI_TEMPLATES_DIR/cves.json" ] \
    && [ "$(find "$NUCLEI_TEMPLATES_DIR" -name '*.yaml' -type f | wc -l)" -ge 14000 ]
}

install_h2csmuggler() {
  if [ -x "$H2CSMUGGLER_DIR/venv/bin/python" ] \
      && [ -f "$H2CSMUGGLER_DIR/h2csmuggler.py" ] \
      && verify_sha256 "$H2CSMUGGLER_DIR/h2csmuggler.py" "$H2CSMUGGLER_SHA256" "h2csmuggler" >/dev/null 2>&1 \
      && "$H2CSMUGGLER_DIR/venv/bin/python" -c 'import h2' >/dev/null 2>&1 \
      && have h2csmuggler \
      && grep -qF "$H2CSMUGGLER_DIR" "$(command -v h2csmuggler)" 2>/dev/null; then
    printf 'h2csmuggler: present (%s)\n' "$(command -v h2csmuggler)"
    return 0
  fi
  if ! python_ok; then
    warn "a Python 3.11+ interpreter is required; set MEDJED_PYTHON or install python3.12"
    return 1
  fi
  if ! have curl; then
    warn "curl not found; cannot fetch h2csmuggler"
    return 1
  fi
  if ! mkdir -p "$H2CSMUGGLER_DIR"; then
    warn "cannot create $H2CSMUGGLER_DIR"
    return 1
  fi
  if [ ! -x "$H2CSMUGGLER_DIR/venv/bin/python" ]; then
    printf 'h2csmuggler: creating %s/venv\n' "$H2CSMUGGLER_DIR"
    if ! "$PYTHON_BIN" -m venv "$H2CSMUGGLER_DIR/venv"; then
      warn "h2csmuggler: venv creation failed"
      return 1
    fi
  fi
  if ! "$H2CSMUGGLER_DIR/venv/bin/pip" install --upgrade pip >/dev/null 2>&1; then
    warn "h2csmuggler: pip upgrade failed (continuing)"
  fi
  if ! "$H2CSMUGGLER_DIR/venv/bin/pip" install h2; then
    warn "h2csmuggler: pip install h2 failed"
    return 1
  fi
  local script="$H2CSMUGGLER_DIR/h2csmuggler.py"
  if [ ! -f "$script" ] || ! verify_sha256 "$script" "$H2CSMUGGLER_SHA256" "h2csmuggler" >/dev/null 2>&1; then
    printf 'h2csmuggler: fetching pinned %s\n' "$H2CSMUGGLER_COMMIT"
    if ! curl -fsSL --proto '=https' --retry 3 --connect-timeout 15 --max-time 120 \
        -o "$script" "$H2CSMUGGLER_URL"; then
      warn "h2csmuggler: download failed"
      return 1
    fi
    if ! verify_sha256 "$script" "$H2CSMUGGLER_SHA256" "h2csmuggler"; then
      return 1
    fi
  fi
  local wrapper="$LOCAL_BIN/h2csmuggler"
  if ! printf '%s\n' \
      '#!/usr/bin/env bash' \
      'set -euo pipefail' \
      "exec \"$H2CSMUGGLER_DIR/venv/bin/python\" \"$H2CSMUGGLER_DIR/h2csmuggler.py\" \"\$@\"" \
      | install -m 0755 /dev/stdin "$wrapper"; then
    warn "h2csmuggler: cannot write $wrapper"
    return 1
  fi
  if ! have h2csmuggler; then
    warn "h2csmuggler: installed but not on PATH"
    return 1
  fi
  printf 'h2csmuggler: installed (%s)\n' "$(command -v h2csmuggler)"
}

install_nuclei_templates() {
  if nuclei_templates_present; then
    printf 'nuclei templates: present (%s)\n' "$NUCLEI_TEMPLATES_DIR"
    return 0
  fi
  if ! have curl || ! have unzip || ! have sudo; then
    warn "nuclei templates: curl, unzip, and sudo are required"
    return 1
  fi
  if ! make_stage; then
    return 1
  fi
  local zip="$STAGE_DIR/nuclei-templates.zip"
  local dir="$STAGE_DIR/nuclei-templates"
  local root="$dir/nuclei-templates-$NUCLEI_TEMPLATES_VERSION"
  printf 'nuclei templates: downloading %s\n' "$NUCLEI_TEMPLATES_VERSION"
  if ! curl -fsSL --proto '=https' --retry 3 --connect-timeout 15 --max-time 300 \
      -o "$zip" "$NUCLEI_TEMPLATES_URL"; then
    warn "nuclei templates: download failed"
    return 1
  fi
  if ! verify_sha256 "$zip" "$NUCLEI_TEMPLATES_SHA256" "nuclei templates"; then
    return 1
  fi
  if ! unzip -q -o "$zip" -d "$dir"; then
    warn "nuclei templates: unzip failed"
    return 1
  fi
  if [ ! -d "$root/http" ]; then
    warn "nuclei templates: archive does not contain the expected tree"
    return 1
  fi
  if ! sudo install -d -m 0755 "$NUCLEI_TEMPLATES_DIR"; then
    warn "nuclei templates: cannot create $NUCLEI_TEMPLATES_DIR"
    return 1
  fi
  if ! sudo cp -a "$root/." "$NUCLEI_TEMPLATES_DIR/"; then
    warn "nuclei templates: copy failed"
    return 1
  fi
  if ! nuclei_templates_present; then
    warn "nuclei templates: install finished but $NUCLEI_TEMPLATES_DIR is incomplete"
    return 1
  fi
  printf 'nuclei templates: installed (%s)\n' "$NUCLEI_TEMPLATES_DIR"
}

install_rustscan() {
  if have rustscan; then
    printf 'rustscan: present (%s)\n' "$(command -v rustscan)"
    return 0
  fi
  if [ "$PKG_MGR" = "brew" ] && have brew; then
    if brew install rustscan; then
      if have rustscan; then
        printf 'rustscan: installed (%s)\n' "$(command -v rustscan)"
        return 0
      fi
    fi
    warn "rustscan: brew install failed; trying cargo"
  fi
  if dnf_has_pkg rustscan; then
    if dnf_install rustscan; then
      if have rustscan; then
        printf 'rustscan: installed from dnf (%s)\n' "$(command -v rustscan)"
        return 0
      fi
    else
      warn "rustscan: dnf install failed; trying the pinned release"
    fi
  fi
  if [ "$(uname -s)" = "Linux" ] && [ "$(uname -m)" = "x86_64" ] && have curl && have unzip && have tar; then
    if make_stage; then
      local dir="$STAGE_DIR/rustscan"
      local zip="$STAGE_DIR/rustscan.zip"
      if ! mkdir -p "$dir"; then
        warn "rustscan: cannot create staging directory; trying cargo"
      else
        printf 'rustscan: downloading %s\n' "$RUSTSCAN_VERSION"
        if curl -fsSL --proto '=https' --retry 3 --connect-timeout 15 --max-time 300 \
            -o "$zip" "$RUSTSCAN_URL" \
            && verify_sha256 "$zip" "$RUSTSCAN_ZIP_SHA256" "rustscan release" \
            && unzip -q -o "$zip" -d "$dir" \
            && tar -xzf "$dir/x86_64-linux-rustscan.tar.gz" -C "$dir" \
            && verify_sha256 "$dir/rustscan" "$RUSTSCAN_BIN_SHA256" "rustscan binary"; then
          if install -m 0755 "$dir/rustscan" "$LOCAL_BIN/rustscan" && have rustscan; then
            printf 'rustscan: installed (%s)\n' "$(command -v rustscan)"
            return 0
          fi
          warn "rustscan: install failed"
        else
          warn "rustscan: release download or verification failed"
        fi
      fi
    else
      warn "rustscan: cannot create staging directory; trying cargo"
    fi
  fi
  if [ "$(uname -s)" = "Darwin" ] && [ "$(uname -m)" = "x86_64" ] && have curl && have unzip && have tar; then
    if make_stage; then
      local mdir="$STAGE_DIR/rustscan-macos"
      local mzip="$STAGE_DIR/rustscan-macos.zip"
      if ! mkdir -p "$mdir"; then
        warn "rustscan: cannot create staging directory; trying cargo"
      else
        printf 'rustscan: downloading %s (macOS)\n' "$RUSTSCAN_VERSION"
        if curl -fsSL --proto '=https' --retry 3 --connect-timeout 15 --max-time 300 \
            -o "$mzip" "$RUSTSCAN_MACOS_URL" \
            && verify_sha256 "$mzip" "$RUSTSCAN_MACOS_ZIP_SHA256" "rustscan release" \
            && unzip -q -o "$mzip" -d "$mdir" \
            && tar -xzf "$mdir/x86_64-macos-rustscan.tar.gz" -C "$mdir" \
            && verify_sha256 "$mdir/rustscan" "$RUSTSCAN_MACOS_BIN_SHA256" "rustscan binary"; then
          if install -m 0755 "$mdir/rustscan" "$LOCAL_BIN/rustscan" && have rustscan; then
            printf 'rustscan: installed (%s)\n' "$(command -v rustscan)"
            return 0
          fi
          warn "rustscan: install failed"
        else
          warn "rustscan: release download or verification failed"
        fi
      fi
    else
      warn "rustscan: cannot create staging directory; trying cargo"
    fi
  fi
  if have cargo; then
    printf 'rustscan: cargo install (compiles from source; this can take a while)\n'
    if ! mkdir -p "$CARGO_HOME"; then
      warn "rustscan: cannot create $CARGO_HOME"
      return 1
    fi
    if CARGO_HOME="$CARGO_HOME" cargo install --force --root "$HOME/.local" rustscan; then
      if have rustscan; then
        printf 'rustscan: installed (%s)\n' "$(command -v rustscan)"
        return 0
      fi
    fi
    warn "rustscan: cargo install failed"
  fi
  warn "rustscan: no reliable install path; install it manually from https://github.com/RustScan/RustScan/releases into $LOCAL_BIN"
  return 1
}

main() {
  local check=0
  while [ "$#" -gt 0 ]; do
    case "$1" in
      --check)
        check=1
        ;;
      --help|-h)
        usage
        exit 0
        ;;
      *)
        usage >&2
        exit 2
        ;;
    esac
    shift
  done

  if [ "$(id -u)" -eq 0 ]; then
    die "run as your normal user, not root; the script uses sudo for system packages"
  fi

  if [ "$check" -eq 1 ]; then
    if report_status 1; then
      printf '\nall tools present\n'
      exit 0
    fi
    printf '\nmissing tools or prerequisites; run %s to install them\n' "$0"
    exit 1
  fi

  ensure_local_dirs
  install_base_packages || warn "distro package installation was incomplete"
  install_redis_cli || true
  install_go_tools || true
  install_netexec || true
  install_pipx_tool certipy-ad certipy || true
  install_pipx_tool dnsrecon dnsrecon || true
  install_evil_winrm || true
  install_enum4linux || true
  install_enum4linux_ng || true
  install_h2csmuggler || true
  install_rustscan || true
  install_nuclei_templates || true

  printf '\nSUMMARY\n'
  if report_status 0; then
    printf '\ninstall complete\n'
    exit 0
  fi
  printf '\ninstall incomplete: a required tool or prerequisite is still missing (see TOOLS and PREREQUISITES)\n'
  exit 1
}

main "$@"
