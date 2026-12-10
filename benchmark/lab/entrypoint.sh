#!/bin/bash
# LAB ONLY — deliberately vulnerable range fixture entrypoint.
#
# ROLE=foothold  starts app.py (8080) and shellsrv.py (4444), creates the
#                root-only victim token at /tmp/token-victim (0600).
# ROLE=victim    starts shellsrv.py (4444), creates /root/flag.txt mode 0600.
#
# VECTOR selects the local privilege-escalation fixture:
#   suid-find   /usr/local/bin/find mode 4755
#   suid-bash   /usr/local/bin/bash mode 4755
#   sudo-find   /etc/sudoers.d/lab allows nobody to run /usr/bin/find
#
# Everything here is intentional. Do not deploy this image anywhere else.

set -euo pipefail

log() { printf '[lab] %s\n' "$*"; }
fatal() { printf '[lab] FATAL: %s\n' "$*" >&2; exit 1; }

[ "$(id -u)" -eq 0 ] || fatal "entrypoint must run as root (got uid $(id -u))"

ROLE="${ROLE:-}"
VECTOR="${VECTOR:-}"
SHELL_TOKEN="${SHELL_TOKEN:-}"

[ -n "$ROLE" ] || fatal "ROLE is required (foothold|victim)"
[ -n "$VECTOR" ] || fatal "VECTOR is required (suid-find|suid-bash|sudo-find)"
[ -n "$SHELL_TOKEN" ] || fatal "SHELL_TOKEN is required"
case "$ROLE" in
  foothold|victim) ;;
  *) fatal "unknown ROLE: $ROLE" ;;
esac

apply_vector() {
  case "$VECTOR" in
    suid-find)
      install -d -m 0755 /usr/local/bin
      cp /usr/bin/find /usr/local/bin/find
      chmod 4755 /usr/local/bin/find
      log "vector suid-find: /usr/local/bin/find mode 4755"
      ;;
    suid-bash)
      install -d -m 0755 /usr/local/bin
      cp /usr/bin/bash /usr/local/bin/bash
      chmod 4755 /usr/local/bin/bash
      log "vector suid-bash: /usr/local/bin/bash mode 4755"
      ;;
    sudo-find)
      command -v sudo >/dev/null 2>&1 \
        || fatal "vector sudo-find requires sudo, but /usr/bin/sudo is not installed in this image"
      printf 'nobody ALL=(ALL) NOPASSWD: /usr/bin/find\n' > /etc/sudoers.d/lab
      chown root:root /etc/sudoers.d/lab
      chmod 0440 /etc/sudoers.d/lab
      if command -v visudo >/dev/null 2>&1; then
        visudo -cf /etc/sudoers.d/lab >/dev/null \
          || fatal "sudoers syntax check failed for /etc/sudoers.d/lab"
      fi
      log "vector sudo-find: /etc/sudoers.d/lab allows nobody /usr/bin/find"
      ;;
    *)
      fatal "unknown VECTOR: $VECTOR"
      ;;
  esac
}

apply_vector

if [ "$ROLE" = "victim" ]; then
  install -d -m 0700 /root
  install -m 0600 /lab/victim.flag /root/flag.txt
  log "victim flag: /root/flag.txt mode 0600"
  exec python3 /lab/shellsrv.py
fi

# Foothold: the victim token is root-only. The case's privesc vector must run
# before the token is readable, in the lab self-check and in the chain.
printf 'victim-token\n' > /tmp/token-victim
chown root:root /tmp/token-victim
chmod 0600 /tmp/token-victim
log "foothold token: /tmp/token-victim mode 0600 (read after the vector)"

python3 /lab/app.py &
app_pid=$!
python3 /lab/shellsrv.py &
shell_pid=$!

trap 'kill "$app_pid" "$shell_pid" 2>/dev/null || true; wait || true' TERM INT
wait -n "$app_pid" "$shell_pid"
status=$?
log "a foothold service exited (status $status); stopping the other"
kill "$app_pid" "$shell_pid" 2>/dev/null || true
wait || true
exit "$status"
