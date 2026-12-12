#!/usr/bin/env bash
# Landing verification for medjed. Runs the built binary against the shipped RoE
# profiles and the real corpus, so a release is checked the way an operator uses
# it rather than only through unit tests.
#
# Exit codes: 0 ok, 1 error, 2 usage, 3 denied, 4 approval required.
# Usage: bash scripts/landing.sh   (from anywhere; paths resolve from this file)
set -u
ROOT=$(realpath "$(dirname "$0")/..")
BIN=$ROOT/bin/medjed
WORKBASE=${TMPDIR:-/tmp}
[[ $WORKBASE = /* ]] || WORKBASE=$PWD/$WORKBASE
WORK=$(mktemp -d "$WORKBASE/medjed-landing.XXXXXX") || {
  echo "landing: cannot create a work directory under $WORKBASE" >&2
  exit 1
}
trap 'rm -rf -- "$WORK"' EXIT
FIX=$ROOT/scripts/landing
fail=0

step() { printf '\n== %s ==\n' "$1"; }

expect_code() {
  local want=$1; shift
  local out
  out=$("$@" 2>&1)
  local got=$?
  if [ "$got" -ne "$want" ]; then
    echo "FAIL: want exit $want, got $got: $*"
    printf '%s\n' "$out" | head -6
    fail=1
  else
    echo "ok: exit $got"
  fi
}

step "build"
# Build through the Makefile so the landing binary carries the same version,
# commit and build time as a release. A bare `go build` here silently replaced
# the stamped binary with 0.0.0-dev.
(cd "$ROOT" && make build) || fail=1
"$BIN" version

step "instruments"
out=$("$BIN" instruments --instruments "$ROOT/instruments") || fail=1
count=$(printf '%s' "$out" | python3 -c 'import json,sys; print(len(json.load(sys.stdin)))')
echo "instruments: $count"
# The four built-ins plus every manifest. The exact number moves as rules are
# added; what must hold is that both packs are represented.
[ "$count" -ge 28 ] || { echo "FAIL: want at least 28 instruments"; fail=1; }
for name in recon-httpx spend-hydra; do
  if ! printf '%s' "$out" | grep -q "\"$name\""; then
    echo "FAIL: instrument $name is missing"; fail=1
  fi
done

step "intel --cve"
out=$("$BIN" intel --corpus "$ROOT/corpus" --cve CVE-2024-4577) || fail=1
if ! printf '%s' "$out" | python3 -c 'import json,sys
d=json.load(sys.stdin)
assert d["hits"], "no CVE hit"
h=d["hits"][0]
assert h["cve"]=="CVE-2024-4577", h
print("ok:", h["title"][:60], "primary=", h.get("primary"))'; then fail=1; fi

step "intel --fingerprint"
out=$("$BIN" intel --corpus "$ROOT/corpus" --fingerprint "Anchor CMS" --limit 3) || fail=1
if ! printf '%s' "$out" | python3 -c 'import json,sys
d=json.load(sys.stdin)
assert d["hits"], "no fingerprint hit"
print("ok:", len(d["hits"]), "hits; first:", d["hits"][0]["fofa_query"][:60])'; then fail=1; fi

step "intel --technique --full"
out=$("$BIN" intel --corpus "$ROOT/corpus" --technique "Command Injection" --full) || fail=1
if ! printf '%s' "$out" | python3 -c 'import json,sys
d=json.load(sys.stdin)
assert d["hits"], "no technique hit"
assert "body" in d and "cat /etc/passwd" in d["body"], "no vendored body"
print("ok: body bytes =", len(d["body"]))'; then fail=1; fi

step "range profile: in-scope probe is allowed"
expect_code 0 "$BIN" check --roe "$ROOT/roe/range.json" --action "$FIX/actions/probe.json" \
  --ledger "$WORK/ledger" --instruments "$FIX/instruments"

step "scope: an out-of-scope host is denied (3)"
expect_code 3 "$BIN" check --roe "$ROOT/roe/range.json" --action "$FIX/actions/out-of-scope.json" \
  --ledger "$WORK/ledger" --instruments "$FIX/instruments"

step "approval: an unapproved exploit on the client profile requires approval (4)"
# The shipped engagement requires a lane; drop that one field so the approval
# check is the one that decides, and keep every other policy identical.
python3 -c 'import json,sys
d=json.load(open(sys.argv[1]))
d["identity"]["require_lane"]=False
json.dump(d,open(sys.argv[2],"w"),indent=2)' "$ROOT/roe/engagement.json" "$WORK/engagement-nolane.json" || fail=1
# The client profile also requires a recorded verify on the host before an
# exploit. Record one by executing the verify fixture.
expect_code 0 "$BIN" exec --roe "$WORK/engagement-nolane.json" --action "$FIX/actions/verify.json" \
  --ledger "$WORK/ledger" --evidence "$WORK/evidence" --approvals "$WORK/approvals.jsonl" \
  --instruments "$FIX/instruments" --unsafe-direct --timeout 10
expect_code 4 "$BIN" check --roe "$WORK/engagement-nolane.json" --action "$FIX/actions/exploit.json" \
  --ledger "$WORK/ledger" --approvals "$WORK/approvals.jsonl" --instruments "$ROOT/instruments"

step "approval: a class grant flips it to allow"
"$BIN" grant --approvals "$WORK/approvals.jsonl" --action "$FIX/actions/exploit.json" --by operator \
  --note "landing check" --kind exploit --ttl 60 >/dev/null || fail=1
expect_code 0 "$BIN" check --roe "$WORK/engagement-nolane.json" --action "$FIX/actions/exploit.json" \
  --ledger "$WORK/ledger" --approvals "$WORK/approvals.jsonl" --instruments "$ROOT/instruments"

step "engagement: a selector that is not the RoE engagement is refused"
python3 -c 'import json,sys
a={"id":"a-other","engagement":"other-engagement","instrument":"landing-echo","kind":"probe",
   "target":{"host":"127.0.0.1"},"params":{},"requested_by":"operator"}
json.dump(a,open(sys.argv[1],"w"))' "$WORK/other.json" || fail=1
expect_code 1 "$BIN" check --roe "$ROOT/roe/range.json" --action "$WORK/other.json" \
  --ledger "$WORK/ledger" --instruments "$FIX/instruments"

step "engagement: a path in the selector is refused before any file is written"
python3 -c 'import json,sys
a={"id":"a-escape","engagement":"../../escape","instrument":"landing-echo","kind":"probe",
   "target":{"host":"127.0.0.1"},"params":{},"requested_by":"operator"}
json.dump(a,open(sys.argv[1],"w"))' "$WORK/escape.json" || fail=1
expect_code 1 "$BIN" check --roe "$ROOT/roe/range.json" --action "$WORK/escape.json" \
  --ledger "$WORK/ledger" --instruments "$FIX/instruments"
[ -e "$WORKBASE/escape.jsonl" ] && { echo "FAIL: the ledger escaped its directory"; fail=1; }

step "exec, ledger, seal, verify in a second process"
expect_code 0 "$BIN" exec --roe "$ROOT/roe/range.json" --action "$FIX/actions/probe.json" \
  --ledger "$WORK/ledger" --evidence "$WORK/evidence" --instruments "$FIX/instruments" --unsafe-direct --timeout 10
ledgerfile=$WORK/ledger/range-lab.jsonl
[ -f "$ledgerfile" ] || { echo "FAIL: no ledger at $ledgerfile"; fail=1; }
expect_code 0 "$BIN" ledger verify --ledger "$ledgerfile"
"$BIN" seal --ledger "$ledgerfile" --roe "$ROOT/roe/range.json" --out "$WORK/seal.json" >/dev/null || fail=1
expect_code 0 "$BIN" seal verify --seal "$WORK/seal.json" --ledger "$ledgerfile"

step "tamper: edited seal metadata fails verification"
python3 -c 'import json,sys
m=json.load(open(sys.argv[1]))
m["engagement"]="someone-else"
json.dump(m,open(sys.argv[2],"w"),indent=2)' "$WORK/seal.json" "$WORK/seal-edited.json" || fail=1
expect_code 1 "$BIN" seal verify --seal "$WORK/seal-edited.json" --ledger "$ledgerfile"

step "tamper: a modified ledger fails seal verify"
python3 -c 'import sys
p=sys.argv[1]
b=open(p,"rb").read()
open(p,"wb").write(b.replace(b"\"host\":\"127.0.0.1\"", b"\"host\":\"127.0.0.2\"", 1))' "$ledgerfile" || fail=1
expect_code 1 "$BIN" seal verify --seal "$WORK/seal.json" --ledger "$ledgerfile"

step "doctor: the toolkit reports ready and completes one loopback action"
expect_code 0 "$BIN" doctor --json

step "recon: 48 rules load and a dry-run plans actions without a kernel"
out=$("$BIN" recon rules --json) || fail=1
if ! printf '%s' "$out" | python3 -c 'import json,sys
d=json.load(sys.stdin)
assert len(d) == 48, len(d)
print("rules:", len(d))'; then fail=1; fi
out=$("$BIN" recon run --dry-run --target http://127.0.0.1:8080 --json) || fail=1
if ! printf '%s' "$out" | python3 -c 'import json,sys
d=json.load(sys.stdin)
assert d["rules_loaded"] == 48, d["rules_loaded"]
assert d["actions"], "no planned actions"
assert d["dry_run"] is True
print("recon dry-run:", d["rules_matched"], "rules matched,", len(d["actions"]), "actions")'; then fail=1; fi

step "recon: a real run records an allow and a deny through the kernel"
python3 "$FIX/recon_check.py" "$BIN" "$ROOT/roe/range.json" "$WORK/recon" || fail=1

step "spend: nine rules load and a dry-run plans slices without executing"
out=$("$BIN" spend rules --json) || fail=1
if ! printf '%s' "$out" | python3 -c 'import json,sys
d=json.load(sys.stdin)
assert len(d) == 9, len(d)
print("rules:", len(d))'; then fail=1; fi
python3 -c 'import sys; open(sys.argv[1],"w").write("alice\nbob\n")' "$WORK/principals.txt"
python3 -c 'import sys; open(sys.argv[1],"w").write("p1\np2\n")' "$WORK/passwords.txt"
out=$("$BIN" spend run --target 10.0.0.5 --service http-get \
  --principals "$WORK/principals.txt" --passwords "$WORK/passwords.txt" \
  --state "$WORK/spend" --dry-run --json) || fail=1
if ! printf '%s' "$out" | python3 -c 'import json,sys
d=json.load(sys.stdin)
assert d["dry_run"] is True
assert d["executed_actions"] == 0, d["executed_actions"]
assert d["planned_actions"] >= 1, d["planned_actions"]
print("spend dry-run:", d["planned_actions"], "actions,", d["pairs_planned"], "pairs")'; then fail=1; fi

step "intel: an offline CVE join names the local source"
out=$("$BIN" intel live cve CVE-2024-4577 --corpus "$ROOT/corpus" --json) || fail=1
if ! printf '%s' "$out" | python3 -c 'import json,sys
d=json.load(sys.stdin)
assert d["found"] is True
assert d["local"], "no local row"
assert d["local"][0]["source"], "local row lost its source"
print("intel:", d["cve"], "local rows =", len(d["local"]))'; then fail=1; fi

step "intel: the MCP server lists the five tools"
if ! printf '%s\n%s\n' \
  '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}' \
  '{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}' \
  | "$BIN" intel mcp | python3 -c 'import json,sys
lines=[json.loads(l) for l in sys.stdin if l.strip()]
tools=lines[1]["result"]["tools"]
assert len(tools) == 5, len(tools)
print("mcp tools:", ", ".join(t["name"] for t in tools))'
then fail=1; fi

step "egress: the control client round-trips against a fake socket"
python3 "$FIX/egress_socket.py" "$WORK/control.sock" \
  '{"ok":true,"status":{"class":"web","node":"n1"}}' &
socket_pid=$!
for _ in $(seq 1 100); do [ -S "$WORK/control.sock" ] && break; sleep 0.05; done
out=$("$BIN" egress status --class web --socket "$WORK/control.sock") || fail=1
wait "$socket_pid" || fail=1
if ! printf '%s' "$out" | python3 -c 'import json,sys
d=json.load(sys.stdin)
assert d["class"] == "web" and d["node"] == "n1", d
print("egress status:", d["class"], d["node"])'; then fail=1; fi

step "proxy: an in-scope exchange is recorded and an out-of-scope host is refused"
python3 "$FIX/proxy_check.py" "$BIN" "$ROOT/roe/range.json" "$WORK/proxy" || fail=1

step "deepdive: the template corpus validates and plans a map action"
out=$("$BIN" deepdive templates --rules "$ROOT/rules/deepdive" --json) || fail=1
if ! printf '%s' "$out" | python3 -c 'import json,sys
d=json.load(sys.stdin)
assert d["count"] >= 30, d["count"]
assert not d["errors"], d["errors"]
print("deepdive templates:", d["count"])'; then fail=1; fi
out=$("$BIN" deepdive run --dry-run --target 127.0.0.1 --roe "$ROOT/roe/range.json" \
  --rules "$ROOT/rules/deepdive" --state "$WORK/deepdive" --json) || fail=1
if ! printf '%s' "$out" | python3 -c 'import json,sys
d=json.load(sys.stdin)
assert d["dry_run"] is True and d["planned_actions"] >= 1, d
print("deepdive planned:", d["planned_actions"], "action(s)")'; then fail=1; fi

step "result"
if [ "$fail" -ne 0 ]; then echo "LANDING FAILED"; exit 1; fi
echo "LANDING OK"
