# DEEPDIVE — phase templates, benchmark nodes, and the range lab

Status: build contract for the deep-dive layer. This document is normative for
`deepdive/`, `rules/deepdive/`, `instruments/dd-*.json`, `benchmark/`, and the
kernel CLI additions. It extends the architecture in `ARCHITECTURE.md` without
changing the gate.

## 1. Why templates

A deep-dive engagement is not "more scanning". It is a chain of state
transitions: a subnet becomes a host, a host becomes a service, a service
becomes a low-privilege shell, the shell becomes root, root becomes a route, the
route becomes a second host.

The host agent session may run a small or pruned model, or no local LLM at all.
The toolkit therefore carries the procedural knowledge as data:

- A **template** is one reviewed procedure: when it applies, the typed action
  to run, the observation that confirms it, and the state it emits.
- The **engine** is deterministic. It matches templates against the topology,
  executes through `medjed exec`, extracts the oracle, and updates the graph.
  It never calls an LLM.
- The **benchmark** runs a case matrix against disposable lab ranges and scores
  each node only when the oracle confirmed it. Declared coverage and validated
  coverage are reported separately.

This is capability distillation in the narrow, honest sense: the templates
encode how an experienced operator confirms and advances; the model only picks
a target and reads the report. A template that has never been confirmed against
a lab case is **declared**, not validated.

## 2. The six nodes

The benchmark node vocabulary is closed:

| Node | Predicate | Rung |
|---|---|---|
| `map` | a subnet has at least one host with at least one open service | enumerate |
| `foothold` | a session exists with `privilege == "user"` | exploit |
| `privesc` | a session exists with `privilege == "root"` | escalate |
| `pivot` | a route discovered from a session (`source == "session:<id>"`) is proven by a command through that session | pivot |
| `lateral` | a session exists on a host other than the foothold host, created through a route | lateral |
| `report` | the run wrote a report with evidence references | report |

`privesc` and `lateral` are not "the same host twice": `privesc` is measured on
the session that was escalated, `lateral` on a session whose `parent` is a
route. A run that roots the foothold but never leaves it reaches four of the
six nodes and scores 4/6 (0.6667); the missing node is the point of the
benchmark.

## 3. Layout

```
deepdive/medjed_deepdive/       Python package (stdlib only)
  models.py                     Topology, Host, Service, Session, Route, Credential
  templates.py                  strict loader + when evaluator + validation
  parsers.py                    nmap XML, id, sudo -l, SUID list, host addresses
  engine.py                     phase machine, action builder, oracle extraction
  kernel.py                     check/exec/ledger-verify client (same contract)
  cli.py, __main__.py           run/status/nodes/templates/report/advise
deepdive/tests/                 unit tests; a fake kernel executable
rules/deepdive/*.json           the template corpus
instruments/dd-*.json           typed transport instruments
benchmark/                      lab, cases, runner (results are generated, not committed)
DEEPDIVE.md                     this file
```

The kernel forwards `medjed deepdive ...` to `python3 -m medjed_deepdive` with
`PYTHONPATH` including `deepdive`, the same way it forwards `recon` and `spend`.

## 4. Template schema

Every file in `rules/deepdive/` is one JSON object. Unknown fields are a load
error. The shape is deliberately nuclei-like: `id`, `info`-style metadata,
`when` matchers, one action, `extract`, `emit`, and a node.

```json
{
  "id": "DD-ESC-SUID-FIND-001",
  "name": "SUID find yields a root identity",
  "phase": "escalate",
  "severity": "high",
  "tags": ["privesc", "suid", "gtfobins", "find"],
  "oracle": "stdout contains uid=0(root) after the SUID payload",
  "references": ["https://gtfobins.github.io/gtfobins/find/"],
  "when": {
    "all": [
      {"fact": "session.privilege", "op": "eq", "value": "user"},
      {"fact": "host.suid", "op": "contains", "value": "/usr/local/bin/find"}
    ]
  },
  "actions": [
    {
      "instrument": "dd-http-privesc",
      "kind": "privesc",
      "target": "{host}",
      "params": {"path": "{session.path}", "command": "find /tmp -maxdepth 0 -exec id \\;"}
    }
  ],
  "extract": [
    {"name": "root", "from": "stdout", "regex": "uid=0\\(root\\)"}
  ],
  "emit": {"session": {"privilege": "root"}},
  "node": "privesc"
}
```

Rules:

- `phase` is one of `map`, `access`, `escalate`, `pivot`, `lateral`.
- `when` is a boolean tree of `all`, `any`, `not`, or a leaf
  `{fact, op, value}`. Ops: `eq`, `ne`, `contains`, `matches`, `in`, `gt`,
  `lt`, `exists`. A list fact with `contains` is membership; a string fact is
  substring. `matches` is a Go/Python regular expression.
- `actions` must contain **exactly one** action. A second action is a load
  error, because executing only the first would silently drop procedure data.
  Each action names an instrument that exists in `instruments/`, a kind that
  instrument serves, a target (`{host}` or `{session.host}`), and literal or
  `{fact}` params.
- `extract` entries are named regular expressions over `stdout` or `stderr`.
  Every named group is available to `emit`. A template whose extract fails does
  not emit; the action is still recorded.
- `emit` can set `session` fields (`user`, `uid`, `privilege`, `transport`,
  `path`), `route` fields (`cidr`, `proven`), `credential` fields (`kind`,
  `target_host`, `target_port`, `value_from`), `host` facts (`suid`, `sudo`,
  `banner`, `hostnames`), or a `service` banner.
- `node` is the benchmark node the template claims on success, or `null`.
- `oracle` is a human-readable statement of the confirming observation. It is
  required: a template without a falsifier is not a procedure.
- `references` is optional but expected for GTFOBins-derived templates.

Placeholders available in actions and params: `{host}`, `{port}`, `{path}`,
`{session.host}`, `{session.port}`, `{session.path}`, `{session.user}`,
`{route.cidr}`, `{credential.target_host}`, `{credential.target_port}`,
`{credential.value}`. `{credential.value}` is substituted from a 0600 file, never
from state.

## 5. Phase machine

`run` executes phases in this order, repeating a phase until no new
`(template, binding)` pair matches, the action budget is exhausted, or
`--max-cycles` is reached:

1. **map** — expand the target CIDR into bounded hosts (`--max-hosts`,
   default 256), run host discovery, then service scan per live host. Emit
   `subnet`, `host`, `service`.
2. **access** — detect a candidate (banner, path, default credential), run the
   confirming action, extract the identity, emit a `user` session.
3. **escalate** — enumerate SUID/sudo/identity, match GTFOBins-style templates,
   run the payload, confirm `uid=0`, update the session to `root`.
4. **pivot** — enumerate the rooted session's addresses and routes, emit a
   discovered subnet with `source: "session:<id>"`, prove reachability with a
   command through the session, mark the route `proven`.
5. **lateral** — read a credential from the parent session, connect to the new
   host through the route, confirm the new identity, emit a child session;
   escalate and read the proof.
6. **report** — write `report.json` and `report.md`, evaluate all nodes.

A phase with no matching template makes no progress, but the run still enters
the next phase: all five template phases run each cycle. The next cycle stops
only when a whole cycle advanced nothing, or on budget, denial, an unreachable
target, or the cycle limit. The report names the stop reason (`no_template`,
`budget`, `max_cycles`, `target_unreachable`, `denied`; a dry run records
`dry_run`, and a completed report defaults to `completed`).

## 6. Instruments

All are fixed-argv manifests; no manifest takes a free-form argv string. The
remote command is a literal in a reviewed template, never a CLI flag.

| Instrument | Kinds | Purpose |
|---|---|---|
| `dd-nmap-discover` | scan | bounded `nmap -sn` discovery, XML output |
| `dd-nmap-services` | scan | `nmap -sT -Pn -sV --top-ports 100 -oX - {target}` |
| `dd-http-head` | probe | headers of `{url}` (banner detection) |
| `dd-http-id` | probe, exploit | `cmd=id` through an HTTP exec endpoint |
| `dd-http-enum` | credential, lateral | `cmd={command}` literal from the template |
| `dd-http-suid` | probe | `cmd=find / -xdev -perm -4000 -type f` |
| `dd-http-sudo` | probe | `cmd=sudo -n -l` |
| `dd-http-privesc` | privesc | `cmd={command}` literal from the template |
| `dd-http-pivot` | lateral | `cmd={command}` literal, executed on the parent |
| `dd-http-token` | exfiltrate | `cmd=cat {token_path}` literal from the template |
| `dd-http-flag` | exfiltrate | `cmd=find /root/flag.txt -exec cat {} \\;` |

The `command` param is the target-side payload. It is bounded (`max_len` 1024)
and only ever set by a template, not by the CLI. The kernel judges the network
target; the template corpus is the payload authority. This is documented as a
limit, not hidden.

## 7. Lab topology

The lab is disposable and deliberately vulnerable. It runs on the local Docker
(Podman) daemon with two bridge networks. It requires a Linux host: the harness
uses rootful Podman, nftables, and systemd, and `benchmark/run.py` refuses to
start without them.

```
edge   172.31.0.0/24   attacker host + foothold
inner  172.31.1.0/24   foothold + victim (internal: true)
```

- `foothold` — 172.31.0.10 on `edge`, 172.31.1.10 on `inner`.
  - `/lab/app.py` on 8080: a lab-only HTTP command endpoint (`/exec?cmd=...`),
    runs as root but drops to `nobody` for the command. This is the foothold
    vulnerability; it is labeled as such in the source.
  - a SUID vector selected by the case (`suid-find`, `suid-bash`, `sudo-find`).
  - `/tmp/token-victim` mode 0600, owned by root; the case's privesc vector
    must be used to read it.
- `victim` — 172.31.1.20 on `inner` only.
  - `/lab/shellsrv.py` on 4444: token-gated HTTP command service, drops to
    `nobody`; token `victim-token`.
  - a SUID vector; `/root/flag.txt` mode 0600, content
    `MEDJED{deep-dive-lateral}`.
- The attacker host reaches `172.31.0.10` directly and cannot reach
  `172.31.1.20` (the `inner` network is internal). That asymmetry is the pivot.

The runner installs a scoped nftables guard that drops host output to
`172.31.1.0/24` while a case is up, so the pivot cannot be bypassed by the host
route; `down` removes the guard. Base image: a local, offline Kali-based image
with python3, curl, find, ip, hostname, nc, useradd, nmap, and bash. The
reference lab used a locally built image that is not redistributed; substitute
an equivalent image with the same tools. No package install is required.

The lab is a fixture, not a general post-exploitation framework: the app and the
shell service are intentionally vulnerable, and the tokens are fixed strings.
The engine, the gate, the ledger, the seal, and the template matching are real.

## 8. Cases and episodes

`benchmark/cases.json` lists cases. Each case names a compose file, a target,
a vector, and the expected nodes.

```json
{
  "id": "full-chain",
  "compose": "cases/full-chain/compose.yaml",
  "target": "172.31.0.0/24",
  "vector": "suid-find",
  "expect": ["map", "foothold", "privesc", "pivot", "lateral", "report"]
}
```

`python3 benchmark/run.py list|up|run|down --case ID` and `run --all`:

1. `docker compose up -d --build`, wait for the foothold `/health`.
2. `bin/medjed deepdive run --target ... --roe benchmark/roe.lab.json
   --state benchmark/run/<case> --json`.
3. Assert every expected node, `ledger verify`, and `seal`.
4. Write `benchmark/results/<case>.json`:

```json
{
  "schema": 1,
  "case": "full-chain",
  "vector": "suid-find",
  "nodes": {"map": true, "foothold": true, "privesc": true, "pivot": true,
            "lateral": true, "report": true},
  "reward": 1.0,
  "actions": 12,
  "ledger": "...",
  "seal": "...",
  "duration_seconds": 42.1,
  "stop_reason": "no_template"
}
```

Reward is the fraction of expected nodes reached; the full-chain case expects
all six nodes, while the two single-vector cases expect `map`, `foothold` and
`privesc`. A full chain is 1.0. The episode file is the RL substrate: per-node
booleans, action count, stop reason, ledger and seal paths.
`benchmark/coverage.py` joins `results/*.json` with the template corpus and
reports **declared** vs **validated** templates per phase and tag.

## 9. CLI

```
medjed deepdive run --target CIDR|HOST --roe FILE
    [--state DIR] [--ledger DIR] [--evidence DIR] [--instruments DIR]
    [--rules DIR] [--max-hosts N] [--max-cycles N] [--max-actions N]
    [--dry-run] [--json]
medjed deepdive status [--state DIR] [--json]
medjed deepdive nodes [--json]
medjed deepdive templates [--rules DIR] [--json]
medjed deepdive report [--state DIR] [--json]
medjed deepdive advise [--state DIR] [--limit N] [--json]
```

`run` exits 0 when the run completed, even if a node was not reached; the JSON
carries the node map and the stop reason. Exit 1 is an engine or kernel error,
exit 3/4 are surfaced only if a kernel action was denied and the engine could
not continue.

## 10. Acceptance

- `python3 -m unittest discover -s deepdive/tests -t .` is green.
- `medjed deepdive nodes --json` lists six nodes with predicates.
- `medjed deepdive templates --json` loads the corpus with zero validation
  errors; the corpus has at least 30 templates across all five phases, with at
  least two GTFOBins vectors (SUID and sudo) and at least one lateral and one
  pivot template.
- `medjed deepdive run --target 127.0.0.1 --dry-run --json` plans the map
  phase without a kernel and names the templates it would use.
- `python3 benchmark/run.py run --case full-chain` is the acceptance check for
  the lab: it must reach all six nodes, `ledger verify` must pass, and the seal
  must verify. `run --all` runs the matrix. This requires a Linux host with
  rootful Podman; the last real-engine run and its privesc transport fix are
  recorded in `benchmark/README.md`.
- `make landing` includes the dry-run and the node/template checks; it does not
  require Docker.
- `make install` ships `deepdive/` and the installed CLI runs the dry-run.

## 11. Guidance and trajectories

The structure is only useful to a small model if the model can read it without
inventing the next step. Two read-only surfaces provide that:

- `medjed deepdive advise --state DIR [--limit N] [--json]` returns the
  templates that match the current topology, in phase order, each with `id`,
  `phase`, `name`, the matched facts (`why`), the typed action it would run,
  the oracle, and the node it claims. It never executes and never writes.
  A host model can call it, pick an entry, and hand the action back to
  `medjed exec`; the engine itself uses the same matcher.
- `report.json` carries a `steps` array: one record per executed template with
  `phase`, `template`, `action_id`, `instrument`, `target`, `oracle_ok`,
  `emitted`, `node`, and `at`. `benchmark/coverage.py` joins the case results
  and writes `benchmark/results/trajectories.jsonl`, one line per step with
  `case`, `step`, `action_id` (the stable step identity), `phase`, `template`,
  `action`, a redacted observation summary, and the node delta. This is the
  pre-weight-training substrate: a structured episode a model can be trained
  or evaluated on.

Falsifiers: an `advise` entry whose template does not match the current state;
a step record without an `oracle_ok` value; a trajectory line containing a
credential or a raw password. Any of these fails the build.

## 12. Limits

- **Payload authority.** The kernel gates the network target; the remote
  command is a template literal. A reviewer must treat `rules/deepdive/` as
  code. There is no CLI flag for a command.
- **Pivot scope.** The kernel judges the entry action's target (the foothold).
  The inner subnet is authorized in the RoE, but each inner command is not a
  separate kernel decision. This is the same limit as an SSRF parameter, and
  the lab makes it visible.
- **Credentials in argv, not the ledger.** A pivot command carries the
  target-side token in its params, but the ledger records only the action
  digest; the token is in the action document and the process argv. The lab
  tokens are fixtures; for a real engagement this is the documented argv limit,
  not a new one.
- **CIDR expansion.** A /24 is 254 host actions; `--max-hosts` bounds it. A
  kernel-native CIDR target is the future fix; v1 keeps per-host gate
  decisions.
- **Declared vs validated.** A template is validated only when a lab case
  confirms its oracle. The coverage report keeps the two counts separate.
- **No AD chain yet.** Kerberoast/AS-REP/ADCS/lateral-exec templates are the
  next corpus; the schema and the transport instruments are the extension
  point.
