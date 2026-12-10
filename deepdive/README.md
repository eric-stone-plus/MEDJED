# medjed deep-dive engine

Deterministic phase templates for the deep-dive layer described in
`docs/DEEPDIVE.md`. The package uses only the Python standard library. It never
opens a target socket itself: every target action is a typed `medjed exec`
call, so the kernel keeps the RoE, scope, ledger, evidence, and seal.

## Layout

- `medjed_deepdive/models.py` — strict JSON models for the topology. Unknown
  fields are an error; a credential stores only the path of a `0600` file.
- `medjed_deepdive/templates.py` — strict loader for `rules/deepdive/*.json`,
  instrument-manifest validation, the `when` evaluator, and oracle extraction.
- `medjed_deepdive/parsers.py` — pure parsers for nmap XML, `id`, `sudo -n -l`,
  SUID listings, host addresses, and HTTP headers.
- `medjed_deepdive/engine.py` — the map/access/escalate/pivot/lateral machine,
  deterministic action IDs, oracle application, emits, `advise`, and reports.
- `medjed_deepdive/kernel.py` — the `check`/`exec`/`ledger verify` subprocess
  client. Exit `1` with a valid JSON result means the instrument failed; exit
  `3`/`4` is a denial or an unmet approval.
- `medjed_deepdive/cli.py` — `run`, `status`, `nodes`, `templates`, `report`,
  and the read-only `advise` surface.

## Commands

```sh
medjed deepdive run --target 172.31.0.10 --dry-run --json
medjed deepdive run --target 172.31.0.0/24 --roe roe/range.json
medjed deepdive status --state var/deepdive/range-lab --json
medjed deepdive advise --state var/deepdive/range-lab --limit 20 --json
medjed deepdive templates --json
medjed deepdive nodes --json
medjed deepdive report --state var/deepdive/range-lab --json
```

State defaults to `<home>/var/deepdive/<engagement>`. `state.json`, `creds/*`,
and the report are written atomically; state and credential files are `0600`,
directories are `0700`. Credential values are never stored in `state.json`,
`report.json`, or a step record.

`run` exits `0` when the run completed, even if a node was not reached. Exit
`1` is an engine or kernel error; `3`/`4` are surfaced when the kernel denies an
action or requires an approval and the engine cannot continue.

## Corpus and tests

`rules/deepdive/` contains the reviewed corpus; `instruments/dd-*.json` are the
fixed-argv transport manifests. A template has exactly one action, a required
oracle, named extract groups, and an `emit` that only names documented topology
fields. GTFOBins-derived templates carry the `gtfobins` tag and a reference.

```sh
cd deepdive && python3 -m unittest discover -s tests -t .
```

The tests use `tests/fixtures/fake_kernel.py`, a deterministic executable that
speaks the same subprocess contract as `bin/medjed`. The full-chain test reaches
`map`, `foothold`, `privesc`, `pivot`, `lateral`, and the proof flag.
