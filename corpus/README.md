# corpus — derived indexes and one vendored technique corpus

This directory holds **derived indexes plus one vendored corpus**. No advisory
text, no victim data, no images. Each index row is a fact plus a pointer into
its source tree. The one exception is `payloads/`, which reproduces the
`PayloadsAllTheThings` READMEs because that corpus is MIT and a model that lost
its technique memory can read the pages back from here.

Regenerate from an external research tree with:

```
cd kernel
go run ./cmd/medjed-absorb --source <research-tree> --out ../corpus
```

The output is deterministic apart from `manifest.json`'s `generated_at`, so a
diff between two runs shows only real changes in the source corpus.

Query it with `medjed intel --corpus <this dir> ...`, or the `medjed_intel` MCP
tool. Nothing is fetched at query time.

## Disposition

| Corpus | What it is | Verdict | Absorbed as |
|---|---|---|---|
| `PayloadsAllTheThings` | Payload/technique corpus, MIT | **vendor** | `techniques.jsonl` (45 rows: 44 technique pages plus `_template_vuln`) and `payloads/*.md` (46 files incl. LICENSE) |
| `CVE` | CVE advisory index | **index-only** | `cve-index.jsonl` — 375 rows, 281 primary, 118 with a stated score |
| `Awesome-POC` | Reproduction-document index | **index-only** | `poc-index.jsonl` — 1,139 rows, 530 with CVE ids, 601 with a FOFA fingerprint query |
| `Awesome-Laws` | Cyber-law and standards citation index | **index-only** | `laws.jsonl` — 278 title/URL rows. No article text exists in the source, so none is claimed |
| `Vulnerability-Wiki` | Docsify deployment of the same PoC set | **exclude** | Overlaps `Awesome-POC`; ingesting both double-counts retrieval and skews ranking |
| `Wooyun` | PHP front-end only; the report database is an external tarball | **exclude** | Nothing to extract. The reports themselves contain real victim data |
| `Threekiii`, `Awesome-CTF`, `Awesome-Redteam`, `Awesome-AI-Redteam` | Profile stubs or link lists | **exclude** | No decision value |
| Methodology material | Investigation write-ups | **methodology, not vendored** | The claim/kill schema and the attack-round ledger format, encoded in `internal/claim` and the deep-dive engine |

Text is a small fraction of the working tree. Ingesting trees instead of text
is the mistake this directory exists to avoid.

## Field reference

`cve-index.jsonl`

```json
{"cve":"CVE-2024-4577","title":"…","product":"PHP","severity":"高危","score":"9.8",
 "report_id":"B6-2024-…","published":"2024-06-…","primary":true,"source":"CVE/2024/…md"}
```

`primary` is false when the id is only mentioned in another CVE's advisory.
Consumers should prefer primary rows and treat the rest as cross-references.

`poc-index.jsonl`

```json
{"title":"Anchor CMS 0.12.7 CSRF CVE-2020-23342","cves":["CVE-2020-23342"],
 "category":"CMS漏洞","fofa_query":"\"Anchor CMS\" && body=\"themes/default/img/favicon.png\"",
 "code_fences":2,"source":"Awesome-POC/CMS漏洞/….md"}
```

`fofa_query` is the fingerprint the document ships. It is the cheapest
fingerprint→vulnerability bridge in the corpus, and it is why this index is
worth generating: nuclei templates cover the same ground, but this one is
already local and already paired with a reproduction document.

`techniques.jsonl`

```json
{"name":"Command Injection","title":"Command Injection","files":1,"code_fences":64,
 "source":"PayloadsAllTheThings/Command Injection"}
```

`medjed intel --technique "Command Injection" --full` returns the vendored page
from `payloads/command-injection.md`.

## Licensing, stated plainly

- `PayloadsAllTheThings` is MIT. Its READMEs are vendored under `payloads/`
  with the upstream `LICENSE` beside them; that directory is a derived work
  under the same licence.
- `CVE`, `Awesome-POC` and `Awesome-Laws` carry **no licence file**. Only facts
  (CVE ids, product names, URLs, fingerprint strings) and pointers are stored
  here. The documents themselves are never copied into this repository.
- PoC code referenced by these indexes has unknown or absent licensing and is
  sometimes malware. Fetch it at runtime, record what was fetched, never
  redistribute it.
