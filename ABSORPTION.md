# Absorption and licensing

This document records what was taken into medjed from external corpora and
public design work, what was left behind, and why. It is written to be audited:
each disposition names the artifact on disk, the counts, and the licensing
basis. It is not a legal opinion; it is the provenance record a reviewer can
check.

## 1. What was absorbed into the kernel

Medjed is not a fork of another toolkit. Its design was informed by public
security-agent projects and by a survey of their published architectures. The
mechanisms that survived review are:

| Mechanism | Where it lives | Why it survived |
|---|---|---|
| Falsifiable findings | `kernel/internal/claim` | A claim names its kill condition, evidence tier, and status; a claim without a kill condition is refused. Killed claims stay in the report. |
| Evidence receipts | `kernel/internal/claim`, `app.AddClaim` | A cited receipt names a stored blob and a literal excerpt; the excerpt is checked byte-for-byte before the claim is recorded. |
| Plan-compiler provenance | `roe.ClassPolicy.RequirePriorVerify`, `gate.checkProvenance` | When a class requires it, an exploit/privesc/lateral action on a host is denied until a `verify` on that host is recorded as allowed. Off by default. |
| Typed tool-argument boundary | `kernel/internal/instrument`, `kernel/internal/action` | Every parameter is declared with a kind and a bound; unknown keys are refused; argv is rendered only from typed fields. No field carries a shell string. |
| Capability without argv ceilings | `action.Stdin`, `instrument.ParamLines`, `runner.Stdin` | Raw bytes travel on stdin, never in argv, up to 8 MiB; repeated headers render as repeated flags. |
| Manifest-driven instruments | `kernel/internal/instrument/manifest.go` | A new tool is a JSON file, not a code change; a bad manifest refuses the whole load. |
| Wide approval scope | `kernel/internal/approval` | An approval can cover a technique class for the engagement, optionally one host, instead of one action digest; action grants still bind to the digest. |
| Corpus queries | `kernel/internal/corpus`, `medjed intel` | CVE, PoC, fingerprint, technique, and law lookups over local JSONL; a hit returns a pointer, and the toolkit does not fetch the document. |
| Vendored technique pages | `corpus/payloads/` | The one corpus with a redistributable license (MIT); the pages are readable offline. |

The following were reviewed and deliberately **not** copied:

- **Free-form shell bridges.** A kernel field that carries a shell string turns
  every authorization decision into a parsing problem. Medjed has no such field.
- **Per-worker capability clones.** Medjed is a toolkit, not a multi-agent
  platform; the host session owns orchestration, and the RoE class policy
  carries the capability boundary.
- **Budget inheritance.** There is no child process tree to inherit into. Flat
  budgets are counted from the ledger, the authoritative spend record.
- **Planner/worker topology.** That pattern belongs to the host. Medjed's job is
  to make each action governable and recorded.
- **Tooling-container sandboxes.** A container built to hold tools is not a
  hostile-code boundary. Medjed uses bubblewrap on Linux, with a `sandbox-exec`
  fallback on the unsupported macOS host, and records which sandbox actually
  ran.

Public projects that informed the review include PentestGPT (grounded receipts
and the "verify before exploit" rule), CAI and HexStrike (typed versus free-form
tool boundaries), and PentAGI and Strix (planner topology and sandbox
practice). The comparison is architectural; no source code from those projects
is vendored here.

## 2. Corpus disposition

The corpus is a set of derived indexes plus one vendored corpus. No advisory
text, victim data, images, or full documents are copied except for the MIT
payload pages.

| Corpus | Verdict | What is on disk | Counts |
|---|---|---|---|
| PayloadsAllTheThings (MIT) | vendor | `corpus/payloads/*.md`, upstream `LICENSE` beside them; technique rows in `techniques.jsonl` | 45 technique rows, 46 payload files including the license |
| CVE advisory index (360CERT) | index-only | `corpus/cve-index.jsonl`: CVE id, title, product, severity label, score, report id, date, primary flag, source pointer | 375 rows, 281 primary, 118 with a stated score |
| Awesome-POC | index-only | `corpus/poc-index.jsonl`: title, CVE ids, category, FOFA fingerprint, code-fence count, source pointer | 1,139 rows, 530 with CVE ids, 601 with a fingerprint |
| Awesome-Laws | index-only | `corpus/laws.jsonl`: title and URL rows | 278 rows; no article text exists in the source |
| Vulnerability-Wiki | exclude | nothing | 1,124 of 1,138 content documents duplicate Awesome-POC (1,125 of 1,139 including the README), so ingesting both would double-count retrieval and skew ranking |
| Wooyun | exclude | nothing | front-end only in the reviewed snapshot; the reports themselves contain real victim data |
| Threekiii profile, Awesome-CTF, Awesome-Redteam, Awesome-AI-Redteam | exclude | nothing | stubs or link lists with no decision value for this engine |

The indexes are reproducible with the absorb tool. The output is deterministic
apart from `manifest.json`'s `generated_at`, so a diff between two runs shows
only real changes in the source corpus. The source snapshots themselves are not
part of this repository.

### What "index-only" means

An index row stores facts and a pointer:

- a CVE id, a product name, a title, a severity label, a score, a publication
  date;
- a source path or URL;
- a short fingerprint string, such as a FOFA query, that the source document
  ships.

It does not store the advisory body, the reproduction document, the exploit
code, screenshots, or victim data. The pointer is enough for a human or a local
tool to decide whether to retrieve the source; the retrieval is not part of the
index and is not performed by `medjed intel` in offline mode.

## 3. Licensing

### Medjed

Medjed is licensed under **AGPL-3.0-or-later**. The `LICENSE` file at the
repository root is the authoritative text.

### Vendored Causeway

The egress data plane under `egress/` is a vendored copy of Causeway, licensed
under **MIT**. Its `LICENSE` and `NOTICE` remain in that directory. The vendored
tree records the upstream commit it came from. Medjed does not relicense it.

### PayloadsAllTheThings

`corpus/payloads/` reproduces PayloadsAllTheThings READMEs under the upstream
**MIT** license, with the upstream `LICENSE` beside them. That directory is a
derived work under the same license. The technique index points into those
pages.

### CVE, Awesome-POC, and Awesome-Laws indexes

No license file was present in the reviewed snapshot of these sources. That is
why the disposition is index-only: medjed stores facts and pointers, not the
documents. The documents remain in their upstream repositories under whatever
terms those repositories apply. If a rights holder believes a derived row
exceeds the source terms, open an issue in this repository and the row can be
removed or narrowed; the index is small enough to audit row by row.

### PoC code

PoC code referenced by the indexes has unknown or absent licensing and is
sometimes malware. Medjed does not copy it, vendor it, or redistribute it. The
index stores a pointer. A consumer that chooses to retrieve the referenced code
does so at runtime, from the upstream repository, under the upstream terms, and
is responsible for handling it safely. "Fetched at runtime" is a boundary, not
an automatic download: the offline intel path never reaches the network.

### Names and marks

Project names, tool names, and product names are used for identification. They
remain the property of their respective owners. A name in an index or a
manifest is not a claim of endorsement, affiliation, or license.

## 4. What was excluded, and why

- **Duplicate corpora.** Vulnerability-Wiki duplicates Awesome-POC at the
  document level. Keeping both would inflate retrieval scores and make a
  "coverage" number that measures duplication rather than knowledge.
- **Victim data.** Wooyun reports contain real victim information. No victim
  data is ingested, indexed, or quoted.
- **Link lists and profile stubs.** Awesome-CTF, Awesome-Redteam,
  Awesome-AI-Redteam, and the Threekiii profile are pointers to pointers. They
  add no decision value that the existing indexes do not already provide.
- **Full advisory text.** The CVE index keeps identifiers and metadata, not the
  advisory bodies. A reviewer who needs the body follows the pointer.
- **Images and screenshots.** None are copied. The corpus is text and JSONL.
- **Private investigation material.** Private notes and engagement data are not
  part of the corpus and are not reproduced here. The claim schema is a general
  design, not a copy of any engagement record.

## 5. Audit checklist

A reviewer can verify the disposition without trusting this prose:

1. Count the rows in `corpus/*.jsonl` and compare with the table above.
2. Check that `corpus/payloads/` contains the upstream `LICENSE` and that each
   page is a README reproduction, not an advisory body.
3. Confirm that `corpus/cve-index.jsonl`, `corpus/poc-index.jsonl`, and
   `corpus/laws.jsonl` contain no document body field, only metadata and a
   source pointer.
4. Confirm that `medjed intel` in offline mode makes no network call, and that
   live mode is an explicit opt-in with its own ceiling.
5. Confirm that `egress/LICENSE` and `egress/NOTICE` are the upstream MIT
   artifacts and that the vendored commit is recorded.
6. Search the tree for victim data, credentials, private paths, and operator
   identifiers; the public repository should contain none.

The corpus is trusted input at runtime. A tampered corpus is a trust boundary,
not a code execution path; the caps and validation are described in
`IMPLEMENTATION.md`. The indexes are a capability map for authorized work, not a
license grant and not a claim that every referenced technique is safe or lawful
in every jurisdiction.
