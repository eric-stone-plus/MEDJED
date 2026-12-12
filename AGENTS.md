# AGENTS.md — medjed contributor rules

medjed is a public research and security-tooling repository. Committed work must be reproducible from this tree and free of credentials, personal machine paths, private endpoints, engagement evidence, and host-specific infrastructure.

## Writing

Documentation, docstrings, comments, identifiers, and commit messages are English. Two narrow exceptions are data, not prose: command literals and target-side payloads in reviewed templates and manifests stay exactly as the tool requires, and cited original-language titles stay with their English gloss.

Never encode in a comment: a vendor or model identity, an operator or deployment hostname, a jurisdiction or network-posture detail, a real target or engagement observation, an internal incident or review-round identifier, or a reference to a document that is not in this tree. Describe the invariant the code enforces, not the engagement that motivated it.

## Contribution rules

- The kernel is the only gate, ledger, seal, and sandbox path. `recon`, `spend`, and `deepdive` call `medjed exec`; do not add a second scope, budget, ledger, or sandbox implementation in an engine.
- The deep-dive engine is deterministic. Templates are reviewed data; the engine never calls an LLM and never accepts a free-form command line.
- Do not vendor instrument source trees. Instruments are typed JSON manifests; external binaries keep their own repositories, licenses, and terms.
- Do not relicense instruments or other third-party work. License changes apply only to original files in this repository. The vendored CAUSEWAY and PayloadsAllTheThings sources keep their upstream notices under `egress/` and `corpus/payloads/`; the repository as a whole is distributed under AGPL-3.0-or-later.
- Do not add an operator profile, live configuration, credentials, private endpoints, or engagement evidence. Do not cite operator forks; cite upstream repositories only.
- Keep secrets out of the tree and out of logs. Prefer stdin or a 0600 file over argv; do not add a new path that puts a credential in a log line or an evidence blob.
- Use relative paths and reserved example domains (`example.test`, `127.0.0.1`) or the documented lab subnets in examples. Do not paste a personal home directory, a private hostname, or a live target.
- Public-tree hygiene: do not commit build outputs (`bin/`, `egress/target/`), local state (`var/`), benchmark run artifacts, caches, `__pycache__/`, or generated files the build reproduces. A public commit must be reproducible from source.
- One contributor identity. Every commit carries the repository owner's GitHub-linked Git identity as both author and committer. Do not commit under an agent, bot, or tool identity, and do not add co-author or generated-with trailers: the history records the work, not which assistant held the pen.
- Keep the lab disposable and fixed. Do not commit real target data, captured credentials, or engagement output from a live system.
- Do not assert the absence of defects. Report suspected defects through SECURITY.md, and describe a fixed defect by the invariant the fix enforces, not by the incident that found it.

## Scope of this tree

This is the source repository, not a one-way export. Kernel, engine, rule, instrument, and documentation changes are reviewed here. The public tree ships code, reviewed data, and documentation; it does not ship external tool binaries, operator configuration, or engagement evidence.

Linux is the primary platform. macOS support is transitional, best-effort, and planned for removal; a macOS-only regression must not block a Linux release.

Original files are AGPL-3.0-or-later; see NOTICE.
