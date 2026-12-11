# Security policy

## Reporting a vulnerability

Report vulnerabilities through GitHub Security Advisories: use this repository's private vulnerability reporting (Security → Report a vulnerability). Do not open a public issue for an unfixed vulnerability.

Include what you can: the medjed version (`medjed version`) or the tree state, the deployment shape (kernel host, sandbox, proxy, egress), reproduction steps, and the impact you believe it has. Redact credentials, private targets, and engagement evidence.

## Scope

In scope, for example:

- **RoE or gate bypass** — an action that runs outside the declared rules of engagement, or a refusal that can be evaded.
- **Ledger or seal integrity** — a ledger, head anchor, seal, or proxy index that verifies over tampered or truncated data.
- **Proxy scope, CNAME, or dial** — a request that reaches a host outside scope by name, address, CNAME chain, redirect, rebinding, or upstream path.
- **Sandbox escape** — an action that leaves the bubblewrap or `sandbox-exec` sandbox, or runs unsandboxed without an explicit record.
- **Secret leakage** — a credential or secret in argv, logs, evidence, state, or the ledger.
- **Manifest injection** — a manifest that renders an undeclared placeholder, injects argv, or loads a tool outside the typed parameter boundary.

Out of scope:

- findings that require an already-compromised operator account;
- operator misconfiguration — a deliberately wide RoE, an explicit `--unsafe-direct` run, external tool configuration, or a host outside the supported Linux and macOS targets;
- vulnerabilities in third-party instruments — report those upstream (see [INSTRUMENTS.md](INSTRUMENTS.md));
- vulnerabilities in the vendored CAUSEWAY source — report those upstream; a defect in medjed's control client or build integration is in scope;
- the benchmark lab's deliberate vulnerabilities — the fixture is designed to be exploited; a working lab exploit is expected, not a medjed defect.

## Disclosure

There is no bounty and no response-time guarantee. Reports are triaged against the current tree as time allows. Please allow a fix or mitigation to land before public disclosure.

## Supported versions

The `main` branch and the latest tagged release receive fixes. Older tags are not supported. The kernel, engines, rules, instruments, and documentation are versioned together from `VERSION`.
