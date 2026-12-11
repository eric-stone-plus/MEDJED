# Contributing

Read [AGENTS.md](AGENTS.md) first — it is the contributor contract for this repository: English prose, one contributor identity, no credentials or personal machine paths, no vendored instrument trees, no engagement evidence, and a reproducible public tree.

This is the source repository, not a one-way export. Kernel, engine, rule, instrument, and documentation changes are made and reviewed here; there is no separate upstream export to send them to.

## Issues and documentation

Bug reports and documentation fixes are welcome as issues. Include the medjed version (`medjed version`), the host OS, the Go and Python versions, the command you ran, and what you expected versus what happened. Redact credentials, private target addresses, and engagement evidence before posting.

## Code

Code contributions are by arrangement because every commit must carry the repository owner's GitHub-linked identity as author and committer. Open an issue describing the change and the invariant it preserves before starting work. Small documentation fixes may be proposed as issues or patches.

Before sending a change, run:

```sh
make check       # Go tests, vet, gofmt, and every Python test suite
make landing     # end-to-end CLI check through the kernel
```

`make benchmark` is a development harness: it needs a Linux host with rootful Podman, the local lab image, and an isolated host. Do not run it on a network you do not own.

The Python engines are stdlib-only and the kernel has no third-party module requirements. Keep new dependencies out unless the change justifies one and the license is compatible with AGPL-3.0-or-later.

## Security

Do not open a public issue for an unfixed vulnerability. Report it through GitHub's private vulnerability reporting as described in [SECURITY.md](SECURITY.md).

## License

Contributions are accepted under AGPL-3.0-or-later. Do not include third-party code you cannot license under those terms; instruments stay external and keep their own licenses.
