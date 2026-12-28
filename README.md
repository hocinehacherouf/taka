# taka

> **Work in progress: expect breaking changes until 1.0.**

taka is a security-first dependency updater, written in Rust. It is meant to
find the dependencies of a project, propose updates, and judge each one on
security before anything else.

Nothing of that is implemented yet: the binary only answers `--version` and
`--help`.

## No-execution guarantee

taka never runs code that comes from a dependency, and never spawns an external
program (no `npm`, `cargo`, `docker` or `git`). It does not download a
dependency's content; it reads registry metadata only.

## Licence

[Apache-2.0](LICENSE).
