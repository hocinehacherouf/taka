# taka

> **Work in progress: expect breaking changes until 1.0.**

taka is a security-first dependency updater, written in Rust.
It finds the Docker images and GitHub Actions a repository uses.
It judges the version in use, and each newer one, with ordered rules you can read and change.
It weighs known and exploited vulnerabilities, age, pinning, moved tags and end of life.
It reports what it could not check, and changes no file.

## Install

From a clone, with Rust 1.95 or later:

```sh
cargo install --path crates/taka
```

## Use

```sh
taka scan [PATH]              # the dependencies and a verdict on each version in use
taka plan [PATH]              # the same, with proposed updates
taka config show [PATH]       # the merged configuration
taka config validate [PATH]   # check it
taka config schema            # its JSON Schema
```

`PATH` defaults to `.`. Options: `--format terminal|json`, `--config <FILE>`,
`--offline`, `--exit-code`, `--log-file <FILE>`, `-v` / `-vv`.

Part of the output of `taka plan`:

```text
tj-actions/changed-files  v45.0.0  .github/workflows/ci.yml:7
  current   BLOCK  exploited-current (balanced)
            GHSA-mrrh-fwg8-r2c3  exploited  fixed in 46.0.1
  proposal  v46.0.1 (major)  ALLOW  exploited-fix (balanced)
            age 2 days (registry date)   fixes GHSA-mrrh-fwg8-r2c3
            pin 2f7c5bfce28377bc069a65ba478de0a74aa0ca32
```

Exit code `1` means an error, including a source that could not be reached. Otherwise it
is `0`, unless `--exit-code` is given: `3` when a version in use is `review` or `block`,
else `2` when `plan` shows an update, else `0`.

Set `GITHUB_TOKEN` to avoid GitHub's low anonymous rate limit.
[Configuration, credentials and known limits](docs/configuration.md).

## No-execution guarantee

taka never runs code that comes from a dependency, and never spawns an external
program (no `npm`, `cargo`, `docker` or `git`). It does not download a
dependency's content (no image layer, no action source): it reads registry metadata
only.

## Licence

[Apache-2.0](LICENSE).
