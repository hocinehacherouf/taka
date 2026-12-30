# taka

> **Work in progress: expect breaking changes until 1.0.**

taka is a security-first dependency updater, written in Rust.
It finds the Docker images and GitHub Actions a repository uses.
It judges the version in use, and each newer one, with ordered rules you can read and change.
It weighs known and exploited vulnerabilities, age, pinning, moved tags and end of life.
It reports what it could not check.
Only `apply` changes files, and only the dependency references a plan lists.

## Install

With Homebrew (macOS and Linux):

```sh
brew install hocinehacherouf/tap/taka
```

As a container image, here scanning the current directory:

```sh
docker run --rm -v "$PWD:/work:ro" ghcr.io/hocinehacherouf/taka scan
```

The image runs as user 65532. If that user cannot read your directory, add
`--user "$(id -u):$(id -g)"`.

From crates.io, with Rust 1.95 or later and a C compiler:

```sh
cargo install taka
```

Or download the archive for your system (`taka-<target>.tar.gz`, with its `.sha256`) from the
[releases](https://github.com/hocinehacherouf/taka/releases) and put `taka` on your `PATH`.
There are builds for macOS and static Linux, on x86-64 and arm64.

The archives and the image carry a signed build provenance attestation. Verify it with the
[GitHub CLI](https://cli.github.com):

```sh
gh attestation verify taka-<target>.tar.gz --repo hocinehacherouf/taka
gh attestation verify oci://ghcr.io/hocinehacherouf/taka:<version> --repo hocinehacherouf/taka
```

## Use

```sh
taka scan [PATH]              # the dependencies and a verdict on each version in use
taka plan [PATH]              # the same, with proposed updates
taka apply <PLAN> [PATH]      # write the updates of a plan
taka check <ECOSYSTEM> <REF>  # may I download this one?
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

For `scan` and `plan`, exit code `1` means an error, including a source that could not
be reached. Otherwise it is `0`, unless `--exit-code` is given: `3` when a version in use
is `review` or `block`, else `2` when `plan` shows an update, else `0`.

## Apply updates

```sh
taka plan --out plan.json     # read it, or its report
taka apply plan.json          # write exactly that
```

`plan --out` writes the JSON report, with each line it would change and each update it
leaves out. Only `allow` updates are edits; `--accept <NAME>` adds the `review` one of a
dependency. `apply` uses no network, writes everything or nothing and commits nothing. A
plan expires after 24 hours. Run both from the repository root.
[What `apply` refuses](docs/configuration.md#plan-and-apply).

`apply` exits with `0` when every edit was written (also when there is none), and `1` when
it refuses.

Set `GITHUB_TOKEN` to avoid GitHub's low anonymous rate limit.
[Configuration, credentials and known limits](docs/configuration.md).

## Before you download

Ask before a `docker pull`, or before adding an action to a workflow. Only registry
metadata is read: nothing of the dependency is downloaded.

```sh
taka check docker nginx:1.27
taka check github-actions actions/checkout@v4.2.2
```

The configuration of the current directory applies (or `--config`). The last line is
`OK to download` or `Do not download: <reason>`. When something was not assessed, as for
every Docker image, it says so: `OK to download (not assessed: exploited, malicious,
vulnerabilities)`. The exit code, without `--exit-code`, does not tell the two apart: `0`
when allowed, `3` for `wait`, `review` or `block`, and `1` for an error, a source that
could not be reached, or an answer missing from the cache with `--offline`.

In this stage `check` only knows malware that an advisory already lists. There are no
such records for Docker images, and few for Actions: `OK to download` is not proof that
the content is safe.

## No-execution guarantee

taka never runs code that comes from a dependency, and never spawns an external
program (no `npm`, `cargo`, `docker` or `git`). It does not download a
dependency's content (no image layer, no action source): it reads registry metadata
only.

## Contributing

Outside contributions are closed for now: only project members can open issues and pull requests. Security reports stay open, see [SECURITY.md](SECURITY.md).

The rules for contributors, people and AI agents alike, are in [AGENTS.md](AGENTS.md).

## Licence

[Apache-2.0](LICENSE).
