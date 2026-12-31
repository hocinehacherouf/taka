# taka

> **Work in progress: expect breaking changes until 1.0.**

taka is a security-first dependency updater, written in Rust.
It reads Docker images, GitHub Actions, and Cargo, npm, pnpm, pip and uv projects.
It judges the version in use, and each newer one, with ordered rules you can read and change.
It weighs known and exploited vulnerabilities, age, pinning, moved tags and end of life.
It reports what it could not check.
Only `apply` changes files, and only the dependency references a plan lists.

## Supported managers

| Manager | Files read | Registry | `scan` / `plan` / `check` | `apply` |
| --- | --- | --- | --- | --- |
| Docker | `Dockerfile`, Compose files, images named in workflows and actions | the registry of each image | yes | yes |
| GitHub Actions | workflows, `action.yml`, `actions.lock` | GitHub | yes | yes, not while there is an `actions.lock` |
| Cargo | `Cargo.toml`, `Cargo.lock` (versions 3 and 4), `.cargo/config.toml` | crates.io | yes | `Cargo.lock` only, for [updates that move no other package](#writing-cargolock) |
| npm | `package.json`, `package-lock.json` and `npm-shrinkwrap.json` (lockfileVersion 2 and 3), `.npmrc` | registry.npmjs.org | yes | not yet |
| pnpm | `package.json`, `pnpm-lock.yaml` (lockfileVersion 6.x, 9.x and 13.0), `pnpm-workspace.yaml`, `.npmrc` | registry.npmjs.org | yes | not yet |
| pip | `requirements*.txt`, `requirements/*.txt`, `constraints*.txt`, `pip.conf` and `pip.ini` (these three for their index options only) | pypi.org | yes | not yet |
| uv | `pyproject.toml`, `uv.lock` (version 1), `uv.toml` (for its index options only) | pypi.org | yes | not yet |

With a lock file, every locked package is judged, transitive ones included. Without one,
only an exact version (`=1.2.3` in Cargo, `1.2.3` in npm, `==1.2.3` in Python) is judged; the
rest is `unresolved`. A declaration that the lock file lacks is judged the same way. A lock
file in a version taka does not read is an error, and what it covers is not looked up.

Lock files are read up to 32 MiB, other files up to 1 MiB: a larger one is an error. Symbolic
links are not followed: a linked file is an error, a linked directory is not entered. A
`package.json` under `node_modules` is skipped.

### Not read yet

Yarn, Bun, Poetry, Pipenv, pip-tools `.in` files, `setup.py`, `setup.cfg`, Go, Maven and
private registries.

### Writing `Cargo.lock`

taka writes `Cargo.lock`, without running cargo, for updates that the requirement in
`Cargo.toml` already allows and that move no other package. It writes the version, the checksum,
the list of what the updated package depends on and the lines that name it, and removes the
packages that nothing needs any more. No other package changes version and none is added. Before
writing, taka checks the whole lock file, before and after the update, against the manifests and the
crates.io index. About 40% of in-range updates pass today. The next step, packages that move with
the update and packages that are added, is what brings most of the rest.

An update that needs one of those is skipped with the reason and, in most cases, the cargo command
that does it. When a requirement in `Cargo.toml` is what keeps the version out, change it first:
`Cargo.toml` is never written, and the newest allowed version that its requirement admits is
proposed. When there is none, the newest allowed one is reported and left out.

No `Cargo.lock` is written, for any of its packages, when:

- the lock file has a package from git or another registry;
- a manifest has a `[patch]` or a `[replace]`;
- a configuration replaces crates.io, as for a mirror or a vendored directory:
  `[source.crates-io]` in the `.cargo/config.toml` of the project or of a folder above it (one
  above the scanned directory is not read, see below), and likewise `paths` or `include`;
- a package that the lock file has from a path is not a member of the workspace;
- the lock file is in format 1 or 2, or is not byte for byte what taka would write back;
- it has more than 2,000 packages, or is larger than 4 MiB;
- a manifest or the index answer for a locked package cannot be read, or the lock file is already
  out of date with its manifests.

An update is also left out when the new version is yanked, or needs a newer Rust than the
`rust-version` the project declares.

`plan` prints under each lock edit the dependencies the package gains or loses and the packages
removed. To prove an update it reads the index file of every crates.io package in the lock file:
their names go to index.crates.io, as they already go to OSV at `scan`. Nothing is downloaded. On a
first run with a large lock file this takes up to about 20 seconds.

`apply` uses no network and recomputes the lock file only, so trust a plan file as you would a pull
request: one that wrongly removes a package makes cargo add it again at its newest version, which
nobody judged. Read the removals. `apply` also cannot know that the new version was yanked after
the plan was made.

### Limits of the package managers

- **Transitive packages are checked against advisories only** (vulnerable, malicious,
  exploited). A yanked or deprecated one is not flagged, its age is not checked and no
  update is proposed for it.
- **Nothing is written for npm, pnpm, pip or uv.** `apply` leaves their updates out.
- **A private package name can be sent to the public registry and to OSV** when its registry
  is set outside the scanned directory, and the lock file does not say where the package
  comes from: `~/.npmrc`, pnpm's global settings, the `pip.conf` or `uv.toml` of the user or
  the system, a `.cargo/config.toml` above the scanned directory, or environment variables.
  taka does not read them. Inside the scanned directory, `.npmrc`, `pnpm-workspace.yaml`,
  `.cargo/config.toml`, `uv.toml`, `pip.conf` and `pip.ini` hold for all below them, and the
  index options of a `pyproject.toml` for the requirements files below it. When one
  of them, an included requirements file or a manifest above cannot be read, or a
  `.cargo/config.toml` uses `include`, the packages that depend on it are
  `source-not-assessed` and their names are not sent.
- A package from git, a URL, a path outside the scanned directory or another registry, or
  under a Cargo `paths` override, is not judged: it is `review` (`source-not-assessed`).
- Code of the project itself (workspace members, local paths inside it) is not judged.
- pip: a requirements file that includes one taka does not read, such as `base.in` or a URL,
  is `source-not-assessed` as a whole. Abbreviated options
  (`--extra-index`) are not recognised.
- Cargo: scanning a workspace member without its root misses its `workspace = true`
  dependencies.
- PyPI malware that OSV lists without a `MAL-` id shows as a vulnerability, not as
  `malicious`.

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
taka check cargo serde@1.0.200
taka check npm @scope/name@1.2.3
taka check pypi requests==2.32.0
```

A reference without a version is refused. The configuration of the current directory applies (or `--config`), and what its manifests and package-manager settings (`package.json`, `Cargo.toml`, `pyproject.toml`, `requirements.txt` and the files it includes among them) say of where the package comes from. The last line is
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
program (no `npm`, `pnpm`, `pip`, `uv`, `cargo`, `docker` or `git`). It does not download a
dependency's content (no image layer, no action source, no package archive): it reads
registry metadata only.

## Contributing

The rules for contributors, people and AI agents alike, are in [AGENTS.md](AGENTS.md).

## Licence

[Apache-2.0](LICENSE).
