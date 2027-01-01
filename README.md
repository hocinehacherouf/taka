# taka

> **Work in progress: expect breaking changes until 1.0.**

taka is a security-first dependency updater, written in [Blood](https://github.com/anomalyco/blood).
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
| Cargo | `Cargo.toml`, `Cargo.lock` (versions 3 and 4), `.cargo/config.toml` | crates.io | yes | `Cargo.lock`, and the requirement in `Cargo.toml` when [an update needs it](#writing-cargolock) |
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

taka writes `Cargo.lock`, without running cargo, and the requirement in `Cargo.toml` when the
new version needs another one. In `Cargo.lock` it writes the version, the checksum, the list of
what the updated package depends on and the lines that name it, and removes the packages that
nothing needs any more. It also moves the packages that have to move with the update, each within
its own range (the same major version; under 1.0, the same minor or patch) and never to an older
version, and adds those the update needs: at most 20 in all for one update. Before writing, taka
checks the whole lock file, before and after the update, against the manifests and the crates.io
index. About 9 in 10 of the updates that `Cargo.toml` already allows, and whose own version the
policy allows, are written, in a project with no package from git, from another registry or from a
path outside the workspace.

#### Vulnerable transitive packages

For a crates.io package that no manifest declares and that has an advisory, `plan` proposes a
version of its own semver range that leaves strictly fewer advisories and that the policy allows:
among those, one that leaves the fewest, then the lowest of them, where a declared dependency gets
the newest. The smallest move is the smallest exposure. It is judged like a direct dependency, by
the same rules, cooldown and `rust-version` included. The version proposed can still have
advisories when it has fewer: the report shows those that stay.

A transitive package without an advisory, or with only `unmaintained` or `notice` ones, which no
version fixes, is never updated for its own sake. Other packages move only when a fix needs it, at
most 20 for one fix, each judged. The direct updates come first in the plan, so that none is lost
to a fix.

Nothing is written, and the report says why (`no fix`, a held back or newer Rust version, or a line
of what the plan left out), when:

- the fix is only in another range: a package that needs this one must change, and taka does not
  move it;
- no newer version that can be proposed is known to fix it;
- every better version needs a newer Rust, is in its cooldown or is not allowed for another reason;
- another package holds it, a package not from crates.io may need it, more than 20 other packages
  would move, or a manifest was not read;
- the checksum in `Cargo.lock` is not that of crates.io;
- only a line of `[workspace.dependencies]` that no member uses names it.

Only the version proposed is tried: when it cannot be written, a higher one is not.

No cargo command is printed for a transitive package. Each vulnerable name costs an index file, an
OSV query and the EPSS scores of what that answers. No name of a package from git, from a path or
from another registry is sent.

Measured on 224 projects under the default policy: `plan` writes 1,194 such fixes beside 3,538
direct edits. Of 1,654 vulnerable transitive entries with a fix in their range, the direct updates
alone leave 1,520 on the vulnerable version; with the fixes, 219 stay there. Real cargo 1.100.1
judged every `Cargo.lock`: none went from accepted to refused.

#### The `rust-version`

The version proposed for a declared dependency is the newest that the lowest `rust-version`
declared by the members of the workspace allows; a package taken from a path outside of them does
not count, as for cargo. This is stricter than cargo, which prefers such a version only with
resolver 3, and takes a newer one when none fits. A version that declares no Rust fits,
`resolver.incompatible-rust-versions` is not read, and without a `rust-version` nothing is left out.

The newest version left out for its Rust, when it is newer than the proposal, is shown with the
Rust it needs and what it fixes. `--accept` does not take it: raise `rust-version` to get it. So a
proposed version can still have a known vulnerability that only a version needing a newer Rust
fixes: read the report before taking the update as the fix.

#### Requirements in `Cargo.toml`

taka rewrites a requirement on a crates.io crate that is one version, bare or with `^`. It keeps
the operator and the number of parts, and changes only what is between the quotes:

```toml
itoa = "0.4"                                                # becomes "1.0"
clap = { version = "^3.2.1", features = ["derive"] }        # becomes "^4.5.3"
```

Every declaration that admits the old version and not the new one changes, in the manifests of the
members or in the root `[workspace.dependencies]`, and the requirements and the lock file are one
edit. The old version can stay in the lock file beside the new one, when another package still
needs it: `plan` says so, and what was wrong with that version, a vulnerability too, stays with it.
Accepting such an update can leave the old, vulnerable version locked for another package: the next
`plan` proposes its fix.

An update is left out, with the reason and no cargo command, when:

- a requirement that keeps the version out uses `=`, `~`, `<` or `>`, is a list or a wildcard
  (it holds the version on purpose), or is not written between two plain double quotes;
- the new version lacks a feature that the project enables, or conflicts on a `links` library;
- more than 20 packages would have to move or be added;
- a version of the new range is already in the lock file;
- there is no lock file;
- another `Cargo.lock` in the scanned directory takes a package of this project by its path (as
  `fuzz/Cargo.lock` often does): it would no longer match that manifest. taka compares package
  names. A lock file it cannot read (format 1 or 2), or that `ignore.paths` hides, is not seen and
  can still go stale.

The newest allowed version that the requirements admit is proposed; when there is none, the newest
allowed one, with its requirement. An update to another semver range (`0.12` to `0.13`, `0.0.5`
to `0.0.7`, `1.x` to `2.x`) is major. A lock file that cargo accepts does not mean that the code
compiles with the new major, so the presets send these updates to `review`: they are written only
with `--accept <name>`, or by a policy that allows major updates. One exception: a fix of an
exploited vulnerability that the preset allows is written, unless the exploited version would stay
in the lock file beside the new one; it then needs `--accept <name>`. taka does not see that a
crate was renamed between two majors, that some crates must move together, or a comment such as
"do not update".

The promise is this: if cargo accepts the manifests and the lock file before the update, it accepts
them after (the other lock files of a repository are covered only as said above). taka
does not fetch git: it does not know what a package from git, from another registry or from a path
outside the workspace requires. So it changes nothing that such a package may need, that is the
package and all it reaches in the lock file, and skips an update that would. It does not move a
package there even when cargo would accept it. A lock file that is out of date only in what such
a package asks is not detected. A `[patch.crates-io]` from git or from a path is followed, and the
patched name is never updated. With such packages fewer updates are written: about 4 in 10 of those
of direct dependencies, on six large projects with every version allowed, and none on one of them.

Every version that enters a lock file beside the updated package is judged like the package
itself, as [`taka check`](#before-you-download) does, and only an allowed one enters. It is the
newest such version that fits, among the 20 newest that do, not counting those that need a newer
Rust, and need not be the one `cargo update` takes. With the presets,
a version with any known advisory never enters, even when the locked one has the same advisory,
nor does one younger than the cooldown. Neither does a yanked one, or one that needs a newer Rust
than the `rust-version` the project declares. The update of another package moves a direct
dependency only to a version that the policy also allows as that dependency's own update, or that
`--accept` accepts for it; adding it in another range, beside the one the project uses, is no such
update. `--accept` never lets in a version that `taka check` does not allow. A policy that extends
no preset and has no `on: current` rule that allows them lets nothing enter.

An update is skipped, with the reason, when no allowed version fits, when more than 20 packages
would have to move or be added, or when a package that does not move holds another back. The
reason then comes without a cargo command: most would fail, and the others would lock versions
taka has not judged.

No `Cargo.lock` is written, for any of its packages, when:

- a manifest has a `[replace]`, a `[patch]` of anything but `crates-io`, or a `[patch.crates-io]`
  entry that is neither from git nor from a path;
- a `[patch]` is in a manifest other than the one beside the lock file, or in a
  `.cargo/config.toml`;
- a patch is not used: the lock file lists it under `[[patch.unused]]`, or locks no package for it;
- a configuration replaces crates.io, as for a mirror or a vendored directory:
  `[source.crates-io]` in the `.cargo/config.toml` of the project or of a folder above it (one
  above the scanned directory is not read, see below), and likewise `paths` or `include`;
- the manifest of a package that the lock file has from a path was not read for this lock file,
  as for one outside the scanned directory, one that `ignore.paths` hides, or one outside the
  workspace with a `Cargo.lock` of its own (uv is such a project);
- a git reference that a manifest declares is written percent-encoded in the lock file, as a branch
  with `/` in format 4;
- the same name and version is locked from a git `?tag=` and from a git `?rev=`;
- the lock file is in format 1 or 2, or is not byte for byte what taka would write back;
- it has more than 2,000 packages, or would have, or is larger than 4 MiB;
- a manifest or the index answer for a locked package cannot be read, or the lock file is already
  out of date with its manifests.

An update is also left out when the new version is yanked.

`plan` prints under each lock edit the requirements it changes, whether the old version stays, the
dependencies the package gains or loses, the packages that
move, are added or are removed, and lists each entering version with its verdict. To prove an
update it reads the index file of every crates.io package in the lock file, and of those that
would enter: their names go to index.crates.io and to OSV, as those of the locked packages already
go to OSV at `scan`. No other name is sent: not that of a package from git, from another registry or
from a path. Nothing is downloaded. Entering versions are judged one after the other: on
the largest lock file measured, of 877 packages, `plan` takes up to about a minute on a first run and
about 7 from the cache.

`apply` uses no network. It recomputes the text of each requirement from the files of the plan and
refuses any other, then recomputes the lock file. It sees only the files the plan lists, so trust a
plan file as you would a pull request: a hand-edited plan that leaves out a lock file or a manifest,
or that drops the old version while a package still needs it, can leave a lock file that cargo then
refuses with `--locked`. It does not repeat the check of the other lock files. It refuses a plan
that touches what a package from git or another registry reaches, but not what a path package
outside the workspace reaches: the lock file does not tell it from a member. Read the requirements
and the packages that move, are added and are removed, which `apply` prints. A hand-edited plan
can pick another version, in the same range or in another one, which `apply` cannot judge offline
(cargo refuses a wrong checksum and drops a package that nothing needs), and one that wrongly
removes a package makes cargo add it again at its newest version, which nobody judged. `apply`
also cannot know that a new version was yanked after the plan was made.

### Limits of the package managers

- **Transitive packages are checked against advisories only** (vulnerable, malicious,
  exploited). A yanked or deprecated one is not flagged, and the age of the version in use is not
  checked. No update is proposed for one of npm, pnpm, pip or uv, and for Cargo only a
  [fix](#vulnerable-transitive-packages). A vulnerable Cargo package that only an unused
  `[workspace.dependencies]` line names is not fixed.
- **Nothing is written for npm, pnpm, pip or uv.** `apply` leaves their updates out.
- **A private package name can be sent to the public registry and to OSV** when its registry
  is set outside the scanned directory, and the lock file does not say where the package
  comes from: `~/.npmrc`, pnpm's global settings, the `pip.conf` or `uv.toml` of the user or
  the system, a `.cargo/config.toml` above the scanned directory, or environment variables.
  taka does not read them. Inside the scanned directory, `.npmrc`, `pnpm-workspace.yaml`,
  `.cargo/config.toml`, `uv.toml`, `pip.conf` and `pip.ini` hold for all below them, and the
  index options of a `pyproject.toml` for the requirements files below it. When one
  of them, an included requirements file or a manifest above cannot be read, a
  `.cargo/config.toml` uses `include`, or an environment variable is in the name of an `.npmrc`
  setting, the packages that depend on it are `source-not-assessed` and their names are not sent.
- A package from git, a URL, a path outside the scanned directory or another registry, or
  under a Cargo `paths` override, is not judged: it is `review` (`source-not-assessed`). So is a
  direct Cargo dependency whose locked checksum is not that of crates.io; that entry is then not
  looked up in OSV. That of a transitive package is compared only when `plan` looks for a fix:
  with another checksum, none is proposed and OSV is not asked about it by name again.
- When a configuration replaces crates.io, taka trusts `Cargo.lock`: cargo requires a replacement
  to hold only crates.io's crates. A private crate served by such a mirror is locked as if from
  crates.io, so its name is sent to index.crates.io and OSV. Give private crates their own registry
  (`registry = "..."`): their names are not sent.
- Code of the project itself (workspace members, local paths inside it) is not judged.
- pip: a requirements file that includes one taka does not read, such as `base.in` or a URL,
  is `source-not-assessed` as a whole, and the one it installs with `-r` is an error of the report.
- A package of a `package-lock.json`, `pnpm-lock.yaml` or `uv.lock` whose URL is that of another package,
  another version or another host is `source-not-assessed`: that URL is what gets installed.
- A name that one declaration takes from git, a URL, a path or another index is not sent for the
  other declarations of the project either, when no lock file says where they come from: they are
  `source-not-assessed`. It may be a private name.
- A registry on a private address (`10.0.0.5`, `localhost`) is not reached: a scanned repository
  must not make taka call the inside of a network. Its images are reported as not checked. Through a
  [proxy](docs/configuration.md#credentials), only `localhost` and an address written as such are
  refused: the proxy finds the others.
- Cargo: scanning a workspace member without its root misses its `workspace = true`
  dependencies.
- PyPI malware that OSV lists without a `MAL-` id shows as a vulnerability, not as
  `malicious`.

## Install

As a container image, here scanning the current directory:

```sh
docker run --rm -v "$PWD:/work:ro" ghcr.io/hocinehacherouf/taka scan
```

The image runs as user 65532. If that user cannot read your directory, add
`--user "$(id -u):$(id -g)"`.

Or download the archive for your system (`taka-<target>.tar.gz`, with its `.sha256`) from the
[releases](https://github.com/hocinehacherouf/taka/releases) and put `taka` on your `PATH`.
There are builds for macOS 15 or later on arm64, and static ones for Linux on x86-64 and arm64. They need the root
certificates of the system (the package `ca-certificates` on a minimal Linux).

A Homebrew formula is not published yet.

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
is `review` or `block`, else `2` when `plan` shows an update, a
[transitive fix](#vulnerable-transitive-packages) included, even one held back or that needs
a newer Rust, else `0`.

## Apply updates

```sh
taka plan --out plan.json     # read it, or its report
taka apply plan.json          # write exactly that
```

`plan --out` writes the JSON report, with each line it would change and each update it
leaves out. Only `allow` updates are edits; `--accept <NAME>` adds the `review` one of a
dependency. `apply` uses no network and commits nothing. It checks everything before it writes; a
write that fails can leave some files updated, and the report lists them. A plan expires after 24
hours. Run both from the repository root.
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
