# Configuration

taka reads `.taka.yaml` at the root of the scanned directory, or the file given with
`--config <FILE>`. Without either, the `balanced` preset applies. Unknown keys are
errors. [config.schema.json](config.schema.json) is the JSON Schema of the file
(`taka config schema`).

```sh
taka config validate [PATH]   # "ok", or <file>:<line>: <message>
taka config show [PATH]       # the merged configuration, with the origin of each rule
```

## What is read

| File | Docker images | Actions |
| --- | --- | --- |
| `Dockerfile`, `Dockerfile.*`, `*.Dockerfile` | `FROM`, `COPY --from=`, `RUN --mount=…,from=` | |
| `compose.yaml`, `compose.*.yaml`, `docker-compose*.yaml`, or `.yml` | `services.<name>.image` | |
| `.github/workflows/*.yml` or `.yaml` | `jobs.<id>.container` (or its `image`), `jobs.<id>.services.<name>.image`, `uses: docker://…` | `uses`, including reusable workflows |
| `action.yml` or `action.yaml`, at any depth | `runs.image: docker://…`, `uses: docker://…` | `runs.steps[].uses` |
| `.github/workflows/actions.lock` | | locked commits and transitive actions |

Images in workflows and action metadata are read only when `github-actions` is enabled too.

Local `./` references and a `runs.image` that names a file are skipped. An image or
reference written with a variable or `${{ … }}` is reported as unresolved.

The files of Cargo, npm, pnpm, pip and uv projects, and what is not read, are listed in the
[README](../README.md#supported-managers). Their ids are `cargo`, `npm` (npm and pnpm) and
`pypi` (pip and uv). A package from anywhere but the public registry of its ecosystem is
`review` (`source-not-assessed`); no rule changes that. For Cargo this is also:

- a direct dependency whose checksum in `Cargo.lock` is not the one crates.io lists for that
  version: no update is proposed and OSV is not asked about it;
- a declaration of a name that `[patch]` or `[replace]` replaces, even with a path inside the
  project.

The lock files of these package managers are read up to 32 MiB, every other file up to 1 MiB:
a larger one is an error in the report. Symbolic links are not followed: a linked file is an
error, a linked directory is not entered. A `package.json` under `node_modules` is skipped.

## Keys

```yaml
# Presets to build on: `balanced`, `strict`, or a file starting with `./`.
# A file without this key extends `balanced`; `[]` extends nothing.
extends: [balanced, ./policies/ours.yaml]

# All ecosystems are enabled by default: docker, github-actions, cargo, npm, pypi.
ecosystems:
  docker: { enabled: true }
  github-actions: { enabled: false }

# Whether `plan` proposes to pin what is not pinned (digest or commit).
# No effect for cargo, npm and pypi: their lock files pin.
pin:
  docker: false
  github-actions: true

# Files not to read, as globs relative to the scanned directory.
ignore:
  paths: ["vendor/**", "**/testdata/**"]

# For GitHub Enterprise. Must start with https://. Read "Credentials" below.
github:
  api_url: https://github.example.com/api/v3

# Your own rules, tried before those of the presets.
rules:
  - name: trust-our-actions      # unique within its file
    on: candidate                # or `current`; defaults to `candidate`
    match:                       # all optional
      ecosystem: github-actions  # or docker, cargo, npm, pypi
      name: "my-org/*"           # glob on the dependency name
      update_type: minor         # major, minor, patch, digest or pin
    when: { age: ">= 1d", vulnerabilities: none }
    action: allow                # allow, wait, review or block
```

### Ignored paths

taka does **not** honour `.gitignore`: a file that git tracks must be found even when an
ignore rule would hide it. So build and vendor folders are read unless `ignore.paths`
names them. A pattern must match **files**: write `vendor/**`, not `vendor`. `*` stays
within one directory, `**` crosses them.

### Merging

The file's own settings come first, then each preset of `extends` in order, each with
its own presets before the next one.

- Rules are appended in that order.
- For `ecosystems`, `pin` and `github.api_url`, the first value set wins.
- `ignore.paths` are added up.
- A preset named twice is read once. A cycle is an error.

A preset path is relative to the file that names it, must stay inside the scanned
directory and may not go through a symlink. Files are limited to 1 MiB. Remote presets
are not supported.

## Rules

Each dependency is judged twice by the same ordered list: the reference in use (rules
with `on: current`), and, in `plan`, each newer version (`on: candidate`; see "Before you
download" for `check`). **The first
rule that matches wins.** A rule matches when its `match` and every condition of `when`
hold. If none matches, the verdict is `review` (`no-rule-matched`). A reference taka
cannot resolve, such as `${BASE}`, is `review` (`unresolved-reference`).

| Action | Meaning |
| --- | --- |
| `allow` | Fine to use. |
| `wait` | Not yet: eligible later. Not possible on `current`. |
| `review` | A person must decide. |
| `block` | Do not use. |

For an image or an action, a candidate is a newer tag of the same format: as many number
parts and the same suffix. For a package, it is a newer version that is not withdrawn (a
pre-release only when one is in use). Of a transitive package only the `vulnerabilities`,
`malicious`, `exploited` and `pinned` facts of the version in use are assessed, and it gets no
candidate, except a [vulnerable one of a Cargo lock file](#fixes-of-transitive-packages). A crate
of a project with a lock file has one more condition: its
[`rust-version`](../README.md#the-rust-version) must be allowed by the project's. At most 20 are judged per dependency, newest first;
when the requirements in `Cargo.toml` admit none of those, up to 20 older ones that they admit are
judged too. With the presets, a candidate
that is itself known to be exploited is `block`; one that keeps a known vulnerability of the
version in use, not exploited, can be allowed, and the report shows how many it has.

### Fixes of transitive packages

In `plan`, a crates.io package of a Cargo lock file that no manifest declares and that has an
advisory gets candidates of its own: the newer versions of its semver range that are not yanked and
leave strictly fewer advisories than the one in use. They are ordered by how many they leave, then
from the lowest, and the first that the rules allow is the proposal. At most 20 are judged, and one
fix moves or adds at most 20 other packages. See
[Vulnerable transitive packages](../README.md#vulnerable-transitive-packages).

In the report, such a package has:

- `proposal`, and `held_back` when the version that leaves the fewest advisories is not allowed and
  the proposal, if any, leaves more;
- `newer_rust` when the version that leaves the fewest needs a newer Rust than the project declares
  and the proposal, if any, leaves more;
- `unfixed`, the reason, when there is no version to show: the fix is in another range, no newer
  version that can be proposed is known to fix it, the checksum in `Cargo.lock` is not that of
  crates.io, or the fix could not be looked for (a source failed, which is also an error);
- `locked`, only with a `proposal` or a `held_back`.

A fix that has a version but cannot be written is in `skipped`, like a direct update.
`summary.proposals` counts the fixes. A package that one member declares and another only needs is
a direct dependency.

## Update types

For a newer version, `update_type` is `major`, `minor` or `patch` by the first part of the version
that changes. For Cargo and npm, an update to another semver range is `major` too: under 1.0 another minor (`0.12`
to `0.13`), under 0.1 another patch (`0.0.5` to `0.0.7`). The presets send `major` to `review`.

## Plan and apply

```sh
taka plan --out plan.json [--accept <NAME>]...
taka apply plan.json [PATH]
```

Run both from the repository root: paths in a plan are relative to the scanned directory,
and `.github/workflows/actions.lock` is looked up under the scanned directory and above it.

The plan is the `plan` field of the JSON report: `files` (with their SHA-256), `edits`
(the line `before` and `after`) and `skipped`. An update of `Cargo.lock` is at the
entry's `name` line, which does not change. Its `requirements`, absent when none changes, are the
manifest lines that change with it, each with `path`, `line`, `before` and `after` (see
[Writing `Cargo.lock`](../README.md#writing-cargolock)). `lock.kept` is `true` when the version
updated stays beside the new one. A fix of a transitive package has neither. Its `lock` names, as
`name version`, the packages the
entry depends on from now on (`added`), those it no longer does (`dropped`) and the entries that go
(`removed`); `files` then has every manifest the lock file covers too. The terminal report ends
with `Plan: N edits in M files`, which counts the files that are written.

The edits of a lock file are in the order they were made, which is the order `apply` takes them:
the direct updates, then the fixes of transitive packages. Those of other files are by line.

The other entries that change are in `lock.entries`, sorted by name and version, each with:

- `name` and `version`, the version locked from now on;
- `from`, the version locked before, absent for a package that is added;
- `checksum`, absent when the version stays;
- `added` and `dropped`, the dependencies it gains and loses. What names a package that moves
  follows it, so these list only what changes beyond that.

The report also has `entering`, next to `dependencies` and absent when empty: each version that
the edits bring into a lock file beside the updated package, judged as `taka check` judges it.
Such a version is judged by the `on: current` rules and by the `on: candidate` rules on its `age`,
`vulnerabilities`, `malicious` and `exploited`, so rules on `update_type`,
`introduces_vulnerability` and `fixes.exploited` do not apply to it, unless it moves a direct
dependency: then it must be allowed as that dependency's own update too, or accepted for it. Only
an `allow` one enters, `--accept` or not. A plan file can be edited to pick another version, also in
another range, which `apply` cannot judge: trust it as you would a pull request.

In the report, a Cargo dependency paired with a
lock file has `locked`: where the lock file names it (`at`) and what declares it
(`declared`, or why that is not known). Read it like a diff: whoever can edit it
can point an edit at another version. `--out` does not write through a symbolic link.

A dependency of the report has `newer_rust` when the newest version left out because it needs a
newer Rust is newer than the proposal (than the version in use without one): its `version`, the
`reason`, its `verdict` under the rules otherwise, and `fixes`, the advisories it fixes and the
proposal does not. `newest` and the libyears count every version, whatever Rust it needs.

Only `allow` updates become edits. `--accept <NAME>`, repeatable, also takes the newest
candidate of that dependency when its verdict is `review`; the name is the one the report
shows (`docker.io/library/nginx`, `actions/checkout`), and an unknown one is an error. It also takes
the reviewed fix (`held_back`) of every transitive package of that name.
`wait` and `block` never become edits.

### What a plan leaves out

Each update left out is in `skipped`, with its reason. A dependency can be listed twice.
The reasons include:

- the verdict is `wait`, `block`, or `review` not accepted;
- the version in `newer_rust` needs a newer Rust than the project declares;
- `actions.lock` exists: no action of the repository is updated, also in workflows the
  lock does not list. Update by hand, then run `gh actions-lock --relock`. Container
  images are still updated;
- the reference must be pinned and the new digest or commit is unknown;
- the reference cannot be found exactly once on its line;
- the new line would not read back as this dependency and version (the text on the line
  is not the reference);
- two dependencies share the line: neither is edited;
- a Cargo update that taka cannot write, with the cargo command to run when there is one to
  propose (never to another range, never for a transitive package), and one of a dependency
  without a lock file
  (see [Writing `Cargo.lock`](../README.md#writing-cargolock));
- a requirement that holds the version on purpose (`=`, `~`, `<`, `>`, a list, a wildcard) or
  whose text taka does not rewrite;
- a requirement to change while another `Cargo.lock` takes a package of this project by its path;
- an exploited version that would stay in the lock file, without `--accept`;
- a Cargo update beside a package from git, from another registry or from a path outside the
  workspace, whose requirements taka does not know: the package to update or one that would have to
  move may be needed by it, it would be asked other features, a `links` library would come in that it
  may link too, or a dependency is met by no locked package and is patched or not from crates.io;
- a Cargo update of a name that `[patch]` provides;
- an update of a lock file that an earlier one has already made ("moves it to" a version) or
  removes, or no longer leaves possible;
- any update of an npm, pnpm, pip or uv dependency: taka does not write these files yet;
- an action to pin whose version does not start with `v`: taka only reads `# v…`
  comments, so the next scan would lose the version.

### What `apply` refuses

One failed check and no file is written. Run `taka plan` again after:

- the plan expired, 24 hours after it was made, or says it expires later than that. There
  is no option to force it;
- a planned file changed since the plan was made.

It also refuses:

- a file that is not a `plan` report of `schema_version` 1, or larger than 32 MiB;
- a path that is not relative to `PATH`, goes through a symbolic link, is under `.git`,
  is ignored by `ignore.paths`, or is not a file an enabled ecosystem reads;
- an edit whose verdict is not `allow`, or `review` with `accepted`;
- an update of a lock file whose `lock` is not what taka computes from the file, that
  takes a transitive package to another range (a pre-release only of the same version), or
  `lock` on another kind of edit, or line edits and lock file updates in one file;
- `requirements` that are not those taka recomputes from the manifests the plan lists (another
  text, a line missing or added), a lock file update of an entry that the manifests the plan lists do not cover, and
  `requirements` on another kind of edit;
- an entry of `lock.entries` that names no crate or no version written in full, is listed twice,
  moves to an older version or out of its range, has a checksum that is not 64 lowercase
  hexadecimal characters (or one while its version stays), adds a version already locked or a
  second one of a range, adds a package that nothing needs, or does not give back the same
  `lock` once applied;
- an update of `Cargo.lock` that updates, moves or removes a package that one from git or another
  registry reaches (`may be needed by a package not from crates.io`);
- an edit that does not match its file, is not a plain version and pin, would drop a
  pin written in the file or required by `pin`, or gives a file that does not read back
  as the plan says;
- an edit of an action while `actions.lock` exists.

`apply` reads the configuration only to know which ecosystems are enabled, which must be
pinned and which paths are ignored. It does not look at git: nothing is committed.

`apply` cannot tell that a transitive package is vulnerable: a hand-edited plan can move one that
has no advisory, within its range. Trust a plan file as you would a pull request.

It checks only the files the plan lists: it does not look for a lock file or a manifest that the
plan leaves out, nor repeat the check of the other lock files.

Each file is replaced by a rename. If a rename fails after another succeeded, the report
says which files were written (`written` in JSON; `applied` then has only the edits whose files
are all written): the directory is then partly updated.

## Before you download

```sh
taka check docker nginx:1.27
taka check github-actions actions/checkout@v4.2.2
taka check cargo serde@1.0.200
taka check npm @scope/name@1.2.3
taka check pypi requests==2.32.0
```

`check` judges one named version before you download it, with the configuration of the
current directory and what its manifests and package-manager settings (`package.json`, `Cargo.toml`, `pyproject.toml`, `requirements.txt` and the files it includes among them) say of where the package comes from. It judges it twice: by the `on: current` rules, and, as `adoption`, by
the `on: candidate` rules on its `age`, `vulnerabilities`, `malicious` and `exploited`; the facts about an
update do not apply. `pinned` does not apply either, as there is no file to pin in. The
stricter verdict decides. An image given with both a tag and a digest has the age of the tag
only when the tag points to that digest; otherwise its `age` is `unknown`.

The last line is `Do not download: <reason>`, or `OK to download`. It becomes
`OK to download (not assessed: <facts>)` when some facts are `not_assessed`; the exit code
is `0` in both cases.

In this stage it only knows malware that an advisory already lists. There are no such
records for Docker images, whose contents are `not_assessed`, and few for Actions.

## Facts and conditions

| Key | Scope | What it says | Values besides the states |
| --- | --- | --- | --- |
| `age` | candidate | days since release | `"< 7d"`, `"<= 7d"`, `"> 7d"`, `">= 7d"` |
| `age.origin` | candidate | who says when it was released | `registry`, `publisher` |
| `update_type` | candidate | size of the update | `major`, `minor`, `patch`, `digest`, `pin` |
| `introduces_vulnerability` | candidate | has an advisory the current one has not | `true`, `false` |
| `fixes.exploited` | candidate | fixes an exploited vulnerability | `true`, `false` |
| `vulnerabilities` | both | advisories affecting it | `none`, `any` |
| `malicious` | both | known as malicious | `true`, `false` |
| `exploited` | both | a vulnerability of it is exploited | `true`, `false` |
| `pinned` | current | pinned to a digest or commit; for a package, its checksum is in the lock file or in a `--hash` option | `true`, `false` |
| `moved_tag` | current | the tag no longer points to the pinned commit | `true`, `false` |
| `eol` | current | the release line reached its end of life | `true`, `false` |
| `archived` | current | the repository is archived | `true`, `false` |
| `withdrawn` | both | the registry withdrew the version: yanked (crates.io, PyPI) or deprecated (npm). Not applicable to images and actions | `true`, `false` |

### The four states

A fact is in one of four states. Every key also accepts the last three as a condition,
for example `when: { eol: unknown }`.

| State | Meaning |
| --- | --- |
| a value | The question was answered. |
| `unknown` | It could not be answered: a source failed, or has no data for this one. |
| `not_assessed` | taka does not check this for that ecosystem yet. |
| `not_applicable` | The question has no meaning here, or is not asked in this scope. |

A value condition never matches the other three states: `unknown` and `not_assessed`
are never read as clean. They do not stop an `allow` by themselves either, unless a rule
says so; the report lists them next to each verdict.

## Presets

`balanced`, the default:

```yaml
# First match wins.
pin: { github-actions: true, docker: false }
rules:
  - { name: malicious-candidate, when: { malicious: "true" }, action: block }
  - { name: exploited-candidate, when: { exploited: "true" }, action: block }
  - { name: vulnerabilities-unknown, when: { vulnerabilities: unknown }, action: review }
  - { name: exploited-candidate-unknown, when: { exploited: unknown }, action: review }
  - { name: withdrawn-candidate, when: { withdrawn: "true" }, action: review }
  - { name: exploited-fix, when: { fixes.exploited: "true", vulnerabilities: none, malicious: "false" }, action: allow }
  - { name: exploited-fix-unclean, when: { fixes.exploited: "true" }, action: review }
  - { name: introduces-vulnerability, when: { introduces_vulnerability: "true" }, action: review }
  - { name: introduces-vulnerability-unknown, when: { introduces_vulnerability: unknown }, action: review }
  - { name: age-unknown, when: { age: unknown }, action: review }
  - { name: cooldown, when: { age: "< 7d" }, action: wait }
  - { name: major-update, match: { update_type: major }, action: review }
  - { name: default-candidate, action: allow }
  - { name: malicious-current, on: current, when: { malicious: "true" }, action: block }
  - { name: moved-tag, on: current, when: { moved_tag: "true" }, action: block }
  - { name: exploited-current, on: current, when: { exploited: "true" }, action: block }
  - { name: unknown-vulnerabilities, on: current, when: { vulnerabilities: unknown }, action: review }
  - { name: unknown-exploitation, on: current, when: { exploited: unknown }, action: review }
  - { name: unknown-moved-tag, on: current, when: { moved_tag: unknown }, action: review }
  - { name: unknown-withdrawn, on: current, when: { withdrawn: unknown }, action: review }
  - { name: vulnerable-current, on: current, when: { vulnerabilities: any }, action: review }
  - { name: end-of-life, on: current, when: { eol: "true" }, action: review }
  - { name: archived, on: current, when: { archived: "true" }, action: review }
  - { name: withdrawn, on: current, when: { withdrawn: "true" }, action: review }
  - { name: unpinned-action, on: current, match: { ecosystem: github-actions }, when: { pinned: "false" }, action: review }
  - { name: default-current, on: current, action: allow }
```

`strict`:

```yaml
# First match wins.
pin: { github-actions: true, docker: true }
rules:
  - { name: malicious-candidate, when: { malicious: "true" }, action: block }
  - { name: exploited-candidate, when: { exploited: "true" }, action: block }
  - { name: vulnerabilities-unknown, when: { vulnerabilities: unknown }, action: review }
  - { name: exploited-candidate-unknown, when: { exploited: unknown }, action: review }
  - { name: withdrawn-candidate, when: { withdrawn: "true" }, action: review }
  - { name: exploited-fix, when: { fixes.exploited: "true", vulnerabilities: none, malicious: "false" }, action: review }
  - { name: exploited-fix-unclean, when: { fixes.exploited: "true" }, action: review }
  - { name: introduces-vulnerability, when: { introduces_vulnerability: "true" }, action: review }
  - { name: introduces-vulnerability-unknown, when: { introduces_vulnerability: unknown }, action: review }
  - { name: age-unknown, when: { age: unknown }, action: review }
  - { name: publisher-date, when: { age.origin: publisher }, action: review }
  - { name: cooldown, when: { age: "< 14d" }, action: wait }
  - { name: major-update, match: { update_type: major }, action: review }
  - { name: default-candidate, action: allow }
  - { name: malicious-current, on: current, when: { malicious: "true" }, action: block }
  - { name: moved-tag, on: current, when: { moved_tag: "true" }, action: block }
  - { name: exploited-current, on: current, when: { exploited: "true" }, action: block }
  - { name: unknown-vulnerabilities, on: current, when: { vulnerabilities: unknown }, action: review }
  - { name: unknown-exploitation, on: current, when: { exploited: unknown }, action: review }
  - { name: unknown-moved-tag, on: current, when: { moved_tag: unknown }, action: review }
  - { name: unknown-withdrawn, on: current, when: { withdrawn: unknown }, action: review }
  - { name: vulnerable-current, on: current, when: { vulnerabilities: any }, action: review }
  - { name: end-of-life, on: current, when: { eol: "true" }, action: review }
  - { name: archived, on: current, when: { archived: "true" }, action: review }
  - { name: withdrawn, on: current, when: { withdrawn: "true" }, action: review }
  - { name: unpinned, on: current, when: { pinned: "false" }, action: review }
  - { name: default-current, on: current, action: allow }
```

## Credentials

The settings taka takes from the environment are these:

- `GITHUB_TOKEN`: sent only to `api.github.com`. It is sent to the API of the
  repository's `github.api_url` only when your own environment sets
  `TAKA_GITHUB_API_URL` to that same URL: the scanned repository picks the URL, so it
  must not pick who gets your token.
- `TAKA_GITHUB_API_URL`: the API URL you trust with `GITHUB_TOKEN`. It does not change
  the URL taka calls.
- `TAKA_REGISTRY_AUTH_<anything>`: the value is `host=user:password`, and the
  credentials are sent only for that registry host. The host is compared as a whole (no
  wildcard, case ignored); `docker.io` also names `registry-1.docker.io`. The end of the
  variable name means nothing.

```sh
export TAKA_REGISTRY_AUTH_WORK='registry.example.com=ci:secret'
```

Without `GITHUB_TOKEN`, GitHub allows few requests per hour.

taka reads a few variables that are not its own too:

- `ALL_PROXY`, `HTTPS_PROXY`, `HTTP_PROXY` and `NO_PROXY`, or their lower-case forms: the
  proxy requests go through. The first of the first three that is set, in that order, is
  used. It is an HTTP proxy, `http://[user:password@]host[:port]`, that accepts `CONNECT`; with
  any other (`https://`, `socks5://`) every request fails, so that none goes round it. `NO_PROXY`
  lists hosts, separated by commas: `host`, `.example.com`, `*.example.com`, `10.*` or `*`.
- `NO_COLOR`, `CLICOLOR`, `CLICOLOR_FORCE`, `TERM` and `CI`: colours in the terminal report.
- `HOME` and, on Linux, `XDG_CACHE_HOME`: where the cache is.

taka trusts the root certificates of the system: on macOS those of the keychain, on Linux those of
the usual files, such as `/etc/ssl/certs/ca-certificates.crt`.

## Cache and offline mode

Answers are cached in the `taka` folder of the user cache directory
(`~/Library/Caches/taka` on macOS, `~/.cache/taka` on Linux). `--offline` sends no
request and serves cached answers **whatever their age**; what is not cached is
`unknown`, which does not by itself make `scan` or `plan` fail. For `check` it means the
check is incomplete: `Do not download`, exit code `1`.

## Known limits

- An invalid `ignore.paths` pattern is only reported by `scan` and `plan`, but makes
  `apply` refuse the whole plan.
- `apply` also replaces a read-only file: the write is a rename in its directory. The
  file keeps its permissions.

- A GitHub Action pinned to a commit is matched to advisories through the version tags of
  that commit. OSV returned nothing for the commit query that was tried, on the malicious
  commit of GHSA-mrrh-fwg8-r2c3, so when the repository has advisories and no version tag points to
  the pinned commit, its vulnerabilities are reported as unknown.
- Docker image contents are not assessed: `vulnerabilities`, `malicious` and
  `exploited` are `not_assessed` for images.
- `eol` is known for common Docker Hub official images only, and only when the tag starts
  with a release number. For a tag such as `latest` or `bookworm`, or a release line that
  endoflife.date does not list, it is `not_assessed`; for other images, `not_applicable`.
- Advisory coverage of GitHub Actions is thin. taka's own signals (pinning, moved tags,
  age, archived repositories) are the main protection.
- A date marked `publisher` can be set by the author of the release, so it is weak proof
  of age. `strict` sends such candidates to review.
- In a Dockerfile, a line starting with `FROM` inside a heredoc or a continued line is
  reported as unresolved, because taka cannot tell it from an instruction. So is the use of a
  build stage named after the first heredoc of the file.
- The age of an action is the age of its release. A tag moved to a new commit afterwards
  keeps that age, and the metadata does not show the move unless the action is pinned to a
  commit. Pinning is the protection: taka reports the actions that are not pinned.
- A tag suffix is never crossed: `1.27-alpine3.19` is not updated to `1.27-alpine3.20`
  nor to `1.28`.

## Data sources

- [OSV](https://osv.dev), for advisories.
- [GitHub Advisory Database](https://github.com/github/advisory-database), licensed
  [CC-BY 4.0](https://creativecommons.org/licenses/by/4.0/), read through OSV.
- [CISA Known Exploited Vulnerabilities](https://www.cisa.gov/known-exploited-vulnerabilities-catalog).
- [FIRST EPSS](https://www.first.org/epss/), for exploitation probabilities.
- [endoflife.date](https://endoflife.date), for end-of-life dates.
