# Changelog

Until 1.0, configuration keys and the JSON schema may break between versions.
Each breaking change is listed here.

## 0.1.0 - 2027-01-01

Scan and plan without changing any file, then apply a plan. The first release: the entries below
follow the order the work was done in, the latest first.

- taka no longer passes over in silence, or judges as something else:
  - a file that a requirements file installs with `-r` and taka does not read: it is an error;
  - a path outside the scanned directory in a requirements file: it is `source-not-assessed`;
  - a locked npm, pnpm or uv package whose URL is that of another package or version: it is
    `source-not-assessed`;
  - a registry that an `.npmrc` sets for a name held in an environment variable: no name is sent;
  - the images of `ONBUILD COPY --from` and `ONBUILD RUN --mount`, and those after a heredoc whose end is
    indented: Docker ends it only at the exact line;
  - the next page of a listing when the registry sends several `Link` headers.
- taka is written in Blood instead of Rust. The commands, the configuration, the JSON report and the
  plan file are the same. What changes:
  - there is no build for macOS on x86-64, for which Blood has no compiler, and no crate;
  - the root certificates are those of the system, no longer a list inside the binary;
  - a proxy is an HTTP one: `https://` proxies are refused;
  - registries on private addresses are not reached;
  - a name that one declaration takes from elsewhere is no longer sent for the others that no lock
    file speaks for (`source-not-assessed`);
  - the `dev-dependencies` of `[tool.uv]` are read, and pip's abbreviated index options seen;
  - the locked package that several lock files or manifests share is given to the first by path: it
    was the first on the disk, so the report changed from one system to the next;
  - `apply` looks at the files again just before it writes, and refuses what changed while it ran;
  - a `Cargo.lock` with a source longer than 1,024 bytes is not written;
  - the messages for a file that cannot be parsed have other words.
- `plan` proposes, and `plan` and `apply` write, the fix of a vulnerable transitive crates.io
  package of a Cargo lock file: a version of its own semver range that leaves fewer advisories, the
  lowest of those that leave the fewest. The direct updates come first. `apply` now accepts a
  transitive package within its range.
- A dependency of the report of `plan` has `unfixed` when it is such a package and there is no
  version to show, with the reason. `summary.proposals` counts the fixes, and `--accept` takes the
  reviewed fix of that name.
- With a policy that allows a vulnerable version in use, `--exit-code` can now give `2` for such a
  fix.
- `plan` asks more of its sources for these fixes (an index file, an OSV query and EPSS scores per
  vulnerable name), and one that fails is an error (exit code `1`).
- An advisory that spells a crate with `_` now matches the crate locked with `-`, and the reverse,
  as crates.io takes them for the same crate.
- For a crate of a project with a lock file that declares a `rust-version`, `plan` proposes the
  newest version that it allows, instead of proposing a newer one and leaving it out. The newer one
  is in the report as `newer_rust`, with the advisories it fixes, and `--accept` does not take it.
  `summary.proposals` no longer counts it.
- For Cargo and npm, an update to another semver range is `major`: under 1.0,
  another minor (`0.12` to `0.13`) or, under 0.1, another patch. A rule on `minor` or `patch` no
  longer matches these updates, and the presets send them to `review`. Docker images, GitHub
  Actions and Python packages do not change.
- `plan` and `apply` write the requirement in `Cargo.toml` with `Cargo.lock` when the new version
  needs another one, for a bare or `^` requirement. A plan edit has `requirements`, and
  `lock.kept` when the old version stays beside the new one. The report of `apply` has `written`,
  the files written when a failure left the others as they were.
- `scan`, `plan` and `check` read Cargo, npm, pnpm, pip and uv projects. The ecosystems
  `cargo`, `npm` and `pypi` are enabled by default. Locked transitive packages are checked
  against advisories only (`plan` also fixes the vulnerable ones of Cargo, above). `apply` does
  not write the files of npm, pnpm, pip or uv yet.
- `plan` and `apply` write `Cargo.lock`. Packages
  may move within their range, be added (at most 20 in all for one update) or be removed. Only a
  version that `check` allows enters, whatever `--accept` says. The whole lock file is checked
  against the manifests and the crates.io index: if cargo accepts the project before, it accepts
  it after.
  Projects with packages from git, from another registry or from a path outside the workspace, and
  with a `[patch.crates-io]`, are written too: taka fetches none of them, sends their names to
  no service, and `plan` changes nothing they may need. `apply`, which reads only the files the plan lists,
  refuses a plan that touches what a package from git or another registry reaches, but not what a
  path package outside the workspace reaches. A plan edit of a lock file has `lock`: the
  dependencies the updated entry gains and loses, the other entries that change and the packages
  removed. The report lists the entering versions in `entering`, and a Cargo dependency paired with
  a lock file has `locked`.
- A direct Cargo dependency whose locked checksum is not that of crates.io is `review`
  (`source-not-assessed`).
- New fact `withdrawn` (yanked or deprecated). The presets send it to `review`.
- The JSON report summary has `advisories_only`, and a report can show the rule
  `source-not-assessed`.
- `taka scan` and `taka plan` for Docker images (Dockerfiles, Compose files) and GitHub
  Actions (workflows, composite actions, the lock file), with terminal and JSON reports
  (`schema_version: 1`). Images that workflows and action metadata name are included.
- `taka check`, a verdict on one image or action before it is downloaded.
- Advisories from OSV, exploitation from CISA KEV and FIRST EPSS, end of life from
  endoflife.date.
- Policy as ordered rules, with the `balanced` and `strict` presets, in `.taka.yaml`.
- `taka config show`, `validate` and `schema`.
- On-disk cache, offline mode, logs on stderr and in a file.
- `taka plan --out <FILE>` writes a plan file, and `--accept <NAME>` adds a `review`
  update to it.
- `taka apply <PLAN>` writes the edits of a plan, all of them or none, without network.
- The JSON report of `plan` has a `plan` field (`schema_version` stays `1`), and its
  terminal report ends with what is planned and left out.
