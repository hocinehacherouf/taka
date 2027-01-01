# Instructions for AI agents

## What taka is

taka is a security-first dependency updater written in Rust: it finds the Docker images,
GitHub Actions and Cargo, npm, pnpm, pip and uv packages a repository uses and judges them
with ordered rules. Only `apply` changes files.
It is a work in progress, so expect breaking changes until 1.0.

## Guarantees that code must never break

- Never spawn a process. `clippy.toml` bans `std::process::Command::new`; the only
  exception is the CLI test that runs the `taka` binary.
- Never execute third-party code.
- Never download a dependency's content (no image layer, no action source, no package
  archive): read registry metadata only.
- Use HTTPS only.
- `apply` writes only dependency references, only in files taka reads, only under the given
  path.
- Send a token only to its own host. It never appears in a report, a log or the cache.
- Never report a check that could not be done as clean: it is `unknown` or `not_assessed`.
- Everything user-facing is in English: commands, messages, reports, configuration keys,
  docs, code and commit messages.

## Layout

`crates/taka` is the command line (`main.rs`, terminal report in `render.rs`, logs in
`logging.rs`). `crates/taka-core` is the library; its modules, listed in `src/lib.rs`:

- `actions`: actions and reusable workflows used by GitHub Actions.
- `advisories`: vulnerability and end-of-life data.
- `cargo`: Rust crates.
- `config`: loads `.taka.yaml` and merges it with its presets.
- `discovery`: walks a repository and hands each file to the ecosystems.
- `docker`: container images.
- `ecosystem`: the `Ecosystem` trait, what an ecosystem must provide.
- `engine`: discovery, sources, facts and policy put together into a report.
- `fetch`: the only door to the network.
- `model`: the data every part exchanges.
- `npm`: JavaScript packages (npm and pnpm).
- `parse`: reading files and text that are not trusted.
- `plan`: the edits a `plan` report asks for, the plan file, and `apply`.
- `pep440`: Python version order.
- `policy`: ordered rules that map facts to a verdict; the first match wins.
- `pypi`: Python packages (pip and uv).
- `report`: the result every renderer reads.
- `version`: version tags, parsing and comparison.

## Commands

Rust 1.95 or later.

```sh
cargo build --workspace
# The checks CI runs (.github/workflows/ci.yml):
cargo fmt --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo deny check advisories licenses sources  # taka's own dependencies, see deny.toml
```

CI also runs the referee, `scripts/referee-cargo.sh <taka binary>`, on the three projects of
`crates/taka-core/tests/fixtures/referee/`. taka must change the `Cargo.lock` of `cargo`, removing a
package that nothing needs any more, and moving one and adding another that an update brings in. In
that of `cargo-patched`, which has a git package and a `[patch]`, it must update a crates.io package
and leave the git packages as they were. In that of `cargo-major` it must change the requirements of
`Cargo.toml` with the lock file, keeping the old version of a crate that another package needs; it
also has a crate whose newest version needs a newer Rust than it declares, which taka must update
only as far as that Rust allows, and a vulnerable crate that only another one needs, which taka
must fix, beside a crate without an advisory, which it must leave. Real cargo must accept each
result and leave it byte for byte (it needs the network and `jq`; only cargo fetches git).

A report snapshot lives in `crates/taka-core/tests/snapshots/`. When a test shows a change
you meant to make, read the diff and accept it with `cargo insta accept`
(`cargo install cargo-insta` if missing).

## Adding an ecosystem

1. Implement the `Ecosystem` trait (`crates/taka-core/src/ecosystem.rs`), as
   `docker/` and `actions/` do.
2. Add a variant to `EcosystemId` in `model.rs`, then fix each `match` the compiler reports.
   It does not report the `== EcosystemId::` comparisons: search for them.
3. Add it to the list of default ecosystems in `config.rs` (`Loader::new`). The compiler
   does not report this one.
4. Register it in `crates/taka/src/main.rs`, where the others are: the list passed
   to `engine::run`, and `Kind` for `taka check`.
5. Put test files under `crates/taka-core/tests/fixtures/`.
6. Regenerate the schema:
   `cargo run -p taka -- config schema > docs/config.schema.json`.

## Tests

- Few and critical: one test per rule that would cause a wrong verdict if broken, and one
  for each critical or security-relevant behaviour.
- No test per getter, no near-duplicate cases, no test that restates another: fold cases
  into a table test. A redundant or trivial test is a defect, like a missing critical one.
- Fixtures are trimmed real answers.
- No network in tests: every HTTP exchange comes from `FixtureFetch`.

## Code

- Clear and small: make the smallest change that works.
- Do not duplicate logic. Before writing something, reuse what the standard library, a crate
  already in the workspace or the code here provides.
- No new dependency for a few lines.
- No abstraction without a second user.

## Commits

- Conventional Commits, as in `git log` (`feat(core): ...`, `fix(cli): ...`).
- The author is the human's own git identity.
- No AI attribution of any kind (no `Co-Authored-By`, no "generated with" line) in commits,
  pull requests, issues or comments.

## Never commit

Secrets, `docs/superpowers/`, `.superpowers/`.
