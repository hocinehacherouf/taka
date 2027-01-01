# Instructions for AI agents

## What taka is

taka is a security-first dependency updater written in Blood: it finds the Docker images,
GitHub Actions and Cargo, npm, pnpm, pip and uv packages a repository uses and judges them
with ordered rules. Only `apply` changes files.
It is a work in progress, so expect breaking changes until 1.0.

## Guarantees that code must never break

- Never spawn a process. `main` provides each system service by name and never
  `std.sys.SystemProcess`, nor `std.sys.Host` or `http.Client.Host`, which hold it: without it
  the compiler refuses code that would spawn. CI searches for these names. Only
  `src/recorded.blood`, the build for the comparisons, has them, and it is not shipped.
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

`src/` is one package, with one namespace (`taka`). Read `SKILL.md` of Blood
(`~/.blood/default/share/skill/`) before writing any: few models know the language.

- `main`: the command line, the logs and the services of the system.
- `engine`: discovery, sources, facts and policy put together into a report. `judge` judges the
  versions that could replace the one in use. `policy` maps facts to a verdict (ordered rules, the
  first match wins).
- `ecosystem`: what each ecosystem does, by `match` on `Ecosystem`; `repo` walks a repository and
  hands each ecosystem all its files at once.
- `docker`, `github`, `cargo`, `npm`, `pypi`: the registry of each. `<name>_files`: what its files
  declare. `npm_locks` reads the lock files, `pypi_settings` the index options.
- `plan`: the edits a `plan` report asks for; `plan_lock` those of `Cargo.lock`, with `cargo_lock`
  (the locked packages), `cargo_graph`, `cargo_package` (manifests and index entries), `cargo_solve`
  (what must move) and `cargo_write`. `apply` writes a plan.
- `config`, `presets`, `schema`: `.taka.yaml`, its presets and its JSON Schema.
- `advisories`, `eol`: vulnerability and end-of-life data.
- `source`, `fetch`, `access`, `proxy`: the only door to the network, its cache, the credentials and
  the proxy of the environment.
- `model`, `report`, `render`: the data, the JSON report and the terminal one.
- `version`, `tag`, `pep440`, `text`, `yaml_doc`, `cargo_toml`: versions, and text that is not trusted.

`crates/` is the first version, in Rust. It is no longer shipped: it is the referee of the
comparisons below, and holds the fixtures. Do not change its code.

## Commands

```sh
scripts/install-blood.sh                      # the version package.blood names
blood check
blood test
blood build src/main.blood -o taka
blood lint                                    # advice, not a gate
# What CI also runs (.github/workflows/ci.yml):
scripts/referee-cargo.sh ./taka               # the network, cargo and jq
scripts/check-proxy.py ./taka                 # the network
cargo build --locked -p taka                  # the Rust version
blood build src/recorded.blood -o recorded    # answers from a folder instead of the network
scripts/compare-scan.sh ./recorded target/debug/taka
scripts/compare-check.sh ./recorded target/debug/taka
scripts/compare-config.sh ./taka target/debug/taka
python3 scripts/compare-plan.py ./recorded target/debug/taka   # WORLDS=1000 for more Cargo projects
```

The comparisons run both versions on the same recorded answers and expect the same report and the
same files. `compare-plan.py` also makes random Cargo projects and indexes (`cargo_worlds.py`) and
forged plans. A difference that is meant is listed in the script, with its reason. They do not see
what is under `Fetch`: for a change of `fetch`, `proxy` or `access`, run taka on the real network.

The referee, `scripts/referee-cargo.sh`, works on the three projects of
`crates/taka-core/tests/fixtures/referee/`. taka must change the `Cargo.lock` of `cargo`, removing a
package that nothing needs any more, and moving one and adding another that an update brings in. In
that of `cargo-patched`, which has a git package and a `[patch]`, it must update a crates.io package
and leave the git packages as they were. In that of `cargo-major` it must change the requirements of
`Cargo.toml` with the lock file, keeping the old version of a crate that another package needs; it
also has a crate whose newest version needs a newer Rust than it declares, which taka must update
only as far as that Rust allows, and a vulnerable crate that only another one needs, which taka
must fix, beside a crate without an advisory, which it must leave. Real cargo must accept each
result and leave it byte for byte (only cargo fetches git).

## Adding an ecosystem

1. Add a variant to `Ecosystem` in `model.blood` and to the list `ECOSYSTEMS`, then fix each `match` the compiler reports. It
   does not report `is` and `==` on a variant: search for them (`is .Cargo`, `Ecosystem.Cargo`).
2. Write its `<name>.blood` (registry) and `<name>_files.blood` (files), as `docker` does.
3. Put test files under `crates/taka-core/tests/fixtures/`.
4. Regenerate the schema: `./taka config schema > docs/config.schema.json`.

## Tests

- Few and critical: one test per rule that would cause a wrong verdict if broken, and one
  for each critical or security-relevant behaviour.
- No test per getter, no near-duplicate cases, no test that restates another: fold cases
  into a table test. A redundant or trivial test is a defect, like a missing critical one.
- Fixtures are trimmed real answers.
- They are in `src/<name>_tests.blood`. No network in them: provide a `Fetch` that answers from the test.

## Code

- Clear and small: make the smallest change that works.
- Do not duplicate logic. Before writing something, reuse what the standard library, a
  package already in `package.blood` or the code here provides.
- No new dependency for a few lines.
- Keys that come from a scanned file go in a `BTreeMap` or a `BTreeSet`: `Map` and `Set` have no seed,
  so names chosen to collide make them take hours.
- No abstraction without a second user.

## Commits

- Conventional Commits, as in `git log` (`feat(core): ...`, `fix(cli): ...`).
- The author is the human's own git identity.
- No AI attribution of any kind (no `Co-Authored-By`, no "generated with" line) in commits,
  pull requests, issues or comments.

## Never commit

Secrets, `docs/superpowers/`, `.superpowers/`.
