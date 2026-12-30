# Contributing to taka

Thanks for your interest. taka is a work in progress and is maintained by one person in their spare time, so please keep changes small and focused.

> **Outside contributions are closed for now.** taka is too young: only project members can open issues and pull requests. Security reports stay open, see [SECURITY.md](SECURITY.md).

## Before you start

- **Bugs and ideas:** open an issue first. For a larger change, wait for a reply before writing code.
- **Security issues:** never in a public issue. See [SECURITY.md](SECURITY.md).
- **Privacy:** never attach real tokens, registry credentials or private repository content. Use synthetic data.

## Development

You need Rust; `rust-toolchain.toml` pins the version and rustup installs it on the first `cargo` command. [mise](https://mise.jdx.dev) is optional: `mise install` gets the same toolchain.

The guarantees, code organisation and project rules are in [AGENTS.md](AGENTS.md); they apply to human contributors too.

Before opening a pull request, run what the CI runs (`mise run check` does the same):

```sh
cargo fmt --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
```

## Pull requests

- One topic per pull request. Code, comments, commit messages and docs are in English.
- Add a test only for critical behaviour (a guarantee, a security decision, parsing untrusted input).
- taka never runs a program and never downloads the content of a dependency. A change that needs either will not be merged.
- New dependencies: explain why in the pull request. `cargo deny` must still pass.
- Actions in workflows are pinned by commit SHA.
- Pull requests are squash-merged: the title and description become the commit message, so write them carefully.

## Releasing

For the maintainer. Pushing a tag `vX.Y.Z` runs `.github/workflows/release.yml`, which publishes the GitHub release, the image `ghcr.io/hocinehacherouf/taka`, the Homebrew formula and the crates.

Once, before the first release:

1. Create the public repository `hocinehacherouf/homebrew-tap`, with a README.
2. Create a private GitHub App with the single permission "contents: write" and install it on `homebrew-tap` only. In this repository, create the environment `release`, limited to `v*` tags, with the secret `TAP_APP_PRIVATE_KEY` and the variable `TAP_APP_CLIENT_ID`.
3. Add `rust-lang/crates-io-auth-action@*` to the allowed actions.

Once, after the workflow has released `v0.1.0`:

4. From the tagged commit: `cargo login`, then `cargo publish -p taka-core --locked` and `cargo publish -p taka --locked` (crates.io wants the first publish of a crate done by hand). Then, for both crates, configure Trusted Publishing (owner `hocinehacherouf`, repository `taka`, workflow `release.yml`, environment `release`) and delete the API token.
5. Make the `ghcr.io` package public: a new package is private.

Each release:

1. A pull request sets the version (`Cargo.toml`: the workspace version and the `taka-core` dependency in `crates/taka`), updates `Cargo.lock` and the changelog. It runs the release workflow without publishing.
2. After the merge, push the tag `vX.Y.Z` on that commit of `main`.
3. The workflow publishes everything. For `0.1.0` only, the `crates` job says that the first publish is manual (step 4 above).

After a failure, use "Re-run failed jobs", never "Re-run all jobs": a new build has other hashes than the released one. A wrong artifact is fixed by the next version: a tag is never moved, fix forward.

By contributing, you agree that your contribution is licensed under the [Apache License 2.0](LICENSE) and you follow the [Code of Conduct](CODE_OF_CONDUCT.md).
