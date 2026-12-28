# Contributing to taka

Thanks for your interest. taka is a work in progress and is maintained by one person in their spare time, so please keep changes small and focused.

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

By contributing, you agree that your contribution is licensed under the [Apache License 2.0](LICENSE) and you follow the [Code of Conduct](CODE_OF_CONDUCT.md).
