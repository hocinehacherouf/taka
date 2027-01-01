# Contributing to taka

Thanks for your interest. taka is a work in progress and is maintained by one person in their spare time, so please keep changes small and focused.

## Before you start

- **Bugs and ideas:** open an issue first. For a larger change, wait for a reply before writing code.
- **Security issues:** never in a public issue. See [SECURITY.md](SECURITY.md).
- **Privacy:** never attach real tokens, registry credentials or private repository content. Use synthetic data.

## Development

You need [Blood](https://github.com/anomalyco/blood), on macOS arm64 or on Linux: `scripts/install-blood.sh` installs the version that `package.blood` names. On Linux it also needs `clang` and `lld`.

The guarantees, code organisation and project rules are in [AGENTS.md](AGENTS.md); they apply to human contributors too.

Before opening a pull request, run the checks (`mise run check` does the same):

```sh
blood check
blood test
```

The CI runs more, listed in [AGENTS.md](AGENTS.md#commands).

## Pull requests

- One topic per pull request. Code, comments, commit messages and docs are in English.
- Add a test only for critical behaviour (a guarantee, a security decision, parsing untrusted input).
- taka never runs a program and never downloads the content of a dependency. A change that needs either will not be merged.
- New dependencies: explain why in the pull request. Only packages of Blood itself (`source: .Blood`) so far.
- Actions in workflows are pinned by commit SHA.
- Pull requests are squash-merged: the title and description become the commit message, so write them carefully.

## Releasing

For the maintainer. Pushing a tag `vX.Y.Z` runs `.github/workflows/release.yml`, which publishes the GitHub release, the image `ghcr.io/hocinehacherouf/taka` and the Homebrew formula.

Once, before the first release:

1. Create the public repository `hocinehacherouf/homebrew-tap`, with a README.
2. Create a private GitHub App with the single permission "contents: write" and install it on `homebrew-tap` only. In this repository, create the environment `release`, limited to `v*` tags, with the secret `TAP_APP_PRIVATE_KEY` and the variable `TAP_APP_CLIENT_ID`. Without that variable the `tap` job commits nothing, and the README must not offer Homebrew.

Once, after the workflow has released `v0.1.0`:

3. Make the `ghcr.io` package public: a new package is private.

Each release:

1. A pull request sets the version (`package.blood`, and `VERSION` in `src/fetch.blood`: CI compares them) and updates the changelog. It runs the release workflow without publishing.
2. After the merge, push the tag `vX.Y.Z` on that commit of `main`.
3. The workflow publishes everything.

After a failure, use "Re-run failed jobs", never "Re-run all jobs": a new build has other hashes than the released one. A wrong artifact is fixed by the next version: a tag is never moved, fix forward.

By contributing, you agree that your contribution is licensed under the [Apache License 2.0](LICENSE) and you follow the [Code of Conduct](CODE_OF_CONDUCT.md).
