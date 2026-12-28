# Security policy

## Supported versions

taka is a work in progress. Only the latest release, or `main` until the first release, gets security fixes.

## Reporting a vulnerability

Please report vulnerabilities privately through [GitHub private vulnerability reporting](https://github.com/hocinehacherouf/taka/security/advisories/new), not in a public issue.

Include the version (`taka --version`), your platform, and the steps to reproduce. Never attach real tokens, registry credentials or private repository content: use synthetic data.

taka is maintained by one person in their spare time. You should get an answer within 7 days. A fix is released as soon as possible, and the advisory is published with the fix.

## Scope

In scope: the `taka` binary, and in particular anything that breaks one of its guarantees: it never runs a program, never downloads the content of a dependency, sends a token only to that token's own host, and never reports an unchecked dependency as clean.

Out of scope: vulnerabilities in the registries and data sources taka reads (Docker Hub, GHCR, GitHub, OSV, CISA KEV, EPSS, endoflife.date). Report those to their maintainers.
