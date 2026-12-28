# Configuration

## Known limits

- A GitHub Action pinned to a commit is matched to advisories through the version tags of
  that commit. OSV has no commit data for GitHub Actions advisories: it does not report a
  pinned commit that no version tag points to, even the malicious commit of
  GHSA-mrrh-fwg8-r2c3.
