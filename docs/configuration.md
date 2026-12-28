# Configuration

## Known limits

- A GitHub Action pinned to a commit is matched to advisories through the version tags of
  that commit. OSV returned nothing for the commit query that was tried, on the malicious
  commit of GHSA-mrrh-fwg8-r2c3, so when the repository has advisories and no version tag points to
  the pinned commit, its vulnerabilities are reported as unknown.
