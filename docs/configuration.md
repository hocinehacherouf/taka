# Configuration

## Known limits

- A GitHub Action pinned to a commit is matched to advisories through the version tags of
  that commit. OSV returned nothing for the commit query that was tried, on the malicious
  commit of GHSA-mrrh-fwg8-r2c3, so a pinned commit that no version tag points to may not be
  reported.
