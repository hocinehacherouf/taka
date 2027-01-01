# Cargo answers

Recorded on 2026-12-31 and trimmed by hand.

- `time.jsonl`: three lines of `https://index.crates.io/ti/me/time` (0.3.50 is yanked),
  without dependencies and features.
- `smallvec.jsonl`: three whole lines of its index file, the version locked, the lowest without its
  advisories and a newer one.
- The other `.jsonl` files: whole lines of those index files, only the versions that
  `relock/` locks or updates to, for every crate its lock files hold.
- `query-*.json`: `POST /v1/query` for that crate, for `smallvec` only three of its records;
  `batch.json`: `POST /v1/querybatch` for `smallvec` 1.6.0; `batch-bytes.json`: the same for the
  five transitive crates of `relock/transitive/`.
- `GHSA-*.json`, `RUSTSEC-*.json`: `GET /v1/vulns/{id}`, without `details`,
  `references` and `database_specific`.
