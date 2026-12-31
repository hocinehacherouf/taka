# Cargo answers

Recorded on 2026-12-31 and trimmed by hand.

- `time.jsonl`: three lines of `https://index.crates.io/ti/me/time` (0.3.50 is yanked),
  without dependencies and features.
- The other `.jsonl` files: whole lines of those index files, only the versions that
  `relock/` locks or updates to, for every crate its lock files hold.
- The index lines of `dropped-edge` and `added-edge` were recorded the same day.
- `query-time.json`: `POST /v1/query` for `time`; `batch.json`: `POST /v1/querybatch` for
  `smallvec` 1.6.0.
- `GHSA-*.json`, `RUSTSEC-*.json`: `GET /v1/vulns/{id}`, without `details`,
  `references` and `database_specific`.
