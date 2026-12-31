# OSV answers for locked packages

Recorded on 2026-12-31 and trimmed by hand.

- `batch-first.json`: what `POST /v1/querybatch` answers for `chalk` 5.6.1 (npm), one entry
  of `results`. The test puts it in its place among 1,000 answers. It shows that the batch
  query returns `MAL-` records.
- `batch-second.json`: its whole answer for `minimist` 1.2.5 (npm).
- `chalk.json`, `minimist.json`: `GET /v1/vulns/{id}`, without `details`, `references` and
  `database_specific`.
- `epss.json`: the FIRST EPSS answer. The KEV catalogue is the one in `../advisories`.
