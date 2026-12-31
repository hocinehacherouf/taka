# PyPI and OSV answers

Recorded on 2026-12-31 with curl and trimmed by hand.

- `requests.json`, `idna.json`: the Simple API (`Accept: application/vnd.pypi.simple.v1+json`),
  a few versions, only `filename`, `hashes`, `upload-time` and `yanked`. `requests` 2.32.0
  is yanked.
- `query-requests.json`: `POST /v1/query` for `requests`, one record of it, without its
  `versions` and `details`.
- `batch.json`: `POST /v1/querybatch` for `idna` 3.6, one of its ids.
- `idna-advisory.json`: `GET /v1/vulns/{id}` for that id, trimmed the same way.
