# Answers for `scripts/compare-check.sh`, npm

- `minimist.json`, `mkdirp.json`, `chalk.json`: their documents on registry.npmjs.org, recorded on
  2027-01-01 and cut to a few versions, each to its checksum and deprecation notice. `chalk` 5.6.1
  was removed from its document and keeps its date.
- `query-minimist.json`, `query-chalk.json`: `POST https://api.osv.dev/v1/query`, without `details`,
  `references` and `database_specific`.
- `odd.json` and the failures are written by hand. The exploited list and the scores are those of
  `../advisories` and `../osv`.
