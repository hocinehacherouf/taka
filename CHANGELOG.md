# Changelog

Until 1.0, configuration keys and the JSON schema may break between versions.
Each breaking change is listed here.

## Unreleased

Stage 1: scan and plan, without changing any file.

- `taka scan` and `taka plan` for Docker images (Dockerfiles, Compose files) and GitHub
  Actions (workflows, composite actions, the lock file), with terminal and JSON reports
  (`schema_version: 1`). Images that workflows and action metadata name are included.
- `taka check`, a verdict on one image or action before it is downloaded.
- Advisories from OSV, exploitation from CISA KEV and FIRST EPSS, end of life from
  endoflife.date.
- Policy as ordered rules, with the `balanced` and `strict` presets, in `.taka.yaml`.
- `taka config show`, `validate` and `schema`.
- On-disk cache, offline mode, logs on stderr and in a file.
