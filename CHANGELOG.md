# Changelog

All notable changes are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/). The project uses
semantic versioning from its first release.

## [Unreleased]

### Added (Phase 4: CLI)
- `mcpaudit` command with `scan`, `report`, `rules list`, `rules show`,
  `db status`, `db import`, `db download` and `version`.
- Stable exit codes for CI/CD (0/1/2/3/130), `--fail-on` gate, `--strict`.
  An empty scan exits 3 unless `--allow-empty` is given.
- Terminal output that separates findings, indicators (`*`), observations,
  suppressed results, skipped checks, checks that could not be performed,
  input problems and unrecognised files. `--verbose` adds evidence and
  remediation; `--quiet` prints one line.
- JSON, Markdown and HTML reports (self-contained, no scripts, strict CSP),
  reproducible with `SOURCE_DATE_EPOCH` and `--scan-id`.
- Saved scans (redacted, 0600) and `mcpaudit report` to re-render them.
- `--client-format` override for `mcpServers` maps, category/rule selection,
  baselines, exclude globs.
- Offline OSV import from a zip, directory or JSON file. The snapshot date is
  derived from record timestamps.
- `db download` from the documented OSV bucket: HTTPS only, pinned host, no
  redirects, size and time limits.
- Engine: progress callback, explicit client-format override, reporting of
  unrecognised files.

### Added (Phases 1–3)
- Design documents: requirements, research, threat model, architecture,
  decisions.
- Engine: safe discovery and parsing, adapters for supported client formats,
  deterministic scoring, layered redaction, baselines.
- 53 detection rules (CFG, SEC, TOOL, INJ, DEP, TRN, AUTH) with positive and
  negative tests, offline OSV store, generated rule catalogue.
