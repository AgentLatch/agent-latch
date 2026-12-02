# Unreleased

Changes since v0.6.0. These move into the next release's notes when it is tagged.

## New

- **ALR17 Tool argument scoping** (ASI02, ASI03), a new gate with four detectors:
  - `ALR17-S01` (static): a model-exposed tool fetches a URL taken from its own parameters with no host allowlist or private-address check (SSRF).
  - `ALR17-S02` (static): a model-exposed tool opens a path taken from its parameters with no containment check (path traversal). Writes are high severity, reads medium.
  - `ALR17-R01` (runtime): a tool-call URL that targets a metadata, loopback, private or link-local address, or hides one (number or hex form, mapped IPv6, `user@host`, wildcard DNS, nested URL, `file://`, `gopher://`).
  - `ALR17-R02` (runtime): a tool-call path that climbs out of its folder (`../`, encoded), holds a NUL byte, or names a credential or system file.
  - Policy key `allowed_internal_hosts` records an expected internal host as `PASS`. Evidence holds signals, field pointers and hashes, never the URL or path. The gate does not resolve host names, so DNS rebinding is not seen.
- **Scan coverage** in every report: files read, folders that could not be listed, files not read by reason, Python and YAML files that did not parse, and installed environments skipped. Text and terminal output, JSON `scan_coverage`, SARIF `scanCoverage`. It never changes findings or exit codes.
- **Finding verdicts**: each finding has a `verdict` (`strong`, `probable`, `needs_review`) derived from its confidence. In text, JSON and SARIF.
- **JSON report schema**: reports carry `report_schema` (`agentlatch.report/1`); the schema is `docs/report-schema.json`.

## Changed

- A low-confidence `high` or `critical` finding is now reported at `medium`, with a note in its message. No shipped rule is affected today; this applies to future heuristics.
- The project scan no longer crashes on, and now records, Python files with hostile nesting.
- The demo project now also shows `ALR17-S02`.
- The scan reports a folder it cannot list as a coverage gap (`unreadable_directories`, `complete: false`) instead of dropping it silently.
- `SEC001` now finds prefixed credential names (`OPENAI_API_KEY`, `AWS_SECRET_ACCESS_KEY`, `DB_PASSWORD`), token-shaped values under any name, and unquoted values in `.env` files (issue #115).
- `MAN001` and `MAN002` now check `capabilities`, `permissions` and `scopes` together. A wildcard in `permissions` is no longer hidden by a `capabilities` list on the same tool (issue #116).

## Upgrade notes

- JSON reports gain the top-level fields `report_schema` and `scan_coverage`, and each finding gains `verdict`. Existing fields are unchanged.
- A newer AgentLatch can report `ALR17-S01` or `ALR17-S02` (medium or high) on a project that had no such findings before. Review them and record accepted ones in `.agent-latch-ignore`.
- `SEC001` can report credentials it missed before (prefixed names, token-shaped values, unquoted `.env` values). Review them and record accepted ones in `.agent-latch-ignore`.
