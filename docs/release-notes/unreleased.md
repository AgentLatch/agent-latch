# Unreleased

Changes since v0.6.0. These move into the next release's notes when it is tagged.

## New

- **JavaScript and TypeScript MCP servers.** With the new `[js]` extra, `agent-latch scan` checks `.js` and `.ts` files for `eval` (`ALR06-S03`), shell commands (`ALR06-S04`), disabled TLS checks (`ALR12-S02`), model-chosen URLs and paths in tools (`ALR17-S03`, `ALR17-S04`) and instructions in tool descriptions (`ALR04-S01`), and runs these Python rules on them too: `PRM001`, `PRM002`, `ALR01-S01`, `AG004`, `AG006`, `AG007`, `ALR03-S01`, `ALR06-S01`, `ALR07-S01`, `ALR08-S01`, `ALR08-S02`, `ALR12-S01`, `ALR14-S01`, `ALR14-S02`, `ALR14-S03`. A project with such files can now report findings. Without the extra, the report counts them as not checked and `scan_coverage.complete` is `false`. Guide: [docs/js-scanning.md](../js-scanning.md).
- **One-command client setup.** `agent-latch init claude-code` or `agent-latch init cursor` puts the runtime proxy in front of the command-based MCP servers in that app's settings. It shows each change with secret-like values masked, asks before writing, and keeps a backup. `init` is now a command name: scan a folder of that name with `agent-latch ./init`. Guide: [docs/client-setup.md](../client-setup.md).
- **Changed files only.** `agent-latch scan . --changed-from REF` reports only the findings in files that differ from where the branch left `REF`, and counts the rest. Reports gain `changed_from` and `hidden_unchanged` (SARIF: `changedFrom`, `hiddenUnchangedCount`). Off by default. Guide: [docs/pr-scanning.md](../pr-scanning.md).
- **Built-in demo.** `agent-latch demo` writes a deliberately insecure example agent to `~/agent-latch/demo/vulnerable-agent/` and scans it. `demo` is now a command name: scan a folder of that name with `agent-latch ./demo`. Guide: [docs/demo.md](../demo.md).
- **Skill and instruction files.** `SKILL.md`, `CLAUDE.md`, `AGENTS.md`, editor rule files and `.claude/` Markdown are now checked for injected instructions, invisible characters and download-and-run commands (`ALR11-S02`). A scan that was clean can now report findings. Guide: [docs/skill-scanning.md](../skill-scanning.md).
- **HTML report.** Every `agent-latch` report run writes one self-contained HTML page and prints `Full report (contains findings, share with care): file://…` as the last line, on stderr.
  - A static scan writes `~/agent-latch/reports/<target>-<hash>.html` (one per target, replaced on the next scan). A runtime or combined report writes `report.html` beside `gate-results.csv`. The page is never written inside the scanned project.
  - It shows everything the run produced: the result and why, every finding with its full detail, the gate table with detectors and OWASP and EU AI Act references, scan coverage, gate coverage, the audit trail record by record, gate results that are not findings, and the recorded traffic.
  - It loads nothing from the network: inline style and script under a hash-based Content-Security-Policy, and scanned text is shown only as text. It is written with mode `0600`, and the paths of the run's own files are shortened. It never replaces a file the run reads or writes.
  - `--no-html` turns it off. `--format html` makes the page the output, written to `--output FILE` or to stdout. Guide: [docs/html-report.md](../html-report.md).
- **Static scan and runtime report together.** `agent-latch scan PROJECT --runtime-result CSV` scans the project and reads the runtime results in one run, shows both reports, and exits with the worse of the two codes. `--format json` writes `agentlatch.assessment/1` ([schema](../assessment-schema.json)): both reports unchanged, a per-gate rollup (`findings`, `no_findings`, `inconclusive`, `no_checks`, `not_run`, `not_installed`, `disabled`), and `result` with the exit code and its reasons.
- **Runtime JSON report.** `agent-latch --runtime-result CSV --format json` writes `agentlatch.runtime-report/1` ([schema](../runtime-report-schema.json)). Each finding has `outcome` and `kind` (`finding`, `coverage` or `gate_error`), the gate's own fields in `details`, and a fingerprint. The report also has the audit-trail records, gate coverage, gate results that are not findings, and the recorded events.
- **Runtime gate plugins.** This release only adds plugin support: no gate moved out of this package or was removed, and every gate is still built in and `free`. A runtime gate can now also come from another installed package through the `agent_latch.gates` entry point (contract: `agent_latch.runtime.gate_api`, `GATE_API = 1`). Plugins load after the built-in gates and run in `import-logs`, `demo` and the proxy's automatic import. A plugin that fails to import, misses the contract or declares another `GATE_API` is skipped with one warning; one whose `availability()` says unavailable is not run; one that raises `GateDisabled` stops for the rest of the run. None of these change the built-in gates' findings or any exit code. Two gates with the same `GATE_ID` make `import-logs` exit `2` before it writes anything. Plugins come only from the operator's Python environment, never from the monitored project or a policy file. Guide: [docs/gate-plugins.md](../gate-plugins.md); example: `examples/gate-plugin/` and `scripts/demo-gate-plugins.sh`.
- **Gate coverage** in every runtime output: `gate-coverage.json` beside `gate-results.csv` (schema `agentlatch.runtime.gate-coverage/1`), a summary on stderr (`gate coverage: all 7 gates ran`), a section in `agent-latch --runtime-result` (also with no findings; older runs say `not recorded`) and `runs[0].properties.gateCoverage` in the runtime SARIF. Coverage never changes findings, severity or exit codes.
- `agent-latch-runtime gates` lists the built-in and plugin gates with their package, `GATE_API` and state, without running any. `import-logs --no-plugin-gates` runs the built-in gates only.
- The gate catalog has `tier` (`free` or `pro`; all `free`) and `policy_keys`; `docs/GATES.md` has a Tier column.

- **ALR17 Tool argument scoping** (ASI02, ASI03), a new gate with four detectors:
  - `ALR17-S01` (static): a model-exposed tool fetches a URL taken from its own parameters with no host allowlist or private-address check (SSRF).
  - `ALR17-S02` (static): a model-exposed tool opens a path taken from its parameters with no containment check (path traversal). Writes are high severity, reads medium.
  - `ALR17-R01` (runtime): a tool-call URL that targets a metadata, loopback, private or link-local address, or hides one (number or hex form, mapped IPv6, `user@host`, wildcard DNS, nested URL, `file://`, `gopher://`).
  - `ALR17-R02` (runtime): a tool-call path that climbs out of its folder (`../`, encoded), holds a NUL byte, or names a credential or system file.
  - Policy key `allowed_internal_hosts` records an expected internal host as `PASS`. Evidence holds signals, field pointers and hashes, never the URL or path. The gate does not resolve host names, so DNS rebinding is not seen.
- **ALR10 static secret detectors** (ASI03, ASI04):
  - `ALR10-S01`: a private-key block (PEM or PGP) with a body. High severity, high confidence. Public keys, certificates and a bare BEGIN marker are not reported.
  - `ALR10-S02`: credentials embedded in a URL (`postgres://user:password@host/db` and similar). High severity, medium confidence. Covers `git+https://` and similar VCS forms. Placeholders, templates and documentation URLs are skipped.
  - Neither reports key material, the URL, host, user or password. Both are low severity in test files.
- **ALR10 static validation set**: `SEC001`, `ALR10-S01` and `ALR10-S02` are measured on 89 held-out labeled cases. Recall 43/44 (98%), false positives 0/45 (0%); see [RULES.md](../RULES.md#alr10-static-validation) for the known miss and the blind spots. A second, blind set of 96 cases, written without seeing the rules and not used to tune them, measured recall 42/50 (84%, under the 85% target) and false positives 0/46. Three of the gaps it found are now fixed (subscript assignments, PHP `define()`, tokens as XML element text), giving 45/50; that second number is not blind. The misses are listed in RULES.md. The first set was written in the same session as the rules, so it is not independent of them: it guards against regressions and is not evidence of performance on real repositories.
- **Scan coverage** in every report: files read, folders that could not be listed, files not read by reason, Python and YAML files that did not parse, and installed environments skipped. Text and terminal output, JSON `scan_coverage`, SARIF `scanCoverage`. It never changes findings or exit codes.
- **Finding verdicts**: each finding has a `verdict` (`strong`, `probable`, `needs_review`) derived from its confidence. In text, JSON and SARIF.
- **JSON report schema**: reports carry `report_schema` (`agentlatch.report/1`); the schema is `docs/report-schema.json`.

- **Docs:** [docs/plans.md](../plans.md) says what is free (the whole core, under MIT, for any use), what is planned as paid, and what to expect from support and upgrades.

## Changed

- A runtime report no longer points a finding at a source line when the tool's name is defined in more than one place, or only in a test file. It shows `server/tool #event` instead.
- `ALR03-S01`, `ALR08-S01` and `ALR12-S01` findings in test files are now low severity, so a pipeline with `--fail-on medium` no longer fails on them.
- `SEC001` no longer reports an `env(NAME)` reference, and `ALR11-S02` no longer reports the placeholder `curl ... | sh`.
- A low-confidence `high` or `critical` finding is now reported at `medium`, with a note in its message. No shipped rule is affected today; this applies to future heuristics.
- The project scan no longer crashes on, and now records, Python files with hostile nesting.
- The demo project now also shows `ALR17-S02`.
- The scan reports a folder it cannot list as a coverage gap (`unreadable_directories`, `complete: false`) instead of dropping it silently.
- `SEC001` now finds prefixed credential names (`OPENAI_API_KEY`, `AWS_SECRET_ACCESS_KEY`, `DB_PASSWORD`), token-shaped values under any name, and unquoted values in `.env` files (issue #115).
- `SEC001` now also reads subscript assignments (`app.config["SECRET_KEY"] = "..."`), PHP `define('DB_PASSWORD', '...')` and token shapes as XML element text.
- `SEC001` now also reads unquoted values in config files (`.yaml`, `.yml`, `.toml`, `.ini`, `.cfg`, `.conf`, `.properties`), more vendor token shapes (Stripe live, Google, Hugging Face, npm, SendGrid, Twilio, GitLab) and more credential names (`private_key`, `passphrase`, `auth_key`, `pwd`, `bearer_token`, `signing_key`, `encryption_key`). Stripe test and publishable keys are not reported. Values that name a secret instead of holding it (paths, key file names, header names, environment variable names, dotted names, hash schemes) and local development defaults such as `POSTGRES_PASSWORD: postgres` are skipped, and each secret on a line is reported once.
- `MAN001` and `MAN002` now check `capabilities`, `permissions` and `scopes` together. A wildcard in `permissions` is no longer hidden by a `capabilities` list on the same tool (issue #116).

## Upgrade notes

- Report runs now write an HTML file (see above) and print one more line on stderr. Stdout, report files, findings and exit codes are unchanged. Pass `--no-html` to keep the old behaviour, for example in a pre-commit hook or CI job that should not write to the home folder.
- `import-logs`, `demo` and the proxy's automatic import now also write `gate-coverage.json` and print a gate coverage summary on stderr; `agent-latch --runtime-result` prints it after the findings. Nothing else changes for an install without plugins: the same gates run and the CSV columns, findings and exit codes are unchanged. The static JSON report and `docs/report-schema.json` do not change.
- Every built-in gate module now declares `GATE_API = 1`.

- `agent-latch --runtime-result` now refuses a `--min-severity` above `--fail-on` (exit `2`), as the static scan already did. Before, the hidden findings did not count and the run could pass.
- `MAN003` evidence now shows only the endpoint's scheme, host and port. A password or token in the endpoint URL no longer appears in any report.
- A plugin gate marks a coverage note with `family: coverage`. A rule ID such as `DEMO01-090` alone does not.

- JSON reports gain the top-level fields `report_schema` and `scan_coverage`, and each finding gains `verdict`. Existing fields are unchanged.
- A newer AgentLatch can report `ALR17-S01` or `ALR17-S02` (medium or high) on a project that had no such findings before. Review them and record accepted ones in `.agent-latch-ignore`.
- `SEC001` can report credentials it missed before (prefixed names, token-shaped values, unquoted `.env` and config values, new credential names). Review them and record accepted ones in `.agent-latch-ignore`.
- **Existing users may see new findings.** `ALR10-S01` and `ALR10-S02` are new rules at high severity, so a pipeline with `--fail-on high` can start failing on a project that passed before. Review each one: rotate a real key or password, then remove it from the project. Record a fake or accepted one in `.agent-latch-ignore` (applied with `--project-ignores`) or an operator `--ignore-file`.
- A clean ALR10 scan is not a guarantee. Entropy-only secrets, encoded or split secrets, secrets built at runtime and git history are not covered.
