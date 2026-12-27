# AGENTS.md

Guidance for AI coding agents (and humans) working in this repository.

## Project overview

**AgentLatch** is a local-first, static security scanner for AI-agent projects. It checks:

- Python agent source code (AST-based rules, tool/approval analysis, prompts written in code, and a small intra-file taint analysis),
- skill and agent instruction files (`SKILL.md`, `CLAUDE.md`, `AGENTS.md`, editor rule files, `.claude/` Markdown),
- JavaScript and TypeScript MCP servers (most agent rules; optional `[js]` extra),
- prompts in any YAML file (for example CrewAI `config/agents.yaml`) and prompt template files (`.prompt`, `.prompty`, `.j2`, `.jinja`, `.jinja2`, and `.md`/`.txt` under a `prompts/` folder),
- optionally, agent manifests (`agent-manifest.yaml`) declaring tools, permissions, auth, and prompts, plus the prompt files they reference,
- optionally, pinned Python dependencies via `pip-audit` (`--dependencies`).

It reports findings as a terminal table / plain text, JSON, or SARIF, and runs as a CLI, a pre-commit hook, or a composite GitHub Action. Findings map to the OWASP Top 10 for Agentic Applications (informational only).

Status: **early proof of concept (v0.7.0)**. Never overstate coverage. A clean scan is not a security guarantee, and docs and messages must say so.

## Keep AGENTS.md, README.md and llms.txt in sync

These three files describe the same product to agents, users and LLMs. **A change that adds, removes or renames something they describe updates all three in the same change**: a command or flag, a rule, gate or detector, a scanned file type, a supported client or framework, a document under `docs/`, or a limit. Nothing checks this automatically, so verify it before finishing:

- `README.md`: the section for the feature, the rule tables and the Documentation table.
- `llms.txt`: the key facts, the command reference, the gate, rule and runtime check lists, and the Docs links.
- `AGENTS.md`: the repository layout, CLI reference, rule tables, runtime gates and documentation map.

## Design principle: the scanned project is untrusted

AgentLatch is often run on agents someone else wrote, so nothing inside the scanned project may weaken the scan.

- **A manifest is optional and self-declared.** Every rule except `MAN*` must work from source and prompt files alone. Manifest findings are added to source findings (`findings.dedupe` merges overlaps) and must never suppress, downgrade, or skip a source check. Example: a manifest that says `requires_approval: true` does not silence `AG004` on the matching code.
- **In-project suppressions are off by default.** `.agent-latch-ignore`, `[tool.agent-latch] exclude`, and inline `# agent-latch: ignore` comments are written by the project author, so they apply only with `--project-ignores` (Action input `project-ignores`, an interactive prompt that defaults to No). The operator's `--exclude` and an explicit `--ignore-file` always apply. Any new suppression source that lives in the scanned project must be gated by `--project-ignores`.
- **Scan everything by default.** The walker visits every folder and checks every text file for secrets. It skips only `.git`, real installed environments (`rules.is_installed_environment`: `pyvenv.cfg`, `.tox` environments, `node_modules` with a package-manager marker), symlinks, binary files, and files over 1 MB. Never skip a folder by name alone, because a project could then hide code in a folder called `venv`.
- New rules should prefer evidence from code (what a tool actually calls) over declarations (what a manifest or docstring claims).

## Primary scope: OWASP Top 10 for Agentic Applications 2026

**The current focus is building security checks for the OWASP Top 10 for Agentic Applications 2026 only.** The reference document is `OWASP-Top-10-for-Agentic-Applications-2026-12.6-1.pdf` in the repository root.

- Every new rule must map to at least one ASI category below. Defer general Python/web security checks that don't map to one, and don't treat them as priorities.
- The shared category list is `ASI_CATEGORIES` in `src/agent_latch/owasp.py`. It is the single source of IDs and names, taken from the PDF's table of contents. Rules emit only IDs in `Finding.owasp`, and reports look up names from `owasp.py`. Never hard-code category names anywhere else in code.
- When you add a rule, also add its categories to `RULE_CATEGORIES` in `owasp.py`. A test checks every `Finding(...)` against that table and fails on any unknown ID.
- Every report (terminal, text, JSON `owasp_agentic`, SARIF `owaspAgenticCoverage`) shows an ASI01–ASI10 summary. Categories without rules appear as `no checks yet`, so they are never mistaken for clean results.
- Prefer filling uncovered categories (ASI06, ASI07, ASI10, then deepening ASI08 and ASI09) over adding more rules to categories that are already covered.
- The mapping is informational. Never claim OWASP compliance, certification, or endorsement.
- The PDF is an OWASP publication. Don't copy large passages into code or docs. Paraphrase it and link to https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/.

| ID | Category | Gates | Current rules |
|---|---|---|---|
| ASI01 | Agent Goal Hijack | `ALR01`, `ALR04`, `ALR05` | `AG003`, `PRM001`, `PRM002`, `ALR01-S01`, `ALR04-R01`, `ALR04-R02`, `ALR04-R03`, `ALR05-R01`, `ALR05-R02`, `ALR05-R03`, `ALR04-S01` |
| ASI02 | Tool Misuse and Exploitation | `ALR02`, `ALR03`, `ALR04`, `ALR06`, `ALR07`, `ALR09`, `ALR12`, `ALR17` | `PY001`, `PY002`, `PY003`, `AG001`, `AG002`, `AG004`, `AG005`, `AG006`, `MAN001`, `MAN002`, `MAN003`, `ALR02-001`, `ALR02-002`, `ALR02-003`, `ALR04-R01`, `ALR04-R02`, `ALR04-R03`, `ALR06-S02`, `ALR07-S01`, `ALR12-S01`, `ALR17-S01`, `ALR17-S02`, `ALR17-R01`, `ALR17-R02`, `ALR04-S01`, `ALR06-S03`, `ALR06-S04`, `ALR12-S02`, `ALR17-S03`, `ALR17-S04` |
| ASI03 | Identity and Privilege Abuse | `ALR03`, `ALR07`, `ALR09`, `ALR10`, `ALR17` | `AG001`, `AG004`, `AG005`, `SEC001`, `MAN001`, `MAN002`, `MAN003`, `ALR03-S01`, `ALR10-S01`, `ALR10-S02`, `ALR10-R01`, `ALR10-R02`, `ALR17-S01`, `ALR17-S02`, `ALR17-R01`, `ALR17-R02`, `ALR17-S03`, `ALR17-S04` |
| ASI04 | Agentic Supply Chain Vulnerabilities | `ALR02`, `ALR03`, `ALR04`, `ALR10`, `ALR11` | `SEC001`, `DEP001`, `ALR02-001`, `ALR02-002`, `ALR02-003`, `ALR04-R01`, `ALR04-R02`, `ALR04-R03`, `ALR10-S01`, `ALR10-S02`, `ALR11-S01`, `ALR11-S02`, `ALR04-S01` |
| ASI05 | Unexpected Code Execution (RCE) | `ALR06`, `ALR07`, `ALR09` | `PY001`, `PY002`, `AG002`, `AG004`, `AG005`, `AG006`, `MAN001`, `ALR06-S01`, `ALR06-S02`, `ALR07-S01`, `ALR06-S03`, `ALR06-S04` |
| ASI06 | Memory & Context Poisoning | `ALR13` | `ALR13-S01`, `ALR13-S02` (partial) |
| ASI07 | Insecure Inter-Agent Communication | `ALR03`, `ALR12` | `ALR03-S01`, `ALR12-S01` (partial) |
| ASI08 | Cascading Failures | `ALR08` | `AG007`, `ALR08-S01`, `ALR08-S02` (partial) |
| ASI09 | Human-Agent Trust Exploitation | `ALR09` | `AG004`, `AG006`, `MAN001` (partial) |
| ASI10 | Rogue Agents | `ALR14`, `ALR15` | `ALR14-S01`, `ALR14-S02`, `ALR14-S03`, `ALR15-R01`, `ALR15-R02` (partial) |

Keep this table up to date whenever a rule is added or its OWASP mapping changes.

### Gates

A gate is a security outcome (for example `ALR09` Human approval for sensitive actions). Every detector, a static rule or a runtime check, belongs to exactly one gate. `src/agent_latch/catalog.py` is the single source for gates (`GATES`, which groups each gate's detectors as `(id, mode, reason)`), detector-to-gate assignments with the reason (`DETECTORS`, derived from those groups), and framework references per gate: OWASP IDs from `owasp.py` and EU AI Act articles (`EU_AI_ACT_ARTICLES`). ISO/IEC 42001 is not mapped yet.

- A detector's OWASP IDs must be a subset of its gate's. A test checks this, and that every rule in `RULE_CATEGORIES` and every ALR04 rule ID has a gate (or is listed in `DIAGNOSTICS`).
- `docs/GATES.md` is generated: `python -I -m agent_latch.catalog > docs/GATES.md`. A test fails when it is out of date.
- Framework mappings are informational. Never claim compliance with the EU AI Act, ISO/IEC 42001 or OWASP.
- `ALR15` (tamper-evident audit trail, `ASI10`) is verified by `runtime/ledger/verify.py`, not by a module in `gates/`. Its detectors are `ALR15-R01` (the six verdicts, for the trace ledger and the event store) and `ALR15-R02` (an event store that does not seal its rows, so nothing can be checked). A gate whose evidence is a whole-file property, like this one, belongs in the catalog and in the report, not in the per-event plugin loader.
- `agent_latch/gates/` holds runtime gate plugins only (one module per gate, `GATE_ID` = the gate ID, `GATE_API = 1`, `POLICY_KEYS` = the operator policy keys it reads, equal to the gate's `policy_keys` in `catalog.GATES`; tested). Keep the catalog and shared helpers out of that package: the importer loads every module in it as a plugin. Shared machinery for gates lives in `agent_latch/runtime/text/` (a test fails if `gates/` holds a non-gate module), and a gate never imports from another gate.

## Repository layout

```
src/agent_latch/
  __init__.py     # __version__ (keep in sync with pyproject.toml)
  cli.py          # argparse + rich CLI, interactive mode, exit codes, report dispatch
  demo.py         # `demo`: writes demo_project/ (a copy of examples/vulnerable-agent without its README, kept identical by a test) for the CLI to scan
  init_clients.py # `init claude-code|cursor`: wraps command MCP servers in an app's settings with the runtime proxy; previews (masked), asks, backs up; runs nothing from the file
  changed.py      # --changed-from: drops findings in files equal to the merge base; reads git objects only and hashes in Python, so nothing in the project's git config runs
  findings.py     # Finding dataclass; dedupe() for merging findings; is_test_path() for test-file severity
  rules.py        # PY*/AG001/AG002/SEC001/ALR10-S01/ALR10-S02 rules, project walker, prompt-file scan, pip-audit integration
  agent_code.py   # manifest-free agent checks: prompts in code/YAML (PRM*), AG004, AG005
  oversight.py    # AG006 human approval disabled (ASI09), AG007 unbounded agent loops (ASI08),
                  # ALR07-S01 whole tool or MCP server pre-approved in allowed_tools (ASI02)
  memory.py       # ALR13: untrusted memory writes (ASI06), memory shared across sessions
  endpoints.py    # ALR12-S01 plaintext endpoints, ALR03-S01 server bound to all interfaces (ASI07)
  resilience.py   # ALR08-S01 missing timeout, ALR08-S02 unbounded retry (ASI08)
  rogue.py        # ALR14: self-modification, persistence, runtime installs (ASI10)
  js_scan.py      # JavaScript/TypeScript (tree-sitter, `[js]` extra): ALR04-S01, ALR06-S03/S04, ALR12-S02, ALR17-S03/S04; iterative walks only, nothing is run
  js_agent.py     # the Python agent rules on JavaScript/TypeScript, same rule IDs (prompts, AG004/006/007, ALR03/06/07/08/12/14)
  js_tree.py      # tree helpers, MCP tool registrations and small taint for the two modules above
  skills.py       # skill and agent instruction files: PRM001, ALR01-S01, ALR11-S02
  sandbox.py      # ALR06 unsafe deserialization and unsandboxed code, ALR11-S01 trust_remote_code
  scope.py        # ALR17-S01 model-chosen URL (SSRF) and ALR17-S02 model-chosen path (traversal) in model-exposed tools; reuses agent_code's tool detection
  scan_coverage.py # ScanCoverage: files read, skipped (by reason) and not parsed; shown in every report, never changes findings or exit codes
  schema.py       # JSON Schemas: static `agentlatch.report/1`, runtime `agentlatch.runtime-report/1`, combined `agentlatch.assessment/1`; `python -I -m agent_latch.schema > docs/report-schema.json`, `python -I -m agent_latch.schema runtime > docs/runtime-report-schema.json`, `python -I -m agent_latch.schema assessment > docs/assessment-schema.json`
  assessment.py   # combined run (`scan PROJECT --runtime-result CSV`): both reports embedded unchanged, plus a per-gate rollup (state per side) and ungated counts
  html_report.py  # self-contained HTML report: the assessment JSON embedded and escaped, a hash-based CSP, no network; templates/report.html is the page
  astutil.py      # cached ast.walk shared by the rule modules
  taint.py        # AG003/ALR13-S01: untrusted web/HTTP/tool output flowing into messages or memory
  prompts.py      # PRM001/PRM002/ALR01-S01 text checks shared by code, YAML, prompt files, manifests
  yamlload.py     # line-aware YAML loading (SafeLoader subclass)
  manifest.py     # Manifest loading and MAN* rules; PRM* on manifest prompts
  owasp.py        # ASI01–ASI10 category IDs/names, rule→category map, coverage summary
  catalog.py      # gates ALR01–ALR17, detector→gate map, EU AI Act refs; renders docs/GATES.md
  suppress.py     # .agent-latch-ignore, inline ignores, pyproject excludes
  report.py       # text, JSON, and SARIF renderers; severity ordering; write_report_file
  action_summary.py # GitHub Action job summary and SARIF URI rewrite (python -I -m agent_latch.action_summary)
  gates/          # runtime gate plugins discovered by the importer (monitor only, never block)
    __init__.py
    alr02.py      # ALR02: tool list compared with an operator-approved baseline: changed, added, removed tools (preview; reports findings only)
    alr03.py      # ALR03: endpoint trust from the recorded handshake: identification, identity change, name impersonation (preview; reports findings only)
    alr04.py      # ALR04: instruction-like content in MCP tool definitions (preview; reports findings only)
    alr05.py      # ALR05: instruction-like content in MCP tool results (preview; review signals only)
    alr10.py      # ALR10: secret-like values crossing the tool boundary (preview; reads masked payloads only)
    alr16.py      # ALR16: package installs invoked through tool arguments (preview; reports findings only)
    alr17.py      # ALR17: URL and path arguments that leave the tool's scope: metadata/loopback/private/obfuscated URLs, traversal, credential files (preview; reports findings only; never resolves a host)
  runtime/        # MCP traffic recording (preview, monitor only; `[runtime]` extra). Logs go to runtime-logs/, not here.
    gate_api.py   # the gate contract (stdlib only): GATE_API = 1, ENTRY_POINT_GROUP "agent_latch.gates", GateDisabled, GateStatus
    gate_coverage.py # gate coverage (which gates ran, and why not): gate-coverage.json (agentlatch.runtime.gate-coverage/1), summary lines; stdlib only
    text/engine.py # shared text engine used by ALR05 and the digest/safe helpers ALR03 imports (normalisation, decode layers, phrase families, walk, verdict, digest/safe); not a gate
    tool_baseline.py # ALR02: tool fingerprints (canonical JSON, SHA-256), baseline load, candidate capture, approve, location check (stdlib only)
    events.py     # ToolCall, ToolOutput, ToolInfo, PayloadEvent (agentlatch.runtime.payload/1)
    redact.py     # hashes, secret masking, short excerpts, mask_value for the opt-in payloads file; masked-location (path+kind) metadata
    trace.py      # TraceLog: one redacted JSONL record per MCP message (agentlatch.runtime.trace/1)
    payloads.py   # PayloadTap: full-payload records to sinks; PayloadFile (opt-in --payloads, masked)
    normalizer.py # MCPEventNormalizer: joins a trace record and its payload record into one event
    importer.py   # RuntimeLogImporter: tails logs, writes events, runs gates; optional EventWriter (EventReader is the read-only view)
    sqlite_store.py # SQLiteEventStore (writer, seals rows, triggers) and SQLiteEventReader (read-only), stdlib sqlite3 (`--database`)
    connectors.py # optional connectors: contract, `--connector*` parsing, `env:` secrets, entry-point discovery, per-connector delivery (stdlib only; never touches `--database`)
    results.py    # agent-latch --runtime-result: findings from gate-results.csv grouped by gate, plus the ledger and store verdicts; collect_runtime_report / render_runtime_report; text, SARIF and JSON (runtime-report/1, each finding has outcome and kind: finding, coverage or gate_error)
    store_check.py # check_store: one read-only look at an event store (verdict, unsealed, or error); the ALR15-R02 finding
    autoimport.py # import_run: what `proxy` runs when it stops (the one-shot import over its own run folder, then a printed summary); never raises, `--no-import` skips it
    ledger/       # ALR15: tamper-evident hash chain over trace records, plus anchor points (stdlib, local)
      canonical.py # stable JSON bytes: the same value always hashes to the same digest
      chain.py    # block format, digest, Ledger (resumes from the last block), iter_blocks
      anchor.py   # AnchorPoint and FileAnchor; the only destination that ships
      verify.py   # verify_ledger: intact, unanchored, tampered, deleted, rewritten, missing; status_for is the shared verdict
      event_seal.py # seal every stored event, verify a store against its seals, schema and anchor (same six verdicts)
      report.py   # audit table rows (terminal and plain) and SARIF results for the verdict
    middleware.py # AgentLatchMiddleware: FastMCP middleware that records traffic [needs fastmcp]
    proxy.py      # build_proxy: one MCP server (stdio command or URL) behind it; build_mount_app: several remote servers at /mcp/NAME in one app, one shared trace and ledger [needs fastmcp]
    demo_server.py # synthetic MCP server for `demo` and the runtime tests [needs fastmcp]
    demo.py       # `demo`: drives demo_server through the proxy (`--scenario poisoned-output` for ALR05, `--scenario secret-leak` for ALR10), then imports the logs [needs fastmcp]
    audit_tool.py # `audit-tool`: MCP server with read-only query_audit_log and recent_events, holds only an EventReader [needs fastmcp]
    cli.py        # agent-latch-runtime console script (`proxy`, `import-logs`, `gates`, `connectors`, `anchor`, `verify`, `audit-tool`, `baseline`, `demo`)
tests/test_scanner.py          # scanner unit tests (synthetic fixtures via tmp_path)
tests/test_js_scan.py          # js_scan.py: positive, safe, hostile and missing-parser cases (skipped without `[js]`)
tests/test_skills.py           # skill and agent instruction files (skills.py)
tests/test_changed_files.py    # --changed-from
tests/test_release.py          # scripts/release.py, and every version reference agreeing
tests/test_demo.py             # `agent-latch demo`, and the packaged example kept equal to examples/vulnerable-agent
tests/test_init_clients.py     # `init`: preview masking, consent, backup, hostile settings files
tests/test_ledger.py           # ledger: chain, anchor, and every tamper case (edit, delete, truncate, rebuild)
tests/test_runtime.py          # runtime tests that need no FastMCP
tests/test_runtime_importer.py # normalizer, importer and import-logs CLI tests (no FastMCP)
tests/test_audit_store.py      # sealed append-only store: tampering, anchor, crash recovery, agent path, second OS user
tests/store_contract.py        # assert_store_is_append_only: the contract any sealed store must pass
tests/test_runtime_middleware.py # proxy and demo end-to-end tests (skipped without the [runtime] extra)
tests/test_policy_and_masking.py # --policy through import-logs, unknown-key warning, masked_truncated, ALR04/ALR05 over masked payloads, gates/ layout
tests/test_alr02.py            # ALR02 tool definition integrity: fingerprints, drift, baseline trust, coverage, redaction, tool-drift demo
tests/test_alr03.py            # ALR03 endpoint-trust gate: identification and identity change
tests/test_alr04.py            # ALR04 baseline against the synthetic normalized events
tests/test_alr05.py            # ALR05 tool-output checks: positive, benign and coverage cases
tests/test_alr05_eval.py       # ALR05 held-out detection targets (recall >= 80%, FP <= 10%)
tests/test_alr03_eval.py       # ALR03-003 held-out identity targets (recall >= 80%, FP <= 10%)
tests/test_alr16.py            # ALR16 package installs: benign and malicious corpus in runtime_fixtures/alr16_events.json
tests/test_alr10.py            # ALR10: masking metadata, severity, policy, leak-proofing (SQLite, SARIF) and the inline labeled corpus
tests/test_alr10_heldout.py    # ALR10 validation on runtime_fixtures/alr10_heldout.json: request and response rates, known misses
tests/test_alr10_static_heldout.py  # ALR10 static validation (SEC001, ALR10-S01, ALR10-S02) on static_fixtures/alr10_static_heldout.json: recall, FP rate, known misses
tests/test_alr10_static_fresh.py    # the same rules on static_fixtures/alr10_static_fresh.json, a blind set written without seeing the rules: the blind result and the later, non-blind one, with every miss listed
tests/test_alr17.py            # ALR17: static S01/S02 and runtime R01/R02, obfuscated addresses, encoded traversal, policy, leak-proof evidence
tests/test_scan_coverage.py    # ScanCoverage: skipped, unparsed and environment accounting in every report format
tests/test_report_schema.py    # verdict tiers, the low-confidence severity cap, and the JSON report schema (with a small built-in validator)
tests/test_runtime_results.py  # runtime findings report, including a later gate's path and line, and its JSON form
tests/test_assessment.py       # combined run, gate rollup states, exit codes and the assessment schema
tests/test_html_report.py      # HTML report: data round-trip, hostile text, the CSP hashes, nothing loaded from the network
tests/test_gate_plugins.py     # gate plugins: entry-point discovery and order, duplicates, skipped/unlicensed/disabled plugins, coverage file/report/SARIF, gates command, --no-plugin-gates, example plugin
tests/test_gate_plugins_review.py # regressions from the gate plugin review (coverage, loader, report)
tests/gate_contract.py         # assert_gate_conforms: the contract every runtime gate passes (built in and plugin)
tests/conftest.py              # hides gate plugins installed in the developer's environment from every test
tests/test_connectors.py       # connector selection, options and `env:` secrets, discovery, delivery and errors from import-logs (fake connectors, no network)
tests/runtime_fixtures/        # demo-server wrapper, audit_reader_server (a reader-only MCP tool), the ALR04 event dataset, the ALR05 labeled output cases, and the ALR10 validation set
examples/vulnerable-agent/     # deliberately insecure demo project + expected SARIF
examples/gate-plugin/          # stand-in gate plugin package (DEMO01, synthetic) and a recorded trace fixture with a delete tool
scripts/release.py             # release preparation: version bump, references, release notes (edits files only)
scripts/demo-gate-plugins.sh   # gate plugin demo: fresh venv, core only, then the example plugin and each failure switch (replays the fixture; no fastmcp)
scripts/agentlatch-chatgpt.ps1 # one-command ChatGPT tunnel setup and start (Windows); agentlatch-chatgpt.sh for macOS/Linux
docs/                          # getting-started, agent-manifest, ci, RULES, release notes, brand assets
action.yml                     # composite GitHub Action (isolated venv, SARIF path rewrite, summary)
Dockerfile                     # two images: --target scanner (agent-latch), --target runtime (agent-latch-runtime)
.dockerignore                  # allow-list build context: pyproject.toml, README.md, LICENSE, src/, docker/ only
docker/requirements-*.txt      # hash-pinned image dependency locks; regenerate with scripts/update-docker-locks.sh
.pre-commit-hooks.yaml         # pre-commit hook definition (`agent-latch scan --fail-on high`)
.agent-latch-ignore            # suppressions for the repo's own self-scan
.coderabbit.yaml               # advisory code review settings
.gitleaksignore                # accepted Gitleaks findings
challenges/                    # ASI01-ASI03 challenge exercises
.github/workflows/tests.yml    # CI: tests + ruff (py3.11–3.14), runtime tests, action smoke test, self-scan
.github/workflows/codeql.yml # CI: CodeQL for Python and JavaScript/TypeScript (push, pull request, weekly)
.github/workflows/gitleaks.yml # CI: Gitleaks over the full history (push, pull request, weekly)
.github/workflows/code-quality.yml # CI: ruff check across the repo, npm audit --audit-level=high for web/
.github/workflows/publish.yml  # PyPI release via Trusted Publishing (on GitHub release; manual run → TestPyPI; PRs get a dry run that never publishes)
.github/workflows/images.yml   # build + smoke-test both images on PRs; push to GHCR on release (provenance, SBOM)
.github/workflows/code-graph.yml # on push to main: build a Graphify code graph (AST only) and upload it as the `code-graph` artifact
.github/dependabot.yml         # weekly updates: base image digest, action SHAs, image dependency locks
MANIFEST.in                    # sdist extras (test fixtures the shipped tests read)
llms.txt                       # LLM-oriented project summary
```

## Setup, test, lint

Python 3.11+ is required. The repo uses a local `.venv`.

```sh
python3 -m venv .venv && source .venv/bin/activate
python -m pip install -e ".[dev,audit,runtime]"   # dev includes the [js] parser
python -m pytest          # run all tests
ruff check .              # lint (line-length 100, target py311)
```

Always run both `pytest` and `ruff check .` before you finish a change. CI runs them on Python 3.11, 3.12, 3.13, and 3.14.

Manual smoke test against the demo project:

```sh
cd examples/vulnerable-agent
agent-latch scan --config agent-manifest.yaml
agent-latch scan --format sarif --output agent-latch.sarif
```

## CLI reference

```
agent-latch demo [--dir DIR] [--plain] [--no-html]
agent-latch init claude-code|cursor [--project DIR] [--server NAME]... [--yes]
agent-latch [scan] [path] [--config MANIFEST] [--exclude PATH]... [--ignore-file FILE]
            [--project-ignores] [--dependencies] [-i/--interactive]
            [--format text|json|sarif|html] [--output FILE] [--no-html] [--plain] [--min-severity LEVEL]
            [--fail-on none|low|medium|high|critical] [--changed-from REF]
            [--runtime-result [CSV]] [--ledger FILE] [--anchor PATH] [--ledger-rows N]
            [--database FILE] [--database-anchor PATH] [-V]

agent-latch-runtime proxy [--name NAME] [--trace FILE | --no-trace] [--log-dir DIR]
            [--excerpt-chars N] [--payloads FILE | --record-payloads] [--payload-max-chars N]
            [--ledger FILE | --no-ledger] [--no-import] [--quiet]
            [--http HOST:PORT] (--upstream-url [NAME=]URL ... | -- SERVER COMMAND...)
agent-latch-runtime import-logs [--dir DIR] [--trace FILE] [--payloads FILE]
            [--events-csv FILE] [--output-csv FILE] [--normalized-out FILE]
            [--database FILE [--anchor PATH]] [--policy FILE] [--run-id ID] [--once] [--quiet]
            [--connector [NAME=]TYPE]... [--connector-option NAME.KEY=VALUE]... [--connector-config FILE]
            [--no-plugin-gates]
agent-latch-runtime gates
agent-latch-runtime connectors
agent-latch-runtime anchor (--ledger FILE | --database FILE [--accept-unchecked-rows]) --to PATH [--quiet]
agent-latch-runtime verify [PATH | --ledger FILE | --database FILE] [--all] [--trace FILE] [--anchor PATH]
agent-latch-runtime audit-tool --database FILE [--name NAME]
agent-latch-runtime baseline capture [--dir DIR] [--payloads FILE] [--server NAME] [--output FILE] [--force]
agent-latch-runtime baseline approve CANDIDATE --to FILE [--protect DIR]... [--yes] [--force]
agent-latch-runtime demo [--dir DIR] [--scenario default|poisoned-output|secret-leak|tool-drift]
```

Connectors are optional and explicit (`docs/connectors.md`, `docs/runtime.md`): nothing is discovered, imported or sent unless `--connector` (or a `[connectors.NAME]` table in `--connector-config`) names it. Secrets are written as `env:VAR` and are read by the core; option values never appear in output, and a connector's own messages are scrubbed of resolved secrets. A configuration error exits `2` before any file is opened. With `--once`, events that were not delivered, were rejected or were dropped also exit `2`. `--database` does not go through connectors.

`agent-latch-runtime proxy` is a preview: it records MCP traffic and never blocks (see `docs/runtime.md`). The trace and the ledger are on by default, in a new folder per run, `~/agent-latch/runtime-logs/<name>/<YYYYMMDD-HHMMSS>/` (UTC; printed at startup; `--log-dir` moves the root, an explicit `--trace` skips the per-run folder; `import-logs --dir` must name one run, and a folder of runs is listed and exits `2`, never guessed; `--no-trace` / `--no-ledger` opt out; an unwritable default location warns and continues, an explicit path exits `2`); payloads stay opt-in (`--record-payloads` writes them into the run folder, `--payloads FILE` elsewhere) because the file is sensitive. It exits `2` on a configuration error. It never writes to stdout, which carries the MCP protocol in stdio mode. `--upstream-url` is repeatable: with `--http`, `--upstream-url NAME=URL` (name `[a-z0-9_-]`, 1 to 32 characters, unique, not `mcp`) serves each remote server at `/mcp/NAME` from one process, all writing to the same trace, payloads and ledger with `server` set to the name (`cli.parse_upstreams`, `proxy.build_mount_app`). A bare URL starts with `http://` or `https://` and keeps today's single-server behavior; command upstreams (`-- COMMAND`) stay one per proxy. When the proxy stops it also imports its own run once (`autoimport.import_run`, the same as `import-logs --once` over the run folder, after traffic has stopped; `--no-import` skips it; a failure only warns and never changes the exit code). `import-logs` can still run in parallel as a separate process to follow a run live: it only reads the proxy's log files, prints one line per event, writes `events.csv`, `gate-results.csv` (ALR02, ALR03, ALR04, ALR05, ALR10, ALR16 and ALR17 are installed) and `gate-results.sarif` (every finding in the CSV as SARIF 2.1.0, written on every run with no option; `results.write_runtime_sarif`) under the ignored `runtime-logs/` folder by default, and never blocks or changes traffic. The gates report findings only; the runtime report does not clear a tool. ALR10 reads only masked payloads: its evidence is the masked-location metadata (`payloads.masked_record`), so it never sees or writes a raw secret. `demo` records a session with the bundled synthetic server into `runtime-logs/demo/` and imports it, so the pipeline can be checked with one command; `--scenario secret-leak` sends and receives fake credentials so the ALR10 checks fire. `--policy FILE` (YAML or JSON, trusted operator configuration, never from the monitored project) is passed to every gate whose `evaluate` accepts `policy`: the ALR10 allowlist `allowed_secret_tools`, the ALR03 suppressions, and the ALR02 baseline path `alr02_baseline`. A baseline is never discovered or taken from traffic: `agent-latch-runtime baseline capture` writes a `candidate` that is never trusted, `baseline approve` is the explicit operator step, and `import-logs` exits `2` for a baseline inside a folder the monitored process writes. `importer.load_policy` reads it with `yaml.safe_load`; a bad file exits `2`. Stored payload metadata is untrusted: ALR10 reports any masking kind outside `alr10.APPROVED_KINDS` as `unknown`.

`--database FILE` is the operator's choice of a local store. It saves each normalized event in a SQLite file (`SQLiteEventStore`) and is off when omitted. The importer talks to that file only through the `EventWriter` contract in `importer.py` (`open`, `save`, `close`; `EventStore` is its old name), and anything that shows events to an agent or a dashboard gets an `EventReader` (`SQLiteEventReader`: read-only connection that refuses every statement but a read), never the writer. SQLite is the first implementation, using the standard-library `sqlite3` module, so it adds no dependency and makes no network request. A later destination (a warehouse or an opt-in trace exporter) implements the same contract and is selected the same way: by a flag on `import-logs`, not by a default. The database can hold payload data, so a new file is created with mode `0600` where the platform supports it. Keep it local. Do not add a vendor client as a required dependency.

**Stores are append-only and sealed.** Every row carries `seal_seq`, `seal_prev` and `seal_digest`, computed in `runtime/ledger/event_seal.py` (never by the database), chained like the trace ledger under its own domain tag. A saved key is never overwritten. `import-logs --database` checks the store before it adds anything and refuses a store that no longer matches its seals, its table layout or its anchor (exit `1`, never repaired or re-sealed, and no forged head is anchored, as long as the agent cannot write the store: someone who can write it can still append a correctly sealed row before it is published, so keep the store in another OS user or container, and protect the trace and payload files too, because the importer seals and anchors whatever they hold; found at start nothing is added, found while it runs it stops before saving or publishing anything newer); `--anchor PATH` publishes the newest seal (one anchor file per chain), and `verify --database FILE [--anchor PATH]` and `agent-latch --runtime-result --database FILE [--database-anchor PATH]` report the same six verdicts (both through `store_check.check_store`). A store that does not seal its rows is never accepted silently: `import-logs` warns, refuses `--anchor` with it, and writes an `ALR15-R02` row to `gate-results.csv`; the report raises `ALR15-R02` for an older unsealed database and exits `1`. Database guards (the SQLite triggers in migration 4) are an extra and nothing relies on them; the protection is the seal, the anchor and keeping the store in another OS user or container. A new store implements the writer and reader contracts and passes `tests/store_contract.py`. Never edit a shipped migration; append one. Docs: `docs/ledger.md` (model), `docs/ledger-reference.md` (formats and exit codes), `docs/audit-trail-dev/` (build, test, debug).

The proxy seals every trace record into a local hash chain by default (`--ledger FILE` sets the path, `--no-ledger` turns it off), and `anchor` publishes one short digest to a path the operator chooses. `verify` and `agent-latch --runtime-result --ledger FILE [--anchor PATH]` report `intact`, `unanchored`, `tampered`, `deleted`, `rewritten` or `missing`. `verify PATH` finds the trace beside a ledger by name, and `verify FOLDER [--all]` checks every ledger below it and prints one row each. The report adds a per-record audit table (`--ledger-rows N`, default 20, problem records always shown), and `--runtime-result ... --format sarif` exports the verdict (rule `ALR15-R01`) with the runtime findings; `--format json` writes `agentlatch.runtime-report/1` there. Standard library only, no network, never in the request path: an append failure warns once on stderr and the call continues. The verifier lives in `runtime/ledger/`, not in `gates/` (that package is for per-event plugins). Docs: `docs/ledger.md` (model), `docs/ledger-setup.md`, `docs/ledger-reference.md`, `docs/ledger-operations.md`.

Exit codes are `0` for passed, `1` for findings at or above `--fail-on` (unknown severity fails closed), and `2` for a scan or configuration error. The GitHub Action relies on these values, so do not change them. One deliberate addition: a runtime report with `--ledger` exits `1` when the trail fails verification even with `--fail-on none` (log integrity is not a severity threshold), and `2` when the ledger path is missing; a run without `--ledger` is unchanged. `import-logs` exits `1` when it refuses a store that fails its check (the same meaning `1` has for `verify`) and `2` for a configuration or storage error, as before.

## Rules

| ID | Gate | Where | Detects |
|---|---|---|---|
| `PY001` | `ALR06` | `rules.py` | `eval()` / `exec()` |
| `PY002` | `ALR06` | `rules.py` | `subprocess.*(..., shell=True)` |
| `PY003` | `ALR12` | `rules.py` | literal `verify=False` |
| `AG001` | `ALR07` | `rules.py` | CrewAI `Agent(allow_delegation=True)` |
| `AG002` | `ALR06` | `rules.py` | LangChain `create_pandas_dataframe_agent` |
| `AG003` | `ALR05` | `taint.py` | web/HTTP/tool output flowing unfenced into LLM messages |
| `AG004` | `ALR09` | `agent_code.py` | model-exposed tool that runs commands, writes files/DB, sends email or HTTP writes, with no approval gate |
| `AG005` | `ALR07` | `agent_code.py` | unrestricted built-in tool (`ShellTool`, `PythonREPLTool`, unscoped `FileManagementToolkit`, ...) |
| `AG006` | `ALR09` | `oversight.py` | human approval disabled (`human_input_mode="NEVER"` with code execution, `auto_approve=True`, `permission_mode="acceptEdits"`, an always-allow `can_use_tool`, ...) |
| `AG007` | `ALR08` | `oversight.py` | agent loop without an effective limit (`max_iterations=None`, huge limits, endless `while True`) |
| `SEC001` | `ALR10` | `rules.py` | credential-like assignments (quoted anywhere; unquoted in `.env` and config files) and known token shapes (value redacted) |
| `ALR10-S01` | `ALR10` | `rules.py` | private-key block with a body (key material never reported) |
| `ALR10-S02` | `ALR10` | `rules.py` | credentials embedded in a URL (URL, host, user and password never reported) |
| `DEP001` | `ALR11` | `rules.py` | `pip-audit` advisories in `requirements*.txt` |
| `MAN001` | `ALR09` | `manifest.py` | high-risk tool capability without an approval gate |
| `MAN002` | `ALR07` | `manifest.py` | wildcard tool permissions |
| `MAN003` | `ALR03` | `manifest.py` | remote tool endpoint without auth |
| `PRM001` | `ALR01` | `prompts.py` (via `agent_code.py`, `rules.py`, `manifest.py`) | prompt-injection signatures in prompts |
| `PRM002` | `ALR01` | `prompts.py` (via `agent_code.py`, `rules.py`, `manifest.py`) | user-input placeholder in a system prompt |
| `ALR01-S01` | `ALR01` | `prompts.py` | invisible, bidi, or zero-width characters in a prompt |
| `ALR03-S01` | `ALR03` | `endpoints.py` | agent or MCP server bound to every interface |
| `ALR04-R01` | `ALR04` | `gates/alr04.py` | declared read-only/offline behavior contradicts the input schema |
| `ALR04-R02` | `ALR04` | `gates/alr04.py` | input schema accepts conversation context or credential parameters |
| `ALR04-R03` | `ALR04` | `gates/alr04.py` | tool name collides with or resembles another server's listed tool |
| `ALR06-S01` | `ALR06` | `sandbox.py` | unsafe deserialization (`yaml.load`, `pickle`, `torch.load`, dangerous loader options) |
| `ALR06-S02` | `ALR06` | `sandbox.py` | model-written code runs without a sandbox |
| `ALR04-S01` | `ALR04` | `js_scan.py` | JS/TS tool or parameter description that reads as instructions |
| `ALR06-S03` | `ALR06` | `js_scan.py` | JS/TS `eval`, `new Function`, `vm` on a non-literal |
| `ALR06-S04` | `ALR06` | `js_scan.py` | JS/TS shell command built from a non-literal |
| `ALR12-S02` | `ALR12` | `js_scan.py` | JS/TS TLS certificate checks switched off |
| `ALR17-S03` | `ALR17` | `js_scan.py` | JS/TS tool fetches a URL from its arguments with no host check |
| `ALR17-S04` | `ALR17` | `js_scan.py` | JS/TS tool opens a path from its arguments with no containment check |
| `ALR07-S01` | `ALR07` | `oversight.py` | `allowed_tools` entry that pre-approves a whole tool or MCP server (`"Bash"`, `"Bash(*)"`, `"mcp__srv__*"`) |
| `ALR08-S01` | `ALR08` | `resilience.py` | outbound HTTP call without a timeout |
| `ALR08-S02` | `ALR08` | `resilience.py` | retry without a limit |
| `ALR11-S01` | `ALR11` | `sandbox.py` | `trust_remote_code=True` on a model or dataset loader |
| `ALR11-S02` | `ALR11` | `skills.py` | a skill or instruction file that downloads and runs code in one step |
| `ALR12-S01` | `ALR12` | `endpoints.py` | plaintext `http://` or `ws://` endpoint |
| `ALR13-S01` | `ALR13` | `memory.py` | web/tool output written to memory without validation |
| `ALR13-S02` | `ALR13` | `memory.py` | memory shared across sessions (module-level store) |
| `ALR14-S01` | `ALR14` | `rogue.py` | agent writes to its own prompts or settings |
| `ALR14-S02` | `ALR14` | `rogue.py` | agent installs persistence on the host |
| `ALR14-S03` | `ALR14` | `rogue.py` | agent installs packages at runtime |
| `ALR17-S01` | `ALR17` | `scope.py` | model-exposed tool fetches a URL taken from its parameters with no host allowlist or private-address check |
| `ALR17-S02` | `ALR17` | `scope.py` | model-exposed tool opens a path taken from its parameters with no containment check |
| `ALR17-R01` | `ALR17` | `gates/alr17.py` | tool-call URL argument that targets a metadata/loopback/private/link-local address or hides one |
| `ALR17-R02` | `ALR17` | `gates/alr17.py` | tool-call path argument that climbs out of its folder or names a credential or system file |

Full behavior and blind spots: `docs/RULES.md` (JavaScript/TypeScript: `docs/js-scanning.md`).

`js_agent.py` runs these on JavaScript/TypeScript with the same IDs: `PRM001`, `PRM002`, `ALR01-S01`, `AG004`, `AG006`, `AG007`, `ALR03-S01`, `ALR06-S01`, `ALR07-S01`, `ALR08-S01`, `ALR08-S02`, `ALR12-S01`, `ALR14-S01`, `ALR14-S02`, `ALR14-S03`. When one of them changes in Python, check its JavaScript form too.

### Runtime gates

Runtime gates are monitor-only plugins in `agent_latch/gates/` (one module per gate, `GATE_ID` = the gate ID, `GATE_API = 1`, `evaluate(event)`), discovered by the importer and run on every normalized event. Gates can also be installed from another package through the `agent_latch.gates` entry point (`runtime/gate_api.py` is the contract, `docs/gate-plugins.md` the guide): `importer.discover_gates_with_status` loads the built-in modules by name, then plugins by entry-point name, and returns a `GateStatus` for each (`discover_gates` keeps its signature). A built-in problem raises `ValueError`; a plugin that fails to import, misses the contract or declares another `GATE_API` is skipped with one warning; `availability()` returning `unavailable` keeps a gate out of the run; `GateDisabled` from `evaluate` stops that gate for the rest of the run; a duplicate `GATE_ID` anywhere (or the reserved `ALR15`) is a `ValueError`, so `import-logs` exits `2` before it writes anything. Plugins come only from the operator's Python environment, never from the monitored project, the logs or a policy file, and `import-logs --no-plugin-gates` imports none. Every runtime path (`import-logs`, `demo`, the proxy's automatic import) passes the statuses to the importer, which writes `gate-coverage.json` beside `gate-results.csv` (mode `0600`) and prints a coverage summary; `--runtime-result` and the runtime SARIF (`runs[0].properties.gateCoverage`) repeat it. Coverage never changes findings, severity, CSV columns or exit codes, and the static JSON report does not carry it. `catalog.Gate` has `tier` (`free` or `pro`; all `free` today, and a `pro` gate with no plugin shows as `not installed`) and `policy_keys`. No paid code and no `agentlatch_*` import belongs in this repository (tested). They report findings and never block. Today seven ship: `alr02.py` (tool definition integrity: changed `ALR02-001`, added `ALR02-002`, removed `ALR02-003` against a baseline from `--policy` key `alr02_baseline`; coverage `ALR02-090` is inconclusive, never a pass), `alr03.py` (endpoint trust from the recorded handshake: server identification `ALR03-001`, identity change `ALR03-002`, name impersonation `ALR03-003` — non-regex string similarity) `alr04.py` (tool schema injection: text detectors `ALR04-001` to `ALR04-009`, and `ALR04-R01` to `R03`), `alr05.py` (instruction-like content in tool results) `alr10.py` (secret-like values crossing the tool boundary, from masked payloads only) `alr16.py` (package installs invoked through tool arguments: `ALR16-001` unreviewed install, `ALR16-002` custom source, `ALR16-003` unpinned or lookalike, `ALR16-004` shell chain; gate `ALR16`, see `catalog.GATES`) and `alr17.py` (tool argument scoping: `ALR17-R01` URLs, `ALR17-R02` paths; policy key `allowed_internal_hosts`; it never resolves a host name and its evidence is a signal, a field pointer and a SHA-256, never the URL or path). Every gate shares one operator policy file (`import-logs --policy`, top-level keys; the file is operator configuration, never from the monitored project) and lists the keys it reads in `POLICY_KEYS`, so unknown keys can be warned about. Diagnostics follow one pattern for every new gate: `ALRnn-090` coverage and `ALRnn-099` per-scan summary. Two released IDs predate it and keep their names because they shipped in v0.6.0 and code-scanning history is keyed on them: `ALR05-R90` and `ALR10-R90` (coverage). Never rename or renumber a released ID; a new ID is added beside it instead. Register a runtime gate's detectors in its gate's `detectors` group in `catalog.GATES` (IDs `ALRnn-0nn`), add its coverage/summary IDs to `catalog.DIAGNOSTICS`, and regenerate `docs/GATES.md`.

### Adding or changing a rule

1. Pick its gate in `catalog.GATES` (add a gate only for a new outcome) and give it a stable, unique ID named after that gate: `ALRnn-Snn` for a static rule, `ALRnn-Rnn` for a runtime check (matching `suppress._RULE_ID`), plus a focused title. Existing `AGENTLATCH-XXX000` IDs keep their names. Never reuse or renumber an existing ID.
2. Make it work without a manifest unless it is a `MAN*` rule (see the design principle above).
3. Emit a `findings.Finding` with `rule_id`, `title`, `severity`, `message`, `path` (relative POSIX), `line`, `column`, `owasp` (ASI IDs only), `confidence`, and concise `evidence`. Register the rule in `owasp.RULE_CATEGORIES` and in `catalog.DETECTORS` with its gate and a one-line reason. Its OWASP IDs must fit inside the gate's.
4. **Never put secret values in evidence, messages, or reports.**
5. Add a positive test and, where relevant, a negative (non-finding) test in `tests/test_scanner.py` using `tmp_path` fixtures.
6. Document the rule in `docs/RULES.md` and in the rule tables in `README.md` and this file (with its gate), and regenerate `docs/GATES.md`.
7. If the demo project should show it, update `examples/vulnerable-agent/` (code and README). There is no committed `agent-latch.sarif` (`*.sarif` is ignored by git); CI checks the SARIF the Action writes in `action-smoke-test`.
8. Make sure the repo's own self-scan (`agent-latch scan . --fail-on high --project-ignores`) still passes. Add any intentional test fixtures to `.agent-latch-ignore` instead of weakening rules.

## Conventions

- Container images: keep them free of Node.js, compilers and the source tree, running as user `10001`, with the base image pinned by digest and dependencies installed from the hash-pinned locks with `--only-binary=:all:`. A server that needs another runtime goes in its own container or a user-built derived image (`docs/docker.md`).
- Paid connector packages and the `agentlatch-license` library live in a private repository (`docs/connector-licensing.md`), outside this one. Paid code never enters this repository, its wheels or its container images.
- Keep runtime dependencies minimal: `rich`, `rich-argparse`, `PyYAML`. `pip-audit` is an optional `[audit]` extra, the tree-sitter grammars are the optional `[js]` extra (a scan without them must record unchecked files in coverage), and pinned `fastmcp` is the optional `[runtime]` extra (`import agent_latch.runtime` must not import it). Do not add new runtime dependencies without strong justification.
- Use `from __future__ import annotations`, type hints, and `pathlib.Path` throughout. Use frozen dataclasses for value types.
- Rules are static heuristics. Parse with `ast` and never import or execute scanned code. Load YAML only with `yaml.SafeLoader` (see `manifest._LineLoader`).
- The project walker (`rules.iter_project_files` / `scan_project`) visits every folder and every text file (see the design principle above). By file type: `.py` gets source, agent, and prompt rules; `.yaml`/`.yml` (except manifests, which `manifest.py` handles) gets YAML prompt checks; prompt templates (`rules.PROMPT_SUFFIXES`, and `.md`/`.txt` under a `prompts/` folder) get prompt rules; every text file gets `SEC001`, `ALR10-S01` and `ALR10-S02`; unquoted `SEC001` values are read only in `.env` and config files (`rules._CONFIG_SUFFIXES`). Keep these limits intentional and documented in `docs/getting-started.md`.
- Noisy rules report findings in test files at low severity instead of dropping them, so real problems in tests stay visible: `SEC001` itself, and `findings.TEST_DEMOTED_RULES` (`PY001`, `AG004`, `AG006`, `AG007`, `ALR03-S01`, `ALR06-S03`, `ALR06-S04`, `ALR07-S01`, `ALR08-S01`, `ALR10-S01`, `ALR10-S02`, `ALR11-S02`, `ALR12-S01`, `ALR14-S01`, `ALR17-S01` to `S04`) through `demote_test_findings`.
- **Scan coverage is part of every static report.** `rules.scan_project_with_coverage` returns the findings plus a `ScanCoverage` (files read, skipped by reason, Python/YAML files that did not parse, installed environments skipped). A new skip path in the walker must record itself there, never skip silently. Coverage does not change findings, severity or exit codes, and ignore rules never hide it.
- **Verdict and severity cap.** Each finding has a `verdict` derived from `confidence` (`strong`, `probable`, `needs_review`; never "confirmed"). `findings.cap_by_confidence` runs in the project scan and lowers a low-confidence `high`/`critical` finding to `medium` ("severity requires impact"). Give a new heuristic rule an honest `confidence`; do not use `high` severity with `low` confidence.
- **The JSON reports have schemas** (`schema.py`; `docs/report-schema.json` for `agentlatch.report/1`, `docs/runtime-report-schema.json` for `agentlatch.runtime-report/1`, `docs/assessment-schema.json` for `agentlatch.assessment/1`). A change to the JSON shape updates the schema, regenerates the file, and bumps the version in the name when it breaks readers. The runtime and assessment schemas allow unnamed properties, so adding a field is not a break. `tests/test_report_schema.py`, `tests/test_runtime_results.py` and `tests/test_assessment.py` validate real reports against them.
- **HTML report.** Every `agent-latch` report run writes a self-contained page (`html_report.py`, `templates/report.html`) and prints `Full report (contains findings, share with care): file://...` as the last line on stderr; `--no-html` turns it off. A static scan writes `~/agent-latch/reports/<target>-<hash>.html` (one per target, overwritten); a runtime or combined report writes `report.html` beside the results file. A default location is never inside the scanned project (it falls back to the reports folder, else nothing is written, with a note). Pages are written atomically with mode `0600`, absolute paths are cut to names (`html_report.shareable`), and a failure to write the default page only warns. `--format html` is the page itself: to `--output`, or alone on stdout. The page loads nothing (hash-based CSP, no CDN) and renders every value with `textContent`; tests run with a private home (`tests/conftest.py`).
- **Combined run.** `agent-latch scan PROJECT --runtime-result CSV` (the `scan` verb is what makes it combined; `agent-latch PATH --runtime-result CSV` stays runtime only) shows both reports, writes `agentlatch.assessment/1` with `--format json`, refuses SARIF and text `--output`, and exits with the worse of the two codes. A gate side is `no_findings` only when its checks ran; a missing side is `not_run`, coverage notes and gate errors are `inconclusive`.
- `--min-severity` filters what is reported, never what fails: the CLI rejects a `--min-severity` above `--fail-on`, keeps unknown severity, and every report counts hidden findings.
- Use `astutil.walk` instead of `ast.walk` for whole-file or whole-function traversals; every rule walks the same tree.
- Sort findings deterministically (path, line, rule ID) so reports and SARIF stay stable.
- People read rule IDs short with their gate (`catalog.display_id`: `PY001 (ALR06)`) in the terminal, text report and job summary. SARIF `ruleId` and JSON `rule_id` keep the full ID (`AGENTLATCH-PY001`) because code-scanning alert history is keyed on it; JSON and SARIF also carry `gate` and the short ID. Do not change the full IDs.
- Suppressions are handled in `suppress.py`: `.agent-latch-ignore` (path / rule / `path:line`), inline `# agent-latch: ignore[RULE]`, and `[tool.agent-latch] exclude` in `pyproject.toml`, all applied only with `--project-ignores`, plus `--exclude` and `--ignore-file`, which always apply. Reports must state how many findings were suppressed. This repo's own self-scan, pre-commit hook, and CI job pass `--project-ignores`.
- When the CLI writes a report to a file or stdout, send human-facing summaries to stderr so machine-readable output stays clean.

## Privacy and security constraints

- Scans must stay local. Do not add LLM calls, telemetry, or uploads.
- The only network use is the opt-in `--dependencies` audit, which sends package names and versions. Any new network behavior must be opt-in and documented. `--database` is local SQLite and must stay that way. A destination that sends events off the machine is new network behavior: opt-in, documented, and not a required dependency.
- Tests must make no network calls. Mock `subprocess` for `pip-audit`.
- Use synthetic fixtures only. Never commit real secrets or proprietary code.
- Report vulnerabilities in AgentLatch itself as described in `SECURITY.md`.

## GitHub Action and pre-commit

- `action.yml` installs AgentLatch into an isolated venv under `$RUNNER_TEMP`, runs a SARIF scan, rewrites SARIF URIs to be repo-relative and writes the job summary (`agent_latch.action_summary`), optionally uploads to code scanning, and then enforces `fail-on`.
- The Action's working directory is the scanned (untrusted) repository. Always run Python there with `-I` (isolated mode), so it cannot import modules planted in the repo, and never use `python -` or `python -c` without `-I`. Escape all scanned-project text (paths, evidence, messages) before writing it into the Markdown job summary.
- Outputs: `sarif-file`, `finding-count`, `exit-code`. The CI `action-smoke-test` job asserts on these outputs and on the SARIF URI for `examples/vulnerable-agent/agent-manifest.yaml`.
- `.pre-commit-hooks.yaml` exposes hook id `agent-latch` and passes `--fail-on high --project-ignores` (pre-commit runs on the user's own repo).
- The Action's `project-ignores` input defaults to `"false"`, because pull requests can edit ignore files. The self-scan job sets it to `"true"`.

## Prior art

Before building a check, look at how established open-source tools handle it. Borrow ideas and test cases, not code. Check each project's license before reusing anything.

- General SAST: Semgrep (rule-as-data YAML patterns), Bandit (Python AST plugins), and Gitleaks / TruffleHog (secret detection).
- Agent- and MCP-specific: Snyk `agent-scan` (MCP servers, agent skills), SPLX `agentic-radar` (workflow graphs for LangGraph, CrewAI, n8n, and OpenAI Agents), and `agent-audit` (OWASP Agentic-mapped rules, MCP config auditing).
- Runtime red-teaming tools such as garak, promptfoo, and `agentic_security` test model behavior. They complement AgentLatch's static scope rather than replacing it.

## Releasing

Step-by-step: `docs/release-setup.md`. Keep it in step with `scripts/release.py`, `publish.yml` and `images.yml`.

- Add each user-visible change to `docs/release-notes/unreleased.md` in the pull request that makes it.
- Run `python -I scripts/release.py X.Y.Z`. It bumps both version files and every other version reference, turns `unreleased.md` into `vX.Y.Z.md` and starts a new one. Then write the opening paragraph of the notes and open the pull request. `--check` lists references that disagree, and `tests/test_release.py` fails on them. A new place that states the current version goes in the script's `REFERENCES`.
- In docs, say which version a feature needs ("needs vX.Y.Z or later"), so nothing has to be reworded at release time.
- The package is published to PyPI as `agentlatch-security` (PyPI rejects `agent-latch` as too similar to an unrelated `agentlatch` project). The commands stay `agent-latch` and `agent-latch-runtime`, and the import stays `agent_latch`. It is published by `.github/workflows/publish.yml` using Trusted Publishing (no API token). Run it manually first to publish to TestPyPI and check `pipx install` from there. Publishing a GitHub release tagged `vX.Y.Z` then uploads to PyPI; the workflow fails if the tag does not match both version files.
- PyPI versions cannot be replaced or reused, even after deletion, so fix problems with a new patch release.
- The same GitHub release also publishes both container images to GHCR (`.github/workflows/images.yml`, tags `X.Y.Z`, `X.Y`, `latest`). When `pyproject.toml` dependencies change, run `scripts/update-docker-locks.sh` and commit `docker/requirements-*.txt` in the same change, or the images keep the old dependencies.

## Documentation map

- `README.md`: overview, install, the five how-to sections (scan, CI, runtime monitor, ledger, connect an app), FAQ, limitations, roadmap
- `docs/pr-scanning.md`: `--changed-from`, reporting only what a branch changed
- `docs/js-scanning.md`: JavaScript/TypeScript checks, the `[js]` extra and blind spots
- `docs/skill-scanning.md`: which skill and instruction files are checked, and for what
- `docs/demo.md`: `agent-latch demo`, the built-in insecure example
- `docs/client-setup.md`: `agent-latch init`, one-command proxy setup for Claude Code and Cursor
- `docs/getting-started.md`: install (incl. Windows), options, ignores, output formats, exit codes, troubleshooting
- `docs/html-report.md`: the HTML report every run writes: sections, where the file goes, `--no-html` and `--format html`, the combined static and runtime run, safety and sharing
- `docs/agent-manifest.md`: manifest schema and checks
- `docs/ci.md`: pre-commit, GitHub Action inputs and outputs, other CI
- `docs/release-setup.md`: cutting a release: the steps, what `scripts/release.py` changes, and where a release goes
- `docs/RULES.md`: per-rule detection, OWASP mapping, blind spots
- `docs/GATES.md`: gates, their detectors and framework references (generated from `catalog.py`)
- `docs/docker.md`: container images (scanner and runtime): running them, connecting an app over `docker run -i`, limits (no Node.js, loopback-only HTTP), verifying, publishing
- `docs/docker-setup.md`: step-by-step setup of the images: installing Docker, building or pulling them, a first scan, connecting Claude Desktop, updating and removing, troubleshooting
- `docker/README.md`: the image dependency locks, the Dockerfile stages, updating the locks and the Python version, checking a change locally
- `docs/runtime.md`: runtime proxy for MCP (preview, monitor only): install, connecting an app, supported clients, what is recorded, limits
- `docs/gate-plugins.md`: runtime gate plugins: the `agent_latch.gates` entry point and contract, trust model, gate coverage, `gates` and `--no-plugin-gates`, the example plugin and its demo script
- `docs/audit-trail-dev/`: build, test, debug and fix guide for the sealed event store (setup, implementation map, the test plan and mutation checks, failure runbook)
- `docs/ledger.md`: the tamper-evident audit ledger and the sealed event store — the chain, anchors, the six verdicts, what it catches and cannot
- `docs/ledger-setup.md`: ten-minute setup, where to put the anchor, wiring the report and CI, troubleshooting
- `docs/ledger-reference.md`: on-disk formats, digest inputs, Python API, CLI and exit codes, adding an anchor destination
- `docs/ledger-operations.md`: cost, anchor cadence, retention and rotation, incident runbook
- `docs/connectors.md`: design for log connectors (stores, exporters, archives): lifecycle, event batch format, error behavior, registration, versioning. Partly implemented (contract, `--connector` flags, `connectors` command); no connector package ships yet
- `docs/connector-licensing.md`: design for paid connector packages: MIT core vs. commercial packages, distribution, offline license files, behavior on missing/expired/invalid licenses, pending legal review. Not implemented yet
- `docs/clients/claude-desktop.md`, `docs/clients/cursor.md`, `docs/clients/vscode-copilot.md`, `docs/clients/antigravity.md`: step-by-step client guides
- `docs/github-organization-profile.md`: copy for the GitHub organization page
- `docs/clients/chatgpt.md`: ChatGPT reaches the proxy through OpenAI's Secure MCP Tunnel. Local apps use the config change in `docs/runtime.md`
- `mcp-server/SETUP.md`: the only place with step-by-step gateway setup and agent connection instructions, including starting `import-logs --database` before a live CrewAI or Claude Desktop run; `mcp-server/README.md` is an overview that links to it
- `CONTRIBUTING.md`, `SECURITY.md`, `llms.txt`

When behavior changes, update the relevant docs in the same change.
