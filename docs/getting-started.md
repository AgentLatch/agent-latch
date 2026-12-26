# Getting started

This guide covers installing AgentLatch, running scans, reading results, and the optional dependency audit.

- [Install](#install)
- [Run a scan](#run-a-scan)
- [Command reference](#command-reference)
- [Ignoring false positives and known findings](#ignoring-false-positives-and-known-findings)
- [Output formats](#output-formats)
- [Exit codes](#exit-codes)
- [Dependency audit](#dependency-audit)
- [Troubleshooting](#troubleshooting)

## Install

Requires Python 3.11 or newer. Install AgentLatch in its own environment, not into the project you are scanning. The package on PyPI is [`agentlatch-security`](https://pypi.org/project/agentlatch-security/), and it installs the `agent-latch` command. The PyPI package named `agentlatch` is a separate project.

### With pipx (recommended)

[pipx](https://pipx.pypa.io) installs command-line tools into their own environment and puts the command on your `PATH`, so `agent-latch` works from any folder:

```sh
pipx install agentlatch-security
```

### With pip in a virtual environment

Linux, macOS, and WSL:

```sh
python3 -m venv ~/agentlatch
source ~/agentlatch/bin/activate
python -m pip install --upgrade pip
python -m pip install agentlatch-security
```

On a fresh Ubuntu or WSL install you may first need `sudo apt install -y python3 python3-venv`.

### Windows PowerShell

```powershell
py -3 -m venv $HOME\agentlatch
& $HOME\agentlatch\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install agentlatch-security
```

### Optional extras

| Extra | Install | Adds |
|---|---|---|
| `audit` | `python -m pip install "agentlatch-security[audit]"` | `pip-audit`, needed for `--dependencies` |
| `runtime` | `python -m pip install "agentlatch-security[runtime]"` | FastMCP, needed for the [runtime proxy](runtime.md) (preview) |
| `dev` | `python -m pip install -e ".[dev]"` from a clone | `pytest` and `ruff` for contributing |

With pipx, use `pipx install "agentlatch-security[audit]"`, or `pipx inject agentlatch-security pip-audit` to add it later.

### From source

To run the latest unreleased code or to contribute:

```sh
git clone https://github.com/AgentLatch/agent-latch.git
cd agent-latch
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e ".[dev,audit,runtime]"
```

### Using AgentLatch from any folder

pipx puts `agent-latch` on your `PATH`. With a virtual environment, the command is available wherever that environment is active. In a new terminal:

```sh
source ~/agentlatch/bin/activate
```

Or skip activation with an alias in `~/.bashrc`:

```sh
echo 'alias agent-latch="$HOME/agentlatch/bin/agent-latch"' >> ~/.bashrc
source ~/.bashrc
```

Check the install with `agent-latch --version`.

## Run a scan

No project to hand? `agent-latch demo` scans a built-in insecure example ([details](demo.md)).

```sh
# Scan the current directory
agent-latch scan

# Scan another project, by absolute or relative path
agent-latch scan ~/projects/my-agent
agent-latch scan ../my-agent

# Scan a single file
agent-latch scan ~/projects/my-agent/agent.py

# Audit an agent manifest's tools and prompts as well (see agent-manifest.md)
agent-latch scan --config agent-manifest.yaml
```

The `scan` verb is optional: `agent-latch ~/projects/my-agent` does the same thing. To scan a folder literally named `scan`, write `./scan`.

### Guided mode

```sh
agent-latch --interactive
```

The wizard asks for a target, asks whether to run the networked dependency audit (default **No**), shows findings in a table, and offers JSON or SARIF export. It uses `agent-manifest.yaml` from the target automatically and asks whether to apply the project's own ignore file and inline comments (default **No**); for a manifest elsewhere, use `--config` on the command line instead.

### Scan many agents at once

```sh
for d in ~/projects/agents/*/; do agent-latch scan "$d"; done
```

### What gets scanned

| Files | Checks |
|---|---|
| `*.py` | Source rules (`PY*`, `AG*`), prompts written in code (`PRM*`), and secrets (`SEC001`, `ALR10-S01`, `ALR10-S02`) |
| `*.yaml`, `*.yml` | Prompt-like keys such as `system_prompt`, `instructions`, `goal`, `backstory`, `prompt` (`PRM*`), and secrets |
| `*.prompt`, `*.prompty`, `*.j2`, `*.jinja`, `*.jinja2`, and `*.md`/`*.txt` inside a `prompts/` folder | Prompt rules (`PRM*`) and secrets |
| `*.toml`, `*.ini`, `*.cfg`, `*.conf`, `*.properties`, `*.txt`, `.env*` | Secrets (`SEC001`, `ALR10-S01`, `ALR10-S02`); unquoted values are read in `.env` and config files, not in `.txt` |
| `SKILL.md`, `CLAUDE.md`, `AGENTS.md`, editor rule files and `.claude/` Markdown | `PRM001`, `ALR01-S01`, `ALR11-S02` and secrets ([skill-scanning.md](skill-scanning.md)) |
| `agent-manifest.yaml` in the target directory, and prompt files it references | Manifest rules (`MAN*`) and prompt rules (`PRM*`); referenced prompt files are also checked for secrets |
| `requirements*.txt` | Dependency advisories (`DEP001`), only with `--dependencies` |

No manifest is needed: every folder under the target is walked, and the `AG*` and `PRM*` checks run on source and prompt files directly. A manifest adds the `MAN*` checks; it can add findings but never hides them, so a misleading manifest cannot make a project look cleaner. Every other text file (JSON, JavaScript, shell scripts, Markdown, key files, and so on) is checked for secrets (`SEC001`, private-key blocks `ALR10-S01`, credentials in URLs `ALR10-S02`). Skipped: `.git`; installed environments, meaning a folder containing `pyvenv.cfg`, a `.tox` folder of such environments, or a `node_modules` folder with a package-manager marker such as `.package-lock.json`; symlinks, which can point outside the project; binary files; and files over 1 MB. A folder that is only *named* `venv` or `node_modules` is still scanned, so a project cannot hide code by naming a folder that way. See [RULES.md](RULES.md) for what each rule detects and misses.

### Scan coverage

Every report says what the scan read and what it did not, because a clean result only covers the files that were analysed. The text and terminal reports print a `Scan coverage` block, JSON has a `scan_coverage` object, and SARIF has `scanCoverage` in the run properties:

- how many files were seen and read, and how many were Python, YAML and prompt files;
- folders that could not be listed (permission or I/O error), which leave everything below them unscanned and unknown, so no file counts are guessed for them;
- files not read, by reason: `symlink`, `too_large`, `binary`, `unreadable` (the first 50 paths are listed, the counts are exact);
- Python files the parser rejected (for example syntax newer than the Python that runs the scan), and YAML files that did not parse. The code and prompt rules did not run on these, although `SEC001` still checks their text;
- installed environments skipped by design.

`complete` is `false` when any folder could not be listed, or any file was not read or not parsed. Coverage never changes findings or exit codes, and ignore rules never hide it. Treat an incomplete scan as a reason to look at the listed files yourself.

### Verdict and severity

Each finding carries `confidence` (`high`, `medium`, `low`) and a `verdict` derived from it: `strong`, `probable` or `needs_review`. These describe how much to trust a static heuristic before reading the code. None of them means a vulnerability is confirmed. A low-confidence finding is never reported above `medium`, so a guess cannot fail a `--fail-on high` build; its message says it was capped.

### JSON report schema

`--format json` reports name their layout in `report_schema` (`agentlatch.report/1`). [report-schema.json](report-schema.json) is the JSON Schema for it, generated by `python -I -m agent_latch.schema > docs/report-schema.json`. A breaking change to the report bumps the version in that name.

The runtime report (`agent-latch --runtime-result CSV --format json`) is `agentlatch.runtime-report/1` ([runtime-report-schema.json](runtime-report-schema.json)). A static scan and runtime report run together (`agent-latch scan PROJECT --runtime-result CSV --format json`) is `agentlatch.assessment/1` ([assessment-schema.json](assessment-schema.json)): both reports unchanged, a per-gate rollup, and the run's exit code with its reasons. Generate them with `python -I -m agent_latch.schema runtime` and `... assessment`. These two allow new fields, so adding one is not a breaking change.

## Command reference

```text
agent-latch [scan] [path] [options]
```

| Option | Description |
|---|---|
| `path` | Directory or file to scan. Default: current directory. |
| `--config MANIFEST` | Agent manifest to audit. Default: `agent-manifest.yaml` in the target directory (or, for a file target, its folder), if present. |
| `--exclude PATH` | Skip findings under a path or glob, relative to the target. Repeatable. See [Ignoring false positives](#ignoring-false-positives-and-known-findings). |
| `--ignore-file FILE` | File of accepted findings. Default: `.agent-latch-ignore` in the target directory (or, for a file target, its folder), if present. |
| `--project-ignores` | Apply suppressions that live in the scanned project: its `.agent-latch-ignore`, `[tool.agent-latch] exclude`, and inline ignore comments. Off by default, because the project's author controls them. Use it only for your own code. `--exclude` and an explicit `--ignore-file` always apply. |
| `--dependencies` | Audit `requirements*.txt` with pip-audit. Contacts an advisory service. |
| `-i`, `--interactive` | Guided terminal scanner. |
| `--format {text,json,sarif,html}` | Report format. Default: `text`. `html` writes the HTML report to `--output`, or alone to stdout. |
| `--min-severity {info,low,medium,high,critical}` | Report only findings at or above this severity. Default: `info` (everything). Hidden findings are counted in the report, and unknown-severity findings are always shown. It cannot be above `--fail-on`, so it never hides a finding that would fail the scan. |
| `--output FILE` | Write the report to a file instead of the terminal. |
| `--no-html` | Do not write the HTML report. By default every run writes one and prints its link last. See [HTML report](html-report.md). |
| `--runtime-result [CSV]` | Report runtime findings from `gate-results.csv` instead of scanning. With the `scan` verb (`agent-latch scan PROJECT --runtime-result CSV`), scan the project and report both. See [Static scan and runtime report together](html-report.md#static-scan-and-runtime-report-together). |
| `--plain` | Plain-text report even in a terminal. |
| `--fail-on {none,low,medium,high,critical}` | Exit 1 when a finding at or above this severity exists. Default: `none`. |
| `-V`, `--version` | Print the version. |

To report only the findings in files your branch changed, use `--changed-from origin/main` ([pull request scanning](pr-scanning.md)).

## Ignoring false positives and known findings

Test fixtures, demos, and vendored code often contain risky patterns on purpose, and heuristics sometimes flag safe code. Record accepted findings instead of turning rules off everywhere. Every report states how many findings were suppressed, so nothing disappears silently.

**Suppressions inside the project are off by default.** The `.agent-latch-ignore` file, `pyproject.toml` excludes, and inline comments are written by whoever controls the project, so AgentLatch applies them only when you add `--project-ignores`. Use that flag for your own repositories; leave it off for agents you did not write and for pull requests from others. `--exclude` and `--ignore-file` come from you, so they always apply.

| Method | Best for |
|---|---|
| [`.agent-latch-ignore` file](#the-agent-latch-ignore-file) | The project's list of known findings and false positives, reviewed like code. **Recommended.** |
| [Inline comment](#inline-ignore-comments) | A single accepted line, documented right next to the code. |
| [`--exclude` / `pyproject.toml`](#excluding-paths-from-the-command-line-or-pyprojecttoml) | Quick path exclusions for one run, or projects that already centralise settings in `pyproject.toml`. |

### The `.agent-latch-ignore` file

Create `.agent-latch-ignore` in the root of the project you scan. AgentLatch applies it when you scan with `--project-ignores`. To use a file of your own instead, pass `--ignore-file path/to/file`, which always applies.

```gitignore
# .agent-latch-ignore — known and accepted AgentLatch findings.
# Give every entry a reason so reviewers know why it is safe.

# 1. PATH: ignore every finding in a file or directory
examples/
vendor/*.py

# 2. RULE PATH: ignore one rule in matching files
SEC001 tests/fixtures/fake_keys.py       # fake keys used by redaction tests
AG003 agents/summarizer/*.py             # output is rendered to the user, never fed to tools

# 3. RULE PATH:LINE: ignore one specific known finding
PY002 scripts/deploy.py:42               # fixed command string, no user input
```

| Entry | Suppresses |
|---|---|
| `PATH` | All findings in that file, or under that directory. |
| `RULE PATH` | Only that rule's findings in matching files. |
| `RULE PATH:LINE` | Only that rule's finding on that exact line. |

Format rules:

- Paths are relative to the scan target. A path without wildcards matches that file or everything under that directory; with `*`, `?`, or `[` it is a glob.
- Rules can be written short (`SEC001`) or in full (`AGENTLATCH-SEC001`), in any case.
- `#` starts a comment, at the start of a line or after whitespace. Blank lines are ignored.
- A line number always needs a rule. Line entries stop matching when the code moves, so prefer `RULE PATH` unless you want the entry to be re-reviewed after edits.
- A malformed line stops the scan with exit code 2 and points at the line, so a typo cannot quietly disable checks.

Commit the file and review changes to it in pull requests. Adding an entry is a security decision.

### Inline ignore comments

Put a comment on the line AgentLatch reports. Name the rule and give a reason:

```python
eval(expression)  # agent-latch: ignore[PY001] -- input is a validated arithmetic expression
```

```yaml
capabilities: [shell]  # agent-latch: ignore[MAN001] -- runs only in an isolated sandbox
```

Separate several rules with commas: `ignore[PY001,PY002]`. A bare `# agent-latch: ignore` suppresses every rule on that line, including future ones, so prefer naming the rule.

### Excluding paths from the command line or pyproject.toml

For one run, `--exclude` takes a path or glob and can be repeated:

```sh
agent-latch scan . --exclude tests/ --exclude "scripts/*.py"
```

For projects that keep settings in `pyproject.toml`:

```toml
[tool.agent-latch]
exclude = ["tests/", "examples/", "vendor/*.py"]
```

### How the sources combine

With `--project-ignores`, all sources apply together: the ignore file, `pyproject.toml` excludes, `--exclude`, and inline comments. Without it, only `--exclude` and an explicit `--ignore-file` apply. The ignore file and `pyproject.toml` are read only from the scan target directory, so scanning a subfolder directly (for example `agent-latch scan examples/vulnerable-agent`) does not apply the parent project's entries.

## Output formats

| Format | When to use it |
|---|---|
| `text` in a terminal | Colour table, sorted by severity. The default when you run it yourself. |
| `text` when piped, with `--output`, or with `--plain` | Plain text for logs and scripts. |
| `json` | Machine-readable report for your own tooling. |
| `sarif` | Standard static-analysis format; GitHub code scanning and many IDEs import it. |
| `html` | The HTML report as the output itself, to `--output FILE` or stdout. |

```sh
agent-latch scan --format json --output report.json
agent-latch scan --format sarif --output results.sarif
agent-latch scan --format html --output report.html
```

**HTML report.** Whatever the format, every run also writes a self-contained HTML page and prints its link as the last line:

```text
Full report (contains findings, share with care): file:///home/you/agent-latch/reports/my-agent-3f2a91c0.html
```

A static scan writes it to `~/agent-latch/reports/` (one file per target, replaced on the next scan). A runtime report writes it beside `gate-results.csv`. It is never written inside the scanned project. `--no-html` turns it off. The page shows every finding with its full detail, the gate table, scan coverage, the audit trail and the recorded traffic. It loads nothing from the network. See [HTML report](html-report.md).

Each finding includes a rule ID and its gate (see [GATES.md](GATES.md)), severity, confidence, file, line, column, OWASP Agentic Top 10 mapping, a message, and evidence. Detected secret values are redacted from evidence. Reports still contain file paths and code context, so review them before sharing.

## Exit codes

| Code | Meaning |
|---|---|
| `0` | Scan completed and nothing met the `--fail-on` threshold. |
| `1` | At least one finding at or above `--fail-on`. Unknown-severity dependency findings also count. |
| `2` | Scan error: missing target, missing or invalid manifest, invalid `.agent-latch-ignore` or `[tool.agent-latch]` settings, dependency audit failure, or a report that could not be written to the `--output` destination. |

The default HTML report never changes the exit code: if it cannot be written, a warning is printed. A run that combines a static scan and a runtime report exits with the worse of the two codes.

With `--runtime-result --ledger FILE`, the audit trail counts too: a trail that fails verification exits `1` even when `--fail-on none`, and a ledger path with nothing at it exits `2`. `--runtime-result --database FILE` does the same for the event store, and a store that does not seal its rows (`ALR15-R02`) also exits `1`. See [the audit ledger](ledger.md).

Runtime findings are not part of a scan. `agent-latch-runtime import-logs` writes `events.csv`, `normalized.jsonl`, `gate-results.csv` and `gate-results.sarif` (SARIF 2.1.0, every finding from all runtime gates, written on every run), and `agent-latch --runtime-result gate-results.csv` prints the CSV as a table. See [the runtime monitor](runtime.md).

When the scan exits `1`, it prints the findings that caused the failure (severity, rule, `path:line`, and title) to stderr, so JSON or SARIF on stdout stays valid:

```text
✗ Failing (exit 1): 3 finding(s) at or above --fail-on high
  HIGH     MAN001 (ALR09)  agent-manifest.yaml:29  High-risk tool without human approval
  HIGH     MAN002 (ALR07)  agent-manifest.yaml:40  Tool grants wildcard permissions
  HIGH     PY002 (ALR06)   tools.py:10             Subprocess uses shell=True
```

New rules can change this outcome: `ALR06-S01` (unsafe deserialization) and `ALR14-S02` (persistence) are high severity, so a newer AgentLatch can exit `1` under `--fail-on high` on a project that passed before. Review the new findings and record the accepted ones in `.agent-latch-ignore`.

## Dependency audit

```sh
python -m pip install "agentlatch-security[audit]"   # once
agent-latch scan ~/projects/my-agent --dependencies
```

The audit uses [pip-audit](https://github.com/pypa/pip-audit) on `requirements*.txt` files. It does not yet read `pyproject.toml` dependencies or lockfiles.

**Privacy:** package names and versions from those files are sent to pip-audit's vulnerability service (PyPI by default). Your source code is not uploaded, and no packages are installed or resolved (`--no-deps --disable-pip`). Requirements therefore need exact pins (`package==1.2.3`). Check your organisation's policy before querying private package names.

**Severity:** pip-audit does not provide a normalised severity, so dependency findings show as `UNKNOWN` rather than an invented rating. With any `--fail-on` other than `none`, they fail closed. Advisory data changes over time, so repeat scans can return different results.

## Troubleshooting

| Problem | Fix |
|---|---|
| `agent-latch: command not found` | Activate the virtual environment or use the alias above. |
| `unrecognized arguments: --config-manifest.yaml` | Put a space after `--config`: `--config agent-manifest.yaml`. |
| No colour table | Output is piped or redirected. Run it directly in a terminal without `--output` or `--plain`. |
| Fewer findings than expected | Dependency findings need `--dependencies`; `MAN*` findings need an `agent-manifest.yaml`; Markdown prompts are scanned only inside a `prompts/` folder. |
| Accepted findings in `.agent-latch-ignore` still reported | Project suppressions are off by default; add `--project-ignores` for your own repository. |
| Findings in tests or demo code you wrote on purpose | Exclude those paths or add an inline ignore. See [Ignoring false positives](#ignoring-false-positives-and-known-findings). |
| `Manifest error: invalid YAML` | Fix the YAML syntax at the line shown. |
| `Configuration error: ... exclude ... must be a list of strings` | Write `exclude = ["tests/"]`, not `exclude = "tests/"`. |
| `Dependency audit error` | Install the `audit` extra, pin exact versions, and check network access. |
