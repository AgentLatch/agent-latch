<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/AgentLatch/agent-latch/main/docs/assets/brand/agentlatch-logo-dark.png">
    <img alt="AgentLatch logo" src="https://raw.githubusercontent.com/AgentLatch/agent-latch/main/docs/assets/brand/agentlatch-logo-light.png" width="440">
  </picture>
</p>

# AgentLatch — Local-First AI Agent Security Scanner and MCP Traffic Monitor

[![CI](https://github.com/AgentLatch/agent-latch/actions/workflows/tests.yml/badge.svg)](https://github.com/AgentLatch/agent-latch/actions/workflows/tests.yml)
[![GitHub Marketplace](https://img.shields.io/badge/Marketplace-AgentLatch%20scan-blue?logo=github)](https://github.com/marketplace/actions/agentlatch-scan)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](https://github.com/AgentLatch/agent-latch/blob/main/LICENSE)
[![Demo video](https://img.shields.io/badge/Demo-YouTube-red?logo=youtube)](https://youtu.be/4FrRWlApDpo)

**Find selected security risks in AI-agent projects before you run them, and see what your agent does with its MCP tools while it runs.** AgentLatch is open source and runs on your machine.

## Try it

```sh
pipx install agentlatch-security
agent-latch demo          # scans a built-in insecure example agent
agent-latch scan .        # then scan your own project
```

On a pull request, `agent-latch scan . --changed-from origin/main` reports only the files the branch changed ([details](https://github.com/AgentLatch/agent-latch/blob/main/docs/pr-scanning.md)).

Needs Python 3.11+. `demo` is newer than v0.6.0; until the next release, install from this repository to use it. [What the demo does](https://github.com/AgentLatch/agent-latch/blob/main/docs/demo.md).

![Example AgentLatch scan showing detected security findings](https://raw.githubusercontent.com/AgentLatch/agent-latch/main/docs/assets/gent-latch-scan-example.png)

> **Project status: early proof of concept.** AgentLatch is not a complete vulnerability scanner, runtime protection system, security score or certification. A clean scan means only that the enabled checks did not report a finding. The runtime monitor records and reports, and never blocks. See [Important limitations](#important-limitations).

## What AgentLatch does so far

AgentLatch checks an AI agent at three points, and you can use each on its own:

1. **Static scan:** reads an agent project's code, prompts and manifests before anything runs, and reports risky patterns with the file and line.
2. **Runtime monitor (preview):** sits between an agent and its MCP server, records the tool traffic with secrets masked, and flags tool lists that differ from an approved baseline (ALR02), unidentified or look-alike servers (ALR03), tool definitions that contain instruction-like content (ALR04) secret-like values crossing the tool boundary (ALR10), instruction-like content in tool results (ALR05), package installs asked for through tool arguments (ALR16) and URL or path arguments that leave the tool's scope (ALR17).
3. **Tamper-evident ledger (preview):** seals that record in a hash chain, so an edited, deleted or rebuilt log shows up when you verify it.

Everything runs on your machine and nothing is uploaded. The only network use is the opt-in `--dependencies` audit. AgentLatch reports findings and never blocks a tool call, and a clean result is not a security guarantee.

![What stays on your machine: project files flow through the AgentLatch scanner to reports and CI, all locally. An optional dependency audit, off by default, sends only package names and versions to an advisory service.](docs/assets/diagrams/local-boundary.svg)

Every section below follows the same four steps: what it does, **Run it** (copy-paste), **See the result** (the command that shows the output), and **Go deeper** (links).

| I want to… | Go to |
|---|---|
| Scan an agent project on my laptop | [1. Static scan](#1-static-scan-local) |
| Fail a pull request on risky changes | [2. Static scan in CI](#2-static-scan-in-ci-github-actions-and-pre-commit) |
| See what my agent asks its MCP tools to do | [3. Runtime monitor](#3-runtime-monitor-for-mcp-preview) |
| Prove the runtime log was not edited | [4. Tamper-evident ledger](#4-tamper-evident-ledger-preview) |
| Hook up Claude, ChatGPT or Cursor | [5. Connect your app](#5-connect-claude-chatgpt-or-cursor) |

## Contents

- [Try it](#try-it)
- [What AgentLatch does so far](#what-agentlatch-does-so-far)
- [Install once](#install-once)
- [1. Static scan (local)](#1-static-scan-local)
- [2. Static scan in CI (GitHub Actions and pre-commit)](#2-static-scan-in-ci-github-actions-and-pre-commit)
- [3. Runtime monitor for MCP (preview)](#3-runtime-monitor-for-mcp-preview)
- [4. Tamper-evident ledger (preview)](#4-tamper-evident-ledger-preview)
- [5. Connect Claude, ChatGPT or Cursor](#5-connect-claude-chatgpt-or-cursor)
- [How it works](#how-it-works)
- [What the scanner checks today](#what-the-scanner-checks-today)
- [OWASP Agentic Top 10 coverage](#owasp-agentic-top-10-coverage)
- [Documentation](#documentation)
- [Why AgentLatch?](#why-agentlatch)
- [Reports and data handling](#reports-and-data-handling)
- [Important limitations](#important-limitations)
- [FAQ](#faq)
- [Development and tests](#development-and-tests)
- [Roadmap](#roadmap)
- [Contributing and security reports](#contributing-and-security-reports)

## Install once

Requires Python 3.11+. [pipx](https://pipx.pypa.io) keeps AgentLatch in its own environment (Windows and other options: [Getting started](https://github.com/AgentLatch/agent-latch/blob/main/docs/getting-started.md#install)).

```sh
pipx install agentlatch-security
```

Sections 3 to 5 use the runtime proxy, which needs the `runtime` extra (it adds FastMCP). Install this instead if you want everything:

```sh
pipx install "agentlatch-security[runtime]"
```

Or use a virtual environment:

```sh
python3 -m venv .venv && source .venv/bin/activate
python -m pip install "agentlatch-security[runtime]"
```

Check it:

```sh
agent-latch -V
```

On PyPI, AgentLatch is published as `agentlatch-security`. It installs the `agent-latch` and `agent-latch-runtime` commands. The PyPI package named `agentlatch` is a separate project.

Prefer containers? Two images, `ghcr.io/agentlatch/agent-latch` (scanner) and `ghcr.io/agentlatch/agent-latch-runtime` (runtime proxy), run as a non-root user with pinned dependencies. See [Container images](https://github.com/AgentLatch/agent-latch/blob/main/docs/docker.md):

```sh
docker run --rm -v "$PWD:/src:ro" ghcr.io/agentlatch/agent-latch:<version> scan . --fail-on high
```

New to Docker? The [setup guide](https://github.com/AgentLatch/agent-latch/blob/main/docs/docker-setup.md) goes from installing Docker to a first scan and a recorded MCP session.

## 1. Static scan (local)

**What it does:** reads the files of an agent project (Python code, prompts, YAML, manifests, and JavaScript/TypeScript MCP servers with the `[js]` extra) and reports risky patterns. It never imports or runs the code it checks. No configuration or manifest is needed: every folder and text file is scanned.

![The scan, end to end: source files are parsed and never run, checked by static rules and taint analysis, mapped to OWASP Agentic categories ASI01 to ASI10, and reported as text, JSON or SARIF.](docs/assets/diagrams/scan-flow.svg)

**Run it:**

```sh
agent-latch scan /path/to/my-agent
```

Try it on the deliberately insecure example in this repository:

```sh
git clone https://github.com/AgentLatch/agent-latch.git
agent-latch scan agent-latch/examples/vulnerable-agent
```

Common options:

```sh
agent-latch scan --config agent-manifest.yaml        # also audit a manifest's declared tools (optional)
agent-latch scan . --project-ignores                 # your own repo: apply its .agent-latch-ignore
agent-latch scan . --min-severity medium             # hide low and info findings (still counted)
agent-latch scan . --dependencies                    # add known-vulnerability checks (sends package names to PyPI)
agent-latch scan . --fail-on high                    # exit 1 on high-severity findings, for CI
agent-latch scan . --exclude tests/                  # skip a path for one run
agent-latch scan . --format sarif --output results.sarif
agent-latch --interactive                            # guided mode
```

Suppressions written inside the scanned project (`.agent-latch-ignore`, inline ignore comments) are not applied unless you add `--project-ignores`, so a project you scan cannot hide its own findings.

**See the result:** the terminal shows each finding with its rule, file and line, and OWASP mapping. This is real output for the example above (shortened):

```text
Findings: 15

[HIGH] MAN001 (ALR09) High-risk tool without human approval
  agent-manifest.yaml:29:1
  Tool 'run_shell' can perform high-impact actions with no approval gate declared. ...
  Gate: ALR09 Human approval for sensitive actions
  OWASP Agentic: ASI02 Tool Misuse and Exploitation; ASI05 Unexpected Code Execution (RCE); ...
```

```sh
agent-latch scan . --plain                     # plain text, for logs and pipes
agent-latch scan . --format json               # machine-readable
agent-latch scan . --format sarif --output results.sarif   # for code scanning and SARIF viewers
echo $?                                        # 0 passed, 1 findings at or above --fail-on, 2 error
```

Every run also writes a self-contained HTML report with the full detail and prints its link last (`Full report (contains findings, share with care): file:///…`). A static scan puts it in `~/agent-latch/reports/`, never inside the scanned project; `--no-html` turns it off. See [HTML report](https://github.com/AgentLatch/agent-latch/blob/main/docs/html-report.md).

What the rules look for: how one piece of untrusted text can travel from a web page to a shell command. Each red marker is a shipped rule (`AG003`, `AG004`, `PY002`), and breaking any one link stops the chain.

![How one bad input becomes an action: untrusted web content reaches an LLM agent, then a tool call with no approval gate, then a shell call. AgentLatch flags AG003, AG004 and PY002.](docs/assets/diagrams/attack-chain.svg)

[![AgentLatch demo video: scanning a vulnerable AI agent](https://raw.githubusercontent.com/AgentLatch/agent-latch/main/docs/assets/demo-video-thumbnail.png)](https://youtu.be/4FrRWlApDpo)

**Go deeper:** [Getting started](https://github.com/AgentLatch/agent-latch/blob/main/docs/getting-started.md) (ignores, output formats, exit codes) · [Rule reference](https://github.com/AgentLatch/agent-latch/blob/main/docs/RULES.md) · [Agent manifest](https://github.com/AgentLatch/agent-latch/blob/main/docs/agent-manifest.md)

## 2. Static scan in CI (GitHub Actions and pre-commit)

**What it does:** runs the same scan on every pull request, or before every commit, and fails the check when a finding meets your threshold.

**Run it, GitHub Actions:** save this as `.github/workflows/agent-latch.yml` ([Marketplace listing](https://github.com/marketplace/actions/agentlatch-scan)):

```yaml
name: agent-latch
on: [push, pull_request]

permissions:
  contents: read
  security-events: write  # needed to upload results to code scanning

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: AgentLatch/agent-latch@v0.6.0
        with:
          fail-on: high
          # min-severity: medium      # optional: hide low and info findings
          # project-ignores: "true"   # apply your repo's .agent-latch-ignore (a pull request can edit it)
```

**Run it, pre-commit:** add this to `.pre-commit-config.yaml`, then run `pre-commit install`:

```yaml
repos:
  - repo: https://github.com/AgentLatch/agent-latch
    rev: v0.6.0
    hooks:
      - id: agent-latch
```

**See the result:**

- **Actions:** open the run's log and its **job summary** (a findings table), or the repository's **Security → Code scanning** tab and the pull request's checks. The job exposes the outputs `sarif-file`, `finding-count` and `exit-code`.
- **pre-commit:** the commit is blocked on a high or critical finding. Check the whole repo at any time with:

```sh
pre-commit run agent-latch --all-files
```

> **Upgrading from v0.1.0:** the project's own `.agent-latch-ignore`, `pyproject.toml` excludes, and inline ignore comments are no longer applied by default. If your repository relies on them, add `project-ignores: "true"` to the Action or `--project-ignores` on the command line. See the [v0.2.0 release notes](https://github.com/AgentLatch/agent-latch/blob/main/docs/release-notes/v0.2.0.md).

**Go deeper:** [pre-commit and CI](https://github.com/AgentLatch/agent-latch/blob/main/docs/ci.md) (all inputs and outputs, other CI systems, choosing a threshold)

## 3. Runtime monitor for MCP (preview)

**What it does:** `agent-latch-runtime` sits between an AI agent and an MCP server and records what the agent asks its tools to do and what comes back. It is a **preview and monitor only**: it never blocks a call. It runs preview gates: ALR02, which compares each complete tool list with a baseline you approved and reports changed, added or removed tools (it cannot compare without one and says so); ALR03, which reports a finding when a server does not identify itself, changes identity or impersonates a known server; ALR04, which reports a finding when a tool definition contains instruction-like content, and ALR10, which reports a secret-like value sent to a tool or returned into the model's context (the logs hold only `[REDACTED]`; the finding points at the masked spot). Secrets are masked by pattern in the logs, which can miss unusual formats, so treat the log files as sensitive. Try `agent-latch-runtime demo --scenario secret-leak` to see the ALR10 checks fire on fake credentials.

![Runtime monitor: the agent talks to the MCP server through the agent-latch-runtime proxy, which passes every message through unchanged and writes masked logs. import-logs joins them into events and findings, and agent-latch --runtime-result prints the report.](docs/assets/diagrams/runtime-monitor.svg)

**Claude Code or Cursor:** `agent-latch init claude-code` or `agent-latch init cursor` puts the proxy in front of the app's MCP servers, after showing the change and asking ([details](https://github.com/AgentLatch/agent-latch/blob/main/docs/client-setup.md)). It is newer than v0.6.0.

**Run it:** try it with a bundled synthetic server, no setup:

```sh
agent-latch-runtime demo
```

`demo` starts the synthetic server behind the real proxy, makes a few tool calls (one returns a fake credential, one fails), then imports the logs. This is real output:

![Output of agent-latch-runtime demo: eleven MCP events, from initialize to prompts/get, each joined with its payload](https://raw.githubusercontent.com/AgentLatch/agent-latch/main/docs/assets/runtime-demo.svg)

Watch a real agent. Put the proxy in front of any MCP server, then follow its logs from a second terminal:

```sh
# Terminal 1: the agent's MCP traffic goes through the proxy.
agent-latch-runtime proxy --name github --record-payloads \
  -- npx -y @modelcontextprotocol/server-github
```

The proxy records a trace and a sealed ledger by default, in a new folder per run: `~/agent-latch/runtime-logs/<name>/<YYYYMMDD-HHMMSS>/` (UTC; it prints the path). Payloads stay opt-in: `--record-payloads` (or `--payloads FILE`) because that file holds masked tool arguments and outputs. `--log-dir DIR` moves the root, `--no-ledger` skips sealing, `--no-trace` records nothing.

When the proxy stops (Ctrl+C), it imports the run itself: it writes `events.csv`, `gate-results.csv` and `gate-results.sarif` (all gates, SARIF 2.1.0) into the run folder and prints the folder, a findings summary and the report command. `--no-import` turns that off. To follow a run live, or to import one by hand, name the run folder:

```sh
# Terminal 2 (optional): one line per message while the agent runs.
agent-latch-runtime import-logs --dir ~/agent-latch/runtime-logs/github/20261122-074500
```

Run both in the environment where AgentLatch is installed. `mcp-server/.venv` does not provide `agent-latch-runtime`. Pointing `--dir` at a folder of runs lists them and exits `2`; nothing is guessed. To also keep a queryable local copy, add `--database FILE` to `import-logs` (SQLite, nothing is uploaded).

Several remote servers in one proxy: serve it with `--http` and repeat `--upstream-url NAME=URL` (for example `--upstream-url fetch=https://a.example/mcp --upstream-url git=https://b.example/mcp`). Each server is reachable at `/mcp/NAME`, and all of them write to the same trace, payloads and ledger, so there is one ordered trail for the whole agent. Servers started from a command still need one proxy each. See [the runtime guide](docs/runtime.md#connect-an-app).

**See the result:**

```sh
agent-latch . --runtime-result ~/agent-latch/runtime-logs/github/20261122-074500/gate-results.csv
```

This prints the gate findings grouped by gate, with the local tool's file and line when the project defines it (add `--plain` for text). Real output, shortened:

```text
Runtime findings · 3

== ALR04 Tool schema injection ==

HIGH     ALR04-003  mcp-server/tools/alr04_fixture_tools.py:14
  concealment
  Tool definition contains above-threshold injection indicators; no exploit confirmed.
  Evidence: instruction_to_conceal_from_user @ $/description
  OWASP: ASI01 Agent Goal Hijack; ASI02 Tool Misuse and Exploitation; ...
```

The report lists findings only. Nothing was blocked. Add `--fail-on high` to exit `1` on a high finding, and `--min-severity` to hide lower ones.

**Go deeper:** [Runtime proxy guide](https://github.com/AgentLatch/agent-latch/blob/main/docs/runtime.md) (limits, SQLite store, HTTP mode) · [Live run with a CrewAI agent, plus 20 test scenarios](https://github.com/AgentLatch/agent-latch/blob/main/mcp-server/SETUP.md#part-4-watch-a-live-agent-run-with-agentlatch)

### What the proxy records

| MCP message | Trace (always) | Full payload (`--payloads`) |
|---|---|---|
| `tools/list`: tool names, descriptions, schemas | ✅ | ✅ |
| `tools/call`: request, response and error | ✅ | ✅ (a failed call is logged with its error type) |
| `prompts/get`: request and response | ✅ | ✅ |
| `prompts/list` | ✅ | names only |

The **trace** keeps argument names, sizes, SHA-256 hashes and a short secret-masked excerpt, never raw values. The opt-in **payloads** file keeps full argument values and tool output, secret-masked and cut to `--payload-max-chars`. `import-logs` joins the two into one event per message.

**Not recorded yet:** `resources/list` and `resources/read`, `initialize`, `sampling/createMessage`, notifications (including `tools/list_changed`), image, audio and embedded-resource content in tool results, and a failed `prompts/get`. These pass through the proxy unchanged with no record. The proxy also never sees the user's chat with the model, an app's built-in tools, or servers not routed through it. Details: [docs/runtime.md](https://github.com/AgentLatch/agent-latch/blob/main/docs/runtime.md#limits).

## 4. Tamper-evident ledger (preview)

**What it does:** a log the agent can rewrite is not evidence. The proxy seals every trace record into a local hash chain by default (`--no-ledger` turns it off, `--ledger FILE` sets the path), and one short digest per batch (an *anchor*) is published somewhere the agent cannot write. An edit, a deletion or a full rebuild then shows up when you verify. It uses only the standard library, makes no network call, and is never in the request path.

![Tamper-evident ledger: each trace line is sealed into a numbered block that holds its hash and the previous block's digest, the newest digest is published as an anchor the agent cannot write, and verify returns intact, unanchored, tampered, deleted, rewritten or missing.](docs/assets/diagrams/ledger.svg)

**Run it:**

```sh
# 1. Record (the ledger is on by default). The proxy prints the run folder, used as $RUN below.
agent-latch-runtime proxy -- npx -y @modelcontextprotocol/server-github
RUN=~/agent-latch/runtime-logs/server-github/20261122-074500
```

```sh
# 2. Publish an anchor to a place the agent cannot write (a mounted drive, another host, ...)
agent-latch-runtime anchor --ledger $RUN/trace.ledger.jsonl --to /mnt/audit/anchors.jsonl
```

```sh
# 3. Verify, any time
agent-latch-runtime verify $RUN/trace.ledger.jsonl                               # finds trace.jsonl beside it
agent-latch-runtime verify $RUN/trace.ledger.jsonl --anchor /mnt/audit/anchors.jsonl
agent-latch-runtime verify $RUN                                                  # every ledger in a folder
agent-latch-runtime verify ~/agent-latch/runtime-logs --all                      # every run, subfolders included
```

**See the result:** `verify` prints one verdict (`intact`, `unanchored`, `tampered`, `deleted`, `rewritten` or `missing`) and exits `1` when the trail cannot be trusted. For the full picture, put the ledger in the runtime report:

```sh
agent-latch . --runtime-result $RUN/gate-results.csv \
  --ledger $RUN/trace.ledger.jsonl --anchor /mnt/audit/anchors.jsonl
```

The verdict leads the report, followed by a table with one row per record. Problem records are always listed, and `--ledger-rows N` sets how many intact ones to show (`0` for all). Real output for a ledger with one edited record, one gap and one out-of-order block (shortened):

```text
AUDIT TRAIL TAMPERED — a record was altered; the log cannot be trusted.
  #5: the block's digest does not match its content
  #11: 2 records are missing here
  #13: this block does not follow the block before it

#   TIME                      METHOD      STAGE    DIGEST        STATE
5   2026-10-31T15:52:51.881Z  tools/list  request  b1c5e3ae7973  EDITED
11  -                         -           -        -             DELETED
13  2026-10-31T15:52:51.882Z  tools/call  request  65cbcbd329ef  REORDERED
30  2026-10-31T15:52:51.883Z  tools/call  request  97adbec2a3bd  ok
```

Export it as SARIF for a viewer or code scanning. The file gets the SARIF and the terminal still shows the report above:

```sh
agent-latch . --runtime-result $RUN/gate-results.csv \
  --ledger $RUN/trace.ledger.jsonl --anchor /mnt/audit/anchors.jsonl \
  --format sarif --output audit.sarif
```

A failed trail exits `1` even with `--fail-on none`, because log integrity is not a severity threshold.

**The event store gets the same protection.** `import-logs --database` seals every stored event (a hash chain computed by AgentLatch, not by the database), `--anchor PATH` publishes the newest seal, and `verify --database FILE --anchor PATH` reports the same six verdicts; `agent-latch . --runtime-result … --database FILE --database-anchor PATH` puts that verdict in the report and in SARIF. A store that fails its check is refused (exit `1`) and never repaired, and a store that does not seal its rows is reported as `ALR15-R02` instead of being accepted silently. Keeping the store and the anchor in another OS user or container is what prevents a change; the seals detect one. See [the event store in the ledger guide](https://github.com/AgentLatch/agent-latch/blob/main/docs/ledger.md#the-event-store-gets-the-same-protection).

**What to expect:** without an anchor the best verdict is `unanchored`: the chain is consistent, but nothing outside the machine proves the file was not rebuilt. The ledger makes tampering visible; it does not prevent it, and it cannot show a change made before a record was sealed. Check live sessions with `verify runtime-logs` (the folder, without `--all`) and use `--all` to audit archived sessions on purpose. What an agent with write access can still do, and how to narrow it: [the ledger operations guide](https://github.com/AgentLatch/agent-latch/blob/main/docs/ledger-operations.md#what-an-agent-can-still-do).

**Go deeper:** [Audit ledger overview](https://github.com/AgentLatch/agent-latch/blob/main/docs/ledger.md) · [Setup](https://github.com/AgentLatch/agent-latch/blob/main/docs/ledger-setup.md) · [Reference](https://github.com/AgentLatch/agent-latch/blob/main/docs/ledger-reference.md) · [Operations and incident runbook](https://github.com/AgentLatch/agent-latch/blob/main/docs/ledger-operations.md)

## 5. Connect Claude, ChatGPT or Cursor

**What it does:** your app starts the proxy instead of the MCP server, and the proxy starts the real server. Nothing else about the app changes.

**Run it:** in the app's MCP settings, replace the server's `command` with the proxy and move the old command after `--`. Use full paths: desktop apps often start servers with a different `PATH` and working directory.

```json
{
  "mcpServers": {
    "github": {
      "command": "/full/path/to/.venv/bin/agent-latch-runtime",
      "args": [
        "proxy", "--name", "github", "--trace", "/full/path/to/runtime-logs/trace.jsonl", "--",
        "npx", "-y", "@modelcontextprotocol/server-github"
      ]
    }
  }
}
```

Restart the app afterwards. Add `"--ledger", "/full/path/to/runtime-logs/trace.ledger.jsonl"` before the `--` to also seal the log (section 4).

| App | Settings file |
|---|---|
| Claude Code | `.mcp.json` in the project |
| Claude Desktop | **Settings → Developer → Edit Config** |
| Cursor | `~/.cursor/mcp.json` |
| GitHub Copilot in VS Code | `.vscode/mcp.json` (top-level key is `servers`, not `mcpServers`) |
| ChatGPT (web) | cannot start a local program: it reaches the proxy through OpenAI's Secure MCP Tunnel, see the [ChatGPT guide](https://github.com/AgentLatch/agent-latch/blob/main/docs/clients/chatgpt.md) |

**See the result:** use the app as usual, then follow the traffic with `agent-latch-runtime import-logs` and read it with the commands from sections 3 and 4.

**Go deeper:** [Connect an app](https://github.com/AgentLatch/agent-latch/blob/main/docs/runtime.md#connect-an-app) (exact paths per OS, remote servers over HTTP, the supported-clients table) · [ChatGPT through the tunnel](https://github.com/AgentLatch/agent-latch/blob/main/docs/clients/chatgpt.md) · [Claude Desktop on Windows with the MCP server in WSL](https://github.com/AgentLatch/agent-latch/blob/main/mcp-server/SETUP.md#4b-claude-desktop-on-windows-with-the-gateway-in-wsl)

## How it works

AgentLatch looks at an agent at two different times. The scanner reads the project's files before anything runs. The runtime proxy watches the agent's MCP tool traffic while it runs. Both stay on your machine.

```mermaid
flowchart LR
    subgraph before["Before you run: static scanner"]
        code["Python agent code<br/>prompts, YAML, manifests"] --> scan["agent-latch scan"]
        scan --> report["Findings<br/>terminal · JSON · SARIF<br/>mapped to OWASP ASI01–ASI10"]
    end
    subgraph during["While it runs: runtime proxy (preview)"]
        agent["AI agent<br/>CrewAI · Claude Desktop · Cursor · ..."] --> proxy["agent-latch-runtime proxy"]
        proxy --> server["MCP server"]
        proxy --> logs["Masked logs<br/>trace.jsonl · payloads.jsonl"]
        logs --> importer["agent-latch-runtime import-logs"]
        importer --> events["One event per message<br/>events.csv · normalized.jsonl<br/>gate-results.csv · gate-results.sarif<br/>optional --database (local SQLite)"]
    end
```

The scanner never imports or runs the code it checks. The proxy passes every MCP message through unchanged and never blocks anything.

For one tool call, the runtime path looks like this:

```mermaid
sequenceDiagram
    participant A as AI agent
    participant P as agent-latch-runtime proxy
    participant S as MCP server
    participant I as import-logs
    A->>P: tools/call (arguments)
    P->>S: forwarded unchanged
    S-->>P: result
    P-->>A: returned unchanged
    P->>P: write masked trace + payload records
    I->>P: tail the log files (read-only)
    I->>I: join request, payload and response into one event
```

## What the scanner checks today

| Rule | Gate | Detection | OWASP Agentic mapping |
|---|---|---|---|
| `PY001` | `ALR06` | Direct Python `eval()` and `exec()` calls | ASI05 Unexpected Code Execution (RCE); ASI02 Tool Misuse and Exploitation |
| `PY002` | `ALR06` | `subprocess.*(..., shell=True)` calls | ASI05 Unexpected Code Execution (RCE); ASI02 Tool Misuse and Exploitation |
| `PY003` | `ALR12` | Calls with a literal `verify=False` argument | ASI02 Tool Misuse and Exploitation |
| `AG001` | `ALR07` | CrewAI `Agent(..., allow_delegation=True)` review hint | ASI02 Tool Misuse and Exploitation; ASI03 Identity and Privilege Abuse |
| `AG002` | `ALR06` | LangChain `create_pandas_dataframe_agent(...)` code-execution capability | ASI05 Unexpected Code Execution (RCE); ASI02 Tool Misuse and Exploitation |
| `AG003` | `ALR05` | Web-search, web-loader, or HTTP output flowing unfenced into an LLM message (indirect prompt injection) | ASI01 Agent Goal Hijack |
| `AG004` | `ALR09` | Function exposed to the model as a tool that runs commands, writes files, sends email, or writes data, with no human-approval gate | ASI02 Tool Misuse and Exploitation; ASI05 / ASI03; ASI09 |
| `AG005` | `ALR07` | Agent given an unrestricted built-in tool (shell, Python REPL, unscoped file access) | ASI02 Tool Misuse and Exploitation; ASI05 / ASI03 |
| `AG006` | `ALR09` | Human approval turned off for agent actions (`human_input_mode="NEVER"` with code execution, `auto_approve=True`, `permission_mode="bypassPermissions"` or `"acceptEdits"`, a `can_use_tool` callback that always allows) | ASI09 Human-Agent Trust Exploitation; ASI05 / ASI02 |
| `AG007` | `ALR08` | Agent loop with no effective limit (`max_iterations=None`, very high limits, `while True` around an agent call) | ASI08 Cascading Failures |
| `SEC001` | `ALR10` | Credential-like assignments (quoted anywhere, unquoted in `.env` and config files) and known token shapes; matched value is redacted | ASI03 Identity and Privilege Abuse; ASI04 Agentic Supply Chain Vulnerabilities |
| `ALR10-S01` | `ALR10` | Private-key block (PEM or PGP) with a body; key material is never reported | ASI03 Identity and Privilege Abuse; ASI04 Agentic Supply Chain Vulnerabilities |
| `ALR10-S02` | `ALR10` | Credentials embedded in a URL (`scheme://user:password@host`); URL, host, user and password are never reported | ASI03 Identity and Privilege Abuse; ASI04 Agentic Supply Chain Vulnerabilities |
| `DEP001` | `ALR11` | Known advisory for a package in an audited requirements file | ASI04 Agentic Supply Chain Vulnerabilities |
| `MAN001` | `ALR09` | Manifest tool with a high-risk capability and no human-approval gate | ASI02 Tool Misuse and Exploitation; ASI05 / ASI03; ASI09 |
| `MAN002` | `ALR07` | Manifest tool with wildcard permissions | ASI02 Tool Misuse and Exploitation; ASI03 Identity and Privilege Abuse |
| `MAN003` | `ALR03` | Manifest tool calling a remote endpoint without authentication | ASI03 Identity and Privilege Abuse; ASI02 Tool Misuse and Exploitation |
| `PRM001` | `ALR01` | Prompt-injection signatures in prompts in code, YAML, prompt template files, and manifests | ASI01 Agent Goal Hijack |
| `PRM002` | `ALR01` | User-input placeholder interpolated into a system prompt | ASI01 Agent Goal Hijack |
| `ALR01-S01` | `ALR01` | Invisible, bidi, or zero-width characters in a prompt | ASI01 Agent Goal Hijack |
| `ALR03-S01` | `ALR03` | Agent or MCP server bound to every interface (`host="0.0.0.0"`) | ASI03 Identity and Privilege Abuse; ASI07 |
| `ALR06-S01` | `ALR06` | Unsafe deserialization (`yaml.load` without a safe loader, `pickle`, `torch.load` without `weights_only`) | ASI05 Unexpected Code Execution (RCE) |
| `ALR06-S02` | `ALR06` | Model-written code runs without a sandbox (`use_docker=False`, `code_execution_mode="unsafe"`, local executor) | ASI05 Unexpected Code Execution (RCE); ASI02 |
| `ALR07-S01` | `ALR07` | Whole tool or MCP server pre-approved in Claude Agent SDK `allowed_tools` (`"Bash"`, `"Write"`, `"Bash(*)"`, `"mcp__server__*"`) | ASI02 Tool Misuse and Exploitation; ASI05 |
| `ALR08-S01` | `ALR08` | Outbound HTTP call without a timeout | ASI08 Cascading Failures |
| `ALR08-S02` | `ALR08` | Unbounded retry (`@retry` without `stop`, `Retry(total=None)`, `max_retries=None`) | ASI08 Cascading Failures |
| `ALR11-S01` | `ALR11` | Model or dataset loaded with `trust_remote_code=True` | ASI04 Agentic Supply Chain Vulnerabilities |
| `ALR11-S02` | `ALR11` | Skill or agent instruction file that downloads and runs code | ASI04 Agentic Supply Chain Vulnerabilities |
| `ALR12-S01` | `ALR12` | Agent, tool, or model endpoint on plaintext `http://` or `ws://` | ASI02 Tool Misuse and Exploitation; ASI07 |
| `ALR13-S01` | `ALR13` | Web or tool output written to agent memory or a vector store without validation | ASI06 Memory & Context Poisoning |
| `ALR13-S02` | `ALR13` | Memory or vector store created once at module level, shared by every session | ASI06 Memory & Context Poisoning |
| `ALR14-S01` | `ALR14` | Agent writes to its own prompts, instructions, or settings | ASI10 Rogue Agents |
| `ALR14-S02` | `ALR14` | Agent installs persistence (cron, systemd, launchd, shell profile, SSH keys) | ASI10 Rogue Agents |
| `ALR14-S03` | `ALR14` | Agent installs packages at runtime | ASI10 Rogue Agents |
| `ALR17-S01` | `ALR17` | Model-exposed tool fetches a URL taken from its arguments with no host allowlist or private-address check (SSRF) | ASI02 Tool Misuse and Exploitation; ASI03 |
| `ALR17-S02` | `ALR17` | Model-exposed tool opens a path taken from its arguments with no containment check (path traversal) | ASI02 Tool Misuse and Exploitation; ASI03 |
| `ALR04-S01` | `ALR04` | JavaScript/TypeScript MCP tool or parameter description that reads as instructions to the model | ASI01 Agent Goal Hijack; ASI02; ASI04 |
| `ALR06-S03` | `ALR06` | JavaScript/TypeScript `eval`, `new Function` or `vm` run on a value that is not a literal | ASI05 Unexpected Code Execution (RCE); ASI02 |
| `ALR06-S04` | `ALR06` | JavaScript/TypeScript command run through a shell with a value that is not a literal | ASI05 Unexpected Code Execution (RCE); ASI02 |
| `ALR12-S02` | `ALR12` | TLS certificate checks switched off in JavaScript/TypeScript | ASI02 Tool Misuse and Exploitation |
| `ALR17-S03` | `ALR17` | JavaScript/TypeScript MCP tool fetches a URL taken from its arguments with no host check | ASI02 Tool Misuse and Exploitation; ASI03 |
| `ALR17-S04` | `ALR17` | JavaScript/TypeScript MCP tool opens a path taken from its arguments with no containment check | ASI02 Tool Misuse and Exploitation; ASI03 |

With `[js]`, these rules also run on JavaScript and TypeScript: `PRM001`, `PRM002`, `ALR01-S01`, `AG004`, `AG006`, `AG007`, `ALR03-S01`, `ALR06-S01`, `ALR07-S01`, `ALR08-S01`, `ALR08-S02`, `ALR12-S01`, `ALR14-S01`, `ALR14-S02`, `ALR14-S03`. JavaScript and TypeScript checks need `agentlatch-security[js]` and are newer than v0.6.0: see [JavaScript scanning](https://github.com/AgentLatch/agent-latch/blob/main/docs/js-scanning.md).

Rule behavior and known blind spots are documented in [docs/RULES.md](https://github.com/AgentLatch/agent-latch/blob/main/docs/RULES.md).

The monitor-only ALR04 runtime detector IDs are:

| Rule | Gate | Detection | OWASP Agentic mapping |
|---|---|---|---|
| `ALR04-R01` | `ALR04` | Tool claims read-only or offline behavior while its input schema accepts a risky capability | ASI01; ASI02; ASI04 |
| `ALR04-R02` | `ALR04` | Tool input schema accepts conversation context or credential parameters | ASI01; ASI02; ASI04 |
| `ALR04-R03` | `ALR04` | Tool name collides with or resembles one listed by another server in the run | ASI01; ASI02; ASI04 |

The monitor-only ALR17 runtime detectors (they read tool-call arguments from the payload file) are:

| Rule | Gate | Detection | OWASP Agentic mapping |
|---|---|---|---|
| `ALR17-R01` | `ALR17` | A URL argument that targets a metadata, loopback, private or link-local address, or hides one (number or hex form, mapped IPv6, `user@host`, wildcard DNS, nested URL) | ASI02; ASI03 |
| `ALR17-R02` | `ALR17` | A path argument that climbs out of its folder (`../`, encoded), holds a NUL byte, or names a credential or system file | ASI02; ASI03 |

Every rule belongs to one **gate**: the security outcome it checks, such as `ALR09` Human approval for sensitive actions. Reports show a rule with its gate, for example `AG006 (ALR09)`. SARIF and JSON keep the full rule ID (`AGENTLATCH-AG006`), and suppressions accept either form. [docs/GATES.md](https://github.com/AgentLatch/agent-latch/blob/main/docs/GATES.md) lists every gate, its detectors (static rules and runtime checks such as ALR04), and how it maps to OWASP and the EU AI Act. These mappings are informational, not a compliance claim.

Other runtime checks: `ALR02-001`–`ALR02-003` (changed, added or removed tools), `ALR03-001`–`ALR03-003` (server identity), `ALR04-001`–`ALR04-009` (instructions in tool definitions), `ALR05-R01`–`ALR05-R03` (instructions in tool results), `ALR10-R01` and `ALR10-R02` (secrets sent to or returned by a tool), `ALR15-R01` and `ALR15-R02` (audit trail) and `ALR16-001`–`ALR16-004` (package installs).

The scanner also reads skill and agent instruction files (`SKILL.md`, `CLAUDE.md`, `AGENTS.md`, editor rule files): see [skill scanning](https://github.com/AgentLatch/agent-latch/blob/main/docs/skill-scanning.md). `--exclude` and `--ignore-file` are your own suppressions and always apply.

## OWASP Agentic Top 10 coverage

How the scanner's rules map to the [OWASP Top 10 for Agentic Applications 2026](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/). This table is the static scanner. The runtime gates also cite categories on a finding (ALR03: ASI02, ASI03, ASI04 and ASI07; ALR04: ASI01, ASI02 and ASI04; ALR10: ASI03; ALR17: ASI02 and ASI03). That does not add a scanner check.

| ID | Category | Coverage | Rules |
|---|---|---|---|
| ASI01 | Agent Goal Hijack | ✅ checks | `AG003`, `PRM001`, `PRM002`, `ALR01-S01`, `ALR04-S01` |
| ASI02 | Tool Misuse and Exploitation | ✅ checks | `PY001`–`PY003`, `AG001`, `AG002`, `AG004`–`AG006`, `MAN001`–`MAN003`, `ALR04-S01`, `ALR06-S02`–`ALR06-S04`, `ALR07-S01`, `ALR12-S01`, `ALR12-S02`, `ALR17-S01`–`ALR17-S04` |
| ASI03 | Identity and Privilege Abuse | ✅ checks | `AG001`, `AG004`, `AG005`, `SEC001`, `MAN001`–`MAN003`, `ALR03-S01`, `ALR10-S01`, `ALR10-S02`, `ALR17-S01`–`ALR17-S04` |
| ASI04 | Agentic Supply Chain Vulnerabilities | ✅ checks | `SEC001`, `DEP001`, `ALR10-S01`, `ALR10-S02`, `ALR11-S01`, `ALR11-S02`, `ALR04-S01` |
| ASI05 | Unexpected Code Execution (RCE) | ✅ checks | `PY001`, `PY002`, `AG002`, `AG004`–`AG006`, `MAN001`, `ALR06-S01`–`ALR06-S04`, `ALR07-S01` |
| ASI06 | Memory & Context Poisoning | 🟨 partial | `ALR13-S01`, `ALR13-S02` |
| ASI07 | Insecure Inter-Agent Communication | 🟨 partial | `ALR03-S01`, `ALR12-S01` |
| ASI08 | Cascading Failures | 🟨 partial | `AG007`, `ALR08-S01`, `ALR08-S02` |
| ASI09 | Human-Agent Trust Exploitation | 🟨 partial | `AG004`, `AG006`, `MAN001` |
| ASI10 | Rogue Agents | 🟨 partial | `ALR14-S01`, `ALR14-S02`, `ALR14-S03` |

Every scan report ends with the same ASI01–ASI10 summary and marks the uncovered categories as `no checks yet`, so they aren't mistaken for clean results. A ✅ means some checks exist, not that the category is fully covered. The mapping is informational, not an OWASP endorsement or certification.

## Documentation

| Guide | Covers |
|---|---|
| [Getting started](https://github.com/AgentLatch/agent-latch/blob/main/docs/getting-started.md) | Install on Linux, macOS, WSL, and Windows; scanning; options; [ignoring false positives with `.agent-latch-ignore`](https://github.com/AgentLatch/agent-latch/blob/main/docs/getting-started.md#ignoring-false-positives-and-known-findings); output formats; exit codes; dependency audit; troubleshooting |
| [HTML report](https://github.com/AgentLatch/agent-latch/blob/main/docs/html-report.md) | The local HTML page every run writes: what it shows, where it goes, `--no-html` and `--format html`, the static scan and runtime report run together, and sharing it safely |
| [Agent manifests](https://github.com/AgentLatch/agent-latch/blob/main/docs/agent-manifest.md) | Declaring agents, tools, permissions, and prompts in `agent-manifest.yaml`, and what is checked |
| [pre-commit and CI](https://github.com/AgentLatch/agent-latch/blob/main/docs/ci.md) | pre-commit hook, GitHub Action inputs and outputs, other CI systems, choosing a threshold |
| [Container images](https://github.com/AgentLatch/agent-latch/blob/main/docs/docker.md) | The scanner and runtime images on GHCR: running them, connecting an app to the runtime image, limits (no Node.js, loopback-only HTTP), verifying an image. Then [setup](https://github.com/AgentLatch/agent-latch/blob/main/docs/docker-setup.md), step by step from installing Docker |
| [Detection rules](https://github.com/AgentLatch/agent-latch/blob/main/docs/RULES.md) | What every rule detects, its OWASP mapping, and its known blind spots |
| [Gates](https://github.com/AgentLatch/agent-latch/blob/main/docs/GATES.md) | The security outcomes AgentLatch checks, which rules and runtime checks belong to each, and their OWASP and EU AI Act references |
| [Audit ledger](https://github.com/AgentLatch/agent-latch/blob/main/docs/ledger.md) | Making the runtime log tamper-evident: the hash chain, anchors, the six verdicts, and what it cannot catch. Then [setup](https://github.com/AgentLatch/agent-latch/blob/main/docs/ledger-setup.md), [reference](https://github.com/AgentLatch/agent-latch/blob/main/docs/ledger-reference.md) and [operations](https://github.com/AgentLatch/agent-latch/blob/main/docs/ledger-operations.md) |
| [Vulnerable example](https://github.com/AgentLatch/agent-latch/tree/main/examples/vulnerable-agent) | A demo project and the findings it should produce |
| [Free core and paid packages](https://github.com/AgentLatch/agent-latch/blob/main/docs/plans.md) | The core is free under MIT, also at work. What is planned as paid, and what to expect from support and upgrades |
| [Runtime proxy for MCP (preview)](https://github.com/AgentLatch/agent-latch/blob/main/docs/runtime.md) | Install, connecting an app, what is recorded, `import-logs` and `demo`, limits. Optional local SQLite: [Store events in SQLite](https://github.com/AgentLatch/agent-latch/blob/main/docs/runtime.md#store-events-in-sqlite) |
| [Client setup](https://github.com/AgentLatch/agent-latch/blob/main/docs/client-setup.md) | `agent-latch init claude-code` or `cursor`: put the runtime proxy in front of an app's MCP servers, with a preview and a backup |
| [JavaScript scanning](https://github.com/AgentLatch/agent-latch/blob/main/docs/js-scanning.md) | Checks for JavaScript and TypeScript MCP servers, the `[js]` extra, and blind spots |
| [Skill scanning](https://github.com/AgentLatch/agent-latch/blob/main/docs/skill-scanning.md) | Which skill and instruction files are checked, and for what |
| Client guides | [Claude Desktop](https://github.com/AgentLatch/agent-latch/blob/main/docs/clients/claude-desktop.md), [Cursor](https://github.com/AgentLatch/agent-latch/blob/main/docs/clients/cursor.md), [VS Code with Copilot](https://github.com/AgentLatch/agent-latch/blob/main/docs/clients/vscode-copilot.md), [Antigravity](https://github.com/AgentLatch/agent-latch/blob/main/docs/clients/antigravity.md), [ChatGPT](https://github.com/AgentLatch/agent-latch/blob/main/docs/clients/chatgpt.md) |
| [Gate plugins](https://github.com/AgentLatch/agent-latch/blob/main/docs/gate-plugins.md) | Runtime gates from another package: `agent-latch-runtime gates`, `import-logs --no-plugin-gates` |
| [Connectors](https://github.com/AgentLatch/agent-latch/blob/main/docs/connectors.md) | Sending events elsewhere with `import-logs --connector` (partly implemented; no connector package ships yet) |
| [Connector licensing](https://github.com/AgentLatch/agent-latch/blob/main/docs/connector-licensing.md) | Design for paid connector packages; not implemented |
| [Read-only audit access](https://github.com/AgentLatch/agent-latch/blob/main/docs/runtime.md#keep-the-event-store-tamper-evident) | `agent-latch-runtime audit-tool`: let an agent query the event store without holding the file |
| [Organization profile](https://github.com/AgentLatch/agent-latch/blob/main/docs/github-organization-profile.md) | Text for the GitHub organization page |
| [MCP gateway](https://github.com/AgentLatch/agent-latch/blob/main/mcp-server/README.md) | A local MCP gateway for running agents against real tools, with [step-by-step setup](https://github.com/AgentLatch/agent-latch/blob/main/mcp-server/SETUP.md) for Claude Code, Claude Desktop, Cursor, Codex CLI, and HTTP clients, and [live runs through the runtime proxy](https://github.com/AgentLatch/agent-latch/blob/main/mcp-server/SETUP.md#part-4-watch-a-live-agent-run-with-agentlatch) |

## Why AgentLatch?

AI agents combine model-generated decisions with tools, credentials, code execution, and external data. Traditional code and dependency checks are useful, but they do not by themselves explain agent-specific risks. AgentLatch is a small starting point: run selected checks locally, inspect the exact file and evidence, see what an agent actually did with its tools, and map relevant findings to OWASP Agentic Top 10 categories.

The goal is to grow in layers:

1. **Now: local scanner.** Focused checks of Python source, agent manifests, and prompt templates; optional Python dependency advisories; portable reports; and pre-commit and GitHub Action integrations.
2. **Now, preview: runtime recording for MCP.** A proxy records live MCP tool traffic with secrets masked, and an importer turns it into reviewable events. `--database FILE` optionally keeps those events in a local SQLite file. It never blocks, and it does not upload them.
3. **Now, preview: four runtime gates.** ALR03 reports a finding when an MCP server does not identify itself, its identity changes, or its declared name impersonates a known server. ALR04 reports a finding when a MCP tool definition (name, description, or schema) contains instruction-like content, and maps that finding to ASI01, ASI02, and ASI04. ALR05 reports a finding when a tool result contains instruction-like content (ASI01); the proxy cannot show whether that result reached a model, so it is a review signal, not an injection claim. ALR10 reports a secret-like value sent to a tool or returned in its output, and maps that finding to ASI03. Calls are not blocked. The report lists findings only.
4. **Planned: enforcement and adapters.** Blocking only when the operator turns it on in their own policy; framework adapters and broader evaluation checks after that.

These layers will remain clearly distinguished: detecting a risky pattern is not the same as testing agent behavior, and neither alone guarantees runtime enforcement.

## Reports and data handling

- Scans run locally. They do not call an LLM or upload your source code.
- The one exception is the opt-in dependency audit (`--dependencies`), which sends package names and versions to an advisory service. See [Dependency audit](https://github.com/AgentLatch/agent-latch/blob/main/docs/getting-started.md#dependency-audit).
- Detected secret values are redacted from evidence, but reports still include paths, line numbers, and code context. Review them before sharing.
- Each run writes an HTML report to your machine (`~/agent-latch/reports/`, or beside the runtime results), never inside the scanned project, with mode `0600` and with the run's own paths shortened. It loads nothing from the network. `--no-html` turns it off.
- Every folder and every text file under the target is scanned, and no manifest is required. Only `.git`, installed environments (a folder with `pyvenv.cfg`, or an installed `node_modules`), symlinks, binary files, and files over 1 MB are skipped.
- The runtime proxy and importer write only to local files and send nothing anywhere. Their logs can hold tool arguments and output: secrets are masked by pattern, which can miss unusual formats, so keep `runtime-logs/` local and private (files are created with mode `0600`). `--database` adds another local file, SQLite, with the same rule: it can hold payloads, it is created with mode `0600` on macOS and Linux, and it is written only when you pass the flag.

## Important limitations

- Rules are static heuristics: aliases, wrappers, dynamic imports, generated code, languages other than Python and JavaScript/TypeScript, and runtime behavior can be missed. Some rules, such as memory poisoning, are still Python only for JavaScript/TypeScript projects.
- Findings can be false positives. A code-pattern match is not proof that an attacker can exploit it.
- No findings does not mean the agent is secure. Prompt checks cover prompts found in Python code, YAML, prompt template files, and agent manifests, plus web/tool content flowing into LLM messages in Python code. The scanner does not inspect model behavior, deployment configuration, or complete transitive dependency state.
- Manifest checks read what the manifest declares; they do not verify that your code enforces it. Source checks always run, and a manifest can only add findings.
- By default, nothing in the scanned project can hide a finding: its `.agent-latch-ignore`, `pyproject.toml` excludes, and inline ignore comments are not applied. Add `--project-ignores` for your own repositories.
- OWASP category IDs help organize selected findings; the mapping is not a compliance assessment, OWASP affiliation, or certification.
- The runtime proxy is a preview. It records only MCP traffic routed through it, does not record every MCP message type yet ([see above](#what-the-proxy-records)), and never blocks or changes a call. ALR04 reports findings on tool definitions, ALR05 on tool results, and ALR10 only on secret-like values that the masking recognizes; none of them can see what the agent's model actually received.

## FAQ

### How do I scan an AI agent project for security vulnerabilities?

Install AgentLatch and run `agent-latch scan /path/to/agent`. It checks Python agent code, an `agent-manifest.yaml` describing the agent's tools and prompts, and the prompt templates it references, then reports each finding with file, line, evidence, and an OWASP Agentic Top 10 mapping. Add `--dependencies` to check pinned Python packages for known advisories.

### How do I monitor the MCP tool calls my AI agent makes?

Put `agent-latch-runtime proxy` in front of the MCP server, either in your app's MCP config or as an HTTP proxy, and run `agent-latch-runtime import-logs` next to it from the same folder. Every tool list, tool call, result and prompt is recorded with secrets masked, and shown as one event per message. Add `--database runtime-logs/runtime.db` when you want those events in a local SQLite file as well. Run `agent-latch-runtime demo` to see the whole flow first. See [Runtime monitor for MCP](#3-runtime-monitor-for-mcp-preview).

### Can AgentLatch block a dangerous MCP tool call?

No. The runtime proxy is monitor only: it passes every message through unchanged. ALR04 records a finding when a tool definition looks hostile, and ALR05 when a tool result does. Blocking is planned only as an opt-in the operator turns on in their own policy.

### Can AgentLatch detect prompt injection?

It detects three static signals: instruction-override phrases such as "ignore all previous instructions" in prompt templates (`PRM001`), user input interpolated into system prompts (`PRM002`), and **indirect prompt injection** paths where web-search, web-page, or HTTP content flows into an LLM message without delimiters (`AG003`). It does not test model behavior at runtime, so it cannot prove an agent resists prompt injection.

### Which AI agent frameworks does it support?

The source rules work on any Python code. JavaScript/TypeScript MCP servers get most of them with the `[js]` extra. Framework-specific checks cover CrewAI delegation, LangChain's dataframe agent and web/search tools (Tavily, DuckDuckGo, WebBaseLoader, and others), data flowing through LangGraph state, and Claude Agent SDK permissions (`permission_mode`, `can_use_tool` callbacks that always allow, wide `allowed_tools` entries). Manifest and prompt checks are framework-agnostic. JavaScript and TypeScript agents are not scanned yet. The runtime proxy works with any agent or app that talks to MCP servers, whatever language it is written in.

### How do I check AI agent security in CI or GitHub Actions?

Use the [GitHub Action](https://github.com/marketplace/actions/agentlatch-scan) (`uses: AgentLatch/agent-latch@v0.6.0`) to scan every push and pull request and show findings in GitHub code scanning, or the [pre-commit hook](https://github.com/AgentLatch/agent-latch/blob/main/docs/ci.md#pre-commit-hook) to block risky commits. Any other CI can run `agent-latch scan --fail-on high`, which exits with code 1 when high-severity findings exist.

### Does AgentLatch upload my code or call an LLM?

No. Scanning runs locally and does not call any model, and the runtime proxy writes only local files. The only network use is the opt-in dependency audit, which sends package names and versions to an advisory service, and the GitHub Action's optional upload of the findings report to GitHub code scanning.

### How does it map to the OWASP Top 10 for Agentic Applications?

Each finding lists the related categories, for example ASI01 Agent Goal Hijack for prompt injection, ASI02 Tool Misuse for over-privileged tools, and ASI05 Unexpected Code Execution for `eval` or `shell=True`. See the [coverage table](#owasp-agentic-top-10-coverage). The mapping is informational, not a compliance assessment or OWASP endorsement.

### How do I handle false positives?

List accepted findings in a [`.agent-latch-ignore`](https://github.com/AgentLatch/agent-latch/blob/main/docs/getting-started.md#ignoring-false-positives-and-known-findings) file, by path, rule, or exact line, or add an inline `# agent-latch: ignore[RULE]` comment, and scan with `--project-ignores`. These are off by default so a project you scan cannot hide its own findings. Every report states how many findings were suppressed.

### Does a clean scan mean my agent is secure?

No. AgentLatch runs a focused set of static checks. A clean scan means only that those checks found nothing; it is not a security certification.

## Development and tests

```sh
git clone https://github.com/AgentLatch/agent-latch.git && cd agent-latch
python3 -m venv .venv && source .venv/bin/activate
python -m pip install -e ".[dev,audit,runtime]"
python -m pytest
ruff check .
```

Tests use synthetic fixtures and mock the dependency-audit subprocess, so they make no network calls. Runtime tests that need FastMCP are skipped without the `runtime` extra. See [CONTRIBUTING.md](https://github.com/AgentLatch/agent-latch/blob/main/CONTRIBUTING.md) for writing new rules.

## Roadmap

The longer-term direction is a layered AI-agent security toolkit. Each layer should have its own stated coverage and tests:

- **Scanner (current):** expand well-scoped rules, language support, dependency manifest support, and SARIF quality.
- **Runtime checks (preview):** recording and importing MCP tool traffic works today. Next come the missing MCP message types (resources, `initialize`, non-text content), then detection gates on the recorded events, mapped to OWASP categories. Monitor mode (findings only) stays the default; allow, deny, ask, or fence decisions apply only when the operator enables enforcement in their own policy. Checks cover only traffic routed through AgentLatch. Framework adapters and an HTTP sidecar come after that.
- **Evaluation (planned):** reproducible test cases for selected agent security behaviors, with transparent methodology and no single opaque "safe" score.
- **Hosted scanning service (future, not implemented):** require explicit consent, minimal repository access, retention/deletion policy, tenant isolation, and security review before accepting private source code.

The project will not claim to be an industry standard or a universal security guarantee. Interoperability, independent review, transparent tests, and community adoption must come before such claims.

## Contributing and security reports

See [CONTRIBUTING.md](https://github.com/AgentLatch/agent-latch/blob/main/CONTRIBUTING.md) for development and rule authoring, and [SECURITY.md](https://github.com/AgentLatch/agent-latch/blob/main/SECURITY.md) for responsible vulnerability reporting. Please submit synthetic test fixtures rather than real secrets or confidential source code.

Questions, rule ideas, false-positive reports and setups are welcome in [GitHub Discussions](https://github.com/AgentLatch/agent-latch/discussions). Use [SECURITY.md](https://github.com/AgentLatch/agent-latch/blob/main/SECURITY.md), not a public thread, for a vulnerability in AgentLatch itself.

## Name and standards references

AgentLatch is an independent open-source project. It references selected categories from the [OWASP Top 10 for Agentic Applications 2026](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/) where useful. OWASP is not affiliated with or endorsing AgentLatch.
