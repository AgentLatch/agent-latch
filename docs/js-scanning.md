# JavaScript and TypeScript MCP servers

`agent-latch scan` also reads `.js`, `.mjs`, `.cjs`, `.jsx`, `.ts`, `.mts`, `.cts` and `.tsx` files, mainly for MCP servers. Most Python agent rules apply, not all of them ([what stays Python only](#python-only-for-now)). Files are parsed, never run, and Node.js is not needed.

## Install

The parser is optional:

```sh
pipx install "agentlatch-security[js]"
```

It is newer than v0.6.0; until the next release, install from a clone: `python -m pip install -e ".[js]"`.

Without it, these files get the secret checks only, and every report says how many were not checked (`javascript_not_checked`, and `complete: false`).

## Checks

Specific to JavaScript and TypeScript:

| Rule | Detects |
|---|---|
| `ALR06-S03` | `eval`, `new Function` or `vm.runIn*` on a value that is not a literal |
| `ALR06-S04` | `child_process` `exec` / `execSync`, or `spawn` / `execFile` with `shell`, with a command that is not a literal |
| `ALR12-S02` | `rejectUnauthorized: false` or `NODE_TLS_REJECT_UNAUTHORIZED = "0"` |
| `ALR17-S03` | A tool fetches a URL taken from its arguments, with no host check |
| `ALR17-S04` | A tool opens a path taken from its arguments, with no containment check |
| `ALR04-S01` | A tool or parameter description that reads as instructions to the model, or hides text |

The same rules as for Python, with the same IDs:

| Rule | In JavaScript and TypeScript |
|---|---|
| `PRM001`, `PRM002`, `ALR01-S01` | Variables and keys that hold prompts: names with `prompt`, `systemPrompt`, `instructions`, and `{ role: 'system', content }` |
| `AG004` | An MCP tool that runs commands, changes files or a database, sends email or writes over HTTP, with no `elicitInput` or confirm/approve call |
| `AG006` | `permissionMode: 'bypassPermissions'` or `'acceptEdits'`, `autoApprove: true`, a `canUseTool` that always allows |
| `AG007` | `maxIterations`, `maxTurns`, `maxSteps` or `recursionLimit` that is `Infinity` or above 100 |
| `ALR03-S01` | A server listening on `0.0.0.0` or `::` |
| `ALR06-S01` | `node-serialize`, `funcster`, or `js-yaml` `load` with the full schema |
| `ALR07-S01` | `allowedTools` that pre-approves a whole tool or MCP server |
| `ALR08-S01` | `fetch` or `axios` with no `signal` or `timeout` |
| `ALR08-S02` | `maxRetries` or `retries` that is `Infinity` or above 100, `forever: true` |
| `ALR12-S01` | A plaintext `http://` or `ws://` endpoint that is not loopback |
| `ALR14-S01`, `S02`, `S03` | Writing to its own prompts or settings, installing persistence, installing packages while running |

`ALR04-S01`, `AG004`, `ALR17-S03` and `ALR17-S04` look inside MCP tools registered with `server.tool`, `server.registerTool`, `addTool` or a `CallToolRequestSchema` handler. The others apply to every JavaScript and TypeScript file.

## Python only for now

`AG001`, `AG002`, `AG005`, `ALR06-S02` and `ALR11-S01` check Python libraries. `AG003` (web content flowing into messages), `ALR13-S01` and `ALR13-S02` (memory) and the `while True` part of `AG007` are not ported yet. `DEP001` audits Python requirements only.

In test files, the same rules are lowered to low severity as for Python, plus `ALR06-S03`, `ALR06-S04`, `ALR17-S03` and `ALR17-S04`. `ALR03-S01`, `ALR08-S01` and `ALR12-S01` are lowered in both languages. `--project-ignores` accepts `// agent-latch: ignore[ALR06-S04]` on the line.

## Blind spots

- Tools registered through a wrapper of your own, sent to a central `switch` dispatcher, passed to `registerTool` as one object, or whose handler is imported from another file. No tool findings on such a server does not mean its tools are safe.
- Values carried in class fields or objects, and helpers more than one call away.
- Dynamic `import()` of `child_process`, `fs` or `vm`, and command libraries such as `execa`.
- A check in another file is not seen, so the tool is reported.
- A check that only looks like one (a function named `isAllowedUrl` that does nothing) silences the finding.
- `AG004` and `ALR08-S01` judge what is visible: a request whose options are passed in a variable is not reported.
- A file with syntax the parser cannot read is checked as far as possible and listed as partly analysed.
- So is a file with more than 300 tools, or whose tools add up to more code than the per-file limit (tools that share a large helper read it once each). The tools past the limit are not checked.
- The GitHub Action and the container images do not include the parser yet.
