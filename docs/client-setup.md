# Set up Claude Code or Cursor with one command

`agent-latch init` puts the [runtime proxy](runtime.md) (preview, monitor only) in front of the MCP servers already listed in an app's settings. It records what the app asks those tools to do and what comes back. It never blocks or changes a call.

It needs the `runtime` extra:

```sh
pipx install "agentlatch-security[runtime]"
```

`init` is newer than v0.6.0; until the next release, install from this repository to use it.

## Run it

| App | Command | File it changes |
|---|---|---|
| Claude Code | `agent-latch init claude-code`, from the project folder | `.mcp.json` in the project |
| Cursor | `agent-latch init cursor` | `~/.cursor/mcp.json` |
| Cursor, one project | `agent-latch init cursor --project DIR` | `DIR/.cursor/mcp.json` |

It shows each server's command now and after the change, then asks `[y/N]`. Only `y` or `yes` writes. Then restart the app.

| Option | Meaning |
|---|---|
| `--project DIR` | The project folder |
| `--server NAME` | Change only this server (repeatable) |
| `--yes` | Write without asking. Needed when there is no terminal |

Exit codes: `0` when the change was written, was declined or was not needed; `2` when something is wrong or there is no terminal and no `--yes`. Nothing is written on `2`.

## What changes

```
now:   "npx" "-y" "@modelcontextprotocol/server-github@<version>"
after: "/full/path/to/agent-latch-runtime" "proxy" "--name" "github" "--" "npx" "-y" "@modelcontextprotocol/server-github@<version>"
```

- `env` and every other setting are kept. The file is rewritten with 2-space indentation.
- The old file is kept beside it as `mcp.json.bak` or `.mcp.json.bak` (then `.bak2`, and so on). It holds whatever the original held, including any tokens.
- Running it again changes nothing for servers that already go through AgentLatch.

To undo it, copy the backup back over the settings file and restart the app.

## See the results

Each run of a server gets its own folder, `~/agent-latch/runtime-logs/<name>/<time>/`. Findings are imported when the proxy stops. If the app kills the proxy outright, import that folder yourself ([Import logs](runtime.md#import-logs)). The logs can hold sensitive data.

## Limits

- **Remote (URL) servers are left as they are.** See [Connect an app](runtime.md#connect-an-app) for running the proxy over HTTP.
- **Only the file named above is read.** Servers that Claude Code keeps in your user settings (`~/.claude.json`), app plugins and built-in tools are not changed and not recorded.
- **A project file holds a path on your computer afterwards.** Do not commit it or its backup.
- A project's settings file is written by the project's author. `init` runs nothing from it, but the app will: read the commands it shows before you say yes. The preview masks secret-like values by pattern, which can miss unusual formats.
- A symlinked project file is refused.
- For other apps, edit the settings by hand: [Connect an app](runtime.md#connect-an-app).
