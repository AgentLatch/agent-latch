# Gate plugins

A runtime gate can ship in its own Python package and still run in `import-logs`, `demo` and the proxy's automatic import. The importer finds it through the `agent_latch.gates` entry point, the same way it finds connectors. Every runtime output then says which gates ran, so a gate that did not run never looks like "no findings".

![How runtime gate plugins work: the proxy records an agent's tool messages, the importer hands each event to the built-in checkers and to any installed plug-in checkers, and the run produces findings plus a coverage report card that lists which checkers ran. A broken plug-in is skipped and listed, never silent.](assets/diagrams/gate-plugins.svg)

This release adds plugin support only. No gate moved out of this package or was removed; all seven runtime gates (ALR02, ALR03, ALR04, ALR05, ALR10, ALR16, ALR17) are still built in, and every gate in the catalog is `free`. Gates are monitor-only previews: they report findings and never block a call.

## For operators

### See what is installed

```sh
agent-latch-runtime gates
```

```text
GATE    SOURCE    PACKAGE                    GATE_API  STATE
ALR02   built-in  agentlatch-security 0.6.0  1         loaded
...
ALR17   built-in  agentlatch-security 0.6.0  1         loaded
DEMO01  plugin    demo-gate-plugin 0.1.0     1         loaded
```

It lists every gate with the package that provides it, its contract version (`GATE_API`) and its state. It imports plugins to read their contract and calls their optional `availability()` check, but never runs a gate on an event. It exits `0`, or `2` when two gates share an ID.

States: `loaded`; `failed to load` (the plugin could not be imported, misses part of the contract, or declares a `GATE_API` this core does not support); `not licensed` (the plugin's `availability()` said it cannot run, with its reason); `not installed` (a `pro` gate in the catalog with no plugin; there are none today).

### Trust model

A plugin is Python code that runs inside the importer with your permissions. **Plugins come only from the Python environment you run AgentLatch in**: the packages you installed there. Nothing in the monitored project, in MCP traffic, in the logs or in the policy file can add, load or select a plugin. Install only plugins you trust, preferably in a dedicated virtual environment, and check `agent-latch-runtime gates` after installing or upgrading anything.

To run the built-in gates only, whatever is installed:

```sh
agent-latch-runtime import-logs --dir RUN_FOLDER --no-plugin-gates
```

No plugin is imported. Each installed plugin is recorded in the coverage as `disabled by operator`.

### What happens when a plugin cannot run

A plugin never changes what the built-in gates find, and never changes an exit code by failing to load:

| Problem | What you see |
|---|---|
| Import error, missing `GATE_ID` or `evaluate`, wrong `GATE_API` | One warning on stderr (exception type and a short message, no traceback). The run continues without it. Coverage: `failed to load` with the reason, for example `GATE_API 2, core supports 1`. |
| `availability()` says `unavailable` | No warning; the gate is never called. Coverage: `not licensed` with the plugin's reason. |
| The gate raises `GateDisabled` during the run | One warning. The gate is not called again in this run; the other gates continue. Coverage: `disabled` with `after N event(s)` and the reason. |
| The gate raises anything else (or returns something that is not a findings list, or a result over 100,000 characters) | As for built-in gates: that event's row records an error (the exception type only) and the other gates still run. The runtime report lists it as a gate error with severity `unknown`, which fails closed: `agent-latch --runtime-result --fail-on LEVEL` exits `1`, as it does for a built-in gate error. Coverage still says `ran`, with `RAN WITH ERRORS: it raised on N of M event(s)`. |
| Two gates (built-in or plugin) share a `GATE_ID` | `import-logs` exits `2` before it writes any file, naming both packages. Uninstall one. `gates` exits `2` too. |

Text from a plugin (an error message, an `availability()` reason, a `GateDisabled` message) is cut to its first line and 200 characters, secret-shaped values are masked, and control characters are escaped before it reaches a warning or the coverage.

### Gate coverage

Every `import-logs` run, every `demo` and the proxy's automatic import record which gates ran:

- **`gate-coverage.json`** beside `gate-results.csv` (schema `agentlatch.runtime.gate-coverage/1`, mode `0600`). With `--output-csv NAME.csv` it is `NAME.coverage.json`.
- **stderr**: `gate coverage: all 8 gates ran (ALR02, ..., DEMO01)`, or `7 of 8 gates ran` followed by one line per gate that did not, for example `DEMO01 NOT RUN: GATE_API 2, core supports 1  [plugin demo-gate-plugin 0.1.0]`. It is printed with `--quiet` too.
- **`agent-latch --runtime-result`**: the same lines after the findings, also when there are none. A run imported before this release shows `gate coverage: not recorded`.
- **SARIF** (`gate-results.sarif` and `--runtime-result --format sarif`): `runs[0].properties.gateCoverage` holds the file's content; an older run has `gateCoverageRecorded: false`.

Coverage describes the most recent import of that run folder. Importing a finished run again skips the rows already in `gate-results.csv`, so that import evaluates nothing (`events: 0`), and an import with `--no-plugin-gates` replaces a record that listed the plugin as run; the findings already in the CSV stay. Use a new folder (or `--output-csv`) for a comparison. Coverage never changes findings, severity or exit codes. The static scan's JSON report and `docs/report-schema.json` are unchanged, and so are the columns of `gate-results.csv` and `events.csv`.

```json
{
  "schema": "agentlatch.runtime.gate-coverage/1",
  "gate_api": 1,
  "plugin_gates": "enabled",
  "all_ran": false,
  "ran": 7,
  "total": 8,
  "gates": [
    {"gate_id": "ALR02", "name": "Tool definition integrity", "source": "built-in",
     "package": "agentlatch-security", "version": "0.6.0", "gate_api": 1,
     "entry_point": "agent_latch.gates.alr02", "state": "ran", "detail": "", "events": 10},
    {"gate_id": "DEMO01", "name": "Demo: destructive tool name", "source": "plugin",
     "package": "demo-gate-plugin", "version": "0.1.0", "gate_api": 1, "entry_point": "DEMO01",
     "state": "disabled", "detail": "after 3 event(s): DEMO_GATE_DISABLE_AFTER=3 (demo license expiry)",
     "events": 3}
  ]
}
```

`state` is one of `ran`, `not installed`, `not licensed`, `failed to load`, `disabled`, `disabled by operator`. `events` counts the events the gate evaluated in this import. `gate_api` is `null` when it is unknown (a plugin that was not imported).

### Policy keys

`import-logs --policy` passes the same file to every gate whose `evaluate` takes `policy`, plugins included. A plugin lists its keys in `POLICY_KEYS`, so they do not trigger the "not read by any gate" warning. A key read by a `pro` catalog gate that is not installed warns `policy key '...' belongs to ALRnn, which is not installed` instead.

## For plugin authors

### The contract

`agent_latch.runtime.gate_api` holds the contract (standard library only):

```python
GATE_API = 1
ENTRY_POINT_GROUP = "agent_latch.gates"
class GateDisabled(Exception): ...
```

A gate module defines:

| Name | Required | Meaning |
|---|---|---|
| `GATE_ID` | yes | 1 to 32 letters, digits, `-` or `_`, starting with a letter. Unique across all installed gates. `ALR15` is reserved. |
| `GATE_API` | yes for a plugin | `1`. A plugin declaring another version is skipped, not crashed. |
| `evaluate(event, policy=None)` | yes | Takes one normalized event (see [runtime.md](runtime.md#import-logs)) and returns `{"findings": [...]}`. It must not block, write to stdout, or make network requests the operator did not ask for. Each call gets its own copy of the event. |
| `POLICY_KEYS` | recommended | Tuple of the top-level policy keys the gate reads. |
| `GATE_NAME` | optional | A short name shown in the coverage. |
| `availability()` | optional | Returns `("ready", "")` or `("unavailable", "<reason>")`. Called once when the gate is loaded. |

Raise `GateDisabled("reason")` from `evaluate` to stop the gate for the rest of the run, for example when a license expires. Messages from `availability()` and `GateDisabled` are shown to the operator, so they must never contain event content.

A plugin's `GATE_ID` cannot clash with another gate whatever its capitalisation, and the report files each finding under the gate that wrote it, whatever prefix its `rule_id` has. Event fields such as `name` come from the monitored server and are untrusted; the report escapes control characters in what a finding shows, but keep them out of anything you build on. `severity` is one of `critical`, `high`, `medium`, `low`, `info` (any case); anything else is read as `unknown`, which fails closed. A result over 100,000 characters is recorded as an error.

A finding uses the same fields as the built-in gates, which is what `agent-latch --runtime-result` reads: `rule_id`, `severity`, `message`, `owasp` (ASI IDs), `family` (the title), `is_finding` (or `outcome`), `entity` (`server`, `tool`) and `evidence` entries with `signal` and `field`. Never put a secret or a raw payload value in a finding. Set `family` to `coverage` on a row that says the gate could not check something: the JSON and HTML reports then show it as a coverage note, not a finding. The rule ID alone does not do that. A plugin's rules are not in the catalog, so the report groups them under the gate ID (`DEMO01 (plugin gate, not in the catalog)`).

### Register it

```toml
# pyproject.toml of the plugin package
[project.entry-points."agent_latch.gates"]
DEMO01 = "demo_gate_plugin"
```

The entry point names a module (or an object) that has the attributes above. Plugins load after the built-in gates, in entry-point-name order. Name the entry point after the gate ID.

A plugin does not need `agent-latch-runtime` itself to run, so the commands above work in the same environment where it is installed. If you run the importer as `python -m agent_latch.runtime.cli`, run it from a folder you trust: Python puts the current folder on its search path, and a plugin planted there would load. The `agent-latch-runtime` command does not do that.

### Test it

`tests/gate_contract.py` in this repository has `assert_gate_conforms(module)`, which checks the attributes, the `availability()` answer, and what `evaluate` returns for a few synthetic events. Every built-in gate passes it. It needs no other file, so copy it alone into the plugin's tests:

```python
from gate_contract import assert_gate_conforms
import demo_gate_plugin

def test_contract():
    assert_gate_conforms(demo_gate_plugin)
```

## The example plugin

`examples/gate-plugin/` is a stand-in plugin with one synthetic gate, `DEMO01`, which flags a tool whose name contains `delete` (when a server offers one, and when one is called). It is for demos and tests only. Install it beside the core:

```sh
pip install -e . -e examples/gate-plugin
agent-latch-runtime gates          # DEMO01 plugin loaded
agent-latch-runtime import-logs --dir RUN_FOLDER --once
```

The bundled demo server has no tool with `delete` in its name, so `agent-latch-runtime demo` shows DEMO01 in the coverage as `ran` with no finding. The recorded session in `examples/gate-plugin/fixture/` (a synthetic server with a `delete_file` tool) gives two DEMO01 findings.

Three environment switches show each failure mode; set them before the importer starts:

| Switch | Result |
|---|---|
| `DEMO_GATE_API=2` | `DEMO01 NOT RUN: GATE_API 2, core supports 1` |
| `DEMO_GATE_UNLICENSED=1` | `DEMO01 NOT RUN (not licensed): ...` |
| `DEMO_GATE_DISABLE_AFTER=3` | `DEMO01 DISABLED after 3 event(s): ...` |

`scripts/demo-gate-plugins.sh [WORK_DIR]` needs Python 3.11 or newer (the default `python3` on some systems is older; set `PYTHON=python3.12`). It runs the whole sequence in a fresh virtual environment: the core alone, then with the plugin, then each switch, then `--no-plugin-gates`. It replays the recorded fixture through `import-logs`, so the replay needs no network and no fastmcp, and it checks after each step that the built-in gates' results and the exit codes are identical to the core-only run. Setting up the virtual environment installs the core's dependencies from your package index unless pip has them cached (`PIP_ARGS="--no-index --find-links DIR"` points it elsewhere).
