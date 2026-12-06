# demo-gate-plugin

A stand-in [AgentLatch](https://github.com/AgentLatch/agent-latch) runtime gate, installed as a plugin. It is synthetic and exists for demos and tests: it shows how a gate in another package is found, run and reported, and how each failure mode looks. It is not a security check you should rely on.

The gate `DEMO01` flags a tool whose name contains `delete`, when a server lists it and when it is called (rule `DEMO01-001`, medium). Like every runtime gate it reports findings and never blocks.

## Install

The core must already be installed in the same environment (this package does not depend on it, so pip never fetches one):

```sh
pip install -e .                       # from the agent-latch repository root
pip install -e examples/gate-plugin
agent-latch-runtime gates              # DEMO01  plugin  demo-gate-plugin 0.1.0  1  loaded
```

It registers itself in `pyproject.toml`:

```toml
[project.entry-points."agent_latch.gates"]
DEMO01 = "demo_gate_plugin"
```

## Try it

`fixture/` holds a recorded session (trace and payloads) with a synthetic file server that offers and calls `delete_file`. It holds no real data.

```sh
mkdir -p /tmp/demo01 && cp examples/gate-plugin/fixture/*.jsonl /tmp/demo01/
agent-latch-runtime import-logs --dir /tmp/demo01 --once --quiet
agent-latch --runtime-result /tmp/demo01/gate-results.csv --plain
```

Environment switches, read when the importer starts:

| Switch | What the core shows |
|---|---|
| `DEMO_GATE_API=2` | `DEMO01 NOT RUN: GATE_API 2, core supports 1` (skipped with one warning) |
| `DEMO_GATE_UNLICENSED=1` | `DEMO01 NOT RUN (not licensed): ...` (`availability()` says unavailable) |
| `DEMO_GATE_DISABLE_AFTER=3` | `DEMO01 DISABLED after 3 event(s): ...` (raises `GateDisabled` on the fourth event) |

In each case the built-in gates' findings and the exit codes stay the same. `scripts/demo-gate-plugins.sh` in the repository runs all of this in a fresh virtual environment. The contract and the trust model are in [docs/gate-plugins.md](../../docs/gate-plugins.md).
