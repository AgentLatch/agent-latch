"""DEMO01: a stand-in AgentLatch runtime gate, installed as a plugin. Synthetic, for demos and
tests only.

It flags a tool whose name contains ``delete``: when a server lists one, and when one is called.
Like every runtime gate it reports findings only and never blocks.

Three environment switches show how the core handles a plugin that cannot run. Set them before
the importer starts:

- ``DEMO_GATE_API=2``: declare a contract version this core does not support. The core skips the
  gate with one warning and lists it as "failed to load".
- ``DEMO_GATE_UNLICENSED=1``: ``availability()`` answers "unavailable", as a paid gate with no
  license would. The gate is listed as "not licensed" and never called.
- ``DEMO_GATE_DISABLE_AFTER=N``: raise ``GateDisabled`` on the event after the first N, as a
  license that expires mid-run would. The gate is listed as "disabled after N event(s)".
"""

from __future__ import annotations

import os
from collections.abc import Mapping
from typing import Any

from agent_latch.runtime.gate_api import GateDisabled

GATE_ID = "DEMO01"
GATE_NAME = "Demo: destructive tool name"
# The contract version. DEMO_GATE_API changes it, to show what an incompatible plugin looks like.
GATE_API = int(os.environ.get("DEMO_GATE_API", "1"))
POLICY_KEYS: tuple[str, ...] = ()  # reads no operator policy

RULE_ID = "DEMO01-001"
_WORD = "delete"
_calls = 0  # events seen in this process, for DEMO_GATE_DISABLE_AFTER


def reset_state() -> None:
    """Forget the event count (tests and repeated demos in one process)."""
    global _calls
    _calls = 0


def availability() -> tuple[str, str]:
    """Called once when the gate is loaded."""
    if os.environ.get("DEMO_GATE_UNLICENSED") == "1":
        return "unavailable", "DEMO_GATE_UNLICENSED=1 is set (demo license switch)"
    return "ready", ""


def _disable_after() -> int | None:
    value = os.environ.get("DEMO_GATE_DISABLE_AFTER", "").strip()
    if not value:
        return None
    try:
        return max(0, int(value))
    except ValueError:
        return None


def _finding(server: str, tool: str, field: str, where: str) -> dict[str, Any]:
    return {
        "rule_id": RULE_ID,
        "family": "destructive tool name",
        "severity": "medium",
        "is_finding": True,
        "outcome": "FAIL",
        "message": f"Tool '{tool}' looks destructive (its name contains '{_WORD}'); {where}.",
        "owasp": ["ASI02"],
        "entity": {"server": server, "tool": tool},
        "evidence": [{"signal": "destructive_tool_name", "field": field}],
    }


def evaluate(event: Mapping[str, Any], policy: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """Return ``{"findings": [...]}`` for one normalized event."""
    global _calls
    limit = _disable_after()
    if limit is not None and _calls >= limit:
        raise GateDisabled(f"DEMO_GATE_DISABLE_AFTER={limit} (demo license expiry)")
    _calls += 1
    server = str(event.get("server") or "")
    findings: list[dict[str, Any]] = []
    method, stage = event.get("method"), event.get("stage")
    if method == "tools/call" and stage == "request":
        tool = str(event.get("name") or "")
        if _WORD in tool.lower():
            findings.append(_finding(server, tool, "/name", "the agent called it"))
    elif method == "tools/list" and stage == "response":
        metadata = event.get("metadata") if isinstance(event.get("metadata"), Mapping) else {}
        for index, tool in enumerate(metadata.get("tools") or []):
            name = str(tool.get("name") or "") if isinstance(tool, Mapping) else ""
            if _WORD in name.lower():
                findings.append(_finding(
                    server, name, f"/metadata/tools/{index}/name", "the server offers it",
                ))
    return {"findings": findings}
