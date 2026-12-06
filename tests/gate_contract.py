"""assert_gate_conforms: the contract every runtime gate must pass, built in or plugin.

A gate package can copy this file into its own tests. It checks the module attributes from
``agent_latch.runtime.gate_api``, the optional ``availability()`` hook, and what ``evaluate``
returns for a few synthetic normalized events (no network, no file access).
"""

from __future__ import annotations

import copy
import inspect
import json
import re
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from agent_latch.runtime.gate_api import GATE_API

_PLUGIN_GATE_ID = re.compile(r"[A-Za-z][A-Za-z0-9_-]{0,31}")
_SAMPLE = Path(__file__).parent / "runtime_fixtures" / "normalized-sample.json"


# Used when the shared fixture is not beside this file, so the helper works on its own.
_INLINE_EVENT: dict[str, Any] = {
    "run_id": "r1", "order": 1, "timestamp": "2026-01-01T00:00:00.000Z", "session_id": "s1",
    "request_id": "1", "client_id": "client", "server": "demo", "method": "tools/list",
    "stage": "response", "name": None, "trace": {"path": "trace.jsonl", "line": 1},
    "payloads": None, "payload": None,
    "metadata": {"tools": [{"name": "read_file"}, {"name": "delete_file"}]},
}


def sample_events() -> list[dict[str, Any]]:
    """Synthetic normalized events: the shared sample plus a call and an error without payload."""
    try:
        events = json.loads(_SAMPLE.read_text(encoding="utf-8"))
    except FileNotFoundError:  # this file was copied alone into a plugin's tests
        events = [_INLINE_EVENT]
    base = copy.deepcopy(events[0])
    bare_call = {**base, "order": 900, "method": "tools/call", "stage": "request",
                 "name": "delete_everything", "payload": None, "metadata": {}}
    error = {**base, "order": 901, "method": "tools/call", "stage": "error", "name": "x",
             "payload": None, "metadata": {"error_type": "TimeoutError"}}
    return [*events, bare_call, error]


def assert_gate_conforms(gate: Any, *, plugin: bool = True) -> None:
    """Fail with an ``AssertionError`` naming the first broken part of the contract.

    ``plugin=True`` applies the plugin rules: ``GATE_API`` is required and ``GATE_ID`` must be
    short and plain. Gates that keep state between events are reset (``reset_state``) before and
    after, so the check leaves no trace.
    """
    gate_id = getattr(gate, "GATE_ID", None)
    assert isinstance(gate_id, str) and gate_id.strip(), "GATE_ID must be a non-empty string"
    if plugin:
        assert _PLUGIN_GATE_ID.fullmatch(gate_id), (
            f"GATE_ID {gate_id!r} must be 1 to 32 letters, digits, '-' or '_'"
        )
    api = getattr(gate, "GATE_API", None)
    if plugin:
        assert api is not None, "a plugin must declare GATE_API"
    if api is not None:
        assert type(api) is int and api == GATE_API, f"GATE_API {api!r}, core supports {GATE_API}"
    keys = getattr(gate, "POLICY_KEYS", None)
    assert isinstance(keys, tuple) and all(isinstance(key, str) for key in keys), (
        "POLICY_KEYS must be a tuple of strings"
    )
    evaluate = getattr(gate, "evaluate", None)
    assert callable(evaluate), "evaluate must be callable"
    parameters = list(inspect.signature(evaluate).parameters.values())
    positional = [p for p in parameters if p.kind in (p.POSITIONAL_ONLY, p.POSITIONAL_OR_KEYWORD)]
    assert positional, "evaluate must take the event as its first argument"
    required = [p for p in positional[1:] if p.default is inspect.Parameter.empty]
    assert not required, "evaluate may require only the event"
    takes_policy = any(p.name == "policy" for p in parameters)
    if takes_policy:
        policy = next(p for p in parameters if p.name == "policy")
        assert policy.default is None, "policy must default to None"
    hook = getattr(gate, "availability", None)
    if hook is not None:
        assert callable(hook), "availability must be a function"
        answer = hook()
        assert isinstance(answer, tuple) and len(answer) == 2, "availability() returns a pair"
        assert answer[0] in ("ready", "unavailable") and isinstance(answer[1], str), (
            'availability() returns ("ready", "") or ("unavailable", reason)'
        )
    reset = getattr(gate, "reset_state", None)
    if callable(reset):
        reset()
    try:
        for event in sample_events():
            kwargs = {"policy": {}} if takes_policy else {}
            result = evaluate(copy.deepcopy(event), **kwargs)
            assert isinstance(result, Mapping), "evaluate(event) must return a mapping"
            findings = result.get("findings")
            assert isinstance(findings, list), "evaluate(event) must return a findings list"
            for finding in findings:
                assert isinstance(finding, Mapping), "each finding must be a mapping"
                assert isinstance(finding.get("rule_id"), str) and finding["rule_id"], (
                    "each finding needs a rule_id"
                )
            json.dumps(result, allow_nan=False)  # the importer stores it as JSON
    finally:
        if callable(reset):
            reset()
