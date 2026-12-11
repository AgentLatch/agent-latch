"""The combined assessment: one document with the code scan, the runtime report, and a gate rollup.

``build_assessment`` takes the two reports as their JSON dicts (``agentlatch.report/1`` and
``agentlatch.runtime-report/1``) and returns ``agentlatch.assessment/1`` (schema in ``schema.py``,
``docs/assessment-schema.json``). Either report may be missing: it is then ``null``, and every
gate shows that side as ``not_run``, never as clean.

The gate rollup is computed from the two dicts and the catalog only, so anything that reads the
same JSON (the HTML report, a later dashboard) gets the same answer.

States, for each side of each gate:

- ``findings``: at least one finding (or a failed audit trail) for this gate.
- ``no_findings``: the checks ran and found nothing. Never a proof that the gate is met.
- ``inconclusive``: only coverage notes, gate coverage was not recorded, or the audit trail is
  not anchored. Not a pass.
- ``no_checks``: AgentLatch has no detector for this gate on this side.
- ``not_run``: this side was not part of the run, or the gate did not run in it.
- ``not_installed``: a plugin gate that no installed package provides.
- ``disabled``: the gate stopped itself during the run.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from datetime import UTC, datetime
from typing import Any

from agent_latch import __version__
from agent_latch.catalog import DIAGNOSTICS, GATES, GATES_BY_ID, detectors_for

ASSESSMENT_SCHEMA = "agentlatch.assessment/1"

FINDINGS = "findings"
NO_FINDINGS = "no_findings"
INCONCLUSIVE = "inconclusive"
NO_CHECKS = "no_checks"
NOT_RUN = "not_run"
NOT_INSTALLED = "not_installed"
DISABLED = "disabled"
STATES = (FINDINGS, NO_FINDINGS, INCONCLUSIVE, NO_CHECKS, NOT_RUN, NOT_INSTALLED, DISABLED)

_STATIC_MODES = {"static", "manifest", "dependency audit (opt-in)"}
_SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4, "unknown": 5}
_AUDIT_GATE = "ALR15"
_DISCLAIMER = (
    "Selected static checks and monitor-only runtime gates. A clean result means only that the "
    "enabled checks found nothing; it is not a certification or proof that the agent is secure."
)


def _now() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _side(state: str, findings: list[Mapping[str, Any]], detail: str = "") -> dict[str, Any]:
    severities = [str(item.get("severity") or "unknown") for item in findings]
    worst = min(severities, key=lambda s: _SEVERITY_RANK.get(s, 5)) if severities else None
    return {"state": state, "finding_count": len(findings), "max_severity": worst, "detail": detail}


def _gate_id(finding: Mapping[str, Any]) -> str:
    gate = finding.get("gate")
    if isinstance(gate, Mapping) and gate.get("id"):
        return str(gate["id"])
    return str(finding.get("recorded_gate") or "")


def _by_gate(findings: Iterable[Mapping[str, Any]]) -> dict[str, list[Mapping[str, Any]]]:
    grouped: dict[str, list[Mapping[str, Any]]] = {}
    for finding in findings:
        grouped.setdefault(_gate_id(finding), []).append(finding)
    return grouped


def _static_side(gate_id: str, static: Mapping[str, Any] | None,
                 grouped: dict[str, list[Mapping[str, Any]]]) -> dict[str, Any]:
    if static is None:
        return _side(NOT_RUN, [], "The code scan was not part of this run.")
    if not any(d.mode in _STATIC_MODES for d in detectors_for(gate_id)):
        return _side(NO_CHECKS, [], "AgentLatch has no code check for this gate.")
    found = grouped.get(gate_id, [])
    if found:
        return _side(FINDINGS, found)
    return _side(NO_FINDINGS, [], "The enabled code checks found nothing for this gate.")


def _verdicts(runtime: Mapping[str, Any]) -> list[Mapping[str, Any]]:
    verdicts = []
    if isinstance(runtime.get("audit_trail"), Mapping):
        verdicts.append(runtime["audit_trail"])
    store = runtime.get("event_store")
    if isinstance(store, Mapping) and isinstance(store.get("verification"), Mapping):
        verdicts.append(store["verification"])
    return verdicts


def _audit_side(runtime: Mapping[str, Any], found: list[Mapping[str, Any]]) -> dict[str, Any]:
    verdicts = _verdicts(runtime)
    failed = [v for v in verdicts if v.get("failed")]
    if failed or found:
        rows = [*found, *({"severity": "high"} for _ in failed)]
        statuses = ", ".join(str(v.get("status")) for v in failed)
        return _side(FINDINGS, rows, f"Audit trail: {statuses}." if statuses else "")
    if not verdicts:
        return _side(NOT_RUN, [], "No ledger or event store was checked (--ledger, --database).")
    if any(v.get("status") == "unanchored" for v in verdicts):
        return _side(INCONCLUSIVE, [], "The trail verifies locally but is not anchored.")
    return _side(NO_FINDINGS, [], "The audit trail verifies and matches its anchor.")


def _coverage_entries(runtime: Mapping[str, Any]) -> dict[str, Mapping[str, Any]] | None:
    coverage = runtime.get("gate_coverage")
    if not isinstance(coverage, Mapping) or not isinstance(coverage.get("gates"), list):
        return None
    return {
        str(entry.get("gate_id")): entry
        for entry in coverage["gates"]
        if isinstance(entry, Mapping) and entry.get("gate_id")
    }


def _runtime_side(gate_id: str, runtime: Mapping[str, Any] | None,
                  grouped: dict[str, list[Mapping[str, Any]]], *, plugin: bool) -> dict[str, Any]:
    if runtime is None:
        return _side(NOT_RUN, [], "The runtime report was not part of this run.")
    found = grouped.get(gate_id, [])
    if gate_id == _AUDIT_GATE:
        return _audit_side(runtime, found)
    if not plugin and not any(d.mode == "runtime" for d in detectors_for(gate_id)):
        return _side(NO_CHECKS, [], "AgentLatch has no runtime check for this gate.")
    real = [item for item in found if str(item.get("rule_id")) not in DIAGNOSTICS]
    if real:
        return _side(FINDINGS, found)
    entries = _coverage_entries(runtime)
    if entries is None:
        detail = "Gate coverage was not recorded for this run, so a clean result cannot be shown."
        if found:
            detail = str(found[0].get("message") or detail)
        return _side(INCONCLUSIVE, found, detail)
    entry = entries.get(gate_id)
    if entry is None:
        if found:
            return _side(INCONCLUSIVE, found, str(found[0].get("message") or ""))
        return _side(NOT_RUN, [], "The gate was not part of this run.")
    state = str(entry.get("state") or "")
    reason = str(entry.get("detail") or "")
    if state == "ran":
        if found:
            return _side(INCONCLUSIVE, found, str(found[0].get("message") or ""))
        events = entry.get("events")
        return _side(NO_FINDINGS, [], f"Checked {events} event(s); nothing found."
                     if isinstance(events, int) else "Nothing found.")
    if state == "not installed":
        return _side(NOT_INSTALLED, found, reason or "No installed plugin provides this gate.")
    if state == "disabled":
        return _side(DISABLED, found, reason or "The gate stopped itself during the run.")
    label = state or "not run"
    return _side(NOT_RUN, found, f"{label}: {reason}" if reason else label)


def _gate_entry(gate_id: str, name: str, outcome: str, owasp: Iterable[str], *, plugin: bool,
                static: Mapping[str, Any] | None, runtime: Mapping[str, Any] | None,
                static_groups: dict[str, list[Mapping[str, Any]]],
                runtime_groups: dict[str, list[Mapping[str, Any]]]) -> dict[str, Any]:
    return {
        "id": gate_id,
        "name": name,
        "outcome": outcome,
        "owasp": list(owasp),
        "plugin": plugin,
        "static": (
            _side(NO_CHECKS, [], "A plugin gate has no code check.") if plugin
            else _static_side(gate_id, static, static_groups)
        ),
        "runtime": _runtime_side(gate_id, runtime, runtime_groups, plugin=plugin),
    }


def gate_rollup(static: Mapping[str, Any] | None,
                runtime: Mapping[str, Any] | None) -> list[dict[str, Any]]:
    """One entry per catalog gate (catalog order), then plugin gates seen in the runtime run."""
    static_groups = _by_gate(static.get("findings") or []) if static else {}
    runtime_groups = _by_gate(runtime.get("findings") or []) if runtime else {}
    gates = [
        _gate_entry(gate.id, gate.name, gate.outcome, gate.owasp, plugin=False, static=static,
                    runtime=runtime, static_groups=static_groups, runtime_groups=runtime_groups)
        for gate in GATES
    ]
    if runtime is not None:
        names: dict[str, str] = {}
        for gate_id, entry in (_coverage_entries(runtime) or {}).items():
            if gate_id not in GATES_BY_ID:
                names[gate_id] = str(entry.get("name") or gate_id)
        for gate_id in runtime_groups:
            if gate_id and gate_id not in GATES_BY_ID:
                names.setdefault(gate_id, gate_id)
        for gate_id in sorted(names):
            gates.append(_gate_entry(
                gate_id, names[gate_id], "", (), plugin=True, static=static, runtime=runtime,
                static_groups=static_groups, runtime_groups=runtime_groups,
            ))
    return gates


def build_assessment(static: Mapping[str, Any] | None,
                     runtime: Mapping[str, Any] | None) -> dict[str, Any]:
    """The combined document. Both reports are embedded unchanged."""
    if static is None and runtime is None:
        raise ValueError("an assessment needs a code scan, a runtime report, or both")
    return {
        "report_schema": ASSESSMENT_SCHEMA,
        "scanner": {"name": "AgentLatch", "version": __version__},
        "generated_at": _now(),
        "static": dict(static) if static is not None else None,
        "runtime": dict(runtime) if runtime is not None else None,
        "gates": gate_rollup(static, runtime),
        "disclaimer": _DISCLAIMER,
    }
