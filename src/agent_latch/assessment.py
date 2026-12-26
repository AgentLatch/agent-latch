"""The combined assessment: one document with the static scan, the runtime report, and a gate rollup.

``build_assessment`` takes the two reports as their JSON dicts (``agentlatch.report/1`` and
``agentlatch.runtime-report/1``) and returns ``agentlatch.assessment/1`` (schema in ``schema.py``,
``docs/assessment-schema.json``). Either report may be missing: it is then ``null``, and every
gate shows that side as ``not_run``, never as clean.

The gate rollup is computed from the two dicts and the catalog only, so anything that reads the
same JSON (the HTML report, a later dashboard) gets the same answer.

States, for each side of each gate:

- ``findings``: at least one finding (or a failed audit trail) for this gate.
- ``no_findings``: the checks ran and found nothing. Never a proof that the gate is met.
- ``inconclusive``: only coverage notes or gate errors (runtime finding ``kind`` other than
  ``finding``), gate coverage was not recorded, or the audit trail is not anchored. Not a pass.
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
from agent_latch.catalog import EU_AI_ACT_ARTICLES, GATES, GATES_BY_ID, detectors_for
from agent_latch.report import SEVERITY_ORDER
from agent_latch.scan_coverage import SKIP_REASONS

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
_AUDIT_GATE = "ALR15"
_UNSEALED_RULE = "ALR15-R02"
_UNLISTED = "_below_min_severity"  # marks a hidden finding inside the rollup; never written out
_UNATTRIBUTED = (
    "Findings were left out of the report, and the gates they belong to are not known."
)
# Which sides each catalog gate has a detector on, worked out once.
_HAS_STATIC = {g.id: any(d.mode in _STATIC_MODES for d in detectors_for(g.id)) for g in GATES}
_HAS_RUNTIME = {g.id: any(d.mode == "runtime" for d in detectors_for(g.id)) for g in GATES}
_DISCLAIMER = (
    "Selected static checks and monitor-only runtime gates. A clean result means only that the "
    "enabled checks found nothing; it is not a certification or proof that the agent is secure."
)


def _now() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _side(state: str, findings: list[Mapping[str, Any]], detail: str = "", *,
          extra: int = 0) -> dict[str, Any]:
    """``finding_count`` is the rows listed for this gate, plus ``extra`` verdicts that are not
    rows (a failed audit trail); ``max_severity`` comes from the rows only. Rows that
    ``--min-severity`` left out of the report are counted, and ``detail`` says how many."""
    unlisted = [item[_UNLISTED] for item in findings if item.get(_UNLISTED)]
    if unlisted:
        detail = f"{detail} {len(unlisted)} {unlisted[0]}, not listed.".strip()
    severities = [str(item.get("severity") or "unknown") for item in findings]
    worst = min(severities, key=lambda s: SEVERITY_ORDER.get(s, 5)) if severities else None
    return {
        "state": state, "finding_count": len(findings) + extra, "max_severity": worst,
        "detail": detail,
    }


def _is_finding(item: Mapping[str, Any]) -> bool:
    """A real finding, not a coverage note or a gate error. Static findings have no ``kind``."""
    return item.get("kind", "finding") == "finding"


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


def _with_hidden(report: Mapping[str, Any] | None,
                 hidden: Iterable[Mapping[str, Any]]) -> tuple[list[Mapping[str, Any]], bool]:
    """The report's findings plus the ones ``--min-severity`` or ``--changed-from`` hid, and
    whether the report hid more than ``hidden`` accounts for (then a gate without findings cannot be called clean)."""
    if report is None:
        return [], False
    why = "below --min-severity"
    if report.get("changed_from") is not None:
        why = "hidden by --changed-from or --min-severity"
    marked = [{**item, _UNLISTED: why} for item in hidden]
    hid = int(report.get("hidden_below_min_severity") or 0) + int(report.get("hidden_unchanged") or 0)
    missing = hid > len(marked)
    return [*(report.get("findings") or []), *marked], missing


def _static_side(gate_id: str, static: Mapping[str, Any] | None,
                 grouped: dict[str, list[Mapping[str, Any]]],
                 unattributed: bool) -> dict[str, Any]:
    if static is None:
        return _side(NOT_RUN, [], "The static scan was not part of this run.")
    if not _HAS_STATIC[gate_id]:
        return _side(NO_CHECKS, [], "AgentLatch has no code check for this gate.")
    found = grouped.get(gate_id, [])
    if found:
        return _side(FINDINGS, found)
    if unattributed:
        return _side(INCONCLUSIVE, [], _UNATTRIBUTED)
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
    statuses = ", ".join(str(v.get("status")) for v in failed)
    store = runtime.get("event_store")
    if (
        isinstance(store, Mapping) and store.get("sealed") is False
        and not any(item.get("rule_id") == _UNSEALED_RULE for item in found)
    ):
        # The verdict counts even when the report does not list its ALR15-R02 row.
        detail = "Event store unsealed: its record cannot be checked."
        if statuses:
            detail = f"Audit trail: {statuses}. {detail}"
        return _side(FINDINGS, found, detail, extra=len(failed) + 1)
    if failed or found:
        detail = f"Audit trail: {statuses}." if statuses else str(found[0].get("message") or "")
        return _side(FINDINGS, found, detail, extra=len(failed))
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
                  grouped: dict[str, list[Mapping[str, Any]]],
                  entries: dict[str, Mapping[str, Any]] | None, unattributed: bool, *,
                  plugin: bool) -> dict[str, Any]:
    if runtime is None:
        return _side(NOT_RUN, [], "The runtime report was not part of this run.")
    found = grouped.get(gate_id, [])
    if gate_id == _AUDIT_GATE:
        return _audit_side(runtime, found)
    if not plugin and not _HAS_RUNTIME[gate_id]:
        return _side(NO_CHECKS, [], "AgentLatch has no runtime check for this gate.")
    if any(_is_finding(item) for item in found):
        return _side(FINDINGS, found)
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
        if unattributed:
            return _side(INCONCLUSIVE, [], _UNATTRIBUTED)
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
                runtime_groups: dict[str, list[Mapping[str, Any]]],
                entries: dict[str, Mapping[str, Any]] | None,
                static_unattributed: bool, runtime_unattributed: bool) -> dict[str, Any]:
    return {
        "id": gate_id,
        "name": name,
        "outcome": outcome,
        "owasp": list(owasp),
        "eu_ai_act": [] if plugin else [
            {"id": article, "name": EU_AI_ACT_ARTICLES.get(article, "")}
            for article in GATES_BY_ID[gate_id].eu_ai_act
        ],
        "detectors": [] if plugin else [
            {"id": d.id, "mode": d.mode} for d in detectors_for(gate_id)
        ],
        "plugin": plugin,
        "static": (
            _side(NO_CHECKS, [], "A plugin gate has no code check.") if plugin
            else _static_side(gate_id, static, static_groups, static_unattributed)
        ),
        "runtime": _runtime_side(
            gate_id, runtime, runtime_groups, entries, runtime_unattributed, plugin=plugin
        ),
    }


def gate_rollup(static: Mapping[str, Any] | None,
                runtime: Mapping[str, Any] | None, *,
                hidden_static: Iterable[Mapping[str, Any]] = (),
                hidden_runtime: Iterable[Mapping[str, Any]] = ()) -> list[dict[str, Any]]:
    """One entry per catalog gate (catalog order), then plugin gates seen in the runtime run.

    ``--min-severity`` decides what a report lists, not what a gate found: ``hidden_static`` and
    ``hidden_runtime`` are the findings it left out, and the rollup counts them."""
    static_findings, static_unattributed = _with_hidden(static, hidden_static)
    runtime_findings, runtime_unattributed = _with_hidden(runtime, hidden_runtime)
    static_groups, runtime_groups = _by_gate(static_findings), _by_gate(runtime_findings)
    entries = _coverage_entries(runtime) if runtime is not None else None
    common = {"static": static, "runtime": runtime, "static_groups": static_groups,
              "runtime_groups": runtime_groups, "entries": entries,
              "static_unattributed": static_unattributed,
              "runtime_unattributed": runtime_unattributed}
    gates = [
        _gate_entry(gate.id, gate.name, gate.outcome, gate.owasp, plugin=False, **common)
        for gate in GATES
    ]
    if runtime is not None:
        names: dict[str, str] = {}
        for gate_id, entry in (entries or {}).items():
            if gate_id not in GATES_BY_ID:
                names[gate_id] = str(entry.get("name") or gate_id)
        for gate_id in runtime_groups:
            if gate_id and gate_id not in GATES_BY_ID:
                names.setdefault(gate_id, gate_id)
        for gate_id in sorted(names):
            gates.append(_gate_entry(gate_id, names[gate_id], "", (), plugin=True, **common))
    return gates


def ungated_counts(static: Mapping[str, Any] | None,
                   runtime: Mapping[str, Any] | None) -> dict[str, int]:
    """Listed findings that belong to no gate in the rollup (for example the unreadable-manifest
    diagnostic). Per-gate counts plus these add up to the reports' totals, plus any findings
    below ``--min-severity`` that the rollup counts."""
    static_count = sum(1 for f in (static or {}).get("findings") or [] if not _gate_id(f))
    runtime_count = sum(1 for f in (runtime or {}).get("findings") or [] if not _gate_id(f))
    return {"static": static_count, "runtime": runtime_count}


def _blocking(findings: Iterable[Mapping[str, Any]], fail_on: str) -> int:
    """Findings at or above ``fail_on``, by the exit code's rule: ``unknown`` fails closed."""
    threshold = SEVERITY_ORDER.get(fail_on)
    if threshold is None:
        return 0
    return sum(
        1 for f in findings
        if f.get("severity") == "unknown" or SEVERITY_ORDER.get(f.get("severity"), 99) <= threshold
    )


def _trail_reasons(runtime: Mapping[str, Any]) -> list[str]:
    reasons = []
    trail = runtime.get("audit_trail")
    if trail and trail.get("failed"):
        reasons.append(f"Audit trail {trail.get('status')}: the runtime log cannot be trusted.")
    store = runtime.get("event_store")
    if store and not store.get("sealed", True):
        reasons.append("Event store unsealed: its record cannot be checked.")
    elif store and (store.get("verification") or {}).get("failed"):
        status = store["verification"].get("status")
        reasons.append(f"Event store {status}: the stored events cannot be trusted.")
    return reasons


def run_result(static: Mapping[str, Any] | None, runtime: Mapping[str, Any] | None, *,
               fail_on: str, exit_code: int) -> dict[str, Any]:
    """What the command decided: ``--fail-on``, the exit code it returned, and why, in the
    words the terminal uses. The exit code is passed in, never recomputed here."""
    reasons: list[str] = []
    if static is not None and fail_on != "none":
        count = _blocking(static.get("findings", []), fail_on)
        if count:
            reasons.append(f"{count} static-scan finding(s) at or above --fail-on {fail_on}.")
    if runtime is not None:
        trail = _trail_reasons(runtime)
        reasons.extend(trail)
        if not trail and fail_on != "none":
            count = _blocking(runtime.get("findings", []), fail_on)
            if count:
                reasons.append(f"{count} runtime finding(s) at or above --fail-on {fail_on}.")
    return {"fail_on": fail_on, "exit_code": exit_code, "reasons": reasons}


def build_assessment(static: Mapping[str, Any] | None,
                     runtime: Mapping[str, Any] | None,
                     *, generated_at: str | None = None,
                     result: Mapping[str, Any] | None = None,
                     hidden_static: Iterable[Mapping[str, Any]] = (),
                     hidden_runtime: Iterable[Mapping[str, Any]] = ()) -> dict[str, Any]:
    """The combined document. Both reports are embedded unchanged. ``generated_at`` defaults to
    now (UTC); pass it for reproducible output. ``result`` is ``run_result(...)``, or None when
    the caller did not decide an exit code. ``hidden_static`` and ``hidden_runtime`` are the
    findings ``--min-severity`` left out: only the gate rollup uses them."""
    if static is None and runtime is None:
        raise ValueError("an assessment needs a static scan, a runtime report, or both")
    return {
        "report_schema": ASSESSMENT_SCHEMA,
        "scanner": {"name": "AgentLatch", "version": __version__},
        "generated_at": generated_at or _now(),
        "static": dict(static) if static is not None else None,
        "runtime": dict(runtime) if runtime is not None else None,
        "gates": gate_rollup(
            static, runtime, hidden_static=hidden_static, hidden_runtime=hidden_runtime
        ),
        "ungated": ungated_counts(static, runtime),
        "result": dict(result) if result is not None else None,
        # Plain-language meanings of codes the embedded reports use, so a reader needs no lookup.
        "notes": {"skip_reasons": dict(SKIP_REASONS)},
        "disclaimer": _DISCLAIMER,
    }
