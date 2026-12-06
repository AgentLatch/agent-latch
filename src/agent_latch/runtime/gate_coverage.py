"""Gate coverage: which runtime gates ran on a run, and why any did not.

A gate that did not run must never read as "no findings". The importer writes this record as
``gate-coverage.json`` beside ``gate-results.csv`` (schema ``agentlatch.runtime.gate-coverage/1``,
mode 0600), prints a short summary, and the runtime report and its SARIF repeat it. Coverage never
changes findings, severity or exit codes.

States: ``ran``; ``not installed`` (a ``pro`` catalog gate with no plugin); ``not licensed``
(the gate's ``availability()`` said unavailable); ``failed to load``; ``no events`` (the gate loaded but the import evaluated no events, so
nothing was checked); ``disabled`` (the gate raised
``GateDisabled`` during the run); ``disabled by operator`` (``--no-plugin-gates``).

Standard library only. Text that came from a plugin is already masked and shortened by the
loader; it is escaped again here before it reaches a terminal.
"""

from __future__ import annotations

import json
import os
import tempfile
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from agent_latch.runtime.gate_api import (
    GATE_API,
    SOURCE_PLUGIN,
    STATE_DISABLED,
    STATE_LOADED,
    STATE_SKIPPED,
    STATE_UNAVAILABLE,
    GateStatus,
)
from agent_latch.runtime.redact import safe_text

COVERAGE_SCHEMA = "agentlatch.runtime.gate-coverage/1"
COVERAGE_FILE = "gate-coverage.json"
MAX_COVERAGE_BYTES = 1_000_000

RAN = "ran"
NO_EVENTS = "no events"
NOT_INSTALLED = "not installed"
NOT_LICENSED = "not licensed"
FAILED_TO_LOAD = "failed to load"
DISABLED = "disabled"
DISABLED_BY_OPERATOR = "disabled by operator"
COVERAGE_STATES = (
    RAN, NO_EVENTS, NOT_INSTALLED, NOT_LICENSED, FAILED_TO_LOAD, DISABLED, DISABLED_BY_OPERATOR
)

_FROM_LOAD_STATE = {
    STATE_LOADED: RAN,
    STATE_SKIPPED: FAILED_TO_LOAD,
    STATE_UNAVAILABLE: NOT_LICENSED,
    STATE_DISABLED: DISABLED_BY_OPERATOR,
}
_LABEL = {
    NO_EVENTS: "NOT RUN (no events were evaluated)",
    FAILED_TO_LOAD: "NOT RUN",
    NOT_LICENSED: "NOT RUN (not licensed)",
    NOT_INSTALLED: "NOT RUN (not installed)",
    DISABLED_BY_OPERATOR: "NOT RUN (disabled by operator)",
    DISABLED: "DISABLED",
}


def coverage_path_for(csv_path: Path) -> Path:
    """``gate-coverage.json`` beside the default ``gate-results.csv``; ``NAME.coverage.json``
    beside any other results file, so two result files in one folder never share it."""
    if csv_path.name == "gate-results.csv":
        return csv_path.with_name(COVERAGE_FILE)
    return csv_path.with_name(f"{csv_path.stem}.coverage.json")


def build_coverage(
    statuses: Sequence[GateStatus],
    events: Mapping[str, int],
    disabled: Mapping[str, str],
    errors: Mapping[str, int] | None = None,
    *,
    plugin_gates: bool = True,
) -> dict[str, Any]:
    """The coverage record for one import: one entry per gate, in load order."""
    from agent_latch.catalog import GATES

    entries: list[dict[str, Any]] = []
    present: set[str] = set()
    for status in statuses:
        state = _FROM_LOAD_STATE.get(status.state, FAILED_TO_LOAD)
        detail = status.detail
        count = events.get(status.gate_id, 0) if status.state == STATE_LOADED else 0
        if status.state == STATE_LOADED and count == 0:
            state = NO_EVENTS  # loaded, but it checked nothing: never "ran"
        if status.state == STATE_LOADED and status.gate_id in disabled:
            state = DISABLED
            reason = disabled[status.gate_id]
            detail = f"after {count} event(s)" + (f": {reason}" if reason else "")
        entries.append({
            "gate_id": status.gate_id,
            "name": status.name,
            "source": status.source,
            "package": status.package,
            "version": status.version,
            "gate_api": status.api,
            "entry_point": status.entry_point,
            "state": state,
            "detail": detail,
            "events": count,
            "errors": (errors or {}).get(status.gate_id, 0) if status.state == STATE_LOADED else 0,
        })
        present.add(status.gate_id)
    for gate in GATES:
        if gate.tier == "pro" and gate.id not in present:
            entries.append({
                "gate_id": gate.id,
                "name": gate.name,
                "source": SOURCE_PLUGIN,
                "package": "",
                "version": "",
                "gate_api": None,
                "entry_point": "",
                "state": NOT_INSTALLED,
                "detail": "no installed plugin provides this gate",
                "events": 0,
                "errors": 0,
            })
    ran = sum(entry["state"] == RAN for entry in entries)
    with_errors = sum(entry["state"] == RAN and entry["errors"] > 0 for entry in entries)
    return {
        "schema": COVERAGE_SCHEMA,
        "gate_api": GATE_API,
        "plugin_gates": "enabled" if plugin_gates else DISABLED_BY_OPERATOR,
        "all_ran": bool(entries) and ran == len(entries),
        "ran": ran,
        "ran_with_errors": with_errors,
        "total": len(entries),
        "gates": entries,
    }


def write_coverage(path: Path, coverage: Mapping[str, Any]) -> None:
    """Replace ``path`` with ``coverage`` (mode 0600). Raises ``OSError``."""
    path.parent.mkdir(parents=True, exist_ok=True)
    # A new, uniquely named file (mode 0600, never an existing one or a symlink): the name can
    # never be one of the importer's inputs, and nothing already on disk is truncated.
    fd, name = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
    temporary = Path(name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as stream:
            if hasattr(os, "fchmod"):
                os.fchmod(stream.fileno(), 0o600)  # the open file, never a path that may be swapped
            json.dump(coverage, stream, ensure_ascii=False, indent=2)
            stream.write("\n")
        os.replace(temporary, path)
    except BaseException:
        temporary.unlink(missing_ok=True)
        raise


def read_coverage(path: Path) -> tuple[dict[str, Any] | None, str]:
    """``(coverage, "")``; ``(None, "")`` when no file was recorded; ``(None, problem)`` when the
    file is there but unusable. Never raises."""
    try:
        with path.open("rb") as stream:
            raw = stream.read(MAX_COVERAGE_BYTES + 1)
    except FileNotFoundError:
        return None, ""
    except OSError as error:
        return None, f"could not read {path.name} ({type(error).__name__})"
    if len(raw) > MAX_COVERAGE_BYTES:
        return None, f"{path.name} is larger than {MAX_COVERAGE_BYTES} bytes"
    try:
        data = json.loads(raw.decode("utf-8"))
    except (ValueError, RecursionError):  # bad UTF-8 or JSON, a huge integer, deep nesting
        return None, f"{path.name} is not valid JSON"
    if (
        not isinstance(data, dict) or data.get("schema") != COVERAGE_SCHEMA
        or not isinstance(data.get("gates"), list)
        or not all(isinstance(entry, dict) for entry in data["gates"])
    ):
        return None, f"{path.name} is not a {COVERAGE_SCHEMA} record"
    return data, ""


def _text(value: Any, limit: int = 200) -> str:
    return safe_text(value if isinstance(value, str) else ("" if value is None else str(value)), limit)


def _origin(entry: Mapping[str, Any]) -> str:
    parts = [_text(entry.get("source"), 20), _text(entry.get("package"), 100),
             _text(entry.get("version"), 40)]
    return " ".join(part for part in parts if part)


def format_coverage_lines(coverage: Mapping[str, Any] | None, problem: str = "") -> list[str]:
    """Readable lines: one summary line, then one line per gate that did not run."""
    if coverage is None:
        if problem:
            return [f"gate coverage: unreadable ({_text(problem)})"]
        return ["gate coverage: not recorded (this run was imported before gate coverage existed)"]
    entries = [entry for entry in coverage.get("gates", []) if isinstance(entry, Mapping)]
    ran = [entry for entry in entries if entry.get("state") == RAN]
    operator_off = coverage.get("plugin_gates") == DISABLED_BY_OPERATOR
    names = ", ".join(_text(entry.get("gate_id"), 40) for entry in ran)
    if not entries:
        head = "gate coverage: no gates were loaded"
    elif len(ran) == len(entries):
        head = f"gate coverage: all {len(entries)} gates ran ({names})"
    else:
        head = f"gate coverage: {len(ran)} of {len(entries)} gates ran" + (
            f" ({names})" if names else ""
        )
    erroring = [e for e in ran if isinstance(e.get("errors"), int) and e["errors"] > 0]
    if erroring:
        head += f"; {len(erroring)} of them raised errors"
    if operator_off:
        head += "; plugin gates disabled by operator (--no-plugin-gates)"
    lines = [head]
    for entry in entries:
        state = entry.get("state")
        if state == RAN:
            failed = entry.get("errors")
            if isinstance(failed, int) and failed > 0:
                lines.append(
                    f"  {_text(entry.get('gate_id'), 40)} RAN WITH ERRORS: it raised on {failed} of"
                    f" {_text(entry.get('events'), 12)} event(s); those events were not checked by"
                    " this gate"
                )
            continue
        label = _LABEL.get(state if isinstance(state, str) else "", "NOT RUN")
        detail = _text(entry.get("detail"))
        joiner = " " if state == DISABLED else ": "  # "DISABLED after 3 event(s): reason"
        lines.append(
            f"  {_text(entry.get('gate_id'), 40)} {label}"
            + (f"{joiner}{detail}" if detail else "")
            + (f"  [{_origin(entry)}]" if _origin(entry) else "")
        )
    return lines


__all__ = [
    "COVERAGE_FILE",
    "COVERAGE_SCHEMA",
    "COVERAGE_STATES",
    "DISABLED",
    "DISABLED_BY_OPERATOR",
    "FAILED_TO_LOAD",
    "NOT_INSTALLED",
    "NOT_LICENSED",
    "NO_EVENTS",
    "RAN",
    "build_coverage",
    "coverage_path_for",
    "format_coverage_lines",
    "read_coverage",
    "write_coverage",
]
