"""Print a runtime gate report from gate-results.csv.

Every gate writes the same CSV envelope. This report reads only the shared finding
fields, so a later gate appears here without a new formatter. A finding may name its
own source ``path`` and ``line``. When it does not, and it names ``entity.tool``,
the report looks for that function in the project and uses the docstring line.
"""

from __future__ import annotations

import ast
import csv
import hashlib
import json
import os
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from agent_latch import __version__
from agent_latch.catalog import DIAGNOSTICS, GATES, GATES_BY_ID, Gate, gate_for
from agent_latch.findings import is_test_path
from agent_latch.owasp import category_entries, category_label
from agent_latch.report import (
    escape_surrogates,
    write_private_report,
    write_report_file,
    write_stdout,
)
from agent_latch.rules import iter_project_files
from agent_latch.runtime.gate_coverage import (
    coverage_path_for,
    format_coverage_lines,
    read_coverage,
)
from agent_latch.runtime.ledger import (
    STATUS_INTACT,
    STATUS_MISSING,
    STATUS_UNANCHORED,
    Verification,
    describe,
    verify_ledger,
)
from agent_latch.runtime.ledger.report import (
    DEFAULT_ROWS,
    LedgerRow,
    audit_properties,
    format_ledger_table,
    ledger_rows,
    render_ledger_table,
    sarif_results,
    sarif_rule,
    select_rows,
)
from agent_latch.runtime.redact import safe_text
from agent_latch.runtime.store_check import StoreCheck, check_store, unsealed_finding

_SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
_SEVERITY_STYLE = {
    "critical": "bold white on red",
    "high": "bold red",
    "medium": "yellow",
    "low": "blue",
    "info": "dim",
    "unknown": "dim",
}
_SARIF_LEVEL = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
    "info": "note",
    "unknown": "warning",
}
# A source location. A path may hold spaces; `` #`` marks a logical one (``server/tool #4``).
_PATH_LINE = re.compile(
    r"^(?!.* #)(?P<path>\S(?:.*?\S)??):(?P<line>\d+)(?::(?P<column>\d+))?$"
)
_MAX_SOURCE_BYTES = 1_000_000
_NOTE = "The report lists findings only. Nothing was blocked."
KINDS = ("finding", "coverage", "gate_error")
RUNTIME_REPORT_SCHEMA = "agentlatch.runtime-report/1"


@dataclass(frozen=True)
class RuntimeAlert:
    severity: str
    rule_id: str
    location: str
    owasp: tuple[str, ...]
    title: str
    message: str
    evidence: str
    order: str
    # Stable identity for the SARIF fingerprint: ``server/tool`` and the definition's hash.
    entity: str = ""
    definition: str = ""
    # The gate that wrote the row; shown for a plugin gate that is not in the catalog.
    gate: str = ""
    # The full ``server/tool`` before it is shortened for display: only the fingerprint uses it,
    # so two tools that differ after the display limit never share one.
    entity_id: str = ""
    # The whole location, made safe to show but not shortened: SARIF reads its path and line from
    # it. ``location`` is the bounded text for the terminal.
    location_full: str = ""
    # The gate's own outcome (``FAIL``, ``INCONCLUSIVE``, ...), and what the row is: a
    # ``finding``, a ``coverage`` note (the gate could not check something; never a pass), or a
    # ``gate_error`` (the gate raised). Only ``finding`` counts as a finding in the gate rollup.
    outcome: str = ""
    kind: str = "finding"
    # The rest of the gate's own fields (stage, family, record, decision reason, counters), each
    # made safe to show. The JSON and HTML reports carry them; the terminal does not.
    details: tuple[tuple[str, str], ...] = ()


def _rank(severity: str) -> int:
    return _SEVERITY_RANK.get(severity, 99)


def _shown(finding: dict[str, Any]) -> bool:
    if finding.get("suppressed") is True or finding.get("is_finding") is False:
        return False
    if finding.get("family") == "scan_summary":
        return False
    if finding.get("is_finding") is True:
        return True
    return finding.get("outcome") in {"FAIL", "INCONCLUSIVE"}


def _evidence(finding: dict[str, Any]) -> str:
    parts: list[str] = []
    for item in finding.get("evidence") or []:
        if not isinstance(item, dict):
            continue
        signal = str(item.get("signal") or "").strip()
        field = str(item.get("field") or "").strip()
        if signal and field:
            parts.append(f"{signal} @ {field}")
        elif signal or field:
            parts.append(signal or field)
    return "; ".join(parts)


def _tool_sites(project: Path) -> dict[str, str]:
    """Function name to ``path:line`` of its docstring, preferring a tools/ folder.

    The recorded traffic names a tool, not a file. A name defined in more than one place is left
    out, so a finding never points at code that may not have run. Test files are not considered.
    """
    sites: dict[str, tuple[int, set[str]]] = {}
    if not project.exists():
        return {}
    for file in iter_project_files(project):
        if file.suffix != ".py":
            continue
        try:
            if file.stat().st_size > _MAX_SOURCE_BYTES:
                continue
            tree = ast.parse(file.read_text(encoding="utf-8"))
        except (OSError, SyntaxError, UnicodeError):
            continue
        try:
            relative = file.relative_to(project).as_posix()
        except ValueError:
            relative = file.as_posix()
        if is_test_path(relative):
            continue
        rank = 0 if "tools" in file.parts else 1
        for node in ast.walk(tree):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            line = node.lineno
            if (
                node.body
                and isinstance(node.body[0], ast.Expr)
                and isinstance(getattr(node.body[0], "value", None), ast.Constant)
                and isinstance(node.body[0].value.value, str)
            ):
                line = node.body[0].lineno
            location = f"{relative}:{line}"
            previous = sites.get(node.name)
            if previous is None or rank < previous[0]:
                sites[node.name] = (rank, {location})
            elif rank == previous[0]:
                previous[1].add(location)
    return {name: next(iter(found)) for name, (_rank, found) in sites.items() if len(found) == 1}


def _location(finding: dict[str, Any], order: str, sites: dict[str, str]) -> str:
    named = finding.get("location")
    if isinstance(named, str) and named.strip():
        return named  # a finding about a whole file or store, not one event
    path = finding.get("path")
    line = finding.get("line")
    if isinstance(path, str) and path.strip() and isinstance(line, int):
        column = finding.get("column")
        location = f"{path}:{line}"
        if isinstance(column, int):
            location += f":{column}"
        return location
    entity = finding.get("entity") if isinstance(finding.get("entity"), dict) else {}
    tool = str(entity.get("tool") or "")
    server = str(entity.get("server") or "")
    if tool and tool in sites:
        return sites[tool]
    where = "/".join(part for part in (server, tool) if part) or "event"
    return f"{where} #{order}"


def _entity(finding: dict[str, Any]) -> str:
    entity = finding.get("entity") if isinstance(finding.get("entity"), dict) else {}
    return "/".join(str(entity[key]) for key in ("server", "tool") if entity.get(key))


def _severity(value: Any) -> str:
    """A severity the report knows, else ``unknown``, which fails closed. A plugin's ``High`` or
    ``severe`` is therefore never read as low."""
    text = value.strip().lower() if isinstance(value, str) else ""
    return text if text in _SEVERITY_RANK else "unknown"


def _plain(value: Any, limit: int = 2000) -> str:
    """Text from a finding with control characters escaped: a tool name from a server must not
    forge report lines or drive the terminal."""
    return safe_text(str(value), limit)


_MAX_LOCATION_CHARS = 100_000  # the importer's own limit on one result: nothing longer exists
_LOCATION_TAIL = re.compile(r"^(?P<head>.*?)(?P<tail>(?::\d+){1,2})$", re.DOTALL)


def _bounded_location(location: str, limit: int = 500) -> str:
    """``location`` made safe to show and shortened, keeping a ``:line[:column]`` tail whole: the
    SARIF region is read from it, so a long path must not turn line 123 into line 1."""
    match = _LOCATION_TAIL.match(location)
    if match is None or len(match["tail"]) >= limit:
        return _plain(location, limit)
    return _plain(match["head"], limit - len(match["tail"])) + match["tail"]


def _kind(finding: dict[str, Any], rule_id: str) -> str:
    """``coverage`` for a gate's note that it could not check something, else ``finding``.

    A built-in gate's notes are the catalog's ``DIAGNOSTICS``. A plugin must say so with
    ``family: coverage``: its rule ID alone never turns a finding into a note."""
    if finding.get("family") == "coverage" or rule_id in DIAGNOSTICS:
        return "coverage"
    return "finding"


# Fields a gate writes beside the ones the report already names. Values are escaped and bounded
# like every other field; evidence never carries a secret value (gates read masked payloads).
_DETAIL_KEYS = (
    "family", "stage", "record_id", "decision_reason", "note", "suppression_reason",
    "evidence_count", "highest_severity", "tool_role", "snapshot_sha256", "tool_count",
    "tools_scanned", "tools_with_findings", "tools_skipped", "tools_not_inspected",
    "tools_already_scanned", "strings_inspected", "installs_observed", "coverage_notes",
    "wording_hints",
)
_MAX_DETAIL_ITEMS = 50


def _detail_text(value: Any) -> str:
    if isinstance(value, (list, tuple)):
        items = [
            json.dumps(item, sort_keys=True, ensure_ascii=False)
            if isinstance(item, (dict, list)) else str(item)
            for item in value[:_MAX_DETAIL_ITEMS]
        ]
        more = len(value) - len(items)
        return _plain("; ".join(items) + (f"; and {more} more" if more > 0 else ""))
    if isinstance(value, dict):
        return _plain(json.dumps(value, sort_keys=True, ensure_ascii=False))
    return _plain(value)


def _details(finding: dict[str, Any]) -> tuple[tuple[str, str], ...]:
    return tuple(
        (key, _detail_text(finding[key]))
        for key in _DETAIL_KEYS
        if finding.get(key) not in (None, "", [], {})
    )


def _alert(finding: dict[str, Any], order: str, sites: dict[str, str], fallback: str) -> RuntimeAlert:
    title = str(finding.get("family") or finding.get("title") or "").replace("_", " ")
    rule_id = _plain(finding.get("rule_id") or fallback, 200)
    return RuntimeAlert(
        severity=_severity(finding.get("severity")),
        rule_id=rule_id,
        location=_bounded_location(_location(finding, order, sites)),
        location_full=_plain(_location(finding, order, sites), _MAX_LOCATION_CHARS),
        owasp=tuple(_plain(item, 40) for item in finding.get("owasp") or []),
        title=_plain(title, 200),
        message=_plain(finding.get("message") or ""),
        evidence=_plain(_evidence(finding)),
        order=order,
        entity=_plain(_entity(finding), 500),
        entity_id=_entity(finding),
        definition=str(finding.get("definition_sha256") or ""),
        gate=fallback,
        outcome=_plain(finding.get("outcome") or "", 40),
        kind=_kind(finding, rule_id),
        details=_details(finding),
    )


def gate_of(rule_id: str) -> Gate | None:
    """The gate a runtime rule belongs to; a gate error carries only the gate's own ID."""
    return gate_for(rule_id) or GATES_BY_ID.get(rule_id) or GATES_BY_ID.get(rule_id.split("-")[0])


_GATE_ORDER = {item.id: index for index, item in enumerate(GATES)}


def _alert_gate(alert: RuntimeAlert) -> Gate | None:
    """The catalog gate behind an alert: the gate that wrote the row, never one a plugin merely
    names in its rule ID. Without a recorded gate, the rule ID decides."""
    if alert.gate:
        return GATES_BY_ID.get(alert.gate)
    return gate_of(alert.rule_id)


def _gate_rank(alert: RuntimeAlert) -> int:
    found = _alert_gate(alert)
    return _GATE_ORDER[found.id] if found else len(_GATE_ORDER)


def sort_alerts(alerts: list[RuntimeAlert]) -> list[RuntimeAlert]:
    """Grouped by gate (catalog order, ungrouped last), then most severe first."""
    return sorted(alerts, key=lambda alert: (
        _gate_rank(alert), alert.gate if _alert_gate(alert) is None else "",
        _rank(alert.severity), alert.location, alert.rule_id, alert.order
    ))


def _gate_heading(alert: RuntimeAlert) -> str:
    found = _alert_gate(alert)
    if found:
        return f"{found.id} {found.name}"
    return f"{alert.gate} (plugin gate, not in the catalog)" if alert.gate else "No gate"


@dataclass
class GateResults:
    """One read of a gate-results CSV: the findings, the results that are not findings (at most
    ``_MAX_OTHER_ROWS``, each with why) and their total, and the run IDs the rows name."""

    alerts: list[RuntimeAlert] = field(default_factory=list)
    other: list[tuple[str, RuntimeAlert]] = field(default_factory=list)
    other_total: int = 0
    run_ids: set[str] = field(default_factory=set)


def load_alerts(csv_path: Path, project: Path | None) -> list[RuntimeAlert]:
    """Findings from a gate-results CSV. Rows that are not findings are left out.

    Without a ``project`` a finding is not matched to a source function.
    """
    return load_results(csv_path, project, others=False).alerts


def load_results(csv_path: Path, project: Path | None, *, others: bool = True) -> GateResults:
    """Everything a report needs from the results file, read once so every part describes the
    same moment. Without ``others`` the results that are not findings are skipped."""
    sites = _tool_sites(project) if project is not None else {}
    loaded = GateResults()
    alerts = loaded.alerts
    with csv_path.open(encoding="utf-8", newline="") as stream:
        reader = csv.DictReader(stream)
        if reader.fieldnames is None or "result_json" not in reader.fieldnames:
            raise ValueError("gate results CSV must have a result_json column")
        for row in reader:
            if row.get("run_id"):
                loaded.run_ids.add(row["run_id"])
            try:
                result = json.loads(row.get("result_json") or "")
            except json.JSONDecodeError:
                continue
            if not isinstance(result, dict):
                continue
            order = str(row.get("order") or "")
            if result.get("status") == "error":
                error = result.get("error") if isinstance(result.get("error"), dict) else {}
                alerts.append(RuntimeAlert(
                    severity="unknown",
                    rule_id=str(result.get("gate_id") or row.get("gate_id") or "gate"),
                    location=f"event #{order}",
                    owasp=(),
                    title="gate error",
                    message=str(error.get("type") or "the gate raised"),
                    evidence="",
                    order=order,
                    gate=str(result.get("gate_id") or row.get("gate_id") or ""),
                    kind="gate_error",
                ))
                continue
            for finding in result.get("findings") or []:
                if not isinstance(finding, dict):
                    continue
                fallback = str(result.get("gate_id") or "gate")
                if _shown(finding):
                    alerts.append(_alert(finding, order, sites, fallback))
                elif others:
                    loaded.other_total += 1
                    if len(loaded.other) < _MAX_OTHER_ROWS:
                        loaded.other.append(
                            (_other_reason(finding), _alert(finding, order, sites, fallback))
                        )
    loaded.alerts = sort_alerts(alerts)
    return loaded


OTHER_REASONS = ("pass", "summary", "suppressed", "not_a_finding")
_MAX_OTHER_ROWS = 5000


def _other_reason(finding: dict[str, Any]) -> str:
    if finding.get("suppressed") is True:
        return "suppressed"
    if finding.get("family") == "scan_summary" or str(finding.get("rule_id") or "").endswith("-099"):
        return "summary"
    if finding.get("outcome") == "PASS":
        return "pass"
    return "not_a_finding"


EVENT_COLUMNS = (
    "order", "timestamp", "server", "method", "stage", "name", "outcome", "duration_ms",
    "output_bytes", "has_payload", "request_id", "session_id", "run_id",
)
_MAX_EVENT_ROWS = 5000


def load_events(
    events_path: Path, run_ids: set[str]
) -> tuple[list[dict[str, str]], int, str] | None:
    """The recorded MCP traffic from ``events.csv``: at most ``_MAX_EVENT_ROWS`` rows, the total,
    and the run ID when every row belongs to one run (else empty; each row keeps its own).

    Only rows of ``run_ids`` (the runs in the results file) are read. None when the file is absent
    or holds none of them, and when no run is known: traffic that cannot be tied to the results is
    not shown. The ``excerpt`` column is left out of reports, because its masking is pattern-based
    and can miss a secret."""
    if not run_ids or not events_path.is_file():
        return None
    rows: list[dict[str, str]] = []
    total = 0
    seen: set[str] = set()
    try:
        with events_path.open(encoding="utf-8", newline="") as stream:
            for row in csv.DictReader(stream):
                if row.get("run_id") not in run_ids:
                    continue
                total += 1
                seen.add(row["run_id"])
                if len(rows) < _MAX_EVENT_ROWS:
                    rows.append({key: _plain(row.get(key) or "", 500) for key in EVENT_COLUMNS})
    except (OSError, UnicodeError, csv.Error):
        return None
    if not total:
        return None
    return rows, total, _plain(seen.pop(), 200) if len(seen) == 1 else ""


def filter_severity(alerts: list[RuntimeAlert], min_severity: str) -> list[RuntimeAlert]:
    threshold = _SEVERITY_RANK[min_severity]
    return [
        alert for alert in alerts
        if alert.severity not in _SEVERITY_RANK or _rank(alert.severity) <= threshold
    ]


def format_report(alerts: list[RuntimeAlert]) -> str:
    if not alerts:
        return f"No runtime findings from the enabled gates.\n{_NOTE}"
    lines = [f"Runtime findings · {len(alerts)}", ""]
    heading = None
    for alert in sort_alerts(alerts):
        if _gate_heading(alert) != heading:
            heading = _gate_heading(alert)
            lines += [f"== {heading} ==", ""]
        owasp = "; ".join(category_label(item) for item in alert.owasp) or "—"
        lines.append(f"{alert.severity.upper():<8} {alert.rule_id}  {alert.location}")
        if alert.title:
            lines.append(f"  {alert.title}")
        if alert.message:
            lines.append(f"  {alert.message}")
        if alert.evidence:
            lines.append(f"  Evidence: {alert.evidence}")
        lines.append(f"  OWASP: {owasp}")
        lines.append("")
    lines.append(_NOTE)
    return "\n".join(lines)


def format_audit_status(verification: Verification, title: str | None = None) -> str:
    """The verdict as plain lines, for --plain output, logs and pipes."""
    lines = describe(verification)
    return "\n".join([f"{title}:", *lines] if title else lines)


def _render_audit_status(verification: Verification, title: str = "Audit trail") -> None:
    """The verdict in bold above the findings table: the first thing a reader sees."""
    console = Console()
    if verification.status == STATUS_INTACT:
        color = "green"
    elif verification.status == STATUS_UNANCHORED:
        color = "yellow"
    else:
        color = "red"
    body = Text(verification.headline(), style=f"bold {color}")
    for line in describe(verification)[1:]:
        body.append("\n" + line.strip(), style="dim")
    console.print(
        Panel(body, border_style=color, title=f"[bold]{title}[/bold]", title_align="left")
    )


def _alert_location(location: str) -> dict[str, Any]:
    match = _PATH_LINE.match(location)
    if match is None:
        return {"logicalLocations": [{"name": location}]}
    region: dict[str, Any] = {"startLine": int(match["line"])}
    if match["column"]:
        region["startColumn"] = int(match["column"])
    return {
        "physicalLocation": {
            "artifactLocation": {"uri": match["path"].replace(" ", "%20")},
            "region": region,
        }
    }


def runtime_sarif(
    alerts: list[RuntimeAlert],
    verification: Verification | None,
    ledger_uri: str,
    block_count: int,
    *,
    store: Verification | None = None,
    store_uri: str = "",
    coverage: dict[str, Any] | None = None,
) -> str:
    """Runtime gate findings and the audit verdicts as one SARIF 2.1.0 run.

    ``verification`` is the trace ledger's verdict and ``store`` the event store's; both are
    ``ALR15-R01``. An unsealed store arrives as an ``ALR15-R02`` alert. ``coverage`` (the run's
    gate-coverage.json) goes to ``runs[0].properties.gateCoverage``; a run recorded before gate
    coverage existed gets ``gateCoverageRecorded: false`` instead.
    """
    rules: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []
    properties: dict[str, Any] = {"runtimeReport": True, "monitorOnly": True}
    if coverage is not None:
        properties["gateCoverage"] = coverage
    else:
        properties["gateCoverageRecorded"] = False
    if verification is not None:
        rules[sarif_rule()["id"]] = sarif_rule()
        results.extend(sarif_results(verification, ledger_uri, block_count))
        properties["auditTrail"] = audit_properties(verification)
    if store is not None:
        rules[sarif_rule()["id"]] = sarif_rule()
        results.extend(sarif_results(store, store_uri, store.blocks, by_line=False))
        properties["eventStore"] = audit_properties(store)
    for alert in sort_alerts(alerts):
        found = _alert_gate(alert)
        gate = (
            {"id": found.id, "name": found.name} if found
            else {"id": alert.gate, "name": "plugin gate (not in the catalog)"} if alert.gate
            else None
        )
        rules.setdefault(alert.rule_id, {
            "id": alert.rule_id,
            "name": alert.title or alert.rule_id,
            "shortDescription": {"text": alert.title or alert.rule_id},
            "help": {"text": alert.message},
            "properties": {
                "tags": ["security", *([gate["id"]] if gate else []), *alert.owasp],
                "gate": gate,
                "owaspCategories": category_entries(alert.owasp),
            },
        })
        results.append({
            "ruleId": alert.rule_id,
            "level": _SARIF_LEVEL.get(alert.severity, "warning"),
            "message": {"text": alert.message or alert.title or alert.rule_id},
            "locations": [_alert_location(alert.location_full or alert.location)],
            "partialFingerprints": {"agentLatchRuntimeFinding/v1": _fingerprint(alert)},
            "properties": {
                "severity": alert.severity,
                "gate": gate,
                "owasp": list(alert.owasp),
                "owaspCategories": category_entries(alert.owasp),
                "evidence": alert.evidence,
                "eventOrder": alert.order,
            },
        })
    payload = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "AgentLatch",
                "version": __version__,
                "rules": list(rules.values()),
            }},
            "properties": properties,
            "results": results,
        }],
    }
    return json.dumps(payload, indent=2, ensure_ascii=False)


def _fingerprint(alert: RuntimeAlert) -> str:
    """Stable across runs: no event order, so a finding keeps its alert history."""
    where = alert.entity_id or alert.entity or alert.location
    text = f"{alert.rule_id}|{where}|{alert.definition}|{alert.message}"
    return hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()


def _gate_dict(rule_id: str) -> dict[str, str] | None:
    found = gate_of(rule_id)
    return {"id": found.id, "name": found.name} if found else None


def _render_table(alerts: list[RuntimeAlert]) -> None:
    console = Console()
    if not alerts:
        console.print(Panel(Text(_NOTE), title="[green]No runtime findings[/green]", border_style="green"))
        return
    table = Table(title=f"Runtime findings · {len(alerts)}", show_lines=True)
    table.add_column("Gate", style="bold", no_wrap=True)
    table.add_column("Severity", no_wrap=True)
    table.add_column("Rule", style="cyan", no_wrap=True)
    table.add_column("Location", style="dim")
    table.add_column("OWASP Agentic")
    table.add_column("Finding")
    for alert in sort_alerts(alerts):
        detail = Text(alert.title, style="bold")
        if alert.message:
            detail.append("\n" + alert.message)
        if alert.evidence:
            detail.append("\nEvidence: " + alert.evidence, style="dim")
        found = _alert_gate(alert)
        table.add_row(
            Text(f"{found.id}\n{found.name}" if found else (f"{alert.gate}\nplugin" if alert.gate else "—")),
            Text(alert.severity.upper(), style=_SEVERITY_STYLE.get(alert.severity, "white")),
            Text(alert.rule_id),
            Text(alert.location),
            Text("\n".join(category_label(item) for item in alert.owasp) or "—"),
            detail,
        )
    console.print(table)
    console.print(f"[dim]{_NOTE}[/dim]")


def _render_coverage(lines: list[str]) -> None:
    console = Console()
    head, *rest = lines
    style = "green" if head.startswith("gate coverage: all ") else "yellow"
    console.print(Text(head, style=style))
    for line in rest:
        console.print(Text(line))


def _exit_code(
    verification: Verification | None,
    ledger: Path | None,
    alerts: list[RuntimeAlert],
    fail_on: str,
    *,
    store: StoreCheck | None = None,
) -> int:
    if verification is not None and verification.status == STATUS_MISSING:
        print(
            f"Error: no audit ledger at {ledger}; pass the file written by proxy --ledger",
            file=sys.stderr,
        )
        return 2
    if verification is not None and verification.failed:
        print(
            f"audit trail {verification.status}: the runtime log cannot be trusted",
            file=sys.stderr,
        )
        return 1
    if store is not None:
        # Like the ledger: store integrity is not a severity threshold, so --fail-on none does
        # not opt out of it.
        if store.unsealed is not None:
            print("event store unsealed: its record cannot be checked", file=sys.stderr)
            return 1
        if store.verification is not None and store.verification.failed:
            print(
                f"event store {store.verification.status}: the stored events cannot be trusted",
                file=sys.stderr,
            )
            return 1
    if fail_on == "none":
        return 0
    threshold = _SEVERITY_RANK[fail_on]
    blocking = [
        alert for alert in alerts
        if alert.severity == "unknown" or _rank(alert.severity) <= threshold
    ]
    if not blocking:
        return 0
    print(
        f"{len(blocking)} runtime finding(s) at or above --fail-on {fail_on}",
        file=sys.stderr,
    )
    return 1


def _store_error(store: StoreCheck, database: Path) -> str | None:
    """Why the store cannot be reported on at all (exit 2), or None."""
    if store.error is not None:
        return f"Error: {database} is not a usable event store: {store.error}"
    if store.verification is not None and store.verification.status == STATUS_MISSING:
        if not database.is_file():
            return (
                f"Error: no event store at {database}; pass the file written by"
                " import-logs --database"
            )
        return f"Error: the event store {database} holds no rows; there is nothing to verify"
    return None


def write_runtime_sarif(csv_path: Path, sarif_path: Path) -> int:
    """Write every finding in ``csv_path`` (all gates) to ``sarif_path`` and return how many.

    The file is always written, with an empty ``results`` list when there are no findings, and is
    created with mode 0600 like the CSV it comes from.
    """
    alerts = load_alerts(csv_path, None) if csv_path.is_file() else []
    coverage, _ = read_coverage(coverage_path_for(csv_path))
    sarif = runtime_sarif(alerts, None, "", 0, coverage=coverage)
    sarif_path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(sarif_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as stream:
        stream.write(sarif + "\n")
    return len(alerts)


@dataclass(frozen=True)
class RuntimeReport:
    """Everything one runtime report shows, gathered once and rendered by any format.

    ``alerts`` are already filtered by ``--min-severity``; ``hidden`` counts the ones left out.
    """

    csv_path: Path
    alerts: list[RuntimeAlert]
    hidden: int
    min_severity: str
    coverage: dict[str, Any] | None
    coverage_problem: str
    verification: Verification | None
    ledger: Path | None
    rows: list[LedgerRow]
    store: StoreCheck | None
    database: Path | None
    # What the findings list leaves out, with the reason, and the recorded traffic. Shown in the
    # JSON and HTML reports only.
    other_results: list[tuple[str, RuntimeAlert]] = field(default_factory=list)
    other_total: int = 0
    events: tuple[list[dict[str, str]], int, str] | None = None
    # The alerts ``--min-severity`` left out: the gate rollup still counts them.
    hidden_alerts: list[RuntimeAlert] = field(default_factory=list)

    @property
    def coverage_lines(self) -> list[str]:
        return format_coverage_lines(self.coverage, self.coverage_problem)

    @property
    def store_verdict(self) -> Verification | None:
        return self.store.verification if self.store is not None else None

    @property
    def ledger_missing(self) -> bool:
        return self.verification is not None and self.verification.status == STATUS_MISSING


def collect_runtime_report(
    csv_path: Path,
    project: Path,
    *,
    min_severity: str,
    ledger: Path | None = None,
    anchor: Path | None = None,
    database: Path | None = None,
    database_anchor: Path | None = None,
    full: bool = True,
) -> RuntimeReport | int:
    """Read the results, verify the ledger and store, and return the report, or exit code 2
    after printing why there is nothing to report on. Without ``full``, the parts only the JSON
    and HTML reports show (other gate results, recorded traffic) are not read."""
    if not csv_path.is_file():
        print(f"Error: runtime results file does not exist: {csv_path}", file=sys.stderr)
        return 2
    if not project.exists():
        print(f"Error: project path does not exist: {project}", file=sys.stderr)
        return 2
    verification = verify_ledger(ledger, anchor_path=anchor) if ledger is not None else None
    store = check_store(database, database_anchor) if database is not None else None
    if store is not None and database is not None:
        problem = _store_error(store, database)
        if problem is not None:
            print(problem, file=sys.stderr)
            return 2
    try:
        loaded = load_results(csv_path, project, others=full)
    except (OSError, ValueError) as error:
        print(f"Error: {error}", file=sys.stderr)
        return 2
    alerts = loaded.alerts
    # Which gates ran: shown with every report, even with no findings. Never changes the exit code.
    coverage, coverage_problem = read_coverage(coverage_path_for(csv_path))
    if store is not None and store.unsealed is not None and database is not None:
        finding = unsealed_finding(
            database.as_posix(),
            f"{database.name} is an older store whose rows are not sealed",
            "Run `agent-latch-runtime import-logs --database` once to upgrade and seal it; rows"
            " changed before that cannot be detected.",
        )
        alerts = sort_alerts([*alerts, _alert(finding, "store", {}, "ALR15")])
    shown = filter_severity(alerts, min_severity)
    kept = {id(alert) for alert in shown}
    rows = (
        ledger_rows(verification)
        if verification is not None and verification.status != STATUS_MISSING
        else []
    )
    return RuntimeReport(
        csv_path=csv_path,
        alerts=shown,
        hidden=len(alerts) - len(shown),
        min_severity=min_severity,
        coverage=coverage,
        coverage_problem=coverage_problem,
        verification=verification,
        ledger=ledger,
        rows=rows,
        store=store,
        database=database,
        other_results=loaded.other,
        other_total=loaded.other_total,
        events=load_events(csv_path.parent / "events.csv", loaded.run_ids) if full else None,
        hidden_alerts=[alert for alert in alerts if id(alert) not in kept],
    )


def _source(location: str) -> dict[str, Any] | None:
    match = _PATH_LINE.match(location)
    if match is None:
        return None
    return {
        "path": match["path"],
        "line": int(match["line"]),
        "column": int(match["column"]) if match["column"] else None,
    }


def _audit_dict(verification: Verification | None) -> dict[str, Any] | None:
    if verification is None:
        return None
    return {
        "status": verification.status,
        "failed": verification.failed,
        "headline": verification.headline(),
        "ledger": verification.ledger,
        "records": verification.blocks,
        "head_seq": verification.head_seq,
        "head_digest": verification.head_digest,
        "anchored": verification.anchored,
        "anchor_seq": verification.anchor_seq,
        "anchor_digest": verification.anchor_digest,
        "anchor_time": verification.anchor_time,
        "trace_checked": verification.trace_checked,
        "issues": [
            {"kind": issue.kind, "seq": issue.seq, "detail": issue.detail}
            for issue in verification.issues
        ],
    }


def alert_dict(alert: RuntimeAlert) -> dict[str, Any]:
    """One runtime finding in the JSON report: only the shared, already-masked fields."""
    found = _alert_gate(alert)
    location = alert.location_full or alert.location
    return {
        "rule_id": alert.rule_id,
        "gate": {"id": found.id, "name": found.name} if found else None,
        "recorded_gate": alert.gate or None,
        "title": alert.title,
        "severity": alert.severity,
        "outcome": alert.outcome,
        "kind": alert.kind,
        "message": alert.message,
        "location": location,
        "source": _source(location),
        "entity": alert.entity,
        "event_order": alert.order,
        "owasp": list(alert.owasp),
        "owasp_categories": category_entries(alert.owasp),
        "evidence": alert.evidence,
        "details": dict(alert.details),
        "fingerprint": _fingerprint(alert),
    }


def runtime_json(report: RuntimeReport, *, ledger_rows_limit: int = DEFAULT_ROWS) -> str:
    """The runtime report as JSON (``agentlatch.runtime-report/1``, see ``schema.py``)."""
    return escape_surrogates(json.dumps(
        runtime_dict(report, ledger_rows_limit=ledger_rows_limit), indent=2, ensure_ascii=False
    ))


def _ledger_records(report: RuntimeReport, limit: int) -> dict[str, Any] | None:
    """The per-record audit table the terminal prints: every problem record, then the newest
    intact ones up to ``limit`` (0 means all)."""
    if report.verification is None or report.ledger_missing:
        return None
    shown, hidden = select_rows(report.rows, limit)
    return {
        "limit": limit,
        "not_shown": hidden,
        "rows": [
            {
                "seq": row.seq,
                "time": row.timestamp,
                "method": row.method,
                "stage": row.stage,
                "digest": row.digest,
                "state": row.state,
            }
            for row in shown
        ],
    }


def _events_dict(events: tuple[list[dict[str, str]], int, str] | None) -> dict[str, Any] | None:
    if events is None:
        return None
    rows, total, run_id = events
    return {"file": "events.csv", "run_id": run_id, "total": total, "rows": rows}


def runtime_dict(report: RuntimeReport, *, ledger_rows_limit: int = DEFAULT_ROWS) -> dict[str, Any]:
    """The runtime report (``agentlatch.runtime-report/1``) as a dict. ``ledger_rows_limit`` is
    ``--ledger-rows``: how many intact ledger records the audit table lists."""
    store = report.store
    return {
        "report_schema": RUNTIME_REPORT_SCHEMA,
        "scanner": {"name": "AgentLatch", "version": __version__},
        "results_file": report.csv_path.as_posix(),
        "monitor_only": True,
        "finding_count": len(report.alerts),
        "min_severity": report.min_severity if report.min_severity != "info" else None,
        "hidden_below_min_severity": report.hidden,
        "findings": [alert_dict(alert) for alert in sort_alerts(report.alerts)],
        "gate_coverage": report.coverage,
        "gate_coverage_problem": report.coverage_problem or None,
        "gate_coverage_summary": report.coverage_lines,
        "audit_trail": _audit_dict(report.verification),
        "ledger_records": _ledger_records(report, ledger_rows_limit),
        "other_results": {
            "total": report.other_total,
            "rows": [
                {**alert_dict(alert), "reason": reason} for reason, alert in report.other_results
            ],
        },
        "events": _events_dict(report.events),
        "event_store": (
            None if store is None else {
                "path": report.database.as_posix() if report.database is not None else "",
                "sealed": store.unsealed is None,
                "unsealed_reason": store.unsealed,
                "verification": _audit_dict(store.verification),
            }
        ),
        "note": _NOTE,
        "disclaimer": (
            "Runtime gates report findings only and never block. A run without findings is not "
            "proof that the agent is secure."
        ),
    }


def runtime_exit_code(report: RuntimeReport, fail_on: str) -> int:
    """The exit code the runtime report alone would return; prints the reason on stderr."""
    return _exit_code(
        report.verification, report.ledger, report.alerts, fail_on, store=report.store
    )


def _write_machine_report(text: str, output: Path | None, output_format: str) -> bool:
    if output_format == "json":
        if output is None:
            return write_stdout(text + "\n", "json")
        return write_private_report(text, output, "json")
    if output is None:
        print(text)
        return True
    return write_report_file(text, output, output_format)


def print_runtime_summary(report: RuntimeReport) -> None:
    """The verdicts and gate coverage on stderr, for when the report itself is on stdout."""
    if report.verification is not None:
        print(format_audit_status(report.verification), file=sys.stderr)
    if report.store_verdict is not None:
        print(format_audit_status(report.store_verdict, "Event store"), file=sys.stderr)
    print("\n".join(report.coverage_lines), file=sys.stderr)


def report_runtime_results(
    csv_path: Path,
    project: Path,
    *,
    plain: bool,
    min_severity: str,
    fail_on: str,
    ledger: Path | None = None,
    anchor: Path | None = None,
    database: Path | None = None,
    database_anchor: Path | None = None,
    output_format: str = "text",
    output: Path | None = None,
    ledger_rows_limit: int = DEFAULT_ROWS,
) -> int:
    """Print the report. Returns 0, 1 when a trail failed or --fail-on matches, or 2.

    A trace ledger or event store that fails verification, or a store that does not seal its
    rows, always returns 1: log integrity is not a severity threshold, so ``--fail-on none`` does
    not opt out of it. Without ``ledger`` and ``database`` the exit code is unchanged.
    ``output_format`` is ``text`` (table, or plain lines), ``sarif`` or ``json``.
    """
    collected = collect_runtime_report(
        csv_path, project, min_severity=min_severity, ledger=ledger, anchor=anchor,
        database=database, database_anchor=database_anchor,
    )
    if isinstance(collected, int):
        return collected
    return render_runtime_report(
        collected, plain=plain, fail_on=fail_on, output_format=output_format, output=output,
        ledger_rows_limit=ledger_rows_limit,
    )


def render_runtime_report(
    report: RuntimeReport,
    *,
    plain: bool,
    fail_on: str,
    output_format: str = "text",
    output: Path | None = None,
    ledger_rows_limit: int = DEFAULT_ROWS,
) -> int:
    """Show a collected report in one format and return its exit code."""
    verification, ledger, alerts = report.verification, report.ledger, report.alerts
    store, store_verdict, rows = report.store, report.store_verdict, report.rows
    coverage_lines = report.coverage_lines
    if output_format in {"sarif", "json"}:
        if report.ledger_missing:
            return _exit_code(verification, ledger, alerts, fail_on, store=store)
        if output_format == "sarif":
            ledger_uri = ledger.as_posix() if ledger is not None else ""
            text = runtime_sarif(
                alerts, verification, ledger_uri, len(rows),
                store=store_verdict,
                store_uri=report.database.as_posix() if report.database is not None else "",
                coverage=report.coverage,
            )
        else:
            text = runtime_json(report, ledger_rows_limit=ledger_rows_limit)
        if not _write_machine_report(text, output, output_format):
            return 2
        if output is None:
            # The report is on stdout, so the human summary goes to stderr and the pipe stays
            # clean.
            print_runtime_summary(report)
            return _exit_code(verification, ledger, alerts, fail_on, store=store)
        # The report went to a file, so stdout is free for the readable report.
    if plain or not sys.stdout.isatty():
        if verification is not None:
            print(format_audit_status(verification))
            print()
            if rows:
                print(format_ledger_table(rows, verification, limit=ledger_rows_limit))
                print()
        if store_verdict is not None:
            print(format_audit_status(store_verdict, "Event store"))
            print()
        print(format_report(alerts))
        print()
        print("\n".join(coverage_lines))
    else:
        if verification is not None:
            _render_audit_status(verification)
            if rows:
                render_ledger_table(rows, verification, limit=ledger_rows_limit)
        if store_verdict is not None:
            _render_audit_status(store_verdict, "Event store")
        _render_table(alerts)
        _render_coverage(coverage_lines)
    return _exit_code(verification, ledger, alerts, fail_on, store=store)
