"""The combined run (`scan PROJECT --runtime-result CSV`) and its assessment document."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from agent_latch import schema
from agent_latch.assessment import ASSESSMENT_SCHEMA, STATES, build_assessment, gate_rollup
from agent_latch.catalog import GATES
from agent_latch.cli import combined_exit_code, main
from agent_latch.runtime.gate_coverage import COVERAGE_FILE
from tests.test_report_schema import ROOT, SchemaError, validate
from tests.test_runtime_results import _csv, _sealed, _tamper_second_block

_SHELL = 'import subprocess\n\ndef run(cmd):\n    return subprocess.run(cmd, shell=True)\n'


def _project(tmp_path: Path) -> Path:
    project = tmp_path / "project"
    project.mkdir()
    (project / "tool.py").write_text(_SHELL, encoding="utf-8")  # PY002 (ALR06), high
    return project


def _results(folder: Path, rows: list[dict] | None = None) -> Path:
    folder.mkdir(exist_ok=True)
    csv_path = folder / "gate-results.csv"
    _csv(csv_path, rows if rows is not None else [{
        "order": "4",
        "gate_id": "ALR10",
        "result": {"gate_id": "ALR10", "status": "ok", "findings": [{
            "rule_id": "ALR10-R01", "family": "secret_to_tool", "outcome": "FAIL",
            "is_finding": True, "severity": "high", "owasp": ["ASI03"],
            "message": "A secret-like value was sent to a tool.",
            "entity": {"server": "demo", "tool": "search"},
        }]},
    }])
    return csv_path


def _coverage(folder: Path, gates: list[dict[str, Any]]) -> None:
    record = {
        "schema": "agentlatch.runtime.gate-coverage/1", "gate_api": 1, "plugin_gates": "enabled",
        "all_ran": all(g["state"] == "ran" for g in gates), "ran": 0, "ran_with_errors": 0,
        "total": len(gates), "gates": gates,
    }
    (folder / COVERAGE_FILE).write_text(json.dumps(record), encoding="utf-8")


def _assessment(tmp_path: Path, *argv: str) -> tuple[int, dict[str, Any]]:
    out = tmp_path / "assessment.json"
    code = main([*argv, "--format", "json", "--output", str(out)])
    data = json.loads(out.read_text(encoding="utf-8")) if out.exists() else {}
    return code, data


def _gate(data: dict[str, Any], gate_id: str) -> dict[str, Any]:
    return next(gate for gate in data["gates"] if gate["id"] == gate_id)


# --------------------------------------------------------------------------- the combined run


def test_scan_with_runtime_result_writes_one_assessment(tmp_path: Path) -> None:
    project, csv_path = _project(tmp_path), _results(tmp_path / "run")
    code, data = _assessment(tmp_path, "scan", str(project), "--runtime-result", str(csv_path))
    assert code == 0
    validate(data, schema.ASSESSMENT_SCHEMA, schema.ASSESSMENT_SCHEMA)
    assert data["report_schema"] == ASSESSMENT_SCHEMA
    assert data["static"]["report_schema"] == "agentlatch.report/1"
    assert data["runtime"]["report_schema"] == "agentlatch.runtime-report/1"
    assert {f["rule_id"] for f in data["static"]["findings"]} == {"AGENTLATCH-PY002"}
    assert [f["rule_id"] for f in data["runtime"]["findings"]] == ["ALR10-R01"]
    assert [g["id"] for g in data["gates"]] == [g.id for g in GATES]


def test_the_embedded_reports_match_the_separate_reports(tmp_path: Path, capsys) -> None:
    project, csv_path = _project(tmp_path), _results(tmp_path / "run")
    _, data = _assessment(tmp_path, "scan", str(project), "--runtime-result", str(csv_path))
    assert main([str(project), "--format", "json"]) == 0
    static = json.loads(capsys.readouterr().out)
    assert main([str(project), "--runtime-result", str(csv_path), "--format", "json"]) == 0
    runtime = json.loads(capsys.readouterr().out)
    assert data["static"] == static
    assert data["runtime"] == runtime


def test_without_the_scan_verb_the_runtime_report_is_unchanged(tmp_path: Path, capsys) -> None:
    """`agent-latch PATH --runtime-result CSV` keeps its meaning: the path only locates tools."""
    project, csv_path = _project(tmp_path), _results(tmp_path / "run")
    assert main([str(project), "--runtime-result", str(csv_path), "--plain"]) == 0
    out = capsys.readouterr().out
    assert "Runtime findings · 1" in out and "PY002" not in out


def test_text_shows_both_reports(tmp_path: Path, capsys) -> None:
    project, csv_path = _project(tmp_path), _results(tmp_path / "run")
    assert main(["scan", str(project), "--runtime-result", str(csv_path), "--plain"]) == 0
    out = capsys.readouterr().out
    static_at, runtime_at = out.index("PY002 (ALR06)"), out.index("Runtime findings · 1")
    assert static_at < runtime_at  # the static scan first, then the runtime report
    assert "Scan coverage:" in out and "gate coverage:" in out


@pytest.mark.parametrize(
    ("argv", "message"),
    [
        (["--format", "sarif"], "writes text or json"),
        (["--output", "x.txt"], "--output only with --format json"),
        (["--fail-on", "high", "--min-severity", "critical"], "would hide high findings"),
    ],
)
def test_combined_run_refuses_what_it_cannot_write(
    tmp_path: Path, capsys, argv: list[str], message: str
) -> None:
    project, csv_path = _project(tmp_path), _results(tmp_path / "run")
    assert main(["scan", str(project), "--runtime-result", str(csv_path), *argv]) == 2
    assert message in capsys.readouterr().err


def test_a_missing_side_is_a_usage_error(tmp_path: Path, capsys) -> None:
    project, csv_path = _project(tmp_path), _results(tmp_path / "run")
    assert main(["scan", str(tmp_path / "nope"), "--runtime-result", str(csv_path)]) == 2
    assert "scan target does not exist" in capsys.readouterr().err
    assert main(["scan", str(project), "--runtime-result", str(tmp_path / "nope.csv")]) == 2
    assert "does not exist" in capsys.readouterr().err
    out = tmp_path / "a.json"
    assert main(["scan", str(project), "--runtime-result", str(csv_path), "--format", "json",
                 "--output", str(out), "--ledger", str(tmp_path / "nope.jsonl")]) == 2
    assert "no audit ledger" in capsys.readouterr().err and not out.exists()


# --------------------------------------------------------------------------- exit codes


def test_combined_exit_code_is_the_worse_of_the_two() -> None:
    assert combined_exit_code(0, 0) == 0
    assert combined_exit_code(1, 0) == combined_exit_code(0, 1) == 1
    assert combined_exit_code(1, 2) == combined_exit_code(2, 0) == 2


def test_fail_on_counts_findings_from_either_side(tmp_path: Path, capsys) -> None:
    project, csv_path = _project(tmp_path), _results(tmp_path / "run")
    clean = tmp_path / "clean"
    clean.mkdir()
    (clean / "ok.py").write_text("x = 1\n", encoding="utf-8")
    empty = _results(tmp_path / "empty", [])
    base = ["--plain", "--fail-on", "high"]
    assert main(["scan", str(clean), "--runtime-result", str(empty), *base]) == 0
    assert main(["scan", str(project), "--runtime-result", str(empty), *base]) == 1
    assert main(["scan", str(clean), "--runtime-result", str(csv_path), *base]) == 1
    err = capsys.readouterr().err
    assert "Failing (exit 1)" in err and "runtime finding(s) at or above --fail-on high" in err


def test_a_tampered_trail_fails_a_combined_run_even_with_fail_on_none(tmp_path: Path) -> None:
    clean = tmp_path / "clean"
    clean.mkdir()
    _, ledger, anchor = _sealed(tmp_path)
    csv_path = _results(tmp_path / "run", [])
    _tamper_second_block(ledger)
    code, data = _assessment(tmp_path, "scan", str(clean), "--runtime-result", str(csv_path),
                                "--ledger", str(ledger), "--anchor", str(anchor))
    assert code == 1
    audit = _gate(data, "ALR15")["runtime"]
    assert audit["state"] == "findings" and "tampered" in audit["detail"]


def test_min_severity_applies_to_both_sides(tmp_path: Path) -> None:
    project = _project(tmp_path)
    (project / "net.py").write_text(  # ALR08-S01, medium
        'import requests\n\ndef fetch():\n    return requests.get("https://example.com")\n',
        encoding="utf-8",
    )
    csv_path = _results(tmp_path / "run", [{
        "order": "1", "gate_id": "GATEX",
        "result": {"gate_id": "GATEX", "status": "ok", "findings": [
            {"rule_id": "GATEX-001", "outcome": "FAIL", "severity": "low", "message": "low"},
        ]},
    }])
    _, data = _assessment(tmp_path, "scan", str(project), "--runtime-result", str(csv_path),
                             "--min-severity", "high")
    assert {f["severity"] for f in data["static"]["findings"]} == {"high"}
    assert data["static"]["hidden_below_min_severity"] == 1
    assert data["runtime"]["findings"] == []
    assert data["runtime"]["hidden_below_min_severity"] == 1


# --------------------------------------------------------------------------- gate states


def _runtime(findings: list[dict], coverage: list[dict] | None = None, **extra: Any) -> dict:
    return {
        "findings": findings,
        "gate_coverage": (
            None if coverage is None
            else {"schema": "agentlatch.runtime.gate-coverage/1", "gates": coverage}
        ),
        "audit_trail": None,
        "event_store": None,
        **extra,
    }


def _finding(rule_id: str, gate: str | None, severity: str = "high", **extra: Any) -> dict:
    return {"rule_id": rule_id, "gate": {"id": gate, "name": gate} if gate else None,
            "recorded_gate": gate, "severity": severity, "message": "m", "kind": "finding",
            **extra}


def _states(static: dict | None, runtime: dict | None) -> dict[str, tuple[str, str]]:
    return {g["id"]: (g["static"]["state"], g["runtime"]["state"])
            for g in gate_rollup(static, runtime)}


def test_a_missing_side_is_not_run_and_never_clean() -> None:
    static_only = _states({"findings": []}, None)
    assert {runtime for _, runtime in static_only.values()} == {"not_run"}
    runtime_only = _states(None, _runtime([], []))
    assert {static for static, _ in runtime_only.values()} == {"not_run"}


def test_static_states() -> None:
    states = _states({"findings": [_finding("AGENTLATCH-PY002", "ALR06")]}, None)
    assert states["ALR06"][0] == "findings"
    assert states["ALR08"][0] == "no_findings"
    assert states["ALR02"][0] == "no_checks"  # runtime-only gate
    entry = next(g for g in gate_rollup({"findings": [_finding("X", "ALR06", "medium"),
                                                      _finding("Y", "ALR06", "high")]}, None)
                 if g["id"] == "ALR06")
    assert entry["static"]["finding_count"] == 2 and entry["static"]["max_severity"] == "high"


def test_runtime_states_follow_gate_coverage() -> None:
    coverage = [
        {"gate_id": "ALR04", "state": "ran", "events": 5},
        {"gate_id": "ALR05", "state": "ran", "events": 5},
        {"gate_id": "ALR10", "state": "ran", "events": 5},
        {"gate_id": "ALR16", "state": "no events", "detail": ""},
        {"gate_id": "ALR17", "state": "disabled", "detail": "after 2 event(s)"},
        {"gate_id": "ALR03", "state": "not installed", "detail": ""},
    ]
    findings = [_finding("ALR10-R01", "ALR10"),
                _finding("ALR05-R90", "ALR05", "medium", kind="coverage")]
    states = _states(None, _runtime(findings, coverage))
    assert states["ALR10"][1] == "findings"
    assert states["ALR04"][1] == "no_findings"
    assert states["ALR05"][1] == "inconclusive"  # a coverage note only: never a pass
    assert states["ALR16"][1] == "not_run"
    assert states["ALR17"][1] == "disabled"
    assert states["ALR03"][1] == "not_installed"
    assert states["ALR02"][1] == "not_run"  # not in the coverage record
    assert states["ALR06"][1] == "no_checks"


def test_unrecorded_coverage_is_inconclusive_not_clean() -> None:
    states = _states(None, _runtime([], None))
    assert states["ALR04"][1] == "inconclusive"
    assert states["ALR10"][1] == "inconclusive"


def test_audit_trail_states() -> None:
    def verdict(status: str, failed: bool = False) -> dict:
        return {"status": status, "failed": failed}

    assert _states(None, _runtime([], []))["ALR15"][1] == "not_run"
    assert _states(None, _runtime([], [], audit_trail=verdict("intact")))["ALR15"][1] == (
        "no_findings")
    assert _states(None, _runtime([], [], audit_trail=verdict("unanchored")))["ALR15"][1] == (
        "inconclusive")
    assert _states(None, _runtime([], [], audit_trail=verdict("deleted", True)))["ALR15"][1] == (
        "findings")
    unsealed = _runtime([_finding("ALR15-R02", "ALR15")], [], event_store={
        "path": "x.db", "sealed": False, "unsealed_reason": "old", "verification": None,
    })
    assert _states(None, unsealed)["ALR15"][1] == "findings"


def test_plugin_gates_are_listed_after_the_catalog() -> None:
    runtime = _runtime(
        [_finding("DEMO01-001", None, recorded_gate="DEMO01")],
        [{"gate_id": "DEMO01", "name": "Demo gate", "state": "ran", "events": 1},
         {"gate_id": "QUIET1", "name": "Quiet gate", "state": "ran", "events": 1}],
    )
    gates = gate_rollup(None, runtime)
    assert [g["id"] for g in gates[-2:]] == ["DEMO01", "QUIET1"]
    demo, quiet = gates[-2:]
    assert demo["plugin"] and demo["name"] == "Demo gate"
    assert demo["static"]["state"] == "no_checks" and demo["runtime"]["state"] == "findings"
    assert quiet["runtime"]["state"] == "no_findings"


def test_an_assessment_needs_at_least_one_report() -> None:
    with pytest.raises(ValueError):
        build_assessment(None, None)


# --------------------------------------------------------------------------- the schema


def test_the_assessment_schema_file_is_current() -> None:
    assert schema.ASSESSMENT_SCHEMA["properties"]["report_schema"]["const"] == ASSESSMENT_SCHEMA
    generated = (ROOT / "docs" / "assessment-schema.json").read_text(encoding="utf-8")
    assert generated == schema.render_json("assessment"), (
        "run: python -I -m agent_latch.schema assessment > docs/assessment-schema.json"
    )


def test_one_sided_assessments_validate(tmp_path: Path, capsys) -> None:
    project, csv_path = _project(tmp_path), _results(tmp_path / "run")
    assert main([str(project), "--format", "json"]) == 0
    static = json.loads(capsys.readouterr().out)
    assert main([str(project), "--runtime-result", str(csv_path), "--format", "json"]) == 0
    runtime = json.loads(capsys.readouterr().out)
    for document in (build_assessment(static, None), build_assessment(None, runtime)):
        validate(document, schema.ASSESSMENT_SCHEMA, schema.ASSESSMENT_SCHEMA)


@pytest.mark.parametrize(
    "mutate",
    [
        lambda d: d.update(report_schema="agentlatch.assessment/2"),
        lambda d: d["gates"][0]["runtime"].update(state="clean"),
        lambda d: d["static"].pop("findings"),
        lambda d: d["runtime"]["findings"][0].update(severity="severe"),
        lambda d: d["runtime"]["findings"][0].update(kind="note"),
        lambda d: d.pop("ungated"),
    ],
)
def test_the_assessment_schema_rejects_drift(tmp_path: Path, mutate) -> None:
    project, csv_path = _project(tmp_path), _results(tmp_path / "run")
    _, data = _assessment(tmp_path, "scan", str(project), "--runtime-result", str(csv_path))
    mutate(data)
    with pytest.raises(SchemaError):
        validate(data, schema.ASSESSMENT_SCHEMA, schema.ASSESSMENT_SCHEMA)


def test_the_assessment_validates_with_a_full_json_schema_implementation(tmp_path: Path) -> None:
    jsonschema = pytest.importorskip("jsonschema")
    project = _project(tmp_path)
    _, ledger, anchor = _sealed(tmp_path)
    csv_path = _results(tmp_path / "run")
    _coverage(tmp_path / "run", [{"gate_id": "ALR10", "name": "Secret hygiene", "state": "ran",
                                  "events": 3}])
    _, data = _assessment(tmp_path, "scan", str(project), "--runtime-result", str(csv_path),
                             "--ledger", str(ledger), "--anchor", str(anchor))
    jsonschema.Draft202012Validator.check_schema(schema.ASSESSMENT_SCHEMA)
    jsonschema.validate(data, schema.ASSESSMENT_SCHEMA, cls=jsonschema.Draft202012Validator)
    assert _gate(data, "ALR10")["runtime"]["state"] == "findings"
    assert _gate(data, "ALR15")["runtime"]["state"] == "no_findings"


def test_the_schema_accepts_fields_it_does_not_name(tmp_path: Path) -> None:
    """A reader validating against today's schema keeps accepting a report that gains a field."""
    project, csv_path = _project(tmp_path), _results(tmp_path / "run")
    _, data = _assessment(tmp_path, "scan", str(project), "--runtime-result", str(csv_path))
    data["later"] = True
    data["gates"][0]["later"] = True
    data["gates"][0]["runtime"]["later"] = True
    data["runtime"]["findings"][0]["later"] = True
    validate(data, schema.ASSESSMENT_SCHEMA, schema.ASSESSMENT_SCHEMA)


def test_the_schema_and_the_rollup_name_the_same_states() -> None:
    side = schema.ASSESSMENT_SCHEMA["$defs"]["gate_side"]["properties"]["state"]["enum"]
    assert tuple(side) == STATES


# --------------------------------------------------------------------------- review fixes


def test_a_gate_error_is_inconclusive_not_a_finding(tmp_path: Path, capsys) -> None:
    folder = tmp_path / "run"
    csv_path = _results(folder, [{
        "order": "1", "gate_id": "ALR05",
        "result": {"gate_id": "ALR05", "status": "error", "error": {"type": "KeyError"},
                   "findings": []},
    }])
    _coverage(folder, [{"gate_id": "ALR05", "name": "x", "state": "ran", "events": 1}])
    assert main([str(tmp_path), "--runtime-result", str(csv_path), "--format", "json"]) == 0
    runtime = json.loads(capsys.readouterr().out)
    error = runtime["findings"][0]
    assert error["kind"] == "gate_error" and error["severity"] == "unknown"
    side = next(g for g in gate_rollup(None, runtime) if g["id"] == "ALR05")["runtime"]
    assert side["state"] == "inconclusive" and side["finding_count"] == 1
    # The exit code still fails closed on the unknown severity.
    assert main([str(tmp_path), "--runtime-result", str(csv_path), "--format", "json",
                 "--fail-on", "high"]) == 1


def test_a_plugin_coverage_note_is_inconclusive_not_a_finding(tmp_path: Path, capsys) -> None:
    folder = tmp_path / "run"
    csv_path = _results(folder, [{
        "order": "1", "gate_id": "DEMO01",
        "result": {"gate_id": "DEMO01", "status": "ok", "findings": [
            {"rule_id": "DEMO01-090", "family": "coverage", "outcome": "INCONCLUSIVE",
             "severity": "medium", "message": "could not inspect"},
        ]},
    }])
    _coverage(folder, [{"gate_id": "DEMO01", "name": "Demo", "state": "ran", "events": 1}])
    assert main([str(tmp_path), "--runtime-result", str(csv_path), "--format", "json"]) == 0
    runtime = json.loads(capsys.readouterr().out)
    assert {f["kind"] for f in runtime["findings"]} == {"coverage"}
    assert {f["outcome"] for f in runtime["findings"]} == {"INCONCLUSIVE"}
    demo = next(g for g in gate_rollup(None, runtime) if g["id"] == "DEMO01")
    assert demo["runtime"]["state"] == "inconclusive"


def test_a_review_signal_marked_inconclusive_is_still_a_finding(tmp_path: Path, capsys) -> None:
    """INCONCLUSIVE alone does not make a coverage note: ALR05 uses it for review signals."""
    folder = tmp_path / "run"
    csv_path = _results(folder, [{
        "order": "1", "gate_id": "ALR05",
        "result": {"gate_id": "ALR05", "status": "ok", "findings": [
            {"rule_id": "ALR05-R01", "family": "instruction_like_output",
             "outcome": "INCONCLUSIVE", "is_finding": True, "severity": "medium",
             "message": "review"},
        ]},
    }])
    assert main([str(tmp_path), "--runtime-result", str(csv_path), "--format", "json"]) == 0
    runtime = json.loads(capsys.readouterr().out)
    assert runtime["findings"][0]["kind"] == "finding"
    side = next(g for g in gate_rollup(None, runtime) if g["id"] == "ALR05")["runtime"]
    assert side["state"] == "findings"


def test_a_failed_trail_counts_the_verdict_without_inventing_a_severity() -> None:
    runtime = _runtime([], [], audit_trail={"status": "deleted", "failed": True})
    side = next(g for g in gate_rollup(None, runtime) if g["id"] == "ALR15")["runtime"]
    assert side == {"state": "findings", "finding_count": 1, "max_severity": None,
                    "detail": "Audit trail: deleted."}


def test_ungated_findings_are_counted_so_totals_add_up() -> None:
    static = {"findings": [_finding("AGENTLATCH-MAN000", None), _finding("X", "ALR06")]}
    runtime = _runtime([_finding("Y", None, recorded_gate=None)], [])
    document = build_assessment(static, runtime, generated_at="2026-12-11T00:00:00Z")
    assert document["ungated"] == {"static": 1, "runtime": 1}
    assert document["generated_at"] == "2026-12-11T00:00:00Z"
    counted = sum(g["static"]["finding_count"] for g in document["gates"])
    assert counted + document["ungated"]["static"] == len(static["findings"])


def test_combined_json_on_stdout_prints_the_verdicts_on_stderr(tmp_path: Path, capsys) -> None:
    project, csv_path = _project(tmp_path), _results(tmp_path / "run")
    _, ledger, anchor = _sealed(tmp_path)
    assert main(["scan", str(project), "--runtime-result", str(csv_path), "--format", "json",
                 "--ledger", str(ledger), "--anchor", str(anchor)]) == 0
    captured = capsys.readouterr()
    assert json.loads(captured.out)["report_schema"] == ASSESSMENT_SCHEMA
    assert "AUDIT TRAIL INTACT" in captured.err and "gate coverage" in captured.err


def test_each_failure_summary_follows_its_own_report(tmp_path: Path, capsys) -> None:
    project, csv_path = _project(tmp_path), _results(tmp_path / "run")
    assert main(["scan", str(project), "--runtime-result", str(csv_path), "--plain",
                 "--fail-on", "high"]) == 1
    err = capsys.readouterr().err
    static_at = err.index("1 static-scan finding(s) at or above --fail-on high")
    runtime_at = err.index("1 runtime finding(s) at or above --fail-on high")
    assert static_at < runtime_at


# --------------------------------------------------------------------------- terminal parity


def test_combined_json_records_the_exit_code_and_its_reasons(tmp_path: Path) -> None:
    project, csv_path = _project(tmp_path), _results(tmp_path / "run")
    code, data = _assessment(tmp_path, "scan", str(project), "--runtime-result", str(csv_path),
                             "--fail-on", "high")
    assert code == 1
    assert data["result"]["fail_on"] == "high" and data["result"]["exit_code"] == 1
    assert data["result"]["reasons"] == [
        "1 static-scan finding(s) at or above --fail-on high.",
        "1 runtime finding(s) at or above --fail-on high.",
    ]
    _, passed = _assessment(tmp_path, "scan", str(project), "--runtime-result", str(csv_path))
    assert passed["result"] == {"fail_on": "none", "exit_code": 0, "reasons": []}
    assert set(passed["notes"]["skip_reasons"]) >= {"binary", "symlink", "too_large"}


def test_a_failed_trail_is_the_runtime_reason_even_with_fail_on_none() -> None:
    from agent_latch.assessment import run_result

    runtime = _runtime([_finding("ALR10-R01", "ALR10")], [],
                       audit_trail={"status": "deleted", "failed": True})
    result = run_result(None, runtime, fail_on="none", exit_code=1)
    assert result["reasons"] == ["Audit trail deleted: the runtime log cannot be trusted."]


def test_unknown_severity_counts_as_blocking_like_the_exit_code() -> None:
    from agent_latch.assessment import run_result

    static = {"findings": [_finding("A", "ALR06", "unknown"), _finding("B", "ALR06", "info")]}
    result = run_result(static, None, fail_on="critical", exit_code=1)
    assert result["reasons"] == ["1 static-scan finding(s) at or above --fail-on critical."]


def test_the_runtime_json_carries_the_ledger_table_and_coverage_lines(tmp_path: Path) -> None:
    project, csv_path = _project(tmp_path), _results(tmp_path / "run")
    _, ledger, anchor = _sealed(tmp_path)
    _, data = _assessment(tmp_path, "scan", str(project), "--runtime-result", str(csv_path),
                          "--ledger", str(ledger), "--anchor", str(anchor), "--ledger-rows", "1")
    records = data["runtime"]["ledger_records"]
    assert records["limit"] == 1 and len(records["rows"]) == 1
    assert records["not_shown"] == data["runtime"]["audit_trail"]["records"] - 1
    assert set(records["rows"][0]) == {"seq", "time", "method", "stage", "digest", "state"}
    assert data["runtime"]["gate_coverage_summary"]
    validate(data, schema.ASSESSMENT_SCHEMA, schema.ASSESSMENT_SCHEMA)


def test_the_runtime_json_keeps_every_gate_result_and_the_recorded_traffic(tmp_path: Path) -> None:
    project = _project(tmp_path)
    csv_path = _results(tmp_path / "run", [
        {"order": "4", "gate_id": "ALR10", "result": {"gate_id": "ALR10", "status": "ok", "findings": [{
            "rule_id": "ALR10-R01", "family": "secret_to_tool", "outcome": "FAIL", "is_finding": True,
            "severity": "high", "owasp": ["ASI03"], "stage": "request", "record_id": "r:4",
            "evidence_count": 1, "message": "A secret-like value was sent to a tool.",
            "entity": {"server": "demo", "tool": "search"},
        }]}},
        {"order": "1", "gate_id": "ALR03", "result": {"gate_id": "ALR03", "status": "ok", "findings": [
            {"rule_id": "ALR03-001", "family": "server_identification", "outcome": "PASS",
             "is_finding": False, "severity": "info", "message": "The server identified itself."},
            {"rule_id": "ALR03-099", "family": "scan_summary", "outcome": "PASS",
             "is_finding": False, "severity": "info", "message": "Summary."},
            {"rule_id": "ALR03-003", "family": "name_impersonation", "outcome": "FAIL",
             "is_finding": True, "suppressed": True, "suppression_reason": "policy",
             "severity": "high", "message": "Suppressed by the operator."},
        ]}},
    ])
    (csv_path.parent / "events.csv").write_text(
        "run_id,order,timestamp,session_id,request_id,server,method,stage,name,outcome,"
        "duration_ms,output_bytes,has_payload,excerpt\n"
        "run,1,2026-01-01T00:00:00Z,s,1,demo,tools/call,response,search,ok,5,10,yes,"
        "key = [REDACTED]\n",
        encoding="utf-8",
    )
    _, data = _assessment(tmp_path, "scan", str(project), "--runtime-result", str(csv_path))
    runtime = data["runtime"]
    finding = runtime["findings"][0]
    assert finding["details"] == {
        "family": "secret_to_tool", "stage": "request", "record_id": "r:4", "evidence_count": "1",
    }
    other = runtime["other_results"]
    assert other["total"] == 3
    assert sorted(row["reason"] for row in other["rows"]) == ["pass", "summary", "suppressed"]
    events = runtime["events"]
    assert events["total"] == 1 and events["run_id"] == "run"
    assert "excerpt" not in events["rows"][0] and "[REDACTED]" not in json.dumps(data)
    assert events["rows"][0]["run_id"] == "run"
    gate = _gate(data, "ALR10")
    assert {"id": "Art. 15", "name": "Accuracy, robustness and cybersecurity"} in gate["eu_ai_act"]
    assert {"id": "ALR10-S01", "mode": "static"} in gate["detectors"]
    validate(data, schema.ASSESSMENT_SCHEMA, schema.ASSESSMENT_SCHEMA)


def test_events_are_null_without_an_events_file(tmp_path: Path) -> None:
    project, csv_path = _project(tmp_path), _results(tmp_path / "run")
    _, data = _assessment(tmp_path, "scan", str(project), "--runtime-result", str(csv_path))
    assert data["runtime"]["events"] is None
    assert data["runtime"]["other_results"] == {"total": 0, "rows": []}


# --------------------------------------------------------------------------- review of PR 127


def test_a_plugin_rule_id_alone_never_makes_a_coverage_note(tmp_path: Path, capsys) -> None:
    csv_path = _results(tmp_path / "run", [{
        "order": "1", "gate_id": "DEMO01",
        "result": {"gate_id": "DEMO01", "status": "ok", "findings": [
            {"rule_id": "DEMO01-090", "outcome": "FAIL", "severity": "high", "message": "real"},
        ]},
    }])
    assert main([str(tmp_path), "--runtime-result", str(csv_path), "--format", "json"]) == 0
    runtime = json.loads(capsys.readouterr().out)
    assert runtime["findings"][0]["kind"] == "finding"


def test_hidden_findings_still_count_in_the_gate_rollup(tmp_path: Path) -> None:
    project = tmp_path / "project"
    project.mkdir()
    (project / "net.py").write_text(  # ALR08-S01, medium
        'import requests\n\ndef fetch():\n    return requests.get("https://example.com")\n',
        encoding="utf-8",
    )
    csv_path = _results(tmp_path / "run", [{
        "order": "1", "gate_id": "ALR05",
        "result": {"gate_id": "ALR05", "status": "ok", "findings": [
            {"rule_id": "ALR05-R01", "outcome": "FAIL", "severity": "low", "message": "low"},
        ]},
    }])
    _coverage(csv_path.parent, [{"gate_id": "ALR05", "name": "x", "state": "ran", "events": 1}])
    _, data = _assessment(tmp_path, "scan", str(project), "--runtime-result", str(csv_path),
                          "--min-severity", "high")
    assert data["static"]["findings"] == [] and data["runtime"]["findings"] == []
    static, runtime = _gate(data, "ALR08")["static"], _gate(data, "ALR05")["runtime"]
    assert static["state"] == runtime["state"] == "findings"
    assert static["finding_count"] == 1 and static["max_severity"] == "medium"
    assert "1 below --min-severity, not listed." in runtime["detail"]
    assert '"_below_min_severity"' not in json.dumps(data)
    validate(data, schema.ASSESSMENT_SCHEMA, schema.ASSESSMENT_SCHEMA)


def test_hidden_findings_of_unknown_gates_make_clean_gates_inconclusive() -> None:
    coverage = [{"gate_id": "ALR04", "state": "ran", "events": 5}]
    states = _states({"findings": [], "hidden_below_min_severity": 1},
                     _runtime([], coverage, hidden_below_min_severity=1))
    assert states["ALR08"][0] == "inconclusive" and states["ALR04"][1] == "inconclusive"


def test_an_unsealed_store_is_an_audit_finding_counted_once() -> None:
    store = {"path": "x.db", "sealed": False, "unsealed_reason": "old", "verification": None}
    row = _finding("ALR15-R02", "ALR15", "medium")

    def side(**hidden: Any) -> dict:
        runtime = _runtime(hidden.pop("listed", []), [], event_store=store)
        return next(g for g in gate_rollup(None, runtime, **hidden) if g["id"] == "ALR15")["runtime"]

    for case in ({}, {"listed": [row]}, {"hidden_runtime": [row]}):
        result = side(**case)
        assert result["state"] == "findings" and result["finding_count"] == 1


def test_runtime_min_severity_cannot_hide_what_fail_on_fails_on(tmp_path: Path, capsys) -> None:
    csv_path = _results(tmp_path / "run")  # one high finding
    base = [str(tmp_path), "--runtime-result", str(csv_path), "--plain", "--fail-on", "high"]
    assert main([*base, "--min-severity", "critical"]) == 2
    assert "would hide high findings" in capsys.readouterr().err
    assert main([*base, "--min-severity", "high"]) == 1


@pytest.mark.parametrize(
    "mutate",
    [
        lambda d: d["result"].update(exit_code=False),
        lambda d: d["runtime"].update(monitor_only=1),
        lambda d: d.update(static=None, runtime=None),
        lambda d: d["runtime"]["other_results"]["rows"][0].pop("reason"),
        lambda d: d["runtime"]["other_results"]["rows"][0].update(reason="maybe"),
    ],
)
def test_the_schema_is_strict_about_types_and_reasons(tmp_path: Path, mutate) -> None:
    project = _project(tmp_path)
    csv_path = _results(tmp_path / "run", [{
        "order": "1", "gate_id": "ALR03",
        "result": {"gate_id": "ALR03", "status": "ok", "findings": [
            {"rule_id": "ALR03-001", "outcome": "PASS", "is_finding": False, "severity": "info",
             "message": "ok"},
        ]},
    }])
    _, data = _assessment(tmp_path, "scan", str(project), "--runtime-result", str(csv_path))
    validate(data, schema.ASSESSMENT_SCHEMA, schema.ASSESSMENT_SCHEMA)
    mutate(data)
    with pytest.raises(SchemaError):
        validate(data, schema.ASSESSMENT_SCHEMA, schema.ASSESSMENT_SCHEMA)


_EVENTS = "run_id,order,timestamp,server,method,stage,name,outcome,excerpt\n"


def test_events_of_several_runs_keep_their_own_run(tmp_path: Path) -> None:
    from agent_latch.runtime.results import load_events

    events = tmp_path / "events.csv"
    events.write_text(
        _EVENTS + "a,1,t,s,tools/call,request,x,ok,\nb,2,t,s,tools/call,request,x,ok,\n",
        encoding="utf-8",
    )
    rows, total, run_id = load_events(events, {"a", "b"})
    assert total == 2 and run_id == "" and [row["run_id"] for row in rows] == ["a", "b"]
    assert load_events(events, {"a"})[2] == "a"
    assert load_events(events, set()) is None  # no known run: nothing can be tied to the results


def test_the_results_file_and_the_project_are_read_once(tmp_path: Path, monkeypatch) -> None:
    from agent_latch.runtime import results

    walks: list[Path] = []
    monkeypatch.setattr(results, "_tool_sites", lambda project: walks.append(project) or {})
    report = results.collect_runtime_report(
        _results(tmp_path / "run"), tmp_path, min_severity="info"
    )
    assert len(walks) == 1 and len(report.alerts) == 1


def test_without_json_or_html_the_extra_parts_are_not_read(tmp_path: Path, monkeypatch) -> None:
    from agent_latch.runtime import results

    def fail(*_: Any) -> None:
        raise AssertionError("events.csv was read")

    monkeypatch.setattr(results, "load_events", fail)
    csv_path = _results(tmp_path / "run")
    assert main([str(tmp_path), "--runtime-result", str(csv_path), "--plain", "--no-html"]) == 0


def test_a_json_report_with_undecodable_names_is_utf8(tmp_path: Path) -> None:
    from agent_latch.report import escape_surrogates

    text = escape_surrogates(json.dumps({"path": "caf\u00e9/\udc80.py"}, ensure_ascii=False))
    assert "caf\u00e9" in text  # ordinary names are unchanged
    assert json.loads(text.encode("utf-8")) == {"path": "caf\u00e9/\udc80.py"}
