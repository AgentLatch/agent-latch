"""Verdict tiers, the low-confidence severity cap, and the JSON report schema."""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import pytest

from agent_latch import schema
from agent_latch.cli import main as cli_main
from agent_latch.findings import (
    LOW_CONFIDENCE_SEVERITY_CAP,
    VERDICTS,
    Finding,
    cap_by_confidence,
    verdict,
)
from agent_latch.report import REPORT_SCHEMA, json_report, sarif_report, text_report
from agent_latch.rules import scan_project, scan_project_with_coverage

ROOT = Path(__file__).resolve().parents[1]


def _finding(severity: str = "high", confidence: str = "medium", **kwargs: Any) -> Finding:
    values: dict[str, Any] = {
        "rule_id": "AGENTLATCH-PY001", "title": "t", "severity": severity, "message": "m.",
        "path": "a.py", "line": 1, "column": 1, "owasp": ("ASI05",), "confidence": confidence,
        "evidence": "e",
    }
    values.update(kwargs)
    return Finding(**values)


# --------------------------------------------------------------------------- verdict tiers


@pytest.mark.parametrize(
    ("confidence", "expected"),
    [("high", "strong"), ("medium", "probable"), ("low", "needs_review"),
     ("", "needs_review"), ("certain", "needs_review")],
)
def test_the_verdict_follows_confidence_and_an_unknown_value_needs_review(
    confidence: str, expected: str
) -> None:
    assert verdict(_finding(confidence=confidence)) == expected


def test_no_tier_claims_a_finding_is_confirmed() -> None:
    assert set(VERDICTS.values()) == {"strong", "probable", "needs_review"}
    assert "confirmed" not in set(VERDICTS.values())


# --------------------------------------------------------------------------- severity cap


@pytest.mark.parametrize("severity", ["critical", "high"])
def test_a_low_confidence_finding_is_never_reported_above_the_cap(severity: str) -> None:
    (capped,) = cap_by_confidence([_finding(severity, "low")])

    assert capped.severity == LOW_CONFIDENCE_SEVERITY_CAP == "medium"
    assert f"was {severity}" in capped.message and "low confidence" in capped.message
    assert capped.confidence == "low"  # the finding itself is otherwise untouched
    assert (capped.rule_id, capped.path, capped.line, capped.evidence) == (
        "AGENTLATCH-PY001", "a.py", 1, "e"
    )


@pytest.mark.parametrize(
    ("severity", "confidence"),
    [
        ("high", "medium"), ("high", "high"), ("critical", "high"),  # confident: untouched
        ("medium", "low"), ("low", "low"), ("info", "low"),  # already at or below the cap
        ("unknown", "low"),  # unknown severity fails closed, so it is never lowered
    ],
)
def test_other_findings_keep_their_severity_and_message(severity: str, confidence: str) -> None:
    original = _finding(severity, confidence)

    assert cap_by_confidence([original]) == [original]


def test_the_cap_does_not_mutate_its_input_or_reorder_it() -> None:
    items = [_finding("high", "low", line=2), _finding("high", "high", line=1)]
    snapshot = copy.deepcopy(items)

    result = cap_by_confidence(items)

    assert items == snapshot
    assert [f.line for f in result] == [2, 1]
    assert [f.severity for f in result] == ["medium", "high"]


def test_every_scanner_finding_respects_the_cap(tmp_path: Path) -> None:
    """The cap is applied by the project scan, so no rule can bypass it by forgetting."""
    (tmp_path / "agent.py").write_text(
        "from crewai import Agent\n"
        "a = Agent(role='r', goal='g', backstory='b', allow_delegation=True)\n"
        "eval('1')\napi_key = 'abcdabcdabcd'\n",
        encoding="utf-8",
    )

    for finding in scan_project(tmp_path):
        assert not (finding.confidence == "low" and finding.severity in {"high", "critical"})


def test_a_rule_that_emits_high_with_low_confidence_is_capped_by_the_project_scan(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from agent_latch import rules

    monkeypatch.setattr(
        rules, "scan_python",
        lambda path, root, source, coverage=None: [_finding("high", "low", path="agent.py")],
    )
    (tmp_path / "agent.py").write_text("x = 1\n", encoding="utf-8")

    (finding,) = scan_project(tmp_path)

    assert finding.severity == "medium" and "low confidence" in finding.message


def test_a_capped_finding_does_not_fail_a_high_threshold(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from agent_latch import rules

    monkeypatch.setattr(
        rules, "scan_python",
        lambda path, root, source, coverage=None: [_finding("high", "low", path="agent.py")],
    )
    (tmp_path / "agent.py").write_text("x = 1\n", encoding="utf-8")

    assert cli_main(["scan", str(tmp_path), "--format", "json", "--fail-on", "high"]) == 0
    assert cli_main(["scan", str(tmp_path), "--format", "json", "--fail-on", "medium"]) == 1


# --------------------------------------------------------------------------- reports carry it


def test_every_format_shows_the_verdict(tmp_path: Path) -> None:
    (tmp_path / "agent.py").write_text("eval('1')\n", encoding="utf-8")
    findings = scan_project(tmp_path)

    data = json.loads(json_report(findings, str(tmp_path)))
    assert data["findings"][0]["verdict"] == "strong"
    run = json.loads(sarif_report(findings, str(tmp_path)))["runs"][0]
    assert run["results"][0]["properties"]["verdict"] == "strong"
    assert "verdict: strong" in text_report(findings, str(tmp_path))


# --------------------------------------------------------------------------- the schema


class SchemaError(AssertionError):
    pass


def _type_ok(value: Any, name: str) -> bool:
    return {
        "object": isinstance(value, dict),
        "array": isinstance(value, list),
        "string": isinstance(value, str),
        "integer": isinstance(value, int) and not isinstance(value, bool),
        "boolean": isinstance(value, bool),
        "null": value is None,
    }[name]


def _same_json(left: Any, right: Any) -> bool:
    """JSON equality for scalars: Python calls ``True == 1``, but JSON does not."""
    return isinstance(left, bool) == isinstance(right, bool) and left == right


def validate(value: Any, node: dict[str, Any], root: dict[str, Any], where: str = "$") -> None:
    """The small part of JSON Schema the report schema uses, so the tests need no dependency."""
    if "$ref" in node:
        target: Any = root
        for part in node["$ref"].removeprefix("#/").split("/"):
            target = target[part]
        validate(value, target, root, where)  # then the keywords beside $ref
    if "anyOf" in node:
        problems = []
        for option in node["anyOf"]:
            try:
                validate(value, option, root, where)
            except SchemaError as error:
                problems.append(str(error))
            else:
                break
        else:
            raise SchemaError(f"{where}: matches no anyOf option: {problems}")
    if "const" in node and not _same_json(value, node["const"]):
        raise SchemaError(f"{where}: expected {node['const']!r}, got {value!r}")
    if "enum" in node and not any(_same_json(value, option) for option in node["enum"]):
        raise SchemaError(f"{where}: {value!r} not in {node['enum']}")
    if "type" in node:
        names = node["type"] if isinstance(node["type"], list) else [node["type"]]
        if not any(_type_ok(value, name) for name in names):
            raise SchemaError(f"{where}: {type(value).__name__} is not {names}")
    if isinstance(value, str):
        if len(value) < node.get("minLength", 0):
            raise SchemaError(f"{where}: too short")
        if "pattern" in node:
            import re

            if not re.search(node["pattern"], value):
                raise SchemaError(f"{where}: {value!r} does not match {node['pattern']}")
    if isinstance(value, int) and not isinstance(value, bool) and value < node.get("minimum", value):
        raise SchemaError(f"{where}: {value} below minimum")
    if isinstance(value, dict):
        for name in node.get("required", []):
            if name not in value:
                raise SchemaError(f"{where}: missing required {name!r}")
        properties = node.get("properties", {})
        if node.get("additionalProperties") is False:
            extra = set(value) - set(properties)
            if extra:
                raise SchemaError(f"{where}: unexpected {sorted(extra)}")
        for name, child in value.items():
            if name in properties:
                validate(child, properties[name], root, f"{where}.{name}")
    if isinstance(value, list):
        if len(value) < node.get("minItems", 0) or len(value) > node.get("maxItems", len(value)):
            raise SchemaError(f"{where}: item count {len(value)} out of range")
        if "items" in node:
            for index, child in enumerate(value):
                validate(child, node["items"], root, f"{where}[{index}]")


def _report(path: Path, *args: str) -> dict[str, Any]:
    from contextlib import redirect_stdout
    from io import StringIO

    buffer = StringIO()
    with redirect_stdout(buffer):
        assert cli_main(["scan", str(path), "--format", "json", *args]) in {0, 1}
    return json.loads(buffer.getvalue())


def test_the_report_names_its_schema_and_the_schema_file_is_current() -> None:
    assert schema.REPORT_SCHEMA["properties"]["report_schema"]["const"] == REPORT_SCHEMA
    generated = (ROOT / "docs" / "report-schema.json").read_text(encoding="utf-8")
    assert generated == schema.render_json(), (
        "run: python -I -m agent_latch.schema > docs/report-schema.json"
    )


def test_a_clean_project_report_validates(tmp_path: Path) -> None:
    (tmp_path / "agent.py").write_text("x = 1\n", encoding="utf-8")

    validate(_report(tmp_path), schema.REPORT_SCHEMA, schema.REPORT_SCHEMA)


def test_the_demo_project_report_with_manifest_findings_validates() -> None:
    demo = ROOT / "examples" / "vulnerable-agent"
    data = _report(demo, "--config", str(demo / "agent-manifest.yaml"))

    assert data["findings"], "the demo project is meant to have findings"
    validate(data, schema.REPORT_SCHEMA, schema.REPORT_SCHEMA)
    assert {f["verdict"] for f in data["findings"]} <= set(VERDICTS.values())
    assert all(f["gate"] is None or f["gate"]["id"].startswith("ALR") for f in data["findings"])


def test_a_report_with_scan_gaps_validates(tmp_path: Path) -> None:
    (tmp_path / "broken.py").write_text("def (:\n", encoding="utf-8")
    (tmp_path / "blob.bin").write_bytes(b"\x00\x00")

    data = _report(tmp_path, "--min-severity", "high", "--fail-on", "high")

    validate(data, schema.REPORT_SCHEMA, schema.REPORT_SCHEMA)
    assert data["scan_coverage"]["complete"] is False
    assert data["min_severity"] == "high"


def test_alr17_findings_validate_and_name_their_gate(tmp_path: Path) -> None:
    (tmp_path / "agent.py").write_text(
        "import requests\nfrom langchain_core.tools import tool\n\n"
        "@tool\ndef fetch(url: str) -> str:\n    return requests.get(url).text\n",
        encoding="utf-8",
    )

    data = _report(tmp_path)

    validate(data, schema.REPORT_SCHEMA, schema.REPORT_SCHEMA)
    (finding,) = [f for f in data["findings"] if f["rule_id"].startswith("ALR17-")]
    assert finding["rule_id"] == "ALR17-S01"
    assert finding["gate"] == {"id": "ALR17", "name": "Tool argument scoping"}
    assert finding["verdict"] == "probable"


def test_alr10_static_findings_validate_and_name_their_gate(tmp_path: Path) -> None:
    dashes = "-" * 5
    (tmp_path / "deploy.key").write_text(
        f"{dashes}BEGIN PRIVATE KEY{dashes}\n{'QUJDRA12' * 8}\n{dashes}END PRIVATE KEY{dashes}\n",
        encoding="utf-8",
    )
    (tmp_path / "db.py").write_text(
        'URL = "postgres://app:' + "abcd" + 'abcd1234@db/app"\n', encoding="utf-8"
    )

    data = _report(tmp_path)

    validate(data, schema.REPORT_SCHEMA, schema.REPORT_SCHEMA)
    gates = {f["rule_id"]: f["gate"] for f in data["findings"]}
    assert gates == {
        "ALR10-S01": {"id": "ALR10", "name": "Secret hygiene"},
        "ALR10-S02": {"id": "ALR10", "name": "Secret hygiene"},
    }


@pytest.mark.parametrize(
    "mutate",
    [
        lambda d: d.pop("report_schema"),
        lambda d: d.update(report_schema="agentlatch.report/2"),
        lambda d: d.pop("scan_coverage"),
        lambda d: d["scan_coverage"].update(complete="yes"),
        lambda d: d["scan_coverage"]["skipped"].update(surprise=1),
        lambda d: d["findings"][0].update(severity="catastrophic"),
        lambda d: d["findings"][0].update(verdict="confirmed"),
        lambda d: d["findings"][0].update(owasp=["ASI11"]),
        lambda d: d["findings"][0].update(line=-1),
        lambda d: d["findings"][0].update(unexpected="field"),
        lambda d: d["findings"][0].pop("evidence"),
        lambda d: d["owasp_agentic"]["categories"].pop(),
        lambda d: d.update(finding_count="3"),
    ],
)
def test_the_schema_rejects_reports_that_drift_from_it(tmp_path: Path, mutate: Any) -> None:
    (tmp_path / "agent.py").write_text("eval('1')\n", encoding="utf-8")
    data = _report(tmp_path)
    validate(data, schema.REPORT_SCHEMA, schema.REPORT_SCHEMA)

    broken = copy.deepcopy(data)
    mutate(broken)

    with pytest.raises(SchemaError):
        validate(broken, schema.REPORT_SCHEMA, schema.REPORT_SCHEMA)


def test_the_report_also_validates_with_a_full_json_schema_implementation(
    tmp_path: Path,
) -> None:
    jsonschema = pytest.importorskip("jsonschema")
    (tmp_path / "agent.py").write_text("eval('1')\n", encoding="utf-8")
    data = _report(tmp_path)

    jsonschema.Draft202012Validator.check_schema(schema.REPORT_SCHEMA)
    jsonschema.validate(data, schema.REPORT_SCHEMA, cls=jsonschema.Draft202012Validator)


def test_scan_coverage_type_matches_the_scanner_output(tmp_path: Path) -> None:
    (tmp_path / "agent.py").write_text("x = 1\n", encoding="utf-8")
    coverage = scan_project_with_coverage(tmp_path)[1]

    validate(coverage.as_dict(), schema.REPORT_SCHEMA["properties"]["scan_coverage"],
             schema.REPORT_SCHEMA)
