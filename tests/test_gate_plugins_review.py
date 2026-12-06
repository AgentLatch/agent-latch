"""Regression tests for the review of the gate plugin change (coverage, loader, report)."""

from __future__ import annotations

import json
import os
import types
from pathlib import Path
from typing import Any

import pytest

from agent_latch.runtime import importer
from agent_latch.runtime.gate_api import ENTRY_POINT_GROUP, STATE_LOADED, GateStatus
from agent_latch.runtime.gate_coverage import (
    NO_EVENTS,
    RAN,
    build_coverage,
    format_coverage_lines,
    read_coverage,
    write_coverage,
)
from agent_latch.runtime.results import _alert, _alert_location, _fingerprint


def _loaded(gate_id: str) -> GateStatus:
    return GateStatus(gate_id=gate_id, name="", source="plugin", state=STATE_LOADED, api=1)


def test_a_loaded_gate_that_saw_no_events_did_not_run() -> None:
    coverage = build_coverage([_loaded("AA01"), _loaded("BB01")], {"AA01": 3}, {})
    states = {entry["gate_id"]: entry["state"] for entry in coverage["gates"]}
    assert states == {"AA01": RAN, "BB01": NO_EVENTS}
    assert coverage["all_ran"] is False and coverage["ran"] == 1
    assert "1 of 2 gates ran" in format_coverage_lines(coverage)[0]
    assert any("BB01 NOT RUN" in line for line in format_coverage_lines(coverage))


def test_an_import_with_no_events_never_says_all_gates_ran() -> None:
    coverage = build_coverage([_loaded("AA01")], {}, {})
    assert coverage["all_ran"] is False
    assert "all 1 gates ran" not in format_coverage_lines(coverage)[0]


@pytest.mark.parametrize("text", ["[" * 3000 + "]" * 3000, "1" * 6000, "ÿ"])
def test_coverage_the_decoder_cannot_handle_is_unreadable_not_a_crash(
    tmp_path: Path, text: str
) -> None:
    path = tmp_path / "gate-coverage.json"
    path.write_bytes(text.encode("latin-1"))
    data, problem = read_coverage(path)
    assert data is None and problem  # reported as unreadable, never raised


def test_write_coverage_never_follows_a_planted_temporary_name(tmp_path: Path) -> None:
    victim = tmp_path / "trace.jsonl"
    victim.write_text("keep me\n", encoding="utf-8")
    (tmp_path / ".gate-coverage.json.tmp").symlink_to(victim)
    target = tmp_path / "gate-coverage.json"
    write_coverage(target, build_coverage([_loaded("AA01")], {"AA01": 1}, {}))
    assert victim.read_text(encoding="utf-8") == "keep me\n"
    assert json.loads(target.read_text(encoding="utf-8"))["gates"][0]["gate_id"] == "AA01"
    assert (target.stat().st_mode & 0o777) == 0o600
    assert sorted(p.name for p in tmp_path.iterdir() if p.name.endswith(".tmp")) == [
        ".gate-coverage.json.tmp"  # only the planted link; ours is gone
    ]


def test_a_finding_that_is_not_an_object_is_a_gate_error_not_an_abort() -> None:
    gate = types.SimpleNamespace(
        gate_id="AA01", evaluate=lambda event: {"findings": [None]},
    )
    result = importer._evaluate(gate, {})  # type: ignore[arg-type]
    assert result["status"] == "error" and result["findings"] == []
    ok = types.SimpleNamespace(gate_id="AA01", evaluate=lambda event: {"findings": [{"a": 1}]})
    assert importer._evaluate(ok, {})["findings"] == [{"a": 1}]  # type: ignore[arg-type]


def test_a_plugin_whose_attribute_raises_is_skipped_and_the_rest_load(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    class Broken:
        @property
        def GATE_ID(self) -> str:
            raise RuntimeError("boom")

    class Fine:
        GATE_ID = "FINE01"
        GATE_API = 1
        POLICY_KEYS: tuple[str, ...] = ()

        @staticmethod
        def evaluate(event: Any, policy: Any = None) -> dict[str, Any]:
            return {"findings": []}

    def entry(name: str, obj: Any) -> Any:
        return types.SimpleNamespace(name=name, load=lambda: obj, dist=None, group=ENTRY_POINT_GROUP)

    monkeypatch.setattr(importer, "_plugin_entry_points", lambda: [entry("a", Broken()), entry("b", Fine)])
    gates, statuses = importer.discover_gates_with_status()
    assert "FINE01" in [gate.gate_id for gate in gates]
    skipped = [s for s in statuses if s.state == "skipped"]
    assert len(skipped) == 1 and "RuntimeError" in skipped[0].detail


def test_a_long_path_keeps_its_line_for_sarif() -> None:
    finding = {"path": "p" * 600, "line": 123, "rule_id": "X-1", "message": "m"}
    alert = _alert(finding, "1", {}, "AA01")
    assert alert.location.endswith(":123") and len(alert.location) <= 500
    region = _alert_location(alert.location)["physicalLocation"]["region"]
    assert region["startLine"] == 123
    # SARIF gets the whole path, not the shortened terminal text.
    sarif = _alert_location(alert.location_full)["physicalLocation"]
    assert sarif["artifactLocation"]["uri"] == "p" * 600
    assert sarif["region"]["startLine"] == 123


def test_a_path_longer_than_any_display_limit_still_reaches_sarif_whole() -> None:
    finding = {"path": "q" * 9000, "line": 7, "column": 3, "rule_id": "X-1", "message": "m"}
    alert = _alert(finding, "1", {}, "AA01")
    physical = _alert_location(alert.location_full)["physicalLocation"]
    assert physical["artifactLocation"]["uri"] == "q" * 9000
    assert physical["region"] == {"startLine": 7, "startColumn": 3}


def test_tools_that_differ_after_the_display_limit_get_different_fingerprints() -> None:
    def alert(tool: str) -> Any:
        return _alert(
            {"rule_id": "X-1", "message": "m", "entity": {"server": "s", "tool": tool}},
            "1", {}, "AA01",
        )

    first, second = alert("t" * 600 + "a"), alert("t" * 600 + "b")
    assert first.entity == second.entity  # the shown value is shortened
    assert _fingerprint(first) != _fingerprint(second)


def test_the_gate_conformance_helper_accepts_a_plugin_without_policy_keys() -> None:
    from tests.gate_contract import assert_gate_conforms

    module = types.SimpleNamespace(
        GATE_ID="AA01", GATE_API=1, evaluate=lambda event, policy=None: {"findings": []}
    )
    assert_gate_conforms(module, plugin=True)
    assert os.name  # keeps the import used on every platform
