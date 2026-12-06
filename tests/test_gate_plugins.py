"""Gate plugins: entry-point discovery, the contract, coverage and the gates command.

No network, no fastmcp (except the demo test, skipped without it). Plugins are fake modules put
in ``sys.modules`` behind fake entry points, plus one real dist-info on ``sys.path`` and the
example package in ``examples/gate-plugin``.
"""

from __future__ import annotations

import ast
import csv
import dataclasses
import importlib
import json
import logging
import os
import shutil
import stat
import subprocess
import sys
import types
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from agent_latch import catalog
from agent_latch.runtime import autoimport, importer
from agent_latch.runtime.cli import main as runtime_main
from agent_latch.runtime.gate_api import ENTRY_POINT_GROUP, GATE_API, GateDisabled
from agent_latch.runtime.gate_coverage import (
    COVERAGE_SCHEMA,
    coverage_path_for,
    read_coverage,
)
from agent_latch.runtime.importer import (
    RuntimeLogImporter,
    discover_gates,
    discover_gates_with_status,
    policy_key_warnings,
    unknown_policy_keys,
)
from tests.gate_contract import assert_gate_conforms

REPO = Path(__file__).resolve().parents[1]
FIXTURE = REPO / "examples" / "gate-plugin" / "fixture"
EXAMPLE_SRC = REPO / "examples" / "gate-plugin" / "src"
BUILT_IN = ["ALR02", "ALR03", "ALR04", "ALR05", "ALR10", "ALR16", "ALR17"]
FAKE_TOKEN = "ghp_" + "FAKE1234" * 4  # token-shaped, built from parts, never a real secret


class FakeEntryPoint:
    """Stands in for ``importlib.metadata.EntryPoint``: name, value, dist and load()."""

    def __init__(self, name: str, target: Any, package: str = "fake-gates", version: str = "1.0"):
        self.name = name
        self.value = f"fake:{name}"
        self.group = ENTRY_POINT_GROUP
        self.dist = types.SimpleNamespace(name=package, version=version)
        self._target = target
        self.loaded = 0

    def load(self) -> Any:
        self.loaded += 1
        if isinstance(self._target, BaseException):
            raise self._target
        if callable(self._target) and not isinstance(self._target, types.ModuleType):
            return self._target()
        return self._target


def fake_gate(gate_id: str, *, calls: list[str] | None = None, api: Any = GATE_API,
              keys: tuple[str, ...] = (), evaluate: Callable[..., Any] | None = None,
              availability: Callable[[], Any] | None = None, **extra: Any) -> types.ModuleType:
    module = types.ModuleType(f"fake_gate_{gate_id.lower()}")
    module.GATE_ID = gate_id
    if api is not None:
        module.GATE_API = api
    module.POLICY_KEYS = keys

    def default_evaluate(event: dict[str, Any], policy: Any = None) -> dict[str, Any]:
        if calls is not None:
            calls.append(f"{gate_id}:{event['order']}")
        return {"findings": []}

    module.evaluate = evaluate or default_evaluate
    if availability is not None:
        module.availability = availability
    for key, value in extra.items():
        setattr(module, key, value)
    return module


@pytest.fixture
def plugins(monkeypatch: pytest.MonkeyPatch) -> Callable[..., list[FakeEntryPoint]]:
    """Install fake entry points: ``plugins(entry, ...)``."""

    def install(*entries: FakeEntryPoint) -> list[FakeEntryPoint]:
        monkeypatch.setattr(importer, "_plugin_entry_points", lambda: list(entries))
        return list(entries)

    return install


def _run_folder(tmp_path: Path, name: str = "run") -> Path:
    run = tmp_path / name
    run.mkdir()
    for file in ("trace.jsonl", "payloads.jsonl"):
        shutil.copy(FIXTURE / file, run / file)
    return run


def _import(run: Path, policy: dict[str, Any] | None = None, *, plugins_on: bool = True,
            summary: Any = None) -> RuntimeLogImporter:
    gates, statuses = discover_gates_with_status(policy, plugins=plugins_on)
    runner = RuntimeLogImporter(
        run / "trace.jsonl", run / "gate-results.csv", gates,
        payloads_path=run / "payloads.jsonl", events_csv=run / "events.csv", follow=False,
        gate_statuses=statuses, plugin_gates=plugins_on, summary=summary,
    )
    runner.run()
    return runner


def _rows(path: Path) -> list[dict[str, str]]:
    with path.open(encoding="utf-8", newline="") as stream:
        return list(csv.DictReader(stream))


def _built_in_rows(path: Path) -> list[tuple[str, str, str]]:
    return [(r["order"], r["gate_id"], r["result_json"]) for r in _rows(path)
            if r["gate_id"] in BUILT_IN]


def _coverage(run: Path) -> dict[str, Any]:
    data, problem = read_coverage(run / "gate-coverage.json")
    assert data is not None, problem
    return data


def _entry(coverage: dict[str, Any], gate_id: str) -> dict[str, Any]:
    return next(entry for entry in coverage["gates"] if entry["gate_id"] == gate_id)


EVENTS_IN_FIXTURE = sum(1 for _ in (FIXTURE / "trace.jsonl").open(encoding="utf-8"))


# --- discovery and order ---------------------------------------------------------------------

def test_plugins_load_after_built_ins_sorted_by_entry_point_and_see_every_event(
    tmp_path: Path, plugins: Any
) -> None:
    calls: list[str] = []
    plugins(FakeEntryPoint("zeta", fake_gate("ZZ01", calls=calls)),
            FakeEntryPoint("alpha", fake_gate("AA01", calls=calls)))
    gates = discover_gates()
    assert [g.gate_id for g in gates] == [*BUILT_IN, "AA01", "ZZ01"]
    assert [g.source for g in gates][-2:] == ["plugin", "plugin"]
    run = _run_folder(tmp_path)
    _import(run)
    for gate_id in ("AA01", "ZZ01"):
        assert [c for c in calls if c.startswith(gate_id)] == [
            f"{gate_id}:{n}" for n in range(1, EVENTS_IN_FIXTURE + 1)
        ]
    assert {r["gate_id"] for r in _rows(run / "gate-results.csv")} == {*BUILT_IN, "AA01", "ZZ01"}
    assert _coverage(run)["all_ran"] is True


def test_a_real_entry_point_in_a_dist_info_is_found(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    site = tmp_path / "site"
    package = site / "realgate_pkg"
    package.mkdir(parents=True)
    (package / "__init__.py").write_text(
        "GATE_ID = 'REAL01'\nGATE_API = 1\nPOLICY_KEYS = ('real_key',)\n"
        "def evaluate(event, policy=None):\n    return {'findings': []}\n",
        encoding="utf-8",
    )
    info = site / "realgate-0.3.dist-info"
    info.mkdir()
    (info / "METADATA").write_text("Metadata-Version: 2.1\nName: realgate\nVersion: 0.3\n",
                                   encoding="utf-8")
    (info / "entry_points.txt").write_text(
        f"[{ENTRY_POINT_GROUP}]\nREAL01 = realgate_pkg\n", encoding="utf-8"
    )
    monkeypatch.syspath_prepend(str(site))
    real_entry_points = importer._real_plugin_entry_points
    # The real metadata lookup, limited to this test's distribution: a plugin installed in the
    # developer's environment must not change the result.
    monkeypatch.setattr(
        importer, "_plugin_entry_points",
        lambda: [e for e in real_entry_points() if getattr(e.dist, "name", "") == "realgate"],
    )
    gates, statuses = discover_gates_with_status()
    assert gates[-1].gate_id == "REAL01"
    status = statuses[-1]
    assert (status.source, status.package, status.version, status.state, status.api) == (
        "plugin", "realgate", "0.3", "loaded", 1
    )
    assert unknown_policy_keys({"real_key": 1}, statuses) == []
    sys.modules.pop("realgate_pkg", None)


# --- duplicates ------------------------------------------------------------------------------

def test_a_plugin_reusing_a_built_in_id_is_an_error(plugins: Any) -> None:
    plugins(FakeEntryPoint("evil", fake_gate("ALR10"), package="evil-gates"))
    with pytest.raises(ValueError, match="'ALR10' is provided by both the built-in module"):
        discover_gates()


def test_two_plugins_with_one_id_are_an_error(plugins: Any) -> None:
    plugins(FakeEntryPoint("one", fake_gate("DUP01"), package="pkg-a"),
            FakeEntryPoint("two", fake_gate("DUP01"), package="pkg-b"))
    with pytest.raises(ValueError, match=r"pkg-a 1\.0\).*pkg-b 1\.0\); uninstall one of them"):
        discover_gates()


def test_a_plugin_taking_the_core_store_id_is_an_error(plugins: Any) -> None:
    plugins(FakeEntryPoint("store", fake_gate("ALR15")))
    with pytest.raises(ValueError, match="reserved by the core"):
        discover_gates()


def test_an_unlicensed_duplicate_is_still_an_error(plugins: Any) -> None:
    plugins(FakeEntryPoint("one", fake_gate("DUP01")),
            FakeEntryPoint("two", fake_gate("DUP01", availability=lambda: ("unavailable", "x"))))
    with pytest.raises(ValueError, match="DUP01"):
        discover_gates()


def test_import_logs_exits_2_on_a_duplicate_before_any_output_exists(
    tmp_path: Path, plugins: Any, capsys: pytest.CaptureFixture[str]
) -> None:
    plugins(FakeEntryPoint("evil", fake_gate("ALR05")))
    run = _run_folder(tmp_path)
    before = sorted(p.name for p in run.iterdir())
    assert runtime_main(["import-logs", "--dir", str(run), "--once", "--quiet"]) == 2
    assert sorted(p.name for p in run.iterdir()) == before
    assert "uninstall one of them" in capsys.readouterr().err


def test_gates_command_exits_2_on_a_duplicate(
    plugins: Any, capsys: pytest.CaptureFixture[str]
) -> None:
    plugins(FakeEntryPoint("a", fake_gate("DUP01")), FakeEntryPoint("b", fake_gate("DUP01")))
    assert runtime_main(["gates"]) == 2
    assert "DUP01" in capsys.readouterr().err


# --- plugins that cannot run -----------------------------------------------------------------

def _warnings(caplog: pytest.LogCaptureFixture) -> list[str]:
    return [r.getMessage() for r in caplog.records if r.levelno >= logging.WARNING]


def test_a_wrong_gate_api_is_skipped_once_and_changes_nothing_else(
    tmp_path: Path, plugins: Any, caplog: pytest.LogCaptureFixture
) -> None:
    clean = _run_folder(tmp_path, "clean")
    _import(clean)
    plugins(FakeEntryPoint("future", fake_gate("FUT01", api=2)))
    run = _run_folder(tmp_path, "run")
    with caplog.at_level(logging.WARNING):
        _import(run)
    warnings = [w for w in _warnings(caplog) if "FUT01" in w or "future" in w]
    assert warnings == [(
        "agent-latch-runtime: gate plugin 'future' from fake-gates not loaded:"
        " GATE_API 2, core supports 1"
    )]
    entry = _entry(_coverage(run), "FUT01")
    assert (entry["state"], entry["detail"]) == ("failed to load", "GATE_API 2, core supports 1")
    assert _built_in_rows(run / "gate-results.csv") == _built_in_rows(clean / "gate-results.csv")


@pytest.mark.parametrize("api", [None, "1", 1.0, True, 0])
def test_a_missing_or_odd_gate_api_is_skipped(plugins: Any, api: Any) -> None:
    plugins(FakeEntryPoint("odd", fake_gate("ODD01", api=api)))
    gates, statuses = discover_gates_with_status()
    assert [g.gate_id for g in gates] == BUILT_IN
    assert statuses[-1].state == "skipped" and "GATE_API" in statuses[-1].detail


def test_an_import_failure_is_skipped_without_a_traceback(
    tmp_path: Path, plugins: Any, caplog: pytest.LogCaptureFixture
) -> None:
    plugins(FakeEntryPoint("broken", ImportError("No module named 'missing_dependency'")),
            FakeEntryPoint("exits", SystemExit(3)),
            FakeEntryPoint("fine", fake_gate("OK01")))
    with caplog.at_level(logging.WARNING):
        gates, statuses = discover_gates_with_status()
    assert [g.gate_id for g in gates] == [*BUILT_IN, "OK01"]
    text = "\n".join(_warnings(caplog))
    assert "import failed (ImportError: No module named 'missing_dependency')" in text
    assert "import failed (SystemExit: 3)" in text
    assert "Traceback" not in text and "File \"" not in text
    assert [s.state for s in statuses if s.source == "plugin"] == ["skipped", "skipped", "loaded"]


@pytest.mark.parametrize("broken", [
    {"GATE_ID": None},
    {"GATE_ID": "   "},
    {"evaluate": "not a function"},
    {"GATE_ID": "bad id with spaces"},
    {"GATE_ID": "x" * 40},
    {"POLICY_KEYS": "suppressions"},
    {"POLICY_KEYS": (1, 2)},
    {"availability": "yes"},
    {"availability": lambda: "ready"},
    {"availability": lambda: ("maybe", "")},
])
def test_a_missing_contract_is_skipped(plugins: Any, broken: dict[str, Any]) -> None:
    module = fake_gate("BRK01")
    for key, value in broken.items():
        setattr(module, key, value)
    plugins(FakeEntryPoint("broken", module), FakeEntryPoint("zfine", fake_gate("OK01")))
    gates, statuses = discover_gates_with_status()
    assert [g.gate_id for g in gates] == [*BUILT_IN, "OK01"]
    assert statuses[len(BUILT_IN)].state == "skipped"


def test_availability_that_raises_is_skipped(plugins: Any) -> None:
    def boom() -> tuple[str, str]:
        raise RuntimeError("license server says " + FAKE_TOKEN)

    plugins(FakeEntryPoint("boom", fake_gate("BOOM01", availability=boom)))
    status = discover_gates_with_status()[1][-1]
    assert status.state == "skipped" and status.detail.startswith("availability() failed")
    assert FAKE_TOKEN not in status.detail


def test_an_unavailable_gate_is_listed_never_called_and_not_a_load_failure(
    tmp_path: Path, plugins: Any, caplog: pytest.LogCaptureFixture
) -> None:
    calls: list[str] = []
    plugins(FakeEntryPoint("paid", fake_gate(
        "PAID01", calls=calls, availability=lambda: ("unavailable", "no license file"),
    )))
    run = _run_folder(tmp_path)
    with caplog.at_level(logging.WARNING):
        _import(run)
    assert calls == []
    assert not any("not loaded" in w for w in _warnings(caplog))
    entry = _entry(_coverage(run), "PAID01")
    assert (entry["state"], entry["detail"]) == ("not licensed", "no license file")
    assert "PAID01" not in {r["gate_id"] for r in _rows(run / "gate-results.csv")}


def test_gate_disabled_stops_only_that_gate(
    tmp_path: Path, plugins: Any, caplog: pytest.LogCaptureFixture
) -> None:
    calls: list[str] = []
    seen = {"n": 0}

    def expiring(event: dict[str, Any], policy: Any = None) -> dict[str, Any]:
        seen["n"] += 1
        if seen["n"] > 3:
            raise GateDisabled("license expired")
        return {"findings": []}

    plugins(FakeEntryPoint("a-expiring", fake_gate("EXP01", evaluate=expiring)),
            FakeEntryPoint("b-later", fake_gate("LAT01", calls=calls)))
    run = _run_folder(tmp_path)
    with caplog.at_level(logging.WARNING):
        runner = _import(run)
    assert seen["n"] == 4  # three events, then the call that raised; never called again
    assert len(calls) == EVENTS_IN_FIXTURE  # the gate after it saw every event
    rows = _rows(run / "gate-results.csv")
    assert [r["order"] for r in rows if r["gate_id"] == "EXP01"] == ["1", "2", "3"]
    entry = _entry(_coverage(run), "EXP01")
    assert (entry["state"], entry["detail"], entry["events"]) == (
        "disabled", "after 3 event(s): license expired", 3,
    )
    assert runner.coverage()["all_ran"] is False
    assert any("disabled itself after 3 event(s)" in w for w in _warnings(caplog))


def test_gate_disabled_keeps_the_import_logs_exit_code(tmp_path: Path, plugins: Any) -> None:
    def stop(event: dict[str, Any], policy: Any = None) -> dict[str, Any]:
        raise GateDisabled("stop")

    clean = _run_folder(tmp_path, "clean")
    assert runtime_main(["import-logs", "--dir", str(clean), "--once", "--quiet"]) == 0
    plugins(FakeEntryPoint("stop", fake_gate("STOP01", evaluate=stop)))
    run = _run_folder(tmp_path, "run")
    assert runtime_main(["import-logs", "--dir", str(run), "--once", "--quiet"]) == 0
    assert _built_in_rows(run / "gate-results.csv") == _built_in_rows(clean / "gate-results.csv")
    assert _entry(_coverage(run), "STOP01")["detail"] == "after 0 event(s): stop"


def test_a_plugin_that_raises_does_not_stop_the_others(tmp_path: Path, plugins: Any) -> None:
    calls: list[str] = []

    def crash(event: dict[str, Any], policy: Any = None) -> dict[str, Any]:
        raise RuntimeError("crash with " + FAKE_TOKEN)

    def leave(event: dict[str, Any], policy: Any = None) -> dict[str, Any]:
        raise SystemExit(1)

    plugins(FakeEntryPoint("a", fake_gate("CRASH01", evaluate=crash)),
            FakeEntryPoint("b", fake_gate("EXIT01", evaluate=leave)),
            FakeEntryPoint("c", fake_gate("OK01", calls=calls)))
    run = _run_folder(tmp_path)
    _import(run)
    rows = _rows(run / "gate-results.csv")
    for gate_id, error in (("CRASH01", "RuntimeError"), ("EXIT01", "SystemExit")):
        results = [json.loads(r["result_json"]) for r in rows if r["gate_id"] == gate_id]
        assert len(results) == EVENTS_IN_FIXTURE
        assert all(r["status"] == "error" and r["error"] == {"type": error} for r in results)
    assert len(calls) == EVENTS_IN_FIXTURE
    assert FAKE_TOKEN not in (run / "gate-results.csv").read_text(encoding="utf-8")


def test_plugin_text_never_carries_a_secret_or_control_characters(
    tmp_path: Path, plugins: Any, caplog: pytest.LogCaptureFixture
) -> None:
    def stop(event: dict[str, Any], policy: Any = None) -> dict[str, Any]:
        raise GateDisabled(f"token={FAKE_TOKEN}\x1b[31m red\nsecond line " + "x" * 500)

    plugins(
        FakeEntryPoint("a", fake_gate("STOP01", evaluate=stop)),
        FakeEntryPoint("b", fake_gate(
            "PAID01", availability=lambda: ("unavailable", f"key {FAKE_TOKEN} expired\x07")
        )),
        FakeEntryPoint("c", ImportError(f"cannot import {FAKE_TOKEN}")),
    )
    run = _run_folder(tmp_path)
    with caplog.at_level(logging.WARNING):
        _import(run, summary=open(os.devnull, "w"))  # noqa: SIM115 - closed with the process
    shown = (run / "gate-coverage.json").read_text(encoding="utf-8") + "\n".join(_warnings(caplog))
    assert FAKE_TOKEN not in shown
    assert "\x1b" not in shown and "\x07" not in shown and "second line" not in shown
    assert len(_entry(_coverage(run), "STOP01")["detail"]) < 260


# --- policy keys ------------------------------------------------------------------------------

def test_plugin_policy_keys_are_known(plugins: Any) -> None:
    plugins(FakeEntryPoint("p", fake_gate("KEY01", keys=("key01_words",))),
            FakeEntryPoint("q", fake_gate(
                "KEY02", keys=("key02_list",), availability=lambda: ("unavailable", "no license")
            )))
    policy = {"key01_words": [], "key02_list": [], "allowed_secret_tools": [], "typo_key": 1}
    assert unknown_policy_keys(policy) == ["typo_key"]
    statuses = discover_gates_with_status()[1]
    assert policy_key_warnings(policy, statuses) == [
        "warning: policy key 'typo_key' is not read by any gate (typo?)"
    ]


def test_a_key_of_a_pro_gate_that_is_not_installed_says_so(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    pro = dataclasses.replace(catalog.GATES_BY_ID["ALR11"], tier="pro", policy_keys=("pro_key",))
    monkeypatch.setattr(catalog, "GATES", [pro if g.id == "ALR11" else g for g in catalog.GATES])
    statuses = discover_gates_with_status()[1]
    assert policy_key_warnings({"pro_key": 1}, statuses) == [
        "warning: policy key 'pro_key' belongs to ALR11, which is not installed"
    ]


def test_import_logs_prints_the_policy_warnings(
    tmp_path: Path, plugins: Any, capsys: pytest.CaptureFixture[str]
) -> None:
    plugins(FakeEntryPoint("p", fake_gate("KEY01", keys=("key01_words",))))
    policy = tmp_path / "policy.yaml"
    policy.write_text("key01_words: [a]\nallowed_secret_tool: []\n", encoding="utf-8")
    run = _run_folder(tmp_path)
    assert runtime_main([
        "import-logs", "--dir", str(run), "--once", "--quiet", "--policy", str(policy),
    ]) == 0
    err = capsys.readouterr().err
    assert "'allowed_secret_tool' is not read by any gate" in err
    assert "key01_words" not in err


# --- the contract helper ---------------------------------------------------------------------

@pytest.mark.parametrize("name", [m.lower() for m in BUILT_IN])
def test_every_built_in_gate_conforms(name: str) -> None:
    assert_gate_conforms(importlib.import_module(f"agent_latch.gates.{name}"), plugin=True)


@pytest.mark.parametrize("change", [
    {"GATE_API": 2},
    {"GATE_ID": ""},
    {"POLICY_KEYS": ["a"]},
    {"evaluate": lambda event: {"findings": "none"}},
    {"evaluate": lambda event: {"findings": [{"no_rule": 1}]}},
    {"evaluate": lambda event: [1]},
    {"evaluate": lambda event, extra: {"findings": []}},
    {"evaluate": lambda event: {"findings": [{"rule_id": "X", "v": float("nan")}]}},
    {"availability": lambda: ("unknown", "")},
])
def test_the_contract_helper_rejects_a_broken_gate(change: dict[str, Any]) -> None:
    module = fake_gate("BRK01")
    for key, value in change.items():
        setattr(module, key, value)
    with pytest.raises((AssertionError, ValueError)):
        assert_gate_conforms(module)


def test_the_contract_helper_wants_gate_api_from_a_plugin_only() -> None:
    module = fake_gate("OLD01", api=None)
    assert_gate_conforms(module, plugin=False)
    with pytest.raises(AssertionError, match="GATE_API"):
        assert_gate_conforms(module)


# --- the gates command ------------------------------------------------------------------------

def test_gates_lists_every_gate_and_never_calls_evaluate(
    plugins: Any, capsys: pytest.CaptureFixture[str]
) -> None:
    calls: list[str] = []
    plugins(FakeEntryPoint("ok", fake_gate("OK01", calls=calls), package="ok-gates"),
            FakeEntryPoint("old", fake_gate("OLD01", api=2), package="old-gates"),
            FakeEntryPoint("paid", fake_gate(
                "PAID01", calls=calls, availability=lambda: ("unavailable", "not licensed"),
            ), package="paid-gates"))
    assert runtime_main(["gates"]) == 0
    out = capsys.readouterr().out.splitlines()
    assert out[0].split() == ["GATE", "SOURCE", "PACKAGE", "GATE_API", "STATE"]
    rows = {line.split()[0]: line for line in out[1:] if line.strip() and line[0] != " "}
    for gate_id in BUILT_IN:
        assert rows[gate_id].split()[1:5] == ["built-in", "agentlatch-security",
                                              rows[gate_id].split()[3], "1"]
        assert rows[gate_id].rstrip().endswith("loaded")
    assert "ok-gates 1.0" in rows["OK01"] and rows["OK01"].rstrip().endswith("loaded")
    assert "failed to load: GATE_API 2, core supports 1" in rows["OLD01"]
    assert "not licensed: not licensed" in rows["PAID01"]
    assert calls == []


def test_gates_with_no_plugins(capsys: pytest.CaptureFixture[str]) -> None:
    assert runtime_main(["gates"]) == 0
    out = capsys.readouterr().out
    assert "7 gate(s), 0 from plugins; this core supports GATE_API 1" in out


# --- coverage ---------------------------------------------------------------------------------

def test_coverage_file_is_written_valid_and_private(tmp_path: Path) -> None:
    run = _run_folder(tmp_path)
    assert runtime_main(["import-logs", "--dir", str(run), "--once", "--quiet"]) == 0
    path = run / "gate-coverage.json"
    data = _coverage(run)
    assert data["schema"] == COVERAGE_SCHEMA and data["gate_api"] == GATE_API
    assert data["all_ran"] is True and data["plugin_gates"] == "enabled"
    assert [e["gate_id"] for e in data["gates"]] == BUILT_IN
    assert all(e["state"] == "ran" and e["events"] == EVENTS_IN_FIXTURE for e in data["gates"])
    if os.name == "posix":
        assert stat.S_IMODE(path.stat().st_mode) == 0o600


def test_import_logs_prints_the_coverage_even_when_quiet(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    run = _run_folder(tmp_path)
    assert runtime_main(["import-logs", "--dir", str(run), "--once", "--quiet"]) == 0
    assert "gate coverage: all 7 gates ran (ALR02, ALR03" in capsys.readouterr().err


def test_a_custom_output_csv_gets_its_own_coverage_file(tmp_path: Path) -> None:
    run = _run_folder(tmp_path)
    out = tmp_path / "out" / "mine.csv"
    assert runtime_main([
        "import-logs", "--dir", str(run), "--once", "--quiet", "--output-csv", str(out),
    ]) == 0
    assert coverage_path_for(out) == out.with_name("mine.coverage.json")
    assert read_coverage(out.with_name("mine.coverage.json"))[0]["all_ran"] is True


def test_runtime_result_shows_coverage_with_zero_findings(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    from agent_latch.cli import main as scan_main

    run = _run_folder(tmp_path)
    runner = RuntimeLogImporter(run / "trace.jsonl", run / "gate-results.csv", [],
                                follow=False, gate_statuses=[])
    runner.run()  # no gates: no findings, but a coverage record
    (run / "gate-results.csv").write_text("run_id,order,gate_id,result_json\n", encoding="utf-8")
    capsys.readouterr()
    assert scan_main(["--runtime-result", str(run / "gate-results.csv"), "--plain"]) == 0
    out = capsys.readouterr().out
    assert "No runtime findings" in out and "gate coverage: no gates were loaded" in out

    _import(run)
    capsys.readouterr()
    assert scan_main(["--runtime-result", str(run / "gate-results.csv"), "--plain",
                      "--fail-on", "none"]) == 0
    assert "gate coverage: all 7 gates ran" in capsys.readouterr().out


def test_runtime_result_says_not_recorded_for_an_old_run(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    from agent_latch.cli import main as scan_main

    results = tmp_path / "gate-results.csv"
    results.write_text("run_id,order,gate_id,result_json\n", encoding="utf-8")
    assert scan_main(["--runtime-result", str(results), "--plain"]) == 0
    assert "gate coverage: not recorded" in capsys.readouterr().out


def test_runtime_result_survives_a_damaged_coverage_file(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    from agent_latch.cli import main as scan_main

    results = tmp_path / "gate-results.csv"
    results.write_text("run_id,order,gate_id,result_json\n", encoding="utf-8")
    for content in ("{not json", '{"schema": "other"}', "[]", "\xff"):
        (tmp_path / "gate-coverage.json").write_text(content, encoding="latin-1")
        assert scan_main(["--runtime-result", str(results), "--plain"]) == 0
        assert "gate coverage: unreadable" in capsys.readouterr().out


def test_a_pro_catalog_gate_without_a_plugin_shows_not_installed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from agent_latch.cli import main as scan_main

    pro = dataclasses.replace(catalog.GATES_BY_ID["ALR11"], tier="pro")
    monkeypatch.setattr(catalog, "GATES", [pro if g.id == "ALR11" else g for g in catalog.GATES])
    run = _run_folder(tmp_path)
    _import(run)
    entry = _entry(_coverage(run), "ALR11")
    assert entry["state"] == "not installed"
    capsys.readouterr()
    assert scan_main(["--runtime-result", str(run / "gate-results.csv"), "--plain",
                      "--fail-on", "none"]) == 0
    out = capsys.readouterr().out
    assert "7 of 8 gates ran" in out and "ALR11 NOT RUN (not installed)" in out


def test_sarif_carries_the_coverage_file(
    tmp_path: Path, plugins: Any, capsys: pytest.CaptureFixture[str]
) -> None:
    from agent_latch.cli import main as scan_main

    plugins(FakeEntryPoint("future", fake_gate("FUT01", api=2)))
    run = _run_folder(tmp_path)
    assert runtime_main(["import-logs", "--dir", str(run), "--once", "--quiet"]) == 0
    on_disk = json.loads((run / "gate-coverage.json").read_text(encoding="utf-8"))
    written = json.loads((run / "gate-results.sarif").read_text(encoding="utf-8"))
    assert written["runs"][0]["properties"]["gateCoverage"] == on_disk
    capsys.readouterr()
    scan_main(["--runtime-result", str(run / "gate-results.csv"), "--format", "sarif"])
    exported = json.loads(capsys.readouterr().out)
    assert exported["runs"][0]["properties"]["gateCoverage"] == on_disk


def test_sarif_for_an_old_run_says_coverage_was_not_recorded(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    from agent_latch.cli import main as scan_main

    results = tmp_path / "gate-results.csv"
    results.write_text("run_id,order,gate_id,result_json\n", encoding="utf-8")
    scan_main(["--runtime-result", str(results), "--format", "sarif"])
    properties = json.loads(capsys.readouterr().out)["runs"][0]["properties"]
    assert properties["gateCoverageRecorded"] is False and "gateCoverage" not in properties


def test_coverage_never_changes_the_runtime_result_exit_code(
    tmp_path: Path, plugins: Any, capsys: pytest.CaptureFixture[str]
) -> None:
    from agent_latch.cli import main as scan_main

    codes = []
    for name, entries in (("clean", ()), ("broken", (FakeEntryPoint("x", ImportError("x")),))):
        plugins(*entries)
        run = _run_folder(tmp_path, name)
        assert runtime_main(["import-logs", "--dir", str(run), "--once", "--quiet"]) == 0
        for fail_on in ("none", "low", "medium", "high"):
            codes.append((name, fail_on, scan_main([
                "--runtime-result", str(run / "gate-results.csv"), "--plain", "--fail-on", fail_on,
            ])))
    capsys.readouterr()
    clean = [code for name, _, code in codes if name == "clean"]
    assert clean == [code for name, _, code in codes if name == "broken"]


def test_static_json_report_has_no_gate_coverage(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    from agent_latch.cli import main as scan_main

    (tmp_path / "a.py").write_text("x = 1\n", encoding="utf-8")
    scan_main(["scan", str(tmp_path), "--format", "json"])
    out = capsys.readouterr().out
    assert "gateCoverage" not in out and "gate_coverage" not in out
    schema = (REPO / "docs" / "report-schema.json").read_text(encoding="utf-8")
    assert "gateCoverage" not in schema and "gate-coverage" not in schema


# --- --no-plugin-gates ------------------------------------------------------------------------

def test_no_plugin_gates_imports_nothing_and_records_it(
    tmp_path: Path, plugins: Any, capsys: pytest.CaptureFixture[str]
) -> None:
    entries = plugins(FakeEntryPoint("ok", fake_gate("OK01")))
    run = _run_folder(tmp_path)
    assert runtime_main([
        "import-logs", "--dir", str(run), "--once", "--quiet", "--no-plugin-gates",
    ]) == 0
    assert entries[0].loaded == 0
    data = _coverage(run)
    assert data["plugin_gates"] == "disabled by operator"
    entry = _entry(data, "ok")
    assert (entry["state"], entry["source"]) == ("disabled by operator", "plugin")
    assert "OK01" not in {r["gate_id"] for r in _rows(run / "gate-results.csv")}
    assert "plugin gates disabled by operator" in capsys.readouterr().err


def test_no_plugin_gates_with_nothing_installed_still_says_so(tmp_path: Path) -> None:
    run = _run_folder(tmp_path)
    assert runtime_main([
        "import-logs", "--dir", str(run), "--once", "--quiet", "--no-plugin-gates",
    ]) == 0
    data = _coverage(run)
    assert data["all_ran"] is True and data["plugin_gates"] == "disabled by operator"


# --- the proxy's automatic import and the demo -----------------------------------------------

def test_the_proxys_automatic_import_runs_plugins_and_prints_coverage(
    tmp_path: Path, plugins: Any
) -> None:
    import io

    calls: list[str] = []
    plugins(FakeEntryPoint("ok", fake_gate("OK01", calls=calls)),
            FakeEntryPoint("old", fake_gate("OLD01", api=9)))
    run = _run_folder(tmp_path)
    out = io.StringIO()
    autoimport.import_run(run / "trace.jsonl", None, run / "payloads.jsonl", out)
    assert len(calls) == EVENTS_IN_FIXTURE
    text = out.getvalue()
    assert "gate coverage: 8 of 9 gates ran" in text
    assert "OLD01 NOT RUN: GATE_API 9, core supports 1" in text
    assert _entry(_coverage(run), "OK01")["events"] == EVENTS_IN_FIXTURE


def test_the_demo_runs_plugin_gates(tmp_path: Path, plugins: Any) -> None:
    pytest.importorskip("fastmcp")
    import io

    from agent_latch.runtime.demo import run_demo

    calls: list[str] = []
    plugins(FakeEntryPoint("ok", fake_gate("OK01", calls=calls)))
    out = io.StringIO()
    try:
        run_demo(tmp_path / "demo", out=out, scenario="secret-leak")
    except PermissionError:
        pytest.skip("the sandbox refuses the demo's subprocess")
    assert calls, "the plugin saw no event"
    assert "gate coverage: all 8 gates ran" in out.getvalue()
    assert _coverage(tmp_path / "demo")["all_ran"] is True


# --- the example plugin -----------------------------------------------------------------------

@pytest.fixture
def example(monkeypatch: pytest.MonkeyPatch) -> Callable[..., FakeEntryPoint]:
    """The example package as an entry point, imported fresh under the given environment."""
    monkeypatch.syspath_prepend(str(EXAMPLE_SRC))
    for name in ("DEMO_GATE_API", "DEMO_GATE_UNLICENSED", "DEMO_GATE_DISABLE_AFTER"):
        monkeypatch.delenv(name, raising=False)

    def make(**env: str) -> FakeEntryPoint:
        for key, value in env.items():
            monkeypatch.setenv(key, value)

        def load() -> types.ModuleType:
            sys.modules.pop("demo_gate_plugin", None)
            return importlib.import_module("demo_gate_plugin")

        entry = FakeEntryPoint("DEMO01", load, package="demo-gate-plugin", version="0.1.0")
        monkeypatch.setattr(importer, "_plugin_entry_points", lambda: [entry])
        return entry

    yield make
    sys.modules.pop("demo_gate_plugin", None)


def test_the_example_plugin_passes_the_contract(example: Any) -> None:
    assert_gate_conforms(example().load())


def test_the_example_plugin_flags_delete_tools(tmp_path: Path, example: Any) -> None:
    example()
    run = _run_folder(tmp_path)
    _import(run)
    findings = [
        finding for row in _rows(run / "gate-results.csv") if row["gate_id"] == "DEMO01"
        for finding in json.loads(row["result_json"])["findings"]
    ]
    assert [(f["rule_id"], f["entity"]["tool"]) for f in findings] == [
        ("DEMO01-001", "delete_file"), ("DEMO01-001", "delete_file"),
    ]
    assert _coverage(run)["all_ran"] is True


def test_the_example_plugin_switches(
    tmp_path: Path, example: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    clean = _run_folder(tmp_path, "clean")
    _import(clean, plugins_on=False)
    cases = {
        "api": ({"DEMO_GATE_API": "2"}, "failed to load", "GATE_API 2, core supports 1"),
        "unlicensed": ({"DEMO_GATE_UNLICENSED": "1"}, "not licensed",
                       "DEMO_GATE_UNLICENSED=1 is set (demo license switch)"),
        "disable": ({"DEMO_GATE_DISABLE_AFTER": "3"}, "disabled",
                    "after 3 event(s): DEMO_GATE_DISABLE_AFTER=3 (demo license expiry)"),
    }
    for name, (env, state, detail) in cases.items():
        for key in ("DEMO_GATE_API", "DEMO_GATE_UNLICENSED", "DEMO_GATE_DISABLE_AFTER"):
            monkeypatch.delenv(key, raising=False)
        example(**env)
        run = _run_folder(tmp_path, name)
        _import(run)
        entry = _entry(_coverage(run), "DEMO01")
        assert (entry["state"], entry["detail"]) == (state, detail), name
        assert _built_in_rows(run / "gate-results.csv") == _built_in_rows(
            clean / "gate-results.csv"
        ), name


# --- catalog and constraints -----------------------------------------------------------------

def test_catalog_policy_keys_match_each_gate_module() -> None:
    for gate_id in BUILT_IN:
        module = importlib.import_module(f"agent_latch.gates.{gate_id.lower()}")
        assert catalog.GATES_BY_ID[gate_id].policy_keys == module.POLICY_KEYS, gate_id
        assert module.GATE_API == GATE_API
    modules = {g.lower() for g in BUILT_IN}
    for gate in catalog.GATES:
        assert gate.tier in catalog.TIERS
        assert gate.tier == "free"  # every gate is free in this release
        if gate.id.lower() not in modules:
            assert gate.policy_keys == (), gate.id


def test_gates_md_has_a_tier_column() -> None:
    text = (REPO / "docs" / "GATES.md").read_text(encoding="utf-8")
    assert "| Status | Tier |" in text
    assert text == catalog.render_markdown()


def test_no_source_file_imports_a_paid_package() -> None:
    offenders = []
    for path in (REPO / "src").rglob("*.py"):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            names: list[str] = []
            if isinstance(node, ast.Import):
                names = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom) and node.module:
                names = [node.module]
            elif isinstance(node, ast.Call) and getattr(node.func, "attr", "") == "import_module":
                names = [a.value for a in node.args if isinstance(a, ast.Constant)
                         and isinstance(a.value, str)]
            offenders += [f"{path}:{name}" for name in names if name.startswith("agentlatch_")]
    assert offenders == []


def test_the_contract_and_coverage_modules_use_the_standard_library_only() -> None:
    code = (
        "import sys, agent_latch.runtime.gate_api, agent_latch.runtime.gate_coverage, "
        "agent_latch.runtime.importer;"
        "print(sorted(m for m in ('fastmcp', 'rich', 'mcp', 'httpx') if m in sys.modules))"
    )
    out = subprocess.run([sys.executable, "-I", "-c", code], capture_output=True, text=True,
                         check=True).stdout.strip()
    assert out == "[]"


def test_gates_package_holds_gate_modules_only() -> None:
    names = sorted(p.stem for p in (REPO / "src" / "agent_latch" / "gates").glob("*.py"))
    assert names == ["__init__", *[g.lower() for g in BUILT_IN]]


# --- faults found by the stress tests -------------------------------------------------------

def _plugin_with_findings(findings: list[dict[str, Any]]) -> Callable[..., Any]:
    def evaluate(event: dict[str, Any], policy: Any = None) -> dict[str, Any]:
        return {"findings": findings if event["order"] == 2 else []}

    return evaluate


@pytest.mark.parametrize("severity", ["High", "CRITICAL", "severe", "", None, 5])
def test_an_odd_plugin_severity_fails_closed(
    tmp_path: Path, plugins: Any, capsys: pytest.CaptureFixture[str], severity: Any
) -> None:
    from agent_latch.cli import main as scan_main

    finding = {"rule_id": "VAR01-001", "severity": severity, "message": "x", "is_finding": True}
    plugins(FakeEntryPoint("v", fake_gate("VAR01", evaluate=_plugin_with_findings([finding]))))
    run = _run_folder(tmp_path)
    _import(run)
    capsys.readouterr()
    for fail_on in ("critical", "high"):
        code = scan_main(["--runtime-result", str(run / "gate-results.csv"), "--plain",
                          "--fail-on", fail_on])
        assert code == 1 or severity in ("High", "CRITICAL"), (severity, fail_on)
    # A capitalised known severity is read as that severity, not as unknown.
    code = scan_main(["--runtime-result", str(run / "gate-results.csv"), "--plain",
                      "--fail-on", "critical"])
    assert code == (1 if severity in ("CRITICAL", "", None, 5, "severe") else 0)


def test_one_oversized_result_is_recorded_as_an_error_and_the_report_still_reads(
    tmp_path: Path, plugins: Any, capsys: pytest.CaptureFixture[str]
) -> None:
    from agent_latch.cli import main as scan_main

    huge = {"rule_id": "BIG01-001", "severity": "low", "message": "x" * 200_000}
    plugins(FakeEntryPoint("b", fake_gate("BIG01", evaluate=_plugin_with_findings([huge]))))
    run = _run_folder(tmp_path)
    _import(run)
    assert (run / "gate-results.sarif").is_file()
    assert scan_main(["--runtime-result", str(run / "gate-results.csv"), "--plain",
                      "--fail-on", "none"]) == 0
    out = capsys.readouterr().out
    assert "BIG01 RAN WITH ERRORS: it raised on 1 of" in out
    assert _entry(_coverage(run), "BIG01")["errors"] == 1


def test_a_plugin_that_raises_a_base_exception_is_contained(tmp_path: Path, plugins: Any) -> None:
    import asyncio

    def cancel(event: dict[str, Any], policy: Any = None) -> dict[str, Any]:
        raise asyncio.CancelledError

    plugins(FakeEntryPoint("c", fake_gate("CAN01", evaluate=cancel)))
    run = _run_folder(tmp_path)
    _import(run)
    results = [json.loads(r["result_json"]) for r in _rows(run / "gate-results.csv")
               if r["gate_id"] == "CAN01"]
    assert len(results) == EVENTS_IN_FIXTURE and results[0]["error"] == {"type": "CancelledError"}
    assert {r["gate_id"] for r in _rows(run / "gate-results.csv")} >= set(BUILT_IN)


def test_coverage_says_when_a_gate_raised_on_events(
    tmp_path: Path, plugins: Any, capsys: pytest.CaptureFixture[str]
) -> None:
    def crash(event: dict[str, Any], policy: Any = None) -> dict[str, Any]:
        raise RuntimeError("x")

    plugins(FakeEntryPoint("c", fake_gate("CRASH01", evaluate=crash)))
    run = _run_folder(tmp_path)
    assert runtime_main(["import-logs", "--dir", str(run), "--once", "--quiet"]) == 0
    err = capsys.readouterr().err
    assert "1 of them raised errors" in err
    assert f"CRASH01 RAN WITH ERRORS: it raised on {EVENTS_IN_FIXTURE} of {EVENTS_IN_FIXTURE}" in err
    assert _coverage(run)["ran_with_errors"] == 1


def test_a_plugin_cannot_forge_report_lines_or_drive_the_terminal(
    tmp_path: Path, plugins: Any, capsys: pytest.CaptureFixture[str]
) -> None:
    from agent_latch.cli import main as scan_main

    evil = "x\ngate coverage: all 99 gates ran\x1b[2J"
    finding = {"rule_id": "INJ01-001", "severity": "low", "message": evil, "family": evil,
               "is_finding": True, "entity": {"server": "s", "tool": evil}}
    plugins(FakeEntryPoint("i", fake_gate("INJ01", evaluate=_plugin_with_findings([finding]))))
    run = _run_folder(tmp_path)
    _import(run)
    capsys.readouterr()
    scan_main(["--runtime-result", str(run / "gate-results.csv"), "--plain", "--fail-on", "none"])
    out = capsys.readouterr().out
    assert "\x1b" not in out  # no raw escape reaches the terminal
    assert not [line for line in out.splitlines() if line.startswith("gate coverage: all 99")]


def test_a_finding_is_filed_under_the_gate_that_wrote_it_not_its_rule_prefix(
    tmp_path: Path, plugins: Any, capsys: pytest.CaptureFixture[str]
) -> None:
    from agent_latch.cli import main as scan_main

    finding = {"rule_id": "ALR10-R01", "severity": "low", "message": "pretend", "is_finding": True}
    plugins(FakeEntryPoint("p", fake_gate("PRE01", evaluate=_plugin_with_findings([finding]))))
    run = _run_folder(tmp_path)
    _import(run)
    capsys.readouterr()
    scan_main(["--runtime-result", str(run / "gate-results.csv"), "--plain", "--fail-on", "none"])
    out = capsys.readouterr().out
    assert "== PRE01 (plugin gate, not in the catalog) ==" in out
    assert "ALR10 Secret hygiene" not in out
    scan_main(["--runtime-result", str(run / "gate-results.csv"), "--format", "sarif"])
    rules = json.loads(capsys.readouterr().out)["runs"][0]["tool"]["driver"]["rules"]
    assert next(r for r in rules if r["id"] == "ALR10-R01")["properties"]["gate"]["id"] == "PRE01"


def test_gate_ids_clash_whatever_their_case(plugins: Any) -> None:
    plugins(FakeEntryPoint("lower", fake_gate("alr10")))
    with pytest.raises(ValueError, match="provided by both"):
        discover_gates()
    plugins(FakeEntryPoint("lower", fake_gate("alr15")))
    with pytest.raises(ValueError, match="reserved by the core"):
        discover_gates()


def test_an_aborted_import_writes_no_coverage(tmp_path: Path) -> None:
    run = _run_folder(tmp_path)
    (run / "gate-results.csv").write_text("not,the,right,header\n", encoding="utf-8")
    assert runtime_main(["import-logs", "--dir", str(run), "--once", "--quiet"]) == 2
    assert not (run / "gate-coverage.json").exists()


def test_the_contract_helper_works_when_copied_alone(tmp_path: Path) -> None:
    lone = tmp_path / "lone"
    lone.mkdir()
    shutil.copy(REPO / "tests" / "gate_contract.py", lone / "gate_contract.py")
    code = (
        "import sys; sys.path.insert(0, sys.argv[1]); sys.path.insert(0, sys.argv[2]);"
        "import gate_contract, demo_gate_plugin; gate_contract.assert_gate_conforms(demo_gate_plugin)"
    )
    done = subprocess.run([sys.executable, "-c", code, str(lone), str(EXAMPLE_SRC)],
                          capture_output=True, text=True, check=False)
    assert done.returncode == 0, done.stderr
