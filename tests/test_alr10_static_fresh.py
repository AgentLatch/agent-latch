"""ALR10 static validation on a blind set: SEC001, ALR10-S01 and ALR10-S02.

``static_fixtures/alr10_static_fresh.json`` was written by a separate agent from the ticket's
spec only. That agent did not read the rules, the code, the tests or the first held-out set, and
the file was committed unchanged after the rules were frozen. Nothing here was tuned on it.

Measured on 2026-12-05: recall 42/50 (84%), false positives 0/46 (0%). Recall is under the 85%
target, so ``test_recall_meets_the_target`` is a strict expected failure: it stays visible, and it
fails (asking for this file to be updated) once the rules reach the target. The rules are not to
be tuned on this set; a fix for a gap below needs its own unit test, and a new blind set to measure.

Every outcome is asserted exactly, so a rule change that moves a case shows up here.
"""

from __future__ import annotations

import json
from functools import cache
from pathlib import Path
from typing import Any

import pytest

from agent_latch.rules import scan_project

FIXTURE = Path(__file__).parent / "static_fixtures" / "alr10_static_fresh.json"
ALR10_STATIC_RULES = frozenset({"AGENTLATCH-SEC001", "ALR10-S01", "ALR10-S02"})
MIN_RECALL = 0.85
MAX_FALSE_POSITIVE_RATE = 0.05

KNOWN_MISSES = {
    # ALR10-S02 skips hosts under example.com as documentation; the set uses them for real hosts.
    "requirements_private_index",
    "shell_ftp_backup_upload",
    "jenkinsfile_https_git_creds",
    # SEC001 needs `=` or `:` right after the name: a subscript (`app.config["SECRET_KEY"] = ...`)
    # and a call argument (`define('DB_PASSWORD', ...)`) are not read.
    "flask_config_subscript_secret",
    "wp_config_define_password",
    # A token shape is read after `=`, `:`, a quote, a backtick or `Bearer `, not after an XML `>`.
    "android_google_maps_key",
    # Unquoted values are read only in .env and config files, not in shell scripts.
    "shell_export_unquoted_tokens",
    # In prose files a token followed by more words is taken as documentation.
    "docs_fine_grained_pat_prose",
}
KNOWN_FALSE_POSITIVES: set[str] = set()


def _resolve(value: Any) -> str:
    if isinstance(value, dict) and set(value) == {"parts"}:
        return "".join(value["parts"])
    assert isinstance(value, str)
    return value


@cache
def _cases() -> tuple[dict[str, Any], ...]:
    cases = json.loads(FIXTURE.read_text("utf-8"))["cases"]
    return tuple({**case, "content": _resolve(case["content"])} for case in cases)


def _detected(root: Path, case: dict[str, Any]) -> bool:
    target = root / case["path"]
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(case["content"], encoding="utf-8")
    return any(finding.rule_id in ALR10_STATIC_RULES for finding in scan_project(root))


@pytest.fixture(scope="module")
def outcomes(tmp_path_factory: pytest.TempPathFactory) -> dict[str, bool]:
    return {
        case["name"]: _detected(tmp_path_factory.mktemp(f"fresh{index}"), case)
        for index, case in enumerate(_cases())
    }


def _rates(outcomes: dict[str, bool]) -> tuple[float, float]:
    secrets = [case["name"] for case in _cases() if case["label"] == "secret"]
    benign = [case["name"] for case in _cases() if case["label"] == "benign"]
    recall = sum(outcomes[name] for name in secrets) / len(secrets)
    false_positive_rate = sum(outcomes[name] for name in benign) / len(benign)
    return recall, false_positive_rate


def test_set_is_large_enough_and_covers_every_section() -> None:
    cases = _cases()
    assert len(cases) >= 80
    assert len({case["name"] for case in cases}) == len(cases)
    for category in "ABCDE":
        for label in ("secret", "benign"):
            assert any(c["category"] == category and c["label"] == label for c in cases)


def test_outcomes_match_the_recorded_misses_and_false_positives(
    outcomes: dict[str, bool],
) -> None:
    labels = {case["name"]: case["label"] for case in _cases()}
    misses = {name for name, hit in outcomes.items() if labels[name] == "secret" and not hit}
    false_positives = {name for name, hit in outcomes.items() if labels[name] == "benign" and hit}

    assert misses == KNOWN_MISSES
    assert false_positives == KNOWN_FALSE_POSITIVES


def test_false_positive_rate_meets_the_target(outcomes: dict[str, bool]) -> None:
    assert _rates(outcomes)[1] <= MAX_FALSE_POSITIVE_RATE


@pytest.mark.xfail(strict=True, reason="blind recall 42/50 (84%) is under the 85% target")
def test_recall_meets_the_target(outcomes: dict[str, bool]) -> None:
    assert _rates(outcomes)[0] >= MIN_RECALL
