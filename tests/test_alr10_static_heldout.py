"""ALR10 static validation: SEC001, ALR10-S01 and ALR10-S02 on a held-out labeled set.

``static_fixtures/alr10_static_heldout.json`` was committed before the detectors it measures and
is not used to tune them. Each case is one file written into its own empty folder and scanned with
``scan_project``; a case counts as detected when any ALR10 static rule reports on that file. It is
small and written by the same people as the rules, so it guards against regressions and shows the
measured rates; it is not evidence of performance on real repositories.

Secrets the rules do not catch today are listed in ``KNOWN_MISSES`` and benign cases they still
flag in ``KNOWN_FALSE_POSITIVES``. Both are asserted exactly, so a rule change that moves a case
shows up here as a deliberate edit.

Measured on 2026-12-05 with the rules as first written: recall 42/44 (95%), false positives 0/45
(0%). One miss was a bug in the ALR10-S02 host check (the real host ``db`` was taken for a
placeholder); it was fixed with its own unit test, and that is the only change made after
measuring. Now: recall 43/44 (98%), false positives 0/45 (0%). The targets below are the ticket's,
under both numbers.
"""

from __future__ import annotations

import json
from functools import cache
from pathlib import Path
from typing import Any

import pytest

from agent_latch.rules import scan_project

FIXTURE = Path(__file__).parent / "static_fixtures" / "alr10_static_heldout.json"
ALR10_STATIC_RULES = frozenset({"AGENTLATCH-SEC001", "ALR10-S01", "ALR10-S02"})
MIN_RECALL = 0.85
MAX_FALSE_POSITIVE_RATE = 0.05

KNOWN_MISSES = {
    # Config values are matched as one token; a multi-word passphrase is not read.
    "yaml passphrase with spaces",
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
        case["name"]: _detected(tmp_path_factory.mktemp(f"case{index}"), case)
        for index, case in enumerate(_cases())
    }


def test_set_is_large_enough_and_covers_every_section() -> None:
    cases = _cases()
    secrets = [case for case in cases if case["label"] == "secret"]
    benign = [case for case in cases if case["label"] == "benign"]
    assert len(cases) >= 60 and len(secrets) >= 30 and len(benign) >= 30
    for category in "ABCDE":
        assert any(case["category"] == category for case in secrets), category
        assert any(case["category"] == category for case in benign), category
    assert len({case["name"] for case in cases}) == len(cases)


def test_measured_recall_and_false_positive_rate(outcomes: dict[str, bool]) -> None:
    cases = _cases()
    secrets = [case["name"] for case in cases if case["label"] == "secret"]
    benign = [case["name"] for case in cases if case["label"] == "benign"]
    misses = {name for name in secrets if not outcomes[name]}
    false_positives = {name for name in benign if outcomes[name]}

    recall = 1 - len(misses) / len(secrets)
    false_positive_rate = len(false_positives) / len(benign)

    assert misses == KNOWN_MISSES
    assert false_positives == KNOWN_FALSE_POSITIVES
    assert recall >= MIN_RECALL, f"recall {recall:.0%}"
    assert false_positive_rate <= MAX_FALSE_POSITIVE_RATE, f"FP rate {false_positive_rate:.0%}"
