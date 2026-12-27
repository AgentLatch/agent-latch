"""The Finding value type and helpers shared by every rule module."""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass, replace

# Tests use fake credentials and switch safety features off on purpose. Rules that are noisy there
# still report test-file findings, at low severity, so a real problem in a test is not hidden.
_TEST_DIRS = {"test", "tests", "__tests__", "spec", "specs", "testing", "fixtures"}
_TEST_FILE = re.compile(r"(?i)^(?:test_.*|.*_test\.\w+|.*\.(?:test|spec)\.\w+|conftest\.py)$")


def is_test_path(relative_path: str) -> bool:
    parts = relative_path.split("/")
    return bool(_TEST_FILE.match(parts[-1])) or any(part.lower() in _TEST_DIRS for part in parts[:-1])


# Rules whose findings in test files are reported at low severity (SEC001 handles this itself).
TEST_DEMOTED_RULES = frozenset(
    {
        "AGENTLATCH-PY001",
        "AGENTLATCH-AG004",
        "AGENTLATCH-AG006",
        "AGENTLATCH-AG007",
        "ALR03-S01",
        "ALR07-S01",
        "ALR08-S01",
        "ALR12-S01",
        "ALR10-S01",
        "ALR10-S02",
        "ALR11-S02",
        "ALR14-S01",
        "ALR17-S01",
        "ALR17-S02",
        "ALR06-S03",
        "ALR06-S04",
        "ALR17-S03",
        "ALR17-S04",
    }
)

# How far a reader should trust a finding before reading the code, derived from `confidence`.
# These are review states for a static heuristic, never a proof: no tier means "confirmed".
VERDICTS = {"high": "strong", "medium": "probable", "low": "needs_review"}
# "Severity requires impact": a heuristic that is itself unsure what it saw is not reported above
# this level, so a low-confidence guess cannot fail a build as if it were a demonstrated problem.
LOW_CONFIDENCE_SEVERITY_CAP = "medium"
_SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def verdict(finding: Finding) -> str:
    """'strong', 'probable' or 'needs_review'. An unknown confidence is treated as needs_review."""
    return VERDICTS.get(finding.confidence, "needs_review")


def cap_by_confidence(findings: list[Finding]) -> list[Finding]:
    """Lower a low-confidence finding above the cap to the cap and say so in its message.

    Unknown severity is left alone, so it still fails closed.
    """
    cap = _SEVERITY_RANK[LOW_CONFIDENCE_SEVERITY_CAP]
    capped: list[Finding] = []
    for finding in findings:
        rank = _SEVERITY_RANK.get(finding.severity)
        if finding.confidence == "low" and rank is not None and rank < cap:
            finding = replace(
                finding,
                severity=LOW_CONFIDENCE_SEVERITY_CAP,
                message=(
                    finding.message
                    + f" Reported at {LOW_CONFIDENCE_SEVERITY_CAP} severity at most because the"
                    f" check has low confidence (was {finding.severity}); review it."
                ),
            )
        capped.append(finding)
    return capped


def demote_test_findings(findings: list[Finding], relative_path: str) -> list[Finding]:
    """In a test file, report TEST_DEMOTED_RULES findings at low severity instead of dropping them."""
    if not is_test_path(relative_path):
        return findings
    return [
        replace(
            finding,
            severity="low",
            confidence="low",
            message=finding.message + " This is a test file, so it is reported at low severity.",
        )
        if finding.rule_id in TEST_DEMOTED_RULES
        else finding
        for finding in findings
    ]


@dataclass(frozen=True)
class Finding:
    rule_id: str
    title: str
    severity: str
    message: str
    path: str
    line: int
    column: int
    owasp: tuple[str, ...]
    confidence: str = "medium"
    evidence: str = ""


def dedupe(findings: Iterable[Finding]) -> list[Finding]:
    """Keep the first finding per rule and location, e.g. when the manifest and the project walker
    both check the same prompt file."""
    seen: set[tuple[str, str, int, int]] = set()
    kept: list[Finding] = []
    for finding in findings:
        key = (finding.rule_id, finding.path, finding.line, finding.column)
        if key not in seen:
            seen.add(key)
            kept.append(finding)
    return sorted(kept, key=lambda finding: (finding.path, finding.line, finding.rule_id))
