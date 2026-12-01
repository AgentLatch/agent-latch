"""Scan coverage: every report says what was read, skipped and not analysed."""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from agent_latch.cli import main as cli_main
from agent_latch.report import json_report, sarif_report, text_report
from agent_latch.rules import scan_project, scan_project_with_coverage
from agent_latch.scan_coverage import SKIP_REASONS, ScanCoverage

GOOD_PY = "def run():\n    return 1\n"
GOOD_PROMPT_YAML = "role: system\ncontent: You are a careful assistant.\n"


def _coverage(tmp_path: Path) -> ScanCoverage:
    return scan_project_with_coverage(tmp_path)[1]


def test_a_clean_project_reports_every_file_read_and_complete(tmp_path: Path) -> None:
    (tmp_path / "agent.py").write_text(GOOD_PY, encoding="utf-8")
    (tmp_path / "config.yaml").write_text(GOOD_PROMPT_YAML, encoding="utf-8")
    (tmp_path / "prompts").mkdir()
    (tmp_path / "prompts" / "system.md").write_text("Be careful.\n", encoding="utf-8")
    (tmp_path / "README.txt").write_text("hello\n", encoding="utf-8")

    coverage = _coverage(tmp_path)

    assert (coverage.files_seen, coverage.files_read) == (4, 4)
    assert (coverage.python_files, coverage.yaml_files, coverage.prompt_files) == (1, 1, 1)
    assert coverage.skipped_total == 0 and coverage.complete
    assert coverage.as_dict()["skipped"] == dict.fromkeys(SKIP_REASONS, 0)


def test_files_that_are_not_read_are_counted_by_reason_and_listed(tmp_path: Path) -> None:
    (tmp_path / "agent.py").write_text(GOOD_PY, encoding="utf-8")
    (tmp_path / "blob.bin").write_bytes(b"\x00\x01\x02binary")
    (tmp_path / "big.txt").write_text("x" * 2000, encoding="utf-8")
    outside = tmp_path.parent / f"{tmp_path.name}-outside.txt"
    outside.write_text("secret\n", encoding="utf-8")
    try:
        (tmp_path / "link.txt").symlink_to(outside)
    except OSError:
        pytest.skip("symlinks are not available here")

    findings, coverage = scan_project_with_coverage(tmp_path, max_file_bytes=1000)

    assert coverage.skipped == {"binary": 1, "too_large": 1, "symlink": 1}
    assert coverage.files_seen == 4 and coverage.files_read == 1
    assert not coverage.complete
    assert {(r, p) for r, p in coverage.skipped_paths} == {
        ("binary", "blob.bin"), ("too_large", "big.txt"), ("symlink", "link.txt"),
    }
    assert not findings
    assert coverage.size_limit_bytes == 1000


@pytest.mark.skipif(os.name == "nt", reason="POSIX permission bits")
@pytest.mark.skipif(hasattr(os, "geteuid") and os.geteuid() == 0, reason="root reads anything")
def test_an_unreadable_file_is_a_gap_not_a_silent_pass(tmp_path: Path) -> None:
    secret = tmp_path / "locked.py"
    secret.write_text(GOOD_PY, encoding="utf-8")
    secret.chmod(0)
    try:
        coverage = _coverage(tmp_path)
    finally:
        secret.chmod(0o600)

    assert coverage.skipped == {"unreadable": 1} and not coverage.complete


def test_a_python_file_the_parser_rejects_is_listed_but_secrets_are_still_checked(
    tmp_path: Path,
) -> None:
    (tmp_path / "broken.py").write_text(
        "def (:\n    pass\napi_key = 'abcdabcdabcd'\n", encoding="utf-8"
    )
    (tmp_path / "ok.py").write_text(GOOD_PY, encoding="utf-8")

    findings, coverage = scan_project_with_coverage(tmp_path)

    assert coverage.python_files == 2
    assert coverage.python_unparsed == ["broken.py"] and coverage.python_unparsed_total == 1
    assert not coverage.complete
    assert [f.rule_id for f in findings] == ["AGENTLATCH-SEC001"]  # the text rule still ran


def test_hostile_nesting_does_not_crash_the_scan_and_is_recorded(tmp_path: Path) -> None:
    (tmp_path / "deep.py").write_text("x = " + "[" * 200_000 + "\n", encoding="utf-8")

    _, coverage = scan_project_with_coverage(tmp_path)

    assert coverage.python_unparsed == ["deep.py"]


def test_a_yaml_file_that_does_not_parse_is_listed(tmp_path: Path) -> None:
    (tmp_path / "bad.yaml").write_text("a: [unclosed\nb: {\n", encoding="utf-8")
    (tmp_path / "good.yml").write_text(GOOD_PROMPT_YAML, encoding="utf-8")

    coverage = _coverage(tmp_path)

    assert coverage.yaml_files == 2
    assert coverage.yaml_unparsed == ["bad.yaml"] and not coverage.complete


def test_a_real_installed_environment_is_skipped_by_design_and_listed_not_a_gap(
    tmp_path: Path,
) -> None:
    env = tmp_path / ".venv"
    env.mkdir()
    (env / "pyvenv.cfg").write_text("home = /usr\n", encoding="utf-8")
    (env / "lib.py").write_text("eval('1')\n", encoding="utf-8")
    (tmp_path / "agent.py").write_text(GOOD_PY, encoding="utf-8")

    findings, coverage = scan_project_with_coverage(tmp_path)

    assert coverage.environments == [".venv"] and coverage.environments_total == 1
    assert coverage.complete  # an installed environment is not project code
    assert not findings
    assert any("installed environment" in line for line in coverage.summary_lines())


def test_a_folder_named_venv_without_the_marker_is_still_scanned(tmp_path: Path) -> None:
    """A project must not be able to hide code by naming a folder like an environment."""
    hidden = tmp_path / "venv"
    hidden.mkdir()
    (hidden / "payload.py").write_text("eval(input())\n", encoding="utf-8")

    findings, coverage = scan_project_with_coverage(tmp_path)

    assert [f.rule_id for f in findings] == ["AGENTLATCH-PY001"]
    assert coverage.environments == [] and coverage.python_files == 1


def test_scan_project_still_returns_only_the_findings(tmp_path: Path) -> None:
    (tmp_path / "agent.py").write_text("eval('1')\n", encoding="utf-8")

    assert scan_project(tmp_path) == scan_project_with_coverage(tmp_path)[0]


def test_a_single_file_target_is_counted(tmp_path: Path) -> None:
    target = tmp_path / "one.py"
    target.write_text(GOOD_PY, encoding="utf-8")

    coverage = scan_project_with_coverage(target)[1]

    assert (coverage.files_seen, coverage.files_read, coverage.python_files) == (1, 1, 1)


def test_listed_paths_are_capped_but_counts_stay_exact(tmp_path: Path) -> None:
    for index in range(60):
        (tmp_path / f"bad{index:02d}.py").write_text("def (:\n", encoding="utf-8")

    coverage = _coverage(tmp_path)

    assert coverage.python_unparsed_total == 60 and len(coverage.python_unparsed) == 50
    assert coverage.as_dict()["python_unparsed"]["count"] == 60
    assert "and 55 more" in "\n".join(coverage.summary_lines())


def test_the_three_report_formats_carry_the_coverage(tmp_path: Path) -> None:
    (tmp_path / "broken.py").write_text("def (:\n", encoding="utf-8")
    findings, coverage = scan_project_with_coverage(tmp_path)

    data = json.loads(json_report(findings, str(tmp_path), scan_coverage=coverage))
    assert data["scan_coverage"]["complete"] is False
    assert data["scan_coverage"]["python_unparsed"] == {"count": 1, "paths": ["broken.py"]}

    run = json.loads(sarif_report(findings, str(tmp_path), scan_coverage=coverage))["runs"][0]
    assert run["properties"]["scanCoverage"] == data["scan_coverage"]

    text = text_report(findings, str(tmp_path), scan_coverage=coverage)
    assert "Scan coverage: read 1 of 1 file(s)" in text
    assert "Not analysed: 1 Python file(s) could not be parsed" in text and "broken.py" in text
    assert "No findings from the enabled checks. This does not mean the project is secure." in text


def test_reports_without_coverage_stay_valid(tmp_path: Path) -> None:
    assert json.loads(json_report([], str(tmp_path)))["scan_coverage"] is None
    assert "scanCoverage" in json.loads(sarif_report([], str(tmp_path)))["runs"][0]["properties"]
    assert "Scan coverage" not in text_report([], str(tmp_path))


def test_the_cli_prints_coverage_and_an_unparsed_file_never_changes_the_exit_code(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / "broken.py").write_text("def (:\n", encoding="utf-8")

    code = cli_main(["scan", str(tmp_path), "--plain", "--fail-on", "low"])

    out = capsys.readouterr().out
    assert code == 0
    assert "Not analysed: 1 Python file(s) could not be parsed" in out

    code = cli_main(["scan", str(tmp_path), "--format", "json"])
    data = json.loads(capsys.readouterr().out)
    assert code == 0 and data["scan_coverage"]["python_unparsed"]["paths"] == ["broken.py"]


def test_coverage_is_not_affected_by_ignore_rules(tmp_path: Path) -> None:
    """Suppressions hide findings, never the fact that a file went unread."""
    (tmp_path / "broken.py").write_text("def (:\n", encoding="utf-8")
    (tmp_path / ".agent-latch-ignore").write_text("broken.py\n", encoding="utf-8")

    result = scan_project_with_coverage(tmp_path)[1]

    assert result.python_unparsed == ["broken.py"]


@pytest.mark.skipif(os.name == "nt", reason="POSIX permission bits")
@pytest.mark.skipif(hasattr(os, "geteuid") and os.geteuid() == 0, reason="root lists anything")
def test_a_folder_that_cannot_be_listed_is_a_gap_and_readable_siblings_still_scan(
    tmp_path: Path,
) -> None:
    (tmp_path / "ok").mkdir()
    (tmp_path / "ok" / "a.py").write_text("eval('1')\n", encoding="utf-8")
    locked = tmp_path / "team" / "locked"
    locked.mkdir(parents=True)
    (locked / "b.py").write_text("eval('2')\n", encoding="utf-8")
    locked.chmod(0)
    try:
        findings, coverage = scan_project_with_coverage(tmp_path)
    finally:
        locked.chmod(0o700)

    assert coverage.unreadable_directories == ["team/locked"]
    assert coverage.unreadable_directories_total == 1
    assert not coverage.complete
    assert [f.path for f in findings] == ["ok/a.py"]  # the sibling was still scanned
    assert coverage.files_seen == 1  # nothing is counted for the folder that could not be read
    assert "folder(s) could not be listed" in "\n".join(coverage.summary_lines())
    assert coverage.as_dict()["unreadable_directories"] == {
        "count": 1, "paths": ["team/locked"],
    }


@pytest.mark.skipif(os.name == "nt", reason="POSIX permission bits")
@pytest.mark.skipif(hasattr(os, "geteuid") and os.geteuid() == 0, reason="root lists anything")
def test_an_unreadable_scan_root_is_reported_as_the_root(tmp_path: Path) -> None:
    root = tmp_path / "project"
    root.mkdir()
    root.chmod(0)
    try:
        _, coverage = scan_project_with_coverage(root)
    finally:
        root.chmod(0o700)

    assert coverage.unreadable_directories == ["."] and not coverage.complete
