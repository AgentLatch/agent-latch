from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

from agent_latch.assessment import build_assessment
from agent_latch.cli import main
from agent_latch.report import finding_dict, report_dict
from agent_latch.rules import scan_project

pytestmark = pytest.mark.skipif(shutil.which("git") is None, reason="git is not installed")

SHELL = "import subprocess\n\n\ndef run(cmd):\n    subprocess.run(cmd, shell=True)\n"
EVAL = "def calc(text):\n    return eval(text)\n"


def git(folder: Path, *args: str) -> None:
    subprocess.run(
        ["git", "-C", str(folder), "-c", "user.name=t", "-c", "user.email=t@example.com",
         "-c", "commit.gpgsign=false", "-c", "core.autocrlf=false", *args],
        check=True, capture_output=True,
    )


@pytest.fixture
def project(tmp_path: Path) -> Path:
    """A repository with a finding committed on main, and a feature branch checked out."""
    folder = tmp_path / "project"
    (folder / "app").mkdir(parents=True)
    (folder / "app" / "old.py").write_text(SHELL, encoding="utf-8")
    git(folder, "init", "-q", "-b", "main")
    git(folder, "add", "-A")
    git(folder, "commit", "-qm", "base")
    git(folder, "switch", "-qc", "feature")
    return folder


def scan(capsys, folder: Path, *args: str) -> tuple[int, dict]:
    code = main(["scan", str(folder), "--format", "json", "--no-html", *args])
    out = capsys.readouterr().out
    return code, json.loads(out) if out else {}


def paths(report: dict) -> set[str]:
    return {finding["path"] for finding in report["findings"]}


def test_only_changed_committed_uncommitted_and_new_files_are_reported(project, capsys) -> None:
    (project / "app" / "committed.py").write_text(EVAL, encoding="utf-8")
    git(project, "add", "-A")
    git(project, "commit", "-qm", "add")
    (project / "app" / "untracked.py").write_text(EVAL, encoding="utf-8")

    code, report = scan(capsys, project, "--changed-from", "main")

    assert code == 0
    assert paths(report) == {"app/committed.py", "app/untracked.py"}
    assert report["changed_from"] == "main"
    assert report["hidden_unchanged"] >= 1


def test_fail_on_applies_to_changed_files_only(project, capsys) -> None:
    assert scan(capsys, project, "--fail-on", "high")[0] == 1
    assert scan(capsys, project, "--fail-on", "high", "--changed-from", "main")[0] == 0

    (project / "app" / "old.py").write_text(SHELL + "\n# touched\n", encoding="utf-8")

    code, report = scan(capsys, project, "--fail-on", "high", "--changed-from", "main")
    assert code == 1
    assert paths(report) == {"app/old.py"}


def test_a_target_inside_the_repository(project, capsys) -> None:
    code, report = scan(capsys, project / "app", "--changed-from", "main")
    assert code == 0
    assert report["findings"] == [] and report["hidden_unchanged"] >= 1


def test_compares_with_where_the_branch_left_the_ref(project, capsys) -> None:
    git(project, "switch", "-q", "main")
    (project / "app" / "old.py").write_text("x = 1\n", encoding="utf-8")
    git(project, "commit", "-qam", "main moves on")
    git(project, "switch", "-q", "feature")

    report = scan(capsys, project, "--changed-from", "main")[1]

    assert report["findings"] == []  # this branch did not change old.py


def test_crlf_checkout_is_not_a_change(project, capsys) -> None:
    (project / "app" / "old.py").write_bytes(SHELL.replace("\n", "\r\n").encode())
    assert scan(capsys, project, "--changed-from", "main")[1]["findings"] == []


def test_text_report_says_it_is_narrowed(project, capsys) -> None:
    assert main(["scan", str(project), "--changed-from", "main", "--no-html", "--plain"]) == 0
    assert "Only files changed since main are reported:" in capsys.readouterr().out


@pytest.mark.parametrize("ref", ["no-such-branch", "--output=/tmp/x", "HEAD:app/old.py"])
def test_an_unusable_ref_is_an_error_not_an_empty_report(project, capsys, ref) -> None:
    code = main(["scan", str(project), f"--changed-from={ref}", "--no-html"])
    captured = capsys.readouterr()
    assert code == 2
    assert "--changed-from" in captured.err and captured.out == ""


def test_not_a_repository(tmp_path, capsys, monkeypatch) -> None:
    monkeypatch.setenv("GIT_CEILING_DIRECTORIES", str(tmp_path.parent))
    (tmp_path / "a.py").write_text(EVAL, encoding="utf-8")
    assert main(["scan", str(tmp_path), "--changed-from", "main", "--no-html"]) == 2


def test_git_environment_from_a_hook_is_ignored(project, capsys, monkeypatch, tmp_path) -> None:
    monkeypatch.setenv("GIT_DIR", str(tmp_path / "elsewhere"))
    assert scan(capsys, project, "--changed-from", "main")[0] == 0


def test_commands_named_by_the_project_config_do_not_run(project, capsys, tmp_path) -> None:
    marker = tmp_path / "ran"
    command = f"touch '{marker.as_posix()}'; cat"
    for key in ("filter.x.clean", "filter.x.smudge", "diff.external", "core.fsmonitor"):
        git(project, "config", key, command)
    (project / ".gitattributes").write_text("*.py filter=x\n", encoding="utf-8")
    (project / "app" / "old.py").write_text(SHELL + "\n# touched\n", encoding="utf-8")

    assert scan(capsys, project, "--changed-from", "main")[0] == 0
    assert not marker.exists()


@pytest.mark.parametrize(
    "args", [["--runtime-result", "x.csv"], ["--interactive"]]
)
def test_needs_a_static_scan(args, capsys) -> None:
    assert main(["--changed-from", "main", *args]) == 2
    assert "--changed-from needs a static scan" in capsys.readouterr().err


def test_a_gate_with_only_hidden_findings_is_not_called_clean(project, capsys) -> None:
    findings = scan_project(project)
    static = report_dict([], str(project), changed_from="main", hidden_unchanged=len(findings))
    document = build_assessment(static, None, hidden_static=[finding_dict(f) for f in findings])

    gate = next(item for item in document["gates"] if item["id"] == "ALR06")
    assert gate["static"]["state"] == "findings"
    assert "hidden by --changed-from" in gate["static"]["detail"]