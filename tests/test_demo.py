from __future__ import annotations

from pathlib import Path

from agent_latch.cli import main
from agent_latch.demo import DEMO_FILES, default_demo_dir

ROOT = Path(__file__).parents[1]


def test_packaged_project_matches_the_example() -> None:
    example = ROOT / "examples" / "vulnerable-agent"
    packaged = ROOT / "src" / "agent_latch" / "demo_project"

    def listed(folder: Path) -> set[str]:
        return {
            path.relative_to(folder).as_posix()
            for path in folder.rglob("*")
            if path.is_file() and "__pycache__" not in path.parts and path.suffix != ".sarif"
        }

    assert listed(packaged) == set(DEMO_FILES) == listed(example) - {"README.md"}
    for name in DEMO_FILES:
        assert (packaged / name).read_bytes() == (example / name).read_bytes(), name


def test_demo_writes_the_project_and_reports_findings(capsys) -> None:
    assert main(["demo", "--plain"]) == 0

    captured = capsys.readouterr()
    assert all((default_demo_dir() / name).is_file() for name in DEMO_FILES)
    for rule in ("PY002", "SEC001", "MAN001", "PRM001", "AG006"):
        assert rule in captured.out
    assert "planted" in captured.err
    assert captured.err.strip().splitlines()[-1].startswith("Full report")


def test_demo_keeps_a_changed_file(tmp_path: Path, capsys) -> None:
    (tmp_path / "tools.py").write_text("# fixed\n", encoding="utf-8")

    assert main(["demo", "--dir", str(tmp_path), "--plain", "--no-html"]) == 0

    captured = capsys.readouterr()
    assert (tmp_path / "tools.py").read_text(encoding="utf-8") == "# fixed\n"
    assert "kept your changed file(s): tools.py" in captured.err
    assert "PY002" not in captured.out


def test_demo_exits_2_when_the_folder_cannot_be_written(tmp_path: Path, capsys) -> None:
    blocker = tmp_path / "file"
    blocker.write_text("", encoding="utf-8")

    assert main(["demo", "--dir", str(blocker)]) == 2
    assert "could not write the demo project" in capsys.readouterr().err
