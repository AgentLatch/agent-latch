"""scripts/release.py, and the rule that every version reference agrees."""

from __future__ import annotations

import importlib.util
import re
import shutil
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "release.py"
if not SCRIPT.is_file():
    pytest.skip("the release script is not in the source distribution", allow_module_level=True)

_spec = importlib.util.spec_from_file_location("release_script", SCRIPT)
release = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(release)


def _documents() -> list[Path]:
    named = [ROOT / "README.md", ROOT / "AGENTS.md", ROOT / "llms.txt"]
    docs = [p for p in (ROOT / "docs").rglob("*.md") if "release-notes" not in p.parts]
    return named + docs


def test_every_version_reference_agrees() -> None:
    assert release.check() == []


def test_no_pinned_install_names_another_version() -> None:
    version = release.current_version()
    pinned = re.compile(r"(?:agent-latch@v|agentlatch-security==|\brev: v)(\d+\.\d+\.\d+)")
    stale = [
        f"{path.relative_to(ROOT)}: {found}"
        for path in _documents()
        for found in pinned.findall(path.read_text(encoding="utf-8"))
        if found != version
    ]
    assert stale == []


def test_docs_name_the_version_a_feature_needs() -> None:
    """Wording about the next release has to be removed by hand, so it is not written."""
    vague = re.compile(r"newer than v\d|until the next release|added after v\d", re.IGNORECASE)
    found = [
        str(path.relative_to(ROOT))
        for path in _documents()
        if vague.search(path.read_text(encoding="utf-8"))
    ]
    assert found == []


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    for name in [*release.REFERENCES, f"{release.NOTES}/unreleased.md"]:
        target = tmp_path / name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / name, target)
    (tmp_path / release.NOTES / "unreleased.md").write_text(
        "# Unreleased\n\nIntro.\n\n## New\n\n- A thing.\n\n## Changed\n", encoding="utf-8"
    )
    return tmp_path


def test_release_updates_every_reference_and_the_notes(repo: Path) -> None:
    old = release.current_version(repo)

    release.release("99.0.0", repo)

    assert release.check(repo) == []
    assert release.current_version(repo) == "99.0.0"
    notes = repo / release.NOTES
    assert (notes / "v99.0.0.md").read_text(encoding="utf-8") == "## New\n\n- A thing.\n"
    assert "Changes since v99.0.0" in (notes / "unreleased.md").read_text(encoding="utf-8")
    llms = (repo / "llms.txt").read_text(encoding="utf-8")
    assert llms.index("v99.0.0 release notes") < llms.index(f"v{old} release notes")
    history = (repo / "docs/ci.md").read_text(encoding="utf-8")
    assert f"From v{old}" in history  # a sentence about an older release is not rewritten


@pytest.mark.parametrize("version", ["1.0", "0.0.1", "v99.0.0"])
def test_a_bad_or_older_version_changes_nothing(repo: Path, version: str) -> None:
    before = (repo / "pyproject.toml").read_text(encoding="utf-8")

    with pytest.raises(ValueError):
        release.release(version, repo)

    assert (repo / "pyproject.toml").read_text(encoding="utf-8") == before


def test_a_release_with_no_notes_is_refused(repo: Path) -> None:
    unreleased = repo / release.NOTES / "unreleased.md"
    unreleased.write_text(release.UNRELEASED_TEMPLATE.format(version="1.0.0"), encoding="utf-8")

    with pytest.raises(ValueError, match="lists no changes"):
        release.release("99.0.0", repo)

    assert release.current_version(repo) != "99.0.0"


def test_a_reference_left_behind_stops_the_release(repo: Path) -> None:
    readme = repo / "README.md"
    readme.write_text("uses: AgentLatch/agent-latch@v0.0.1\nrev: v0.0.1\n", encoding="utf-8")

    with pytest.raises(ValueError, match="README.md: says 0.0.1"):
        release.release("99.0.0", repo)
