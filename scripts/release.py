"""Prepare a release: bump the version everywhere and turn the unreleased notes into its notes.

    python -I scripts/release.py 0.8.0     # edit the files; review, commit and open the pull request
    python -I scripts/release.py --check   # report version references that disagree

It only edits files in this repository. It runs no git command and publishes nothing.
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
_V = r"(\d+\.\d+\.\d+)"
NOTES = "docs/release-notes"

# Where the current version is written. Each pattern captures only the version, so sentences that
# record history ("needs v0.7.0 or later") are left alone.
REFERENCES: dict[str, tuple[str, ...]] = {
    "pyproject.toml": (rf'(?m)^version = "{_V}"',),
    "src/agent_latch/__init__.py": (rf'__version__ = "{_V}"',),
    "AGENTS.md": (rf"proof of concept \(v{_V}\)",),
    "README.md": (rf"agent-latch@v{_V}", rf"rev: v{_V}"),
    "llms.txt": (rf"agent-latch@v{_V}",),
    "docs/ci.md": (
        rf"agent-latch@v{_V}",
        rf"rev: v{_V}",
        rf"pin release `v{_V}`",
        rf"agentlatch-security=={_V}",
    ),
    "docs/docker-setup.md": (rf"release number, such as `{_V}`",),
    "docs/gate-plugins.md": (
        rf"agentlatch-security {_V}",
        rf'"agentlatch-security", "version": "{_V}"',
    ),
    "docs/connectors.md": (rf"`agentlatch-security {_V}`",),
}

UNRELEASED_TEMPLATE = """# Unreleased

Changes since v{version}. `scripts/release.py` turns this file into the next release's notes.

## New

## Changed

## Upgrade notes
"""


def current_version(root: Path = ROOT) -> str:
    text = (root / "pyproject.toml").read_text(encoding="utf-8")
    match = re.search(REFERENCES["pyproject.toml"][0], text)
    if match is None:
        raise ValueError("pyproject.toml has no version")
    return match.group(1)


def check(root: Path = ROOT) -> list[str]:
    """Version references that are missing or differ from pyproject.toml."""
    version = current_version(root)
    problems: list[str] = []
    for name, patterns in REFERENCES.items():
        text = (root / name).read_text(encoding="utf-8")
        for pattern in patterns:
            found = re.findall(pattern, text)
            if not found:
                problems.append(f"{name}: nothing matches {pattern}")
            problems.extend(f"{name}: says {v}, not {version}" for v in found if v != version)
    return problems


def _replace(text: str, pattern: str, version: str) -> str:
    def swap(match: re.Match[str]) -> str:
        start, end = match.start(1) - match.start(), match.end(1) - match.start()
        return match.group(0)[:start] + version + match.group(0)[end:]

    return re.sub(pattern, swap, text)


def _release_notes(unreleased: str) -> str:
    """The unreleased file without its heading and its empty sections."""
    body = unreleased[unreleased.find("\n## ") + 1:] if "\n## " in unreleased else ""
    sections = re.split(r"(?m)^(?=## )", body)
    kept = [s.rstrip() for s in sections if re.search(r"(?m)^\s*- ", s)]
    return "\n\n".join(kept) + "\n" if kept else ""


def release(version: str, root: Path = ROOT) -> list[str]:
    """Edit the files for `version` and return their names. Nothing is written if a step fails."""
    old = current_version(root)
    if not re.fullmatch(_V, version):
        raise ValueError(f"{version!r} is not a version like 1.2.3")
    if tuple(map(int, version.split("."))) <= tuple(map(int, old.split("."))):
        raise ValueError(f"{version} is not newer than {old}")
    if problems := check(root):
        raise ValueError("fix these first:\n  " + "\n  ".join(problems))

    unreleased = root / NOTES / "unreleased.md"
    notes = _release_notes(unreleased.read_text(encoding="utf-8"))
    if not notes:
        raise ValueError(f"{NOTES}/unreleased.md lists no changes")

    edits: dict[str, str] = {}
    for name, patterns in REFERENCES.items():
        text = (root / name).read_text(encoding="utf-8")
        for pattern in patterns:
            text = _replace(text, pattern, version)
        edits[name] = text

    link = re.search(r"(?m)^- \[v\d+\.\d+\.\d+ release notes\]", edits["llms.txt"])
    if link is None:
        raise ValueError("llms.txt has no release notes link to add the new one before")
    url = f"https://github.com/AgentLatch/agent-latch/blob/main/{NOTES}/v{version}.md"
    edits["llms.txt"] = (
        edits["llms.txt"][:link.start()]
        + f"- [v{version} release notes]({url})\n"
        + edits["llms.txt"][link.start():]
    )
    edits[f"{NOTES}/v{version}.md"] = notes
    edits[f"{NOTES}/unreleased.md"] = UNRELEASED_TEMPLATE.format(version=version)

    for name, text in edits.items():
        (root / name).write_text(text, encoding="utf-8")
    return list(edits)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("version", nargs="?", help="the new version, for example 0.8.0")
    group.add_argument("--check", action="store_true", help="only report disagreeing versions")
    args = parser.parse_args(argv)
    try:
        if args.check:
            problems = check()
            print("\n".join(problems) or f"every reference says {current_version()}")
            return 1 if problems else 0
        for name in release(args.version):
            print(f"updated {name}")
    except (OSError, ValueError) as error:
        print(f"release: {error}", file=sys.stderr)
        return 2
    print(
        f"\nNext: write the opening paragraph of {NOTES}/v{args.version}.md, run pytest and ruff,"
        "\nreview the diff, then open the pull request."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
