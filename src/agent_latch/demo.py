"""``agent-latch demo``: scan the deliberately insecure example that ships with the package."""

from __future__ import annotations

from importlib.resources import files
from pathlib import Path

# A copy of examples/vulnerable-agent without its README (a test keeps the two identical). The
# files are listed by name so that nothing else in the installed folder, such as __pycache__, is
# copied.
DEMO_FILES = (
    "agent-manifest.yaml",
    "config/settings.yaml",
    "orchestrator.py",
    "prompts/billing-system.md",
    "prompts/ticket-summary.md",
    "tools.py",
)


def default_demo_dir() -> Path:
    return Path.home() / "agent-latch" / "demo" / "vulnerable-agent"


def write_demo_project(target: Path) -> list[str]:
    """Write the example into ``target`` and return the files that were kept because they were
    already there with other content. An existing file is never overwritten."""
    source = files("agent_latch") / "demo_project"
    kept: list[str] = []
    for name in DEMO_FILES:
        content = source.joinpath(*name.split("/")).read_bytes()
        path = target / name
        path.parent.mkdir(parents=True, exist_ok=True)
        try:
            with path.open("xb") as handle:
                handle.write(content)
        except FileExistsError:
            if path.read_bytes() != content:
                kept.append(name)
    return kept
