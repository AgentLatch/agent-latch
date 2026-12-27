"""Agent skill and instruction files: text an agent reads and acts on.

`SKILL.md`, `CLAUDE.md`, `AGENTS.md`, editor rule files and the Markdown under `.claude/` get the
prompt rules (PRM001, ALR01-S01) and one check of their own:

- ALR11-S02: the file tells the agent to download code and run it in one step (ASI04).

Line-based text checks. Nothing is run or fetched.
"""

from __future__ import annotations

import re
from pathlib import Path

from agent_latch.findings import Finding, demote_test_findings
from agent_latch.prompts import check_prompt_text

_NAMES = {"skill.md", "claude.md", "agents.md", ".cursorrules", ".windsurfrules", ".clinerules"}
_CLAUDE_DIRS = {"agents", "commands", "skills"}

_SHELL = r"(?:sudo\s+(?:-\S+\s+)*)?(?:/\S*/)?(?:ba|z|da)?sh\b"
# An interpreter that reads its program from the pipe: nothing but "-" may follow it.
_INTERPRETER = r"(?:sudo\s+)?(?:python3?|node|perl|ruby)(?=\s*(?:-\s*)?(?:$|[`;&\"']))"
_DOWNLOAD_AND_RUN = (
    (re.compile(rf"\b(curl|wget)\b[^|\n]*\|\s*(?:{_SHELL}|{_INTERPRETER})", re.IGNORECASE),
     "{} piped to an interpreter"),
    (re.compile(r"\b(?:ba|z)?sh\s+(?:-c\s+)?[\"']?(?:<\(|\$\()\s*(curl|wget)\b", re.IGNORECASE),
     "shell running the output of {}"),
    (re.compile(r"\b(irm|iwr|Invoke-RestMethod|Invoke-WebRequest)\b[^|\n]*\|\s*(?:iex|Invoke-Expression)\b",
                re.IGNORECASE),
     "{} piped to Invoke-Expression"),
)

# `curl ... | sh` is how a document names the pattern: with only an ellipsis there is nothing to run.
# Wording such as "never" is deliberately not read: the file's author controls it.
_NO_TARGET = re.compile(r"(?:curl|wget)[ \t]+(?:\.\.\.|…)[ \t]*\|", re.IGNORECASE)


def is_instruction_file(relative_parts: tuple[str, ...]) -> bool:
    name = relative_parts[-1].lower()
    if name in _NAMES:
        return True
    folders = [part.lower() for part in relative_parts[:-1]]
    if name == "copilot-instructions.md":
        return ".github" in folders
    if name.endswith(".mdc"):
        return ".cursor" in folders
    if not name.endswith(".md") or ".claude" not in folders:
        return False
    return bool(_CLAUDE_DIRS.intersection(folders[folders.index(".claude") + 1:]))


def _download_and_run(source: str, path: str) -> list[Finding]:
    findings: list[Finding] = []
    for number, line in enumerate(source.splitlines(), start=1):
        for pattern, shape in _DOWNLOAD_AND_RUN:
            match = pattern.search(line)
            if not match or _NO_TARGET.match(line, match.start()):
                continue
            findings.append(
                Finding(
                    rule_id="ALR11-S02",
                    title="Instruction file downloads and runs code",
                    severity="medium",
                    message=(
                        "An agent that follows this file may run code fetched at that moment, which "
                        "nobody has reviewed and which can change later. Pin a version, download it "
                        "to a file, check it, then run it. If this line warns against the command, "
                        "suppress the finding."
                    ),
                    path=path,
                    line=number,
                    column=match.start() + 1,
                    owasp=("ASI04",),
                    confidence="medium",
                    # The command's shape only: its URL can carry a password or a token.
                    evidence=shape.format(match.group(1).lower()),
                )
            )
            break
    return findings


def scan_instruction_file(path: Path, root: Path, source: str) -> list[Finding]:
    relative = path.relative_to(root).as_posix()
    findings = check_prompt_text(source, relative, 1, "Agent instruction file", False)
    findings.extend(_download_and_run(source, relative))
    return demote_test_findings(findings, relative)
