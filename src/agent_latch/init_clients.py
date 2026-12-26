"""``agent-latch init claude-code|cursor``: put the runtime proxy in front of an app's MCP servers.

It changes one MCP settings file, shows the change first and writes it only after a yes. Only
servers started by a command are wrapped; remote (URL) servers are left as they are. Nothing in the
file is run here. A project's settings file is written by the project's author, so it is treated as
untrusted: server names and values are escaped and secret-like values masked before they are
printed, and a symlinked project file is refused.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import os
import re
import stat
import sys
import sysconfig
import tempfile
from dataclasses import dataclass
from pathlib import Path

from rich_argparse import RawDescriptionRichHelpFormatter

from agent_latch.runtime.redact import MASK, mask_values, safe_text

CLIENTS = ("claude-code", "cursor")
RUNTIME_NAME = "agent-latch-runtime"
_APP_NAMES = {"claude-code": "Claude Code", "cursor": "Cursor"}
_MAX_SHOWN = 400
_SECRET_WORD = re.compile(
    r"(?i)(key|secret|password|passwd|pwd|token|authorization|credential|cookie)"
)
_URL_USERINFO = re.compile(r"(?i)\b([a-z][a-z0-9+.-]*://)[^/?#\s]+@")
_URL_QUERY = re.compile(r"(?i)\b([a-z][a-z0-9+.-]*://[^?#\s]*)[?#]\S*")


class InitError(Exception):
    """A configuration problem. Nothing has been written."""


@dataclass(frozen=True)
class Change:
    name: str
    before: tuple[str, ...]
    after: tuple[str, ...]


def config_path(client: str, project: str | None) -> tuple[Path, bool]:
    """The settings file to change, and whether it lives inside a project."""
    if client == "claude-code":
        return Path(project or ".").expanduser() / ".mcp.json", True
    if project is not None:
        return Path(project).expanduser() / ".cursor" / "mcp.json", True
    return Path.home() / ".cursor" / "mcp.json", False


def find_runtime() -> Path:
    """The ``agent-latch-runtime`` installed with this interpreter.

    ``PATH`` is deliberately not searched: the settings must name the program from the same
    install, and on Windows a search would also look in the current folder.
    """
    name = RUNTIME_NAME + (".exe" if os.name == "nt" else "")
    for folder in (sysconfig.get_path("scripts"), str(Path(sys.executable).parent)):
        candidate = Path(folder) / name
        if candidate.is_file():
            if importlib.util.find_spec("fastmcp") is None:
                break
            return candidate.absolute()
    raise InitError(
        "the runtime proxy is not installed here. Install it with:\n"
        '  pipx install --force "agentlatch-security[runtime]"'
    )


def read_config(path: Path, in_project: bool) -> tuple[str, dict]:
    """The file's text and parsed object. A project file must be a real file inside the project."""
    if in_project and (path.is_symlink() or path.parent.is_symlink()):
        raise InitError(f"{_shown(str(path))} is a symlink; a project file must be a real file")
    try:
        text = path.read_bytes().decode("utf-8-sig")
    except FileNotFoundError:
        raise InitError(
            f"no MCP settings file at {_shown(str(path))}. Add a server in the app first."
        ) from None
    except (OSError, UnicodeError) as error:
        raise InitError(f"could not read {_shown(str(path))}: {type(error).__name__}") from None
    try:
        data = json.loads(text)
    except (ValueError, RecursionError):
        raise InitError(f"{_shown(str(path))} is not valid JSON; it was not changed") from None
    if not isinstance(data, dict) or not isinstance(data.get("mcpServers"), dict):
        raise InitError(f'{_shown(str(path))} has no "mcpServers" object')
    return text, data


def _is_wrapped(command: str, args: list[str]) -> bool:
    program = command.replace("\\", "/").rsplit("/", 1)[-1].lower()
    return program.removesuffix(".exe") == RUNTIME_NAME and "proxy" in args


def plan_changes(
    data: dict, runtime: Path, only: list[str]
) -> tuple[list[Change], list[tuple[str, str]]]:
    """Wrap the command servers in ``data`` in place. Returns the changes and what was skipped."""
    servers = data["mcpServers"]
    unknown = [name for name in only if name not in servers]
    if unknown:
        raise InitError("no such server: " + ", ".join(_shown(name) for name in unknown))
    changes: list[Change] = []
    skipped: list[tuple[str, str]] = []
    for name, entry in servers.items():
        if only and name not in only:
            continue
        if not isinstance(entry, dict):
            skipped.append((name, "not a server entry"))
            continue
        command = entry.get("command")
        if not isinstance(command, str) or not command:
            reason = "remote server (URL)" if "url" in entry else "no command"
            skipped.append((name, reason))
            continue
        args = entry.get("args", [])
        if not isinstance(args, list) or not all(isinstance(item, str) for item in args):
            skipped.append((name, '"args" is not a list of strings'))
            continue
        if _is_wrapped(command, args):
            skipped.append((name, "already goes through AgentLatch"))
            continue
        # One word with "=" so that a name starting with "-" is not read as an option.
        name_args = [f"--name={name}"] if name.startswith("-") else ["--name", name]
        new_args = ["proxy", *name_args, "--", command, *args]
        entry["command"] = str(runtime)
        entry["args"] = new_args
        changes.append(Change(name, (command, *args), (str(runtime), *new_args)))
    return changes, skipped


def _shown(text: str) -> str:
    return safe_text(text, _MAX_SHOWN)


def masked_argv(argv: tuple[str, ...]) -> list[str]:
    """``argv`` for the terminal: secret-like values masked, control characters escaped."""
    out: list[str] = []
    hide_next = False
    for item in argv:
        if hide_next and not item.startswith("-"):
            out.append(MASK)
            hide_next = False
            continue
        hide_next = False
        key, separator, _ = item.partition("=")
        if separator and "://" not in key and _SECRET_WORD.search(key):
            item = f"{key}={MASK}"
        elif item.startswith("-") and _SECRET_WORD.search(item):
            hide_next = True
        item = _URL_USERINFO.sub(rf"\1{MASK}@", item)
        item = _URL_QUERY.sub(rf"\1?{MASK}", item)
        out.append(_shown(mask_values(item)))
    return out


def _command_line(argv: tuple[str, ...]) -> str:
    return " ".join(json.dumps(item, ensure_ascii=False) for item in masked_argv(argv))


def _backup(path: Path, content: bytes, mode: int) -> Path:
    """Copy the old file beside itself, never over an earlier backup."""
    for number in range(1, 1000):
        backup = path.with_name(path.name + (".bak" if number == 1 else f".bak{number}"))
        try:
            fd = os.open(backup, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
        except FileExistsError:
            continue
        with os.fdopen(fd, "wb") as handle:
            handle.write(content)
        return backup
    raise InitError("too many backup files; remove old ones first")


def write_config(path: Path, old_text: str, data: dict) -> Path:
    """Replace the settings file in one step, keeping a backup and the file's permissions."""
    # A user's own symlinked settings file (dotfiles) stays a symlink: write its target.
    target = path.resolve()
    content = target.read_bytes()
    if content.decode("utf-8-sig") != old_text:
        raise InitError("the settings file changed while you were reading; run the command again")
    mode = stat.S_IMODE(target.stat().st_mode)
    backup = _backup(target, content, mode)
    new_text = json.dumps(data, indent=2, ensure_ascii=False) + "\n"
    fd, temporary = tempfile.mkstemp(dir=target.parent, prefix=".mcp-", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(new_text)
        os.chmod(temporary, mode)
        os.replace(temporary, target)
    finally:
        Path(temporary).unlink(missing_ok=True)
    return backup


def _confirmed(path: Path) -> bool:
    try:
        answer = input(f"Write this change to {_shown(str(path))}? [y/N] ")
    except (EOFError, KeyboardInterrupt):
        print()
        return False
    return answer.strip().lower() in ("y", "yes")


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="agent-latch init",
        description=(
            "Put the AgentLatch runtime proxy (preview, monitor only) in front of the MCP servers"
            " in an app's settings. It shows the change and asks before writing it."
        ),
        formatter_class=RawDescriptionRichHelpFormatter,
    )
    parser.add_argument("client", choices=CLIENTS, help="The app to set up")
    parser.add_argument(
        "--project",
        metavar="DIR",
        help=(
            "Project folder (claude-code: DIR/.mcp.json, default the current folder;"
            " cursor: DIR/.cursor/mcp.json instead of ~/.cursor/mcp.json)"
        ),
    )
    parser.add_argument(
        "--server",
        metavar="NAME",
        action="append",
        default=[],
        help="Change only this server (repeatable; default: every server with a command)",
    )
    parser.add_argument(
        "--yes", action="store_true", help="Write without asking (the change is still shown)"
    )
    return parser


def init_main(argv: list[str]) -> int:
    args = _parser().parse_args(argv)
    try:
        path, in_project = config_path(args.client, args.project)
        text, data = read_config(path, in_project)
        runtime = find_runtime()
        changes, skipped = plan_changes(data, runtime, args.server)
        print(f"Settings file: {_shown(str(path))}")
        for name, reason in skipped:
            print(f"  {_shown(name)}: left as it is, {reason}")
        if not changes:
            print("Nothing to change.")
            return 0
        for change in changes:
            print(f"\n  {_shown(change.name)}")
            print(f"    now:   {_command_line(change.before)}")
            print(f"    after: {_command_line(change.after)}")
        print(
            "\nOther settings, such as env, are kept. The file is rewritten with 2-space"
            " indentation and the old one is kept beside it as a backup."
        )
        if in_project:
            print(
                "This file is in a project and will now hold a path on this computer."
                " Do not commit it, or the backup."
            )
        if not args.yes:
            if not sys.stdin.isatty():
                print(
                    "Error: nothing written. Run this in a terminal, or pass --yes.",
                    file=sys.stderr,
                )
                return 2
            if not _confirmed(path):
                print("Nothing written.")
                return 0
        backup = write_config(path, text, data)
    except InitError as error:
        print(f"Error: {error}", file=sys.stderr)
        return 2
    except (OSError, UnicodeError, RuntimeError) as error:
        print(f"Error: could not change the settings: {type(error).__name__}", file=sys.stderr)
        return 2
    print(f"Written. Backup: {_shown(str(backup))}")
    print(
        f"Restart {_APP_NAMES[args.client]}, use a tool, then read the logs in"
        " ~/agent-latch/runtime-logs/. They can hold sensitive data."
    )
    return 0
