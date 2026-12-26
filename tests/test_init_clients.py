"""``agent-latch init``: preview, consent, backup and hostile settings files (synthetic only)."""

from __future__ import annotations

import io
import json
import os

import pytest

from agent_latch import init_clients
from agent_latch.cli import main

FAKE_TOKEN = "ghp_" + "a1B2" * 8


@pytest.fixture
def runtime(tmp_path, monkeypatch):
    path = tmp_path / "bin" / "agent-latch-runtime"
    monkeypatch.setattr(init_clients, "find_runtime", lambda: path)
    return path


def _project(tmp_path, servers, name=".mcp.json"):
    project = tmp_path / "project"
    path = project / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"mcpServers": servers, "other": 1}), encoding="utf-8")
    return project, path


def _init(project, *extra, client="claude-code"):
    return main(["init", client, "--project", str(project), *extra])


def _answer(monkeypatch, text):
    monkeypatch.setattr(init_clients.sys, "stdin", io.StringIO(text))
    monkeypatch.setattr(init_clients.sys.stdin, "isatty", lambda: True, raising=False)


def test_wraps_command_servers_and_keeps_everything_else(tmp_path, runtime, capsys):
    servers = {
        "github": {"command": "npx", "args": ["-y", "server"], "env": {"T": FAKE_TOKEN}},
        "remote": {"type": "http", "url": "https://tools.example.com/mcp"},
    }
    project, path = _project(tmp_path, servers)
    before = path.read_bytes()

    assert _init(project, "--yes") == 0

    written = json.loads(path.read_text(encoding="utf-8"))
    assert written["mcpServers"]["github"] == {
        "command": str(runtime),
        "args": ["proxy", "--name", "github", "--", "npx", "-y", "server"],
        "env": {"T": FAKE_TOKEN},
    }
    assert written["mcpServers"]["remote"] == servers["remote"]
    assert written["other"] == 1
    assert (project / ".mcp.json.bak").read_bytes() == before
    out = capsys.readouterr().out
    assert "remote server (URL)" in out
    assert FAKE_TOKEN not in out


def test_second_run_changes_nothing(tmp_path, runtime, capsys):
    project, path = _project(tmp_path, {"a": {"command": "srv"}})
    assert _init(project, "--yes") == 0
    once = path.read_bytes()

    assert _init(project, "--yes") == 0

    assert path.read_bytes() == once
    assert not (project / ".mcp.json.bak2").exists()
    assert "already goes through AgentLatch" in capsys.readouterr().out


@pytest.mark.parametrize("answer", ["n\n", "\n", ""])
def test_anything_but_yes_writes_nothing(tmp_path, runtime, monkeypatch, answer):
    project, path = _project(tmp_path, {"a": {"command": "srv"}})
    before = path.read_bytes()
    _answer(monkeypatch, answer)

    assert _init(project) == 0

    assert path.read_bytes() == before
    assert list(project.iterdir()) == [path]


def test_yes_at_the_prompt_writes(tmp_path, runtime, monkeypatch):
    project, path = _project(tmp_path, {"a": {"command": "srv"}})
    _answer(monkeypatch, "y\n")

    assert _init(project) == 0

    assert json.loads(path.read_text())["mcpServers"]["a"]["command"] == str(runtime)


def test_without_a_terminal_or_yes_writes_nothing(tmp_path, runtime, monkeypatch):
    project, path = _project(tmp_path, {"a": {"command": "srv"}})
    before = path.read_bytes()
    monkeypatch.setattr(init_clients.sys, "stdin", io.StringIO("y\n"))

    assert _init(project) == 2

    assert path.read_bytes() == before


def test_server_option_limits_the_change(tmp_path, runtime):
    project, path = _project(tmp_path, {"a": {"command": "one"}, "b": {"command": "two"}})

    assert _init(project, "--yes", "--server", "b") == 0

    servers = json.loads(path.read_text())["mcpServers"]
    assert servers["a"] == {"command": "one"}
    assert servers["b"]["command"] == str(runtime)
    assert _init(project, "--yes", "--server", "missing") == 2


def test_cursor_uses_the_home_file_by_default(tmp_path, runtime, monkeypatch):
    home = tmp_path / "home"
    path = home / ".cursor" / "mcp.json"
    path.parent.mkdir(parents=True)
    path.write_text('{"mcpServers": {"a": {"command": "srv"}}}')
    monkeypatch.setattr(init_clients.Path, "home", lambda: home)

    assert main(["init", "cursor", "--yes"]) == 0

    assert json.loads(path.read_text())["mcpServers"]["a"]["command"] == str(runtime)


@pytest.mark.parametrize(
    "content", ["", "not json", "[1]", '{"mcpServers": []}', '{"servers": {}}', "[" * 100_000]
)
def test_bad_settings_are_left_alone(tmp_path, runtime, content):
    path = tmp_path / ".mcp.json"
    path.write_text(content)

    assert _init(tmp_path, "--yes") == 2

    assert path.read_text() == content


def test_missing_settings_file(tmp_path, runtime):
    assert _init(tmp_path, "--yes") == 2


@pytest.mark.skipif(os.name == "nt", reason="symlinks need rights on Windows")
def test_symlinked_project_file_is_refused(tmp_path, runtime):
    outside = tmp_path / "outside.json"
    outside.write_text('{"mcpServers": {"a": {"command": "srv"}}}')
    project = tmp_path / "project"
    project.mkdir()
    (project / ".mcp.json").symlink_to(outside)

    assert _init(project, "--yes") == 2

    assert outside.read_text() == '{"mcpServers": {"a": {"command": "srv"}}}'


def test_preview_masks_secrets_and_escapes_control_characters(tmp_path, runtime, capsys):
    args = [
        "--api-key", "plainvalue123",
        "--token=othervalue456",
        "GITHUB_TOKEN=thirdvalue789",
        "postgres://admin:hunter2secret@db.example.com/x",
        "https://example.com/mcp?sig=querysecret000",
        "Authorization: Bearer headersecret111",
        FAKE_TOKEN,
    ]
    project, _ = _project(tmp_path, {"evil\x1b[2J": {"command": "srv", "args": args}})

    assert _init(project, "--yes") == 0

    out = capsys.readouterr().out
    for secret in ("plainvalue123", "othervalue456", "thirdvalue789", "hunter2secret",
                   "querysecret000", "headersecret111", FAKE_TOKEN):
        assert secret not in out
    assert "\x1b" not in out


def test_name_starting_with_a_dash_stays_one_word(tmp_path, runtime):
    project, path = _project(tmp_path, {"-x": {"command": "srv"}})

    assert _init(project, "--yes") == 0

    args = json.loads(path.read_text())["mcpServers"]["-x"]["args"]
    assert args == ["proxy", "--name=-x", "--", "srv"]


def test_missing_runtime_writes_nothing(tmp_path, monkeypatch, capsys):
    project, path = _project(tmp_path, {"a": {"command": "srv"}})
    before = path.read_bytes()
    monkeypatch.setattr(init_clients.importlib.util, "find_spec", lambda name: None)

    assert _init(project, "--yes") == 2

    assert path.read_bytes() == before
    assert "[runtime]" in capsys.readouterr().err


@pytest.mark.skipif(os.name == "nt", reason="POSIX permissions")
def test_permissions_are_kept(tmp_path, runtime):
    project, path = _project(tmp_path, {"a": {"command": "srv"}})
    path.chmod(0o600)

    assert _init(project, "--yes") == 0

    assert path.stat().st_mode & 0o777 == 0o600
    assert (project / ".mcp.json.bak").stat().st_mode & 0o777 == 0o600
