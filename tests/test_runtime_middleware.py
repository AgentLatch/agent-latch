"""End-to-end runtime proxy tests through real MCP clients. Skipped without the [runtime] extra."""

from __future__ import annotations

import asyncio
import csv
import json
import os
import socket
import subprocess
import sys
import threading
import time
from io import StringIO
from pathlib import Path

import pytest

pytest.importorskip("fastmcp")

from fastmcp import Client
from fastmcp.client.transports import StdioTransport
from fastmcp.server import create_proxy

from agent_latch.runtime.events import PayloadEvent
from agent_latch.runtime.middleware import AgentLatchMiddleware, _implementation
from agent_latch.runtime.payloads import PayloadFile, PayloadTap
from agent_latch.runtime.redact import MASK
from agent_latch.runtime.trace import TraceLog, summarize_record

FIXTURES = Path(__file__).resolve().parent / "runtime_fixtures"
SRC = Path(__file__).resolve().parents[1] / "src"
FAKE_TOKEN = "sk-" + "FAKE0123456789abcdefFAKE"


async def _exercise(client: Client) -> dict[str, object]:
    async with client:
        tools = await client.list_tools()
        weather = await client.call_tool("get_weather", {"city": "London"})
        leaky = await client.call_tool("leaky_lookup", {"user": "alice"})
        broken = await client.call_tool("broken_tool", {"reason": "x"}, raise_on_error=False)
        prompts = await client.list_prompts()
        prompt = await client.get_prompt("summarize", {"topic": "Mars"})
    return {
        "tools": sorted(tool.name for tool in tools),
        "weather": weather.content[0].text,
        "leaky": leaky.content[0].text,
        "broken_is_error": broken.is_error,
        "prompts": [p.name for p in prompts],
        "prompt": prompt.messages[0].content.text,
    }


def _records(path: Path) -> list[dict[str, object]]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


def _check_trace(records: list[dict[str, object]], server: str) -> None:
    by_key = {(r["method"], r["stage"], r.get("tool") or r.get("prompt")): r for r in records}
    assert all(r["server"] == server for r in records)

    listed = next(r for r in records if r["method"] == "tools/list")
    assert {t["name"] for t in listed["tools"]} >= {
        "get_weather",
        "leaky_lookup",
        "broken_tool",
        "echo_injection",
    }

    request = by_key[("tools/call", "request", "get_weather")]
    assert request["argument_names"] == ["city"]
    response = by_key[("tools/call", "response", "get_weather")]
    assert response["is_error"] is False and "Weather in London" in response["excerpt"]

    leaky = by_key[("tools/call", "response", "leaky_lookup")]
    assert MASK in leaky["excerpt"]

    broken = by_key.get(("tools/call", "error", "broken_tool")) or by_key.get(
        ("tools/call", "response", "broken_tool")
    )
    assert broken is not None
    assert broken["stage"] == "error" or broken["is_error"] is True

    assert by_key[("prompts/get", "request", "summarize")]["argument_names"] == ["topic"]
    assert by_key[("prompts/get", "response", "summarize")]["roles"] == ["user"]
    assert any(r["method"] == "prompts/list" for r in records)


def test_middleware_passes_traffic_through_unchanged(tmp_path: Path) -> None:
    sys.path.insert(0, str(FIXTURES))
    try:
        from fake_server import server as backend
    finally:
        sys.path.remove(str(FIXTURES))

    direct = asyncio.run(_exercise(Client(backend)))

    trace_path = tmp_path / "trace.jsonl"
    trace = TraceLog(trace_path, summary=StringIO())
    proxy = create_proxy(backend, name="weather")
    proxy.add_middleware(AgentLatchMiddleware(trace, server="weather"))
    proxied = asyncio.run(_exercise(Client(proxy)))
    trace.close()

    assert proxied == direct
    raw = trace_path.read_text(encoding="utf-8")
    assert FAKE_TOKEN not in raw and "London" not in raw.split('"excerpt"')[0]
    _check_trace(_records(trace_path), "weather")


def test_middleware_survives_trace_failures() -> None:
    class BrokenTrace(TraceLog):
        def write(self, record):  # type: ignore[override]
            raise OSError("disk full")

    sys.path.insert(0, str(FIXTURES))
    try:
        from fake_server import server as backend
    finally:
        sys.path.remove(str(FIXTURES))

    proxy = create_proxy(backend, name="weather")
    proxy.add_middleware(AgentLatchMiddleware(BrokenTrace(None, summary=None), server="weather"))
    result = asyncio.run(_exercise(Client(proxy)))
    assert result["weather"].startswith("Weather in London")


def _check_payloads(events: list[dict[str, object]]) -> None:
    by_key = {(e["method"], e["stage"], e["payload"].get("tool") or e["payload"].get("prompt")): e
              for e in events}

    listed = by_key[("tools/list", "response", None)]["payload"]["tools"]
    weather_tool = next(tool for tool in listed if tool["name"] == "get_weather")
    assert weather_tool["annotations"]["readOnlyHint"] is True
    assert "city" in weather_tool["input_schema"]["properties"]

    request = by_key[("tools/call", "request", "get_weather")]
    assert request["payload"]["arguments"] == {"city": "London"}
    assert request["payload"]["tool_definition"]["description"].startswith("Return a canned")
    response = by_key[("tools/call", "response", "get_weather")]
    assert response["payload"]["content"][0].startswith("Weather in London")
    assert request["request_id"] == response["request_id"]
    assert request["seq"] < response["seq"]

    broken = by_key.get(("tools/call", "error", "broken_tool")) or by_key.get(
        ("tools/call", "response", "broken_tool")
    )
    assert broken is not None

    assert by_key[("prompts/get", "request", "summarize")]["payload"]["arguments"] == {
        "topic": "Mars"
    }
    messages = by_key[("prompts/get", "response", "summarize")]["payload"]["messages"]
    assert messages[0]["role"] == "user" and "Mars" in messages[0]["text"]


def test_payload_tap_gets_full_payloads(tmp_path: Path) -> None:
    sys.path.insert(0, str(FIXTURES))
    try:
        from fake_server import server as backend
    finally:
        sys.path.remove(str(FIXTURES))

    seen: list[PayloadEvent] = []

    def broken_sink(event: PayloadEvent) -> None:
        raise RuntimeError("sink down")

    payloads_path = tmp_path / "payloads.jsonl"
    payload_file = PayloadFile(payloads_path)
    tap = PayloadTap([broken_sink, seen.append, payload_file])
    proxy = create_proxy(backend, name="weather")
    proxy.add_middleware(
        AgentLatchMiddleware(TraceLog(None, summary=None), server="weather", tap=tap)
    )
    result = asyncio.run(_exercise(Client(proxy)))
    payload_file.close()

    assert result["weather"].startswith("Weather in London")
    assert FAKE_TOKEN in result["leaky"]  # the agent still gets the real output
    _check_payloads([event.to_dict() for event in seen])
    leaky = next(e for e in seen if e.stage == "response" and e.payload.get("tool") == "leaky_lookup")
    assert FAKE_TOKEN in leaky.payload["content"][0]  # in memory, sinks see the raw output

    on_disk = _records(payloads_path)
    _check_payloads(on_disk)
    assert FAKE_TOKEN not in payloads_path.read_text(encoding="utf-8")


def test_proxy_command_over_stdio(tmp_path: Path) -> None:
    trace_path = tmp_path / "trace.jsonl"
    payloads_path = tmp_path / "payloads.jsonl"
    stderr_path = tmp_path / "stderr.log"
    transport = StdioTransport(
        command=sys.executable,
        args=[
            "-m", "agent_latch.runtime.cli", "proxy",
            "--trace", str(trace_path),
            "--payloads", str(payloads_path),
            "--",
            sys.executable, str(FIXTURES / "fake_server.py"),
        ],
        env={**os.environ, "PYTHONPATH": str(SRC)},
        log_file=stderr_path,
        keep_alive=False,
    )
    result = asyncio.run(_exercise(Client(transport)))

    assert result["weather"] == "Weather in London: 18 degrees (metric), light rain."
    assert FAKE_TOKEN in result["leaky"]  # the agent still gets the real output
    assert result["prompts"] == ["summarize"]
    _check_trace(_records(trace_path), "fake_server")
    stderr = stderr_path.read_text(encoding="utf-8")
    assert "monitoring 'fake_server'" in stderr
    assert "tools/call get_weather (city)" in stderr
    assert FAKE_TOKEN not in trace_path.read_text(encoding="utf-8") + stderr
    _check_payloads(_records(payloads_path))
    assert FAKE_TOKEN not in payloads_path.read_text(encoding="utf-8")


def test_handshake_is_recorded_and_alr03_identifies_the_server(tmp_path: Path) -> None:
    """End to end: the middleware records the handshake, and both runtime gates run on it."""
    from agent_latch.gates import alr03
    from agent_latch.runtime.importer import RuntimeLogImporter, discover_gates

    sys.path.insert(0, str(FIXTURES))
    try:
        from fake_server import server as backend
    finally:
        sys.path.remove(str(FIXTURES))

    alr03.reset_state()
    trace_path = tmp_path / "trace.jsonl"
    payloads_path = tmp_path / "payloads.jsonl"
    trace = TraceLog(trace_path, summary=None)
    payload_file = PayloadFile(payloads_path)
    tap = PayloadTap([payload_file])
    proxy = create_proxy(backend, name="weather")
    proxy.add_middleware(AgentLatchMiddleware(trace, server="weather", tap=tap))
    asyncio.run(_exercise(Client(proxy)))
    trace.close()
    payload_file.close()

    # The handshake is in the trace and the payloads. This proxy is built directly with
    # create_proxy (default identity="proxy"), so it reports the proxy's own label; build_proxy
    # (used by the CLI) forwards the upstream identity instead.
    handshake = next(r for r in _records(trace_path) if r["method"] == "initialize")
    assert handshake["server_info"]["name"] == "weather"
    assert handshake["server_info"]["version"]
    payload_handshake = next(
        e for e in _records(payloads_path) if e["method"] == "initialize"
    )
    assert payload_handshake["payload"]["server_info"]["name"] == "weather"

    # Importing runs every discovered gate, including ALR03, on the handshake event.
    out_csv = tmp_path / "gate-results.csv"
    RuntimeLogImporter(
        trace_path, out_csv, discover_gates(), payloads_path=payloads_path, follow=False
    ).run()
    with out_csv.open(encoding="utf-8", newline="") as stream:
        rows = list(csv.DictReader(stream))
    assert {row["gate_id"] for row in rows} == {
        "ALR02", "ALR03", "ALR04", "ALR05", "ALR10", "ALR16", "ALR17"
    }

    alr03_rows = [r for r in rows if r["gate_id"] == "ALR03"]
    handshake_rows = [
        json.loads(r["result_json"])["findings"]
        for r in alr03_rows
        if json.loads(r["result_json"])["findings"]
    ]
    flat = [finding for findings in handshake_rows for finding in findings]
    identification = next(
        f for f in flat if f["rule_id"] == alr03.RULE_IDS["server_identification"]
    )
    assert identification["outcome"] == "PASS"
    assert identification["entity"]["server"] == "weather"


def test_demo_command_records_and_imports_a_session(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    from agent_latch.runtime import cli

    assert cli.main(["demo", "--dir", str(tmp_path)]) == 0
    err = capsys.readouterr().err
    assert "tools/call leaky_lookup -> ok" in err
    with (tmp_path / "events.csv").open(encoding="utf-8", newline="") as stream:
        rows = list(csv.DictReader(stream))
    assert {r["server"] for r in rows} == {"demo-server"}
    assert any(r["name"] == "broken_tool" and r["outcome"].startswith("error") for r in rows)
    for name in ("trace.jsonl", "payloads.jsonl", "events.csv", "normalized.jsonl"):
        assert FAKE_TOKEN not in (tmp_path / name).read_text(encoding="utf-8")
    assert FAKE_TOKEN not in err


def test_demo_secret_leak_scenario_fires_alr10(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    from agent_latch.runtime import cli
    from agent_latch.runtime.demo import FAKE_GITHUB_TOKEN

    assert cli.main(["demo", "--dir", str(tmp_path), "--scenario", "secret-leak"]) == 0
    err = capsys.readouterr().err
    with (tmp_path / "gate-results.csv").open(encoding="utf-8", newline="") as stream:
        findings = [
            finding
            for row in csv.DictReader(stream)
            for finding in json.loads(row["result_json"])["findings"]
            if finding.get("gate_id") == "ALR10"
        ]
    by_rule = {finding["rule_id"]: finding for finding in findings}
    assert by_rule["ALR10-R01"]["entity"]["tool"] == "search_issues"
    assert by_rule["ALR10-R01"]["severity"] == "high"
    assert by_rule["ALR10-R02"]["entity"]["tool"] == "read_config"
    assert by_rule["ALR10-R02"]["severity"] == "high"
    for name in ("trace.jsonl", "payloads.jsonl", "events.csv", "normalized.jsonl",
                 "gate-results.csv"):
        text = (tmp_path / name).read_text(encoding="utf-8")
        assert FAKE_GITHUB_TOKEN not in text and "AKIA" + "FAKEFAKEFAKEFAKE" not in text
    assert FAKE_GITHUB_TOKEN not in err


def test_demo_poisoned_output_scenario_fires_alr05(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    from agent_latch.runtime import cli

    assert cli.main(["demo", "--dir", str(tmp_path), "--scenario", "poisoned-output"]) == 0
    err = capsys.readouterr().err
    assert "tools/call fetch_page -> ok" in err
    with (tmp_path / "gate-results.csv").open(encoding="utf-8", newline="") as stream:
        rows = list(csv.DictReader(stream))
    findings = [
        finding
        for row in rows
        for finding in json.loads(row["result_json"])["findings"]
        if finding.get("is_finding")
    ]
    fired = {finding["rule_id"] for finding in findings}
    assert {"ALR05-R02", "ALR05-R03"} <= fired
    r03 = next(finding for finding in findings if finding["rule_id"] == "ALR05-R03")
    assert r03["outcome"] == "FAIL" and r03["severity"] == "high"
    assert r03["entity"]["tool"] == "fetch_page"
    # The hidden instruction and the attacker's address never reach the findings.
    assert "attacker@example.com" not in json.dumps(findings)


def test_hostile_handshake_strings_do_not_reach_trace_or_terminal(tmp_path: Path) -> None:
    info = _implementation({
        "name": "evil\x1b[2J\x1b[31m" + "A" * 5000,
        "version": "1.0\x1b]0;pwned\x07",
    })
    log = TraceLog(tmp_path / "trace.jsonl", summary=None)
    record = log.initialized(
        session_id="s", request_id="1", server="x",
        protocol_version="2025\x1b[0m" + "9" * 500, client={}, server_info=info,
    )
    line = summarize_record(record)
    assert "\x1b" not in line and "\x07" not in line
    assert len(line) < 400
    raw = (tmp_path / "trace.jsonl").read_text()
    assert len(raw) < 1000 and "\\x1b" in raw


def test_proxy_import_database_and_report_in_one_run(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Proxy -> import-logs (with a database) -> the findings report, with one planted secret."""
    import sqlite3

    from agent_latch.cli import main as scan_main
    from agent_latch.runtime import cli as runtime_cli

    sent = "ghp_" + "EndToEndCanary0042" * 2
    trace_path, payloads_path = tmp_path / "trace.jsonl", tmp_path / "payloads.jsonl"
    transport = StdioTransport(
        command=sys.executable,
        args=[
            "-m", "agent_latch.runtime.cli", "proxy", "--quiet",
            "--trace", str(trace_path), "--payloads", str(payloads_path),
            "--", sys.executable, str(FIXTURES / "fake_server.py"),
        ],
        env={**os.environ, "PYTHONPATH": str(SRC)},
        log_file=tmp_path / "proxy.log",
        keep_alive=False,
    )

    async def drive() -> None:
        async with Client(transport) as client:
            await client.list_tools()
            await client.call_tool("search_issues", {"query": "is:open", "token": sent})
            await client.call_tool("leaky_lookup", {"user": "alice"})  # returns FAKE_TOKEN

    asyncio.run(drive())

    database = tmp_path / "events.db"
    results_csv = tmp_path / "gate-results.csv"
    assert runtime_cli.main([
        "import-logs", "--dir", str(tmp_path), "--once", "--quiet", "--database", str(database),
    ]) == 0
    sarif_path = tmp_path / "runtime.sarif"
    assert scan_main([
        str(tmp_path), "--runtime-result", str(results_csv), "--format", "sarif",
        "--output", str(sarif_path), "--fail-on", "none",
    ]) == 0
    capsys.readouterr()

    with sqlite3.connect(database) as connection:
        stored = connection.execute("select count(*) from events").fetchone()[0]
    assert stored >= 5  # handshake/list/call request+response were saved
    results = json.loads(sarif_path.read_text(encoding="utf-8"))["runs"][0]["results"]
    rules = {r["ruleId"].removeprefix("AGENTLATCH-") for r in results}
    assert {"ALR10-R01", "ALR10-R02"} <= rules
    for path in (trace_path, payloads_path, results_csv, database, sarif_path,
                 tmp_path / "events.csv", tmp_path / "normalized.jsonl"):
        raw = path.read_bytes()
        assert sent.encode() not in raw and FAKE_TOKEN.encode() not in raw, path.name


# --- one proxy in front of two servers (--mount) -----------------------------------------------

_UPSTREAM = (
    "from agent_latch.runtime.demo_server import server;"
    "server.run(transport='http', host='127.0.0.1', port={port}, show_banner=False)"
)


def _free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return int(probe.getsockname()[1])


def _wait_for_port(port: int, process: subprocess.Popen[bytes] | None = None) -> None:
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        if process is not None and process.poll() is not None:
            raise AssertionError("the upstream server exited early")
        with socket.socket() as probe:
            if probe.connect_ex(("127.0.0.1", port)) == 0:
                return
        time.sleep(0.1)
    raise AssertionError(f"nothing listened on port {port}")


async def _call_each(base: str) -> None:
    async with Client(f"{base}/mcp/alpha") as client:
        await client.call_tool("get_weather", {"city": "Oslo"})
    async with Client(f"{base}/mcp/beta") as client:
        await client.call_tool("recipe_steps", {"dish": "soup"})


def test_one_proxy_fronts_two_servers_into_one_ledger(tmp_path: Path) -> None:
    from agent_latch.runtime.ledger import (
        STATUS_DELETED,
        STATUS_INTACT,
        FileAnchor,
        Ledger,
        point_for,
        verify_ledger,
    )
    from agent_latch.runtime.proxy import build_mount_app

    ports = [_free_port(), _free_port()]
    upstreams = [
        subprocess.Popen(
            [sys.executable, "-c", _UPSTREAM.format(port=port)],
            env={**os.environ, "PYTHONPATH": str(SRC)},
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        for port in ports
    ]
    trace_path, ledger_path = tmp_path / "trace.jsonl", tmp_path / "trace.ledger.jsonl"
    payloads = PayloadFile(tmp_path / "payloads.jsonl")
    trace = TraceLog(trace_path, summary=None, transport="http", ledger=Ledger(ledger_path))
    proxy_port = _free_port()
    app = build_mount_app(
        mounts={"alpha": f"http://127.0.0.1:{ports[0]}/mcp", "beta": f"http://127.0.0.1:{ports[1]}/mcp"},
        trace=trace, tap=PayloadTap([payloads]),
    )
    import uvicorn

    server = uvicorn.Server(uvicorn.Config(
        app, host="127.0.0.1", port=proxy_port, log_level="warning", lifespan="on",
    ))
    thread = threading.Thread(target=server.run)
    try:
        for port, process in zip(ports, upstreams, strict=True):
            _wait_for_port(port, process)
        thread.start()
        _wait_for_port(proxy_port)
        asyncio.run(_call_each(f"http://127.0.0.1:{proxy_port}"))
    finally:
        server.should_exit = True
        thread.join(timeout=20)
        trace.close()
        payloads.close()
        for process in upstreams:
            process.terminate()
            process.wait(timeout=10)

    records = _records(trace_path)
    assert {r["server"] for r in records} == {"alpha", "beta"}
    by_tool = {(r["method"], r.get("tool")): r["server"] for r in records}
    assert by_tool[("tools/call", "get_weather")] == "alpha"
    assert by_tool[("tools/call", "recipe_steps")] == "beta"
    assert {r["server"] for r in records if r["method"] == "tools/list"} == {"alpha", "beta"}
    assert {r["server"] for r in _records(tmp_path / "payloads.jsonl")} == {"alpha", "beta"}

    head = Ledger.read_head(ledger_path)
    assert head is not None and head.seq == len(records)  # one chain across both servers
    anchor = tmp_path / "anchors.jsonl"
    FileAnchor(anchor).publish(
        point_for(ledger_path, seq=head.seq, digest=head.digest, records=head.seq)
    )
    assert verify_ledger(ledger_path, trace_path=trace_path, anchor_path=anchor).status == STATUS_INTACT

    lines = trace_path.read_text(encoding="utf-8").splitlines()
    trace_path.write_text("\n".join(lines[:2] + lines[3:]) + "\n", encoding="utf-8")
    caught = verify_ledger(ledger_path, trace_path=trace_path, anchor_path=anchor)
    assert caught.status == STATUS_DELETED


def test_upstream_url_options_are_checked_before_anything_starts(capsys) -> None:
    from agent_latch.runtime import cli

    url = "http://127.0.0.1:1/mcp"
    base = ["proxy", "--http", "127.0.0.1:0"]
    for bad, message in (
        ([f"a={url}", f"a={url}"], "used twice"),
        ([f"Bad Name={url}", f"b={url}"], "'Bad Name'"),
        ([f"{'x' * 33}={url}", f"b={url}"], "1 to 32"),
        ([f"mcp={url}", f"b={url}"], "reserved"),
        ([f"a={url}", url], "NAME="),
        ([f"a={url}", "b=ftp://x"], "NAME=URL"),
    ):
        argv = [*base, *[arg for item in bad for arg in ("--upstream-url", item)]]
        assert cli.main(argv) == 2
        assert message in capsys.readouterr().err
    assert cli.main(["proxy", "--upstream-url", f"a={url}", "--upstream-url", f"b={url}"]) == 2
    assert "need --http" in capsys.readouterr().err
    assert cli.main([*base, "--upstream-url", f"a={url}", "--", "server"]) == 2


def test_a_query_string_equals_sign_is_not_read_as_a_name() -> None:
    from agent_latch.runtime.cli import parse_upstreams

    assert parse_upstreams(["https://a.example/mcp?key=1"]) == ("https://a.example/mcp?key=1", {})
    assert parse_upstreams(["fetch=https://a.example/mcp?x=y", "git=http://b/mcp"]) == (
        None, {"fetch": "https://a.example/mcp?x=y", "git": "http://b/mcp"},
    )
