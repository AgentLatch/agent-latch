"""The self-contained HTML report: embedded data, the hash-based CSP, and hostile text."""

from __future__ import annotations

import base64
import hashlib
import io
import json
import os
import re
import stat
from pathlib import Path

import pytest

from agent_latch.assessment import build_assessment
from agent_latch.cli import _print_report_link, main
from agent_latch.html_report import (
    CSP_TOKEN,
    DATA_TOKEN,
    content_security_policy,
    render_html,
    shareable,
)
from tests.test_assessment import _SHELL, _project, _results

_HOSTILE = "</script><img src=x onerror=alert(1)><script>alert(2)</script> " + CSP_TOKEN


def _static(message: str = "ok") -> dict:
    return {
        "report_schema": "agentlatch.report/1", "scanner": {"name": "AgentLatch", "version": "0"},
        "scan_target": "project", "manifest": None, "dependency_audit": None,
        "suppressed_count": 0, "min_severity": None, "hidden_below_min_severity": 0,
        "finding_count": 1, "disclaimer": "d", "scan_coverage": None,
        "owasp_agentic": {"categories": []},
        "findings": [{
            "rule_id": "AGENTLATCH-PY001", "short_id": "PY001", "title": message,
            "severity": "high", "message": message, "path": "a.py", "line": 1, "column": 1,
            "owasp": ["ASI05"], "owasp_categories": [], "confidence": "high",
            "verdict": "strong", "evidence": message, "gate": {"id": "ALR06", "name": "g"},
        }],
    }


def _data_block(page: str) -> str:
    return re.search(r'<script id="report-data" type="application/json">(.*?)</script>',
                     page, re.DOTALL).group(1)


def _inline(page: str, tag: str) -> str:
    """The text of the page's one bare ``<tag>`` block (the data block has a type attribute)."""
    opening = f"<{tag}>"
    assert page.lower().count(opening) == 1
    start = page.index(opening) + len(opening)
    return page[start:page.index(f"</{tag}>", start)]


def test_the_page_carries_the_document_unchanged() -> None:
    document = build_assessment(_static(), None)
    page = render_html(document)
    assert json.loads(_data_block(page)) == document
    assert DATA_TOKEN not in page and CSP_TOKEN not in page


def test_hostile_text_cannot_close_the_data_block_or_add_markup() -> None:
    document = build_assessment(_static(_HOSTILE), None)
    page = render_html(document)
    block = _data_block(page)
    assert "<" not in block and ">" not in block and " " not in block
    assert json.loads(block) == document
    assert page.count("<script") == 2  # the data block and the page script, nothing injected
    assert "<img" not in page


def test_the_csp_allows_only_the_page_own_style_and_script() -> None:
    page = render_html(build_assessment(_static(), None))
    policy = re.search(r'http-equiv="Content-Security-Policy" content="([^"]+)"', page).group(1)
    assert policy.startswith("default-src 'none'")
    assert "unsafe-inline" not in policy and "http" not in policy
    style, script = _inline(page, "style"), _inline(page, "script")
    for kind, body in (("style-src", style), ("script-src", script)):
        digest = base64.b64encode(hashlib.sha256(body.encode("utf-8")).digest()).decode()
        assert f"{kind} 'sha256-{digest}'" in policy


def test_the_csp_refuses_a_page_with_a_second_script() -> None:
    with pytest.raises(ValueError):
        content_security_policy("<style></style><script></script><script></script>")


def test_the_page_loads_nothing_from_the_network() -> None:
    page = render_html(build_assessment(_static(), None))
    # Links a reader may click are fine; nothing is fetched when the page opens.
    assert not re.search(r'src="(https?:)?//', page)
    assert "<link" not in page and "@import" not in page and "url(http" not in page
    assert "fetch(" not in page and "XMLHttpRequest" not in page


# ---------------------------------------------------------------- the CLI writes the page


def _home() -> Path:
    return Path.home()


def _reports() -> list[Path]:
    folder = _home() / "agent-latch" / "reports"
    return sorted(folder.glob("*.html")) if folder.is_dir() else []


def _last_line(err: str) -> str:
    return [line for line in err.splitlines() if line.strip()][-1]


def test_a_static_scan_writes_one_page_per_target_and_links_it_last(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    project = _project(tmp_path)
    assert main(["scan", str(project), "--fail-on", "high", "--plain"]) == 1
    err = capsys.readouterr().err
    pages = _reports()
    assert len(pages) == 1 and pages[0].name.startswith("project-")
    assert _last_line(err) == f"Full report (contains findings, share with care): {pages[0].as_uri()}"
    assert not list(project.rglob("*.html"))  # never inside the scanned project
    if os.name == "posix":
        assert stat.S_IMODE(pages[0].stat().st_mode) == 0o600
    main(["scan", str(project), "--plain"])
    assert _reports() == pages  # the same target overwrites its page


def test_the_page_carries_no_absolute_path(tmp_path: Path) -> None:
    project = _project(tmp_path)
    csv_path = _results(tmp_path / "run")
    main(["scan", str(project), "--runtime-result", str(csv_path), "--plain"])
    page = (csv_path.parent / "report.html").read_text(encoding="utf-8")
    data = json.loads(_data_block(page))
    assert data["static"]["scan_target"] == "project"
    assert data["runtime"]["results_file"] == "run/gate-results.csv"
    for text in (str(tmp_path), tmp_path.as_posix(), str(Path.home())):
        assert text not in page


def test_no_html_writes_nothing(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    project = _project(tmp_path)
    csv_path = _results(tmp_path / "run")
    main(["scan", str(project), "--no-html", "--plain"])
    main(["scan", str(project), "--runtime-result", str(csv_path), "--no-html", "--plain"])
    assert not _reports() and not (csv_path.parent / "report.html").exists()
    assert "Full report" not in capsys.readouterr().err


def test_runtime_and_combined_pages_go_beside_the_results(tmp_path: Path) -> None:
    project = _project(tmp_path)
    csv_path = _results(tmp_path / "run")
    assert main(["--runtime-result", str(csv_path), "--fail-on", "high", "--plain"]) == 1
    page = csv_path.parent / "report.html"
    assert json.loads(_data_block(page.read_text(encoding="utf-8")))["static"] is None
    assert main(["scan", str(project), "--runtime-result", str(csv_path), "--plain"]) == 0
    assert json.loads(_data_block(page.read_text(encoding="utf-8")))["static"] is not None
    assert not _reports()


def test_results_inside_the_project_fall_back_to_the_reports_folder(tmp_path: Path) -> None:
    project = _project(tmp_path)
    csv_path = _results(project / "runtime-logs")
    main(["scan", str(project), "--runtime-result", str(csv_path), "--plain"])
    assert not list(project.rglob("*.html"))
    assert [page.name.split("-")[0] for page in _reports()] == ["runtime"]


def test_a_project_holding_the_reports_folder_gets_no_page(
    capsys: pytest.CaptureFixture[str]
) -> None:
    project = _home()
    (project / "tool.py").write_text(_SHELL, encoding="utf-8")
    assert main(["scan", str(project), "--plain"]) == 0
    assert not _reports()
    assert "no HTML report was written" in capsys.readouterr().err


def test_format_html_writes_the_page_to_stdout_alone(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    project = _project(tmp_path)
    assert main(["scan", str(project), "--format", "html", "--fail-on", "high"]) == 1
    out, err = capsys.readouterr()
    assert out.startswith("<!DOCTYPE html>") and out.rstrip().endswith("</html>")
    assert "Failing (exit 1)" in err and "Full report" not in err
    assert not _reports()


def test_format_html_with_output_writes_there_and_shows_the_table(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    project = _project(tmp_path)
    target = tmp_path / "out" / "page.html"
    main(["scan", str(project), "--format", "html", "--output", str(target), "--plain"])
    out, err = capsys.readouterr()
    assert target.read_text(encoding="utf-8").startswith("<!DOCTYPE html>")
    assert "PY002" in out
    assert _last_line(err).endswith(target.absolute().as_uri())
    assert not _reports()


def test_format_html_and_no_html_conflict(tmp_path: Path) -> None:
    assert main(["scan", str(_project(tmp_path)), "--format", "html", "--no-html"]) == 2


def test_a_page_that_cannot_be_written_warns_and_keeps_the_exit_code(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (_home() / "agent-latch").mkdir()
    (_home() / "agent-latch" / "reports").write_text("not a folder", encoding="utf-8")
    assert main(["scan", str(_project(tmp_path)), "--fail-on", "high", "--plain"]) == 1
    assert "Warning: could not write the HTML report" in capsys.readouterr().err
    target = tmp_path / "blocked"
    target.write_text("", encoding="utf-8")
    (tmp_path / "b").mkdir()
    code = main(["scan", str(_project(tmp_path / "b")), "--format", "html",
                 "--output", str(target / "page.html")])
    assert code == 2


@pytest.mark.skipif(not hasattr(os, "symlink"), reason="no symlinks")
def test_a_link_planted_at_the_page_is_replaced_not_followed(tmp_path: Path) -> None:
    csv_path = _results(tmp_path / "run")
    victim = tmp_path / "victim.txt"
    victim.write_text("keep", encoding="utf-8")
    try:
        (csv_path.parent / "report.html").symlink_to(victim)
    except OSError:
        pytest.skip("symlinks need privileges here")
    main(["--runtime-result", str(csv_path), "--plain"])
    assert victim.read_text(encoding="utf-8") == "keep"
    assert not (csv_path.parent / "report.html").is_symlink()


def test_free_text_loses_the_run_folders_and_home(tmp_path: Path) -> None:
    run = tmp_path / "runs" / "r1"
    store = (run / "events.db").absolute()
    document = {
        "static": None,
        "runtime": {
            "results_file": (run / "gate-results.csv").as_posix(),
            "audit_trail": {"ledger": str(run / "trace.ledger.jsonl"), "issues": [
                {"seq": 0, "kind": "malformed", "detail": f"cannot read {run / 'trace.ledger.jsonl'}"},
            ]},
            "event_store": {"path": str(store), "unsealed_reason": f"{store} is an older store"},
            "findings": [{"location": str(store), "evidence": f"unsealed event store @ {store.as_posix()}",
                          "message": f"see {Path.home() / 'notes.txt'}"}],
        },
    }
    text = json.dumps(shareable(document))
    for secret_place in (str(tmp_path), tmp_path.as_posix(), str(Path.home()), Path.home().as_posix()):
        assert json.dumps(secret_place)[1:-1] not in text
    data = shareable(document)["runtime"]
    assert data["event_store"]["unsealed_reason"] == "events.db is an older store"
    assert data["findings"][0]["evidence"] == "unsealed event store @ events.db"
    assert data["findings"][0]["message"] == "see ~/notes.txt"


def test_format_html_on_stdout_is_utf8_and_keeps_its_script_hash(
    tmp_path: Path, capfdbinary: pytest.CaptureFixture[bytes]
) -> None:
    main(["scan", str(_project(tmp_path)), "--format", "html"])
    raw = capfdbinary.readouterr().out
    assert b"\r\n" not in raw
    page = raw.decode("utf-8")  # strict: the page declares UTF-8
    script = _inline(page, "script")
    digest = base64.b64encode(hashlib.sha256(script.encode("utf-8")).digest()).decode()
    assert f"'sha256-{digest}'" in page


def test_a_missing_anchor_is_named_without_its_folder(tmp_path: Path) -> None:
    from tests.test_runtime_results import _sealed

    _, ledger, _ = _sealed(tmp_path)
    csv_path = _results(ledger.parent)
    missing = tmp_path / "elsewhere" / "missing.anchor"
    main(["--runtime-result", str(csv_path), "--ledger", str(ledger), "--anchor", str(missing),
          "--plain"])
    page = (csv_path.parent / "report.html").read_text(encoding="utf-8")
    assert "missing.anchor" in page
    for place in (str(tmp_path), tmp_path.as_posix()):
        assert json.dumps(place)[1:-1] not in page and place not in page


def test_events_from_another_run_are_not_shown(tmp_path: Path) -> None:
    csv_path = _results(tmp_path / "run")
    header = ("run_id,order,timestamp,session_id,request_id,server,method,stage,name,outcome,"
              "duration_ms,output_bytes,has_payload,excerpt\n")
    events = csv_path.parent / "events.csv"
    events.write_text(header + "other-run,1,t,s,1,demo,tools/call,request,x,ok,1,1,no,\n",
                      encoding="utf-8")
    main(["--runtime-result", str(csv_path), "--plain"])
    data = json.loads(_data_block((csv_path.parent / "report.html").read_text(encoding="utf-8")))
    assert data["runtime"]["events"] is None


class _Terminal(io.StringIO):
    encoding = "utf-8"

    def isatty(self) -> bool:
        return True


@pytest.mark.parametrize(
    ("plain", "no_color", "colored"), [(False, False, True), (True, False, False), (False, True, False)]
)
def test_the_link_is_blue_on_a_terminal_only(monkeypatch, plain, no_color, colored):
    for name in ("NO_COLOR", "FORCE_COLOR", "TTY_COMPATIBLE"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("TERM", "xterm-256color")
    monkeypatch.setenv("COLUMNS", "40")
    if no_color:
        monkeypatch.setenv("NO_COLOR", "1")
    terminal = _Terminal()
    monkeypatch.setattr("sys.stderr", terminal)
    uri = "file:///home/you/agent-latch/reports/a-project-with-a-long-name-3f2a91c0.html"

    _print_report_link(uri, plain=plain)

    text = terminal.getvalue()
    assert uri in text and text.count("\n") == 1  # never broken over two lines
    assert ("94m" in text) is colored


# ---------------------------------------------------------------- review of PR 127


def test_the_default_page_never_replaces_the_requested_output(tmp_path: Path) -> None:
    csv_path = _results(tmp_path / "run")
    output = csv_path.parent / "report.html"
    main(["--runtime-result", str(csv_path), "--format", "json", "--output", str(output)])
    assert json.loads(output.read_text(encoding="utf-8"))["report_schema"].startswith("agentlatch")
    assert len(_reports()) == 1  # the page went to the reports folder instead


def test_the_default_page_never_replaces_an_input(tmp_path: Path) -> None:
    csv_path = _results(tmp_path / "run")
    odd = csv_path.rename(csv_path.with_name("report.html"))
    before = odd.read_bytes()
    main(["--runtime-result", str(odd), "--plain"])
    assert odd.read_bytes() == before and len(_reports()) == 1


def test_a_page_with_no_free_place_is_skipped(tmp_path: Path, capsys) -> None:
    project = _project(tmp_path)
    main(["scan", str(project), "--plain"])
    page = _reports()[0]
    capsys.readouterr()
    assert main(["scan", str(project), "--format", "json", "--output", str(page)]) == 0
    assert json.loads(page.read_text(encoding="utf-8"))["scan_target"]
    assert "is a file of this run" in capsys.readouterr().err


def test_a_missing_home_folder_never_changes_the_exit_code(
    tmp_path: Path, capsys, monkeypatch
) -> None:
    def no_home() -> Path:
        raise RuntimeError("Could not determine home directory.")

    project, csv_path = _project(tmp_path), _results(tmp_path / "run")
    monkeypatch.setattr(Path, "home", no_home)
    assert main(["scan", str(project), "--fail-on", "high", "--plain"]) == 1
    assert "Warning: could not write the HTML report" in capsys.readouterr().err
    main(["--runtime-result", str(csv_path), "--plain"])  # the sibling needs no home folder
    assert (csv_path.parent / "report.html").is_file()


@pytest.mark.parametrize("output_format", ["html", "json"])
def test_a_report_stdout_cannot_take_exits_2(
    tmp_path: Path, capsys, monkeypatch, output_format: str
) -> None:
    class Full(io.StringIO):
        def write(self, text: str) -> int:
            raise OSError(28, "No space left on device")

    csv_path = _results(tmp_path / "run")
    monkeypatch.setattr("sys.stdout", Full())
    assert main(["--runtime-result", str(csv_path), "--format", output_format]) == 2
    assert f"could not write the {output_format} report to stdout" in capsys.readouterr().err


@pytest.mark.parametrize("combined", [False, True])
def test_a_runtime_json_file_is_private_and_whole(tmp_path: Path, combined: bool) -> None:
    csv_path, output = _results(tmp_path / "run"), tmp_path / "out.json"
    scope = ["scan", str(_project(tmp_path))] if combined else []
    main([*scope, "--runtime-result", str(csv_path), "--format", "json", "--output", str(output)])
    json.loads(output.read_text(encoding="utf-8"))
    assert not list(tmp_path.glob(".agent-latch-*"))
    if os.name == "posix":
        assert stat.S_IMODE(output.stat().st_mode) == 0o600


def test_json_on_stdout_is_utf8_whatever_the_console(
    tmp_path: Path, capfdbinary: pytest.CaptureFixture[bytes]
) -> None:
    csv_path = _results(tmp_path / "run", [{"order": "1", "gate_id": "GATEX", "result": {
        "gate_id": "GATEX", "status": "ok", "findings": [
            {"rule_id": "GATEX-001", "outcome": "FAIL", "severity": "low", "message": "\u2192 \u65e5"},
        ]}}])
    main(["--runtime-result", str(csv_path), "--format", "json"])
    raw = capfdbinary.readouterr().out
    assert "\u2192 \u65e5".encode() in raw
    json.loads(raw.decode("utf-8"))


def test_undecodable_file_names_do_not_break_the_page(tmp_path: Path) -> None:
    from agent_latch.html_report import _keyed_name

    document = build_assessment(_static("bad \udc80 name"), None)
    page = render_html(document)
    page.encode("utf-8")
    assert json.loads(_data_block(page)) == document
    key = tmp_path / "ordinary"
    digest = hashlib.sha256(str(key.resolve()).encode("utf-8")).hexdigest()[:8]
    assert _keyed_name("x", key) == f"x-{digest}.html"  # existing pages keep their name


def test_a_runtime_source_path_is_shortened_and_keeps_its_line(tmp_path: Path) -> None:
    path = (tmp_path / "pkg" / "tool.py").as_posix()
    row = {"location": f"{path}:4:2", "source": {"path": path, "line": 4, "column": 2}}
    shared = shareable({"static": None, "runtime": {"findings": [row]}})
    assert shared["runtime"]["findings"][0] == {
        "location": "tool.py:4:2", "source": {"path": "tool.py", "line": 4, "column": 2},
    }


def test_the_manifest_endpoint_never_carries_a_credential(tmp_path: Path) -> None:
    project = _project(tmp_path)
    secret = "s3cr3t-value"
    (project / "agent-manifest.yaml").write_text(
        "name: demo\ntools:\n"
        f"  - name: a\n    endpoint: https://user:{secret}@a.example:8443/{secret}?key={secret}\n"
        f"  - name: b\n    url: b.example/{secret}\n"
        f"  - name: c\n    server: run --token {secret}\n",
        encoding="utf-8",
    )
    main(["scan", str(project), "--plain"])
    page = _reports()[0].read_text(encoding="utf-8")
    assert secret not in page
    evidence = [f["evidence"] for f in json.loads(_data_block(page))["static"]["findings"]
                if f["rule_id"].endswith("MAN003")]
    assert [text.split("; auth")[0] for text in evidence] == [
        "tool 'a' endpoint: https://a.example:8443", "tool 'b' url: b.example",
        "tool 'c' server: <not shown>",
    ]
