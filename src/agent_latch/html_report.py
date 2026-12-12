"""The HTML report: one self-contained file that shows an ``agentlatch.assessment/1`` document.

The page is ``templates/report.html``. Its style and script are inline, it loads nothing from the
network, and a Content-Security-Policy built from the hashes of that style and script allows
nothing else to run or load (``default-src 'none'``). The document is embedded as JSON in a
``<script type="application/json">`` block with ``<``, ``>``, ``&``, U+2028 and U+2029 escaped, so
text from the scanned project can never close the block; the page writes every value with
``textContent``.

Where the file goes (``agent-latch`` writes one on every report run unless ``--no-html``):

- a static scan: ``~/agent-latch/reports/<target>-<hash>.html``, one file per target, overwritten;
- a runtime or combined report: ``report.html`` beside the runtime results file.

A default location is never inside the scanned project: when it would be, the runtime report
falls back to the reports folder, and a location still inside the project is not written. The
file is written atomically with mode ``0600``, and absolute paths in the document are cut down to
names first, so the page does not carry the user's folder layout.
"""

from __future__ import annotations

import base64
import contextlib
import copy
import hashlib
import json
import os
import re
from collections.abc import Iterable, Mapping
from importlib import resources
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Any

from agent_latch.report import escape_surrogates, write_private

DATA_TOKEN = "__AGENTLATCH_REPORT_DATA__"
CSP_TOKEN = "__AGENTLATCH_CSP__"
_ESCAPES = {
    "<": "\\u003c",
    ">": "\\u003e",
    "&": "\\u0026",
    " ": "\\u2028",
    " ": "\\u2029",
}


def template() -> str:
    return resources.files("agent_latch").joinpath("templates/report.html").read_text(
        encoding="utf-8"
    )


def embed_json(document: Mapping[str, Any]) -> str:
    """JSON that is safe inside a script block: no character in it can end the block."""
    text = escape_surrogates(json.dumps(document, ensure_ascii=False, separators=(",", ":")))
    return re.sub("[<>&  ]", lambda match: _ESCAPES[match.group()], text)


def _sha256(text: str) -> str:
    return "sha256-" + base64.b64encode(hashlib.sha256(text.encode("utf-8")).digest()).decode()


def _inline_blocks(page: str, tag: str) -> list[str]:
    """The text of every bare ``<tag>`` block in our own template. The data block has a type
    attribute, so it is not one of them."""
    return [part.split(f"</{tag}>", 1)[0] for part in page.split(f"<{tag}>")[1:]]


def content_security_policy(page: str) -> str:
    styles = [_sha256(text) for text in _inline_blocks(page, "style")]
    scripts = [_sha256(text) for text in _inline_blocks(page, "script")]
    if len(styles) != 1 or len(scripts) != 1:
        raise ValueError("the report template must hold exactly one <style> and one <script>")
    return (
        f"default-src 'none'; style-src '{styles[0]}'; script-src '{scripts[0]}'; "
        "img-src data:; base-uri 'none'; form-action 'none'"
    )


def render_html(document: Mapping[str, Any]) -> str:
    """The report page for one assessment document."""
    page = template()
    if page.count(DATA_TOKEN) != 1 or page.count(CSP_TOKEN) != 1:
        raise ValueError("the report template must hold each placeholder exactly once")
    # The policy is filled in before the data, so text in the data is never read as a token.
    page = page.replace(CSP_TOKEN, content_security_policy(page), 1)
    return page.replace(DATA_TOKEN, embed_json(document), 1)


REPORT_NAME = "report.html"
_UNSAFE_NAME = re.compile(r"[^A-Za-z0-9._-]+")
_ABSOLUTE = re.compile(r"^(?:[A-Za-z]:[\\/]|[\\/])")
_LINE_TAIL = re.compile(r"(?::\d+){1,2}$")


def reports_dir() -> Path:
    return Path.home() / "agent-latch" / "reports"


def _inside(path: Path, folder: Path) -> bool:
    try:
        path.resolve().relative_to(folder.resolve())
    except (OSError, ValueError):
        return False
    return True


def _name(text: str) -> str:
    return _UNSAFE_NAME.sub("_", text).strip("._")[:60] or "report"


def _keyed_name(label: str, key: Path) -> str:
    # fsencode, not utf-8: a path may hold bytes that are not valid UTF-8.
    digest = hashlib.sha256(os.fsencode(key.resolve())).hexdigest()[:8]
    return f"{_name(label)}-{digest}.html"


def _same_file(first: Path, second: Path) -> bool:
    try:
        return first.resolve() == second.resolve() or first.samefile(second)
    except (OSError, ValueError):  # one of them does not exist
        return False


def _candidates(target: Path | None, results: Path | None) -> Iterable[Path]:
    """Default places in order of preference, worked out one at a time: the home folder is looked
    up only when the place beside the results cannot be used."""
    if results is not None:
        yield results.parent / REPORT_NAME
        yield reports_dir() / _keyed_name(results.parent.name or "runtime", results)
    elif target is not None:
        yield reports_dir() / _keyed_name(target.name or "project", target)


def default_path(
    target: Path | None, results: Path | None, avoid: Iterable[Path] = ()
) -> Path | None:
    """Where the report goes by default, or None when no choice can be used.

    ``target`` is the scanned project (None for a runtime report without one) and ``results``
    the runtime results file (None for a static scan). A place inside the project is never used,
    nor is a file in ``avoid``: the run's own inputs and its ``--output``. Raises RuntimeError
    when the home folder is needed and cannot be found."""
    taken = list(avoid)
    for candidate in _candidates(target, results):
        if target is not None and _inside(candidate.parent, target):
            continue
        if not any(_same_file(candidate, path) for path in taken):
            return candidate
    return None


def _short_path(value: Any, keep: int = 1) -> Any:
    """An absolute path cut to its last ``keep`` parts (with any ``:line`` tail kept)."""
    if not isinstance(value, str) or not _ABSOLUTE.match(value):
        return value
    tail = _LINE_TAIL.search(value)
    head = value[: tail.start()] if tail else value
    parts = PureWindowsPath(head).parts if "\\" in head or ":" in head[:3] else PurePosixPath(head).parts
    short = "/".join(part for part in parts[-keep:] if part not in ("/", "\\"))
    return short + (tail.group() if tail else "")


def _relative_to(value: Any, base: Any) -> Any:
    if not isinstance(value, str) or not isinstance(base, str):
        return _short_path(value)
    try:
        return Path(value).resolve().relative_to(Path(base).resolve()).as_posix()
    except (OSError, ValueError):
        return _short_path(value)


def _known_folders(doc: Mapping[str, Any]) -> list[tuple[str, str]]:
    """The folders of the paths this run named, plus the working folder and home, each paired
    with what replaces it in free text. Longest first, so a deeper folder wins."""
    static = doc.get("static") if isinstance(doc.get("static"), dict) else {}
    runtime = doc.get("runtime") if isinstance(doc.get("runtime"), dict) else {}
    store = runtime.get("event_store") if isinstance(runtime.get("event_store"), dict) else {}
    trail = runtime.get("audit_trail") if isinstance(runtime.get("audit_trail"), dict) else {}
    named = [static.get("scan_target"), static.get("manifest"), runtime.get("results_file"),
             trail.get("ledger"), store.get("path")]
    folders: dict[str, str] = {}

    def add(folder: Path, replacement: str) -> None:
        for form in {str(folder), folder.as_posix()}:
            if len(form) > 3:  # never a drive or filesystem root
                folders.setdefault(form, replacement)

    for value in named:
        if isinstance(value, str) and value:
            try:
                path = Path(value).absolute()
            except (OSError, ValueError):
                continue
            add(path.parent, "")
    add(Path.cwd(), "")
    with contextlib.suppress(RuntimeError):  # no home folder: nothing of it to remove
        add(Path.home(), "~")
    return sorted(folders.items(), key=lambda item: len(item[0]), reverse=True)


def _scrub_text(text: str, folders: list[tuple[str, str]]) -> str:
    for folder, replacement in folders:
        if folder not in text:
            continue
        for separator in ("\\", "/"):
            text = text.replace(folder + separator, replacement + "/" if replacement else "")
        text = text.replace(folder, replacement or PurePosixPath(folder.replace("\\", "/")).name)
    return text


def _scrub(value: Any, folders: list[tuple[str, str]]) -> Any:
    if isinstance(value, str):
        return _scrub_text(value, folders)
    if isinstance(value, list):
        return [_scrub(item, folders) for item in value]
    if isinstance(value, dict):
        return {key: _scrub(item, folders) for key, item in value.items()}
    return value


# An absolute path inside a sentence: a drive path, or a POSIX path of two or more parts that does
# not follow a word character or ``:`` (so the path of a URL is left alone).
_PATH_IN_TEXT = re.compile(
    r"(?:(?<![\w])[A-Za-z]:[\\/]|(?<![\w:/.~])/(?=[^\s/]+/))[^\s'\"<>|*?,;()]+"
)


def _short_paths_in(text: Any) -> Any:
    if not isinstance(text, str):
        return text
    return _PATH_IN_TEXT.sub(lambda match: _short_path(match.group()) or match.group(), text)


def _scrub_operator_text(doc: dict[str, Any]) -> None:
    """Verdicts, coverage notes and gate details are written by AgentLatch about the operator's
    own files (an anchor, a trace, a plugin), not taken from the scanned project, so any absolute
    path in them is cut to its name. Findings are left alone: their evidence quotes the project."""
    runtime = doc.get("runtime")
    if isinstance(runtime, dict):
        store = runtime.get("event_store") if isinstance(runtime.get("event_store"), dict) else {}
        for trail in (runtime.get("audit_trail"), store.get("verification")):
            if isinstance(trail, dict):
                trail["headline"] = _short_paths_in(trail.get("headline"))
                for issue in trail.get("issues") or []:
                    if isinstance(issue, dict):
                        issue["detail"] = _short_paths_in(issue.get("detail"))
        if store:
            store["unsealed_reason"] = _short_paths_in(store.get("unsealed_reason"))
        runtime["gate_coverage_problem"] = _short_paths_in(runtime.get("gate_coverage_problem"))
        runtime["gate_coverage_summary"] = [
            _short_paths_in(line) for line in runtime.get("gate_coverage_summary") or []
        ]
        coverage = runtime.get("gate_coverage")
        if isinstance(coverage, dict):
            for gate in coverage.get("gates") or []:
                if isinstance(gate, dict):
                    gate["detail"] = _short_paths_in(gate.get("detail"))
    for gate in doc.get("gates") or []:
        if isinstance(gate, dict):
            for side in ("static", "runtime"):
                if isinstance(gate.get(side), dict):
                    gate[side]["detail"] = _short_paths_in(gate[side].get("detail"))


def shareable(document: Mapping[str, Any]) -> dict[str, Any]:
    """A copy of the document without the absolute paths AgentLatch knows: the scan target becomes its folder
    name, the manifest a path inside it, and runtime files their run folder and name. Free text
    (messages, evidence, verdict details) loses the folders of the run's own paths, the working
    folder and the home folder, so an error that quotes a full path does not carry it."""
    folders = _known_folders(document)
    doc: dict[str, Any] = copy.deepcopy(dict(document))
    static = doc.get("static")
    if isinstance(static, dict):
        target = static.get("scan_target")
        static["manifest"] = _relative_to(static.get("manifest"), target)
        static["scan_target"] = _short_path(target)
    runtime = doc.get("runtime")
    if isinstance(runtime, dict):
        runtime["results_file"] = _short_path(runtime.get("results_file"), keep=2)
        trails = [runtime.get("audit_trail")]
        store = runtime.get("event_store")
        if isinstance(store, dict):
            store["path"] = _short_path(store.get("path"))
            trails.append(store.get("verification"))
        for trail in trails:
            if isinstance(trail, dict):
                trail["ledger"] = _short_path(trail.get("ledger"))
        other = runtime.get("other_results")
        rows = list(runtime.get("findings") or [])
        if isinstance(other, dict):
            rows += list(other.get("rows") or [])
        for row in rows:
            if isinstance(row, dict):
                row["location"] = _short_path(row.get("location"))
                if isinstance(row.get("source"), dict):
                    row["source"]["path"] = _short_path(row["source"].get("path"))
    doc = _scrub(doc, folders)
    _scrub_operator_text(doc)
    return doc


def write_html(document: Mapping[str, Any], path: Path) -> Path:
    """Write the report for ``document`` to ``path`` with mode 0600 and return the absolute path.

    The file appears whole or not at all, and a link planted at ``path`` is replaced, never
    followed (``report.write_private``)."""
    page = render_html(shareable(document))
    path = path.expanduser().absolute()
    write_private(page, path)
    return path
