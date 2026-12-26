"""Checks for JavaScript and TypeScript, mainly MCP servers. Needs the ``[js]`` extra (tree-sitter).

A first set, not parity with the Python rules:

- ALR06-S03: ``eval``, ``new Function`` or ``vm`` run on a value that is not a literal.
- ALR06-S04: ``child_process`` run through a shell with a command that is not a literal.
- ALR12-S02: TLS certificate checks switched off.
- ALR17-S03: an MCP tool fetches a URL taken from its arguments, with no host check.
- ALR17-S04: an MCP tool opens a path taken from its arguments, with no containment check.
- ALR04-S01: an MCP tool or parameter description that reads as instructions to the model.

Files are parsed, never run. Taint is deliberately small: the handler's first parameter, variables
assigned from it, and one level of same-file helpers. Every tree walk uses a stack, not recursion,
because the scanned file can be nested as deeply as its author likes.

Known blind spots: tools registered through a wrapper or another file, arguments carried in
objects or class fields, dynamic ``import()``, guards in another file (the tool is reported), and a
guard that only looks like one (it silences the finding).
"""

from __future__ import annotations

import importlib
from functools import cache
from typing import Any

from agent_latch.findings import Finding, demote_test_findings
from agent_latch.gates import alr04
from agent_latch.js_agent import agent_findings
from agent_latch.js_tree import (
    _FUNCTIONS,
    _arguments,
    _field,
    _File,
    _is_literal,
    _literal_text,
    _names,
    _property,
    _Scope,
    _text,
    _Tool,
    _unwrap,
)
from agent_latch.scan_coverage import ScanCoverage

# Finding(...) calls below spell the rule ID and categories as literals, because a test reads them
# from the source and checks them against owasp.RULE_CATEGORIES.

_GRAMMARS = {
    ".js": ("tree_sitter_javascript", "language"),
    ".mjs": ("tree_sitter_javascript", "language"),
    ".cjs": ("tree_sitter_javascript", "language"),
    ".jsx": ("tree_sitter_javascript", "language"),
    ".ts": ("tree_sitter_typescript", "language_typescript"),
    ".mts": ("tree_sitter_typescript", "language_typescript"),
    ".cts": ("tree_sitter_typescript", "language_typescript"),
    ".tsx": ("tree_sitter_typescript", "language_tsx"),
}
JS_SUFFIXES = frozenset(_GRAMMARS)
MAX_DESCRIPTION_CHARS = 8_000
_HTTP_VERBS = {"get", "post", "put", "patch", "delete", "head", "request"}
_FS_READ = {
    "readFile", "readdir", "createReadStream", "stat", "lstat", "access", "opendir", "open",
}
_FS_WRITE = {
    "writeFile", "appendFile", "createWriteStream", "unlink", "rm", "rmdir", "mkdir", "rename",
    "copyFile", "cp", "truncate", "chmod", "outputFile", "remove",
}
_FS_TWO_PATHS = {"rename", "copyFile", "cp"}
_DESCRIPTION_LAYERS = {alr04.MARKER, alr04.WORDING}


@cache
def _parser(suffix: str) -> Any:
    """A tree-sitter parser for the suffix, or None when the ``[js]`` extra is not installed."""
    module_name, function = _GRAMMARS[suffix]
    try:
        tree_sitter = importlib.import_module("tree_sitter")
        grammar = importlib.import_module(module_name)
        return tree_sitter.Parser(tree_sitter.Language(getattr(grammar, function)()))
    except (ImportError, AttributeError, ValueError, TypeError):
        return None


def available() -> bool:
    return _parser(".js") is not None and _parser(".ts") is not None


# ---------------------------------------------------------------- the checks


def _evidence(text: str) -> str:
    return text[:80]


def _finding_at(node: Any) -> tuple[int, int]:
    return node.start_point[0] + 1, node.start_point[1] + 1


def _code_findings(file: _File, path: str) -> list[Finding]:
    findings: list[Finding] = []
    for node in file.nodes:
        line, column = _finding_at(node)
        if node.type in ("call_expression", "new_expression"):
            callee = _field(node, "function") or _field(node, "constructor")
            name = file.resolve(callee)
            arguments = _arguments(node)
            if _runs_code(name, arguments):
                findings.append(Finding(
                    rule_id="ALR06-S03",
                    title="Code built from a value is run",
                    severity="high",
                    message=(
                        "eval, new Function or vm runs whatever text it is given, with the "
                        "server's own access. Parse the value or choose from fixed functions."
                    ),
                    path=path, line=line, column=column,
                    owasp=("ASI05", "ASI02"),
                    confidence="medium",
                    evidence=_evidence(name),
                ))
            if _runs_shell(name, arguments):
                findings.append(Finding(
                    rule_id="ALR06-S04",
                    title="Command built from a value runs in a shell",
                    severity="high",
                    message=(
                        "A shell reads ; | $() and more inside the command, so one value can run "
                        "another program. Use execFile or spawn with an argument list and no shell."
                    ),
                    path=path, line=line, column=column,
                    owasp=("ASI05", "ASI02"),
                    confidence="medium",
                    evidence=_evidence(name.removeprefix("child_process.")),
                ))
        elif _disables_tls(node):
            findings.append(Finding(
                rule_id="ALR12-S02",
                title="TLS certificate checks switched off",
                severity="high",
                message=(
                    "Anyone on the network path can read or change this traffic. Remove the "
                    "setting and trust the right certificate authority instead."
                ),
                path=path, line=line, column=column,
                owasp=("ASI02",),
                confidence="high",
                evidence=_evidence(_text(node)),
            ))
    return findings


def _runs_code(name: str, arguments: list[Any]) -> bool:
    if name in ("eval", "globalThis.eval", "window.eval") or name in (
        "vm.runInNewContext", "vm.runInThisContext", "vm.runInContext", "vm.Script",
        "vm.compileFunction",
    ):
        return bool(arguments) and not _is_literal(arguments[0])
    if name in ("setTimeout", "setInterval") and arguments:
        first = arguments[0]
        return first.type in ("template_string", "binary_expression", "string") and not _is_literal(
            first
        )
    if name == "Function":
        return any(not _is_literal(argument) for argument in arguments)
    return False


def _runs_shell(name: str, arguments: list[Any]) -> bool:
    module, _, method = name.rpartition(".")
    if module != "child_process" or not arguments:
        return False
    if method in ("exec", "execSync"):
        return not _is_literal(arguments[0])
    if method in ("spawn", "spawnSync", "execFile", "execFileSync"):
        shell = any(
            (value := _property(argument, "shell")) is not None and _text(value) != "false"
            for argument in arguments[1:]
        )
        return shell and not all(
            _is_literal(argument) for argument in arguments[:2]
            if argument.type not in ("object", *_FUNCTIONS)
        )
    return False


def _disables_tls(node: Any) -> bool:
    if node.type == "pair":
        key = _text(_field(node, "key")).strip("'\"")
        value = _unwrap(_field(node, "value"))
    elif node.type == "assignment_expression":
        target = _field(node, "left")
        member = _field(target, "property") or _field(target, "index")
        key = _text(member).strip("'\"")
        value = _unwrap(_field(node, "right"))
    else:
        return False
    if value is None:
        return False
    if key == "rejectUnauthorized":
        return value.type == "false"
    return key == "NODE_TLS_REJECT_UNAUTHORIZED" and _text(value).strip("'\"`") == "0"


def _tool_findings(file: _File, tool: _Tool, path: str) -> list[Finding]:
    scope = _Scope(file, tool.handler)
    findings: list[Finding] = []
    url_guarded: bool | None = None
    path_guarded: bool | None = None
    for node, name, arguments, tainted in scope.calls():
        if not arguments:
            continue
        line, column = _finding_at(node)
        url = _url_argument(name, arguments)
        if url is not None and _names(url) & tainted and not scope.host_is_fixed(url, tainted):
            url_guarded = scope.guards_url() if url_guarded is None else url_guarded
            if not url_guarded:
                findings.append(Finding(
                    rule_id="ALR17-S03",
                    title="Tool fetches a URL chosen by the model",
                    severity="high",
                    message=(
                        f"Tool {tool.name[:60]!r} requests a URL built from its arguments with no "
                        "host check, so the agent can be pointed at internal services or a cloud "
                        "metadata address. Allow only the hosts the tool needs."
                    ),
                    path=path, line=line, column=column,
                    owasp=("ASI02", "ASI03"),
                    confidence="medium",
                    evidence=_evidence(name),
                ))
        module, _, method = name.rpartition(".")
        base = method.removesuffix("Sync")
        if module != "fs" or base not in _FS_READ | _FS_WRITE:
            continue
        paths = arguments[:2] if base in _FS_TWO_PATHS else arguments[:1]
        if not any(_names(item) & tainted for item in paths):
            continue
        path_guarded = scope.guards_path() if path_guarded is None else path_guarded
        if not path_guarded:
            findings.append(Finding(
                rule_id="ALR17-S04",
                title="Tool opens a path chosen by the model",
                severity="high" if base in _FS_WRITE else "medium",
                message=(
                    f"Tool {tool.name[:60]!r} uses a path built from its arguments with no "
                    "containment check, so '../' or an absolute path reaches other files. Resolve "
                    "the path and require that it stays inside one folder."
                ),
                path=path, line=line, column=column,
                owasp=("ASI02", "ASI03"),
                confidence="medium",
                evidence=_evidence(name),
            ))
    return findings


def _url_argument(name: str, arguments: list[Any]) -> Any:
    module, _, method = name.rpartition(".")
    requests = (
        name in ("fetch", "globalThis.fetch", "axios", "got", "undici.fetch", "undici.request")
        or (module in ("axios", "got") and method in _HTTP_VERBS)
        or (module == "http" and method in ("get", "request"))
        or (method == "goto" and module != "")
    )
    if not requests:
        return None
    first = arguments[0]
    if first.type == "object":
        return _property(first, "url")
    return first


def _description_findings(
    file: _File, descriptions: list[tuple[Any, str]], path: str
) -> list[Finding]:
    findings: list[Finding] = []
    seen: set[int] = set()
    context = alr04.ToolContext("", None, None, {})
    for node, label in descriptions:
        node = _unwrap(node)
        if node is not None and node.type == "identifier":
            node = file.constants.get(_text(node))
        if node is None or node.start_byte in seen:
            continue
        seen.add(node.start_byte)
        text = _literal_text(node)[:MAX_DESCRIPTION_CHARS]
        if not text:
            continue
        scan = alr04.scan_tool({"name": "tool", "description": text}, context)
        reasons: dict[str, str] = {}
        for signal in scan.signals:
            family, rank, layer = alr04.SIGNALS[signal.name]
            heeded = layer in _DESCRIPTION_LAYERS and rank != alr04.LOW
            if heeded and reasons.get(family) != alr04.HIGH:
                reasons[family] = rank
        if not reasons:
            continue
        line, column = _finding_at(node)
        said = "; ".join(sorted(alr04.FAMILIES[family][1] for family in reasons))
        findings.append(Finding(
            rule_id="ALR04-S01",
            title="Instructions to the model in a tool description",
            severity="high" if alr04.HIGH in reasons.values() else "medium",
            message=(
                f"{label} {said}. The model reads it as part of its instructions. Describe what "
                "the tool does and nothing else."
            ),
            path=path, line=line, column=column,
            owasp=("ASI01", "ASI02", "ASI04"),
            confidence="medium",
            evidence=_evidence(", ".join(sorted(reasons))),
        ))
    return findings


def scan_javascript(
    relative: str, suffix: str, raw: bytes, coverage: ScanCoverage
) -> list[Finding]:
    """Findings for one JavaScript or TypeScript file. The caller has checked ``available()``."""
    parser = _parser(suffix)
    try:
        root = parser.parse(raw).root_node
        if root.has_error:
            # tree-sitter still returns what it could read, so check that, and say it is partial.
            coverage.unparsed_javascript(relative)
        file = _File(root)
        findings = _code_findings(file, relative)
        tools, descriptions = file.tools()
        if file.truncated:
            coverage.unparsed_javascript(relative)
        for tool in tools:
            findings.extend(_tool_findings(file, tool, relative))
        findings.extend(_description_findings(file, descriptions, relative))
        findings.extend(agent_findings(file, tools, relative))
    except (RecursionError, ValueError, MemoryError):
        coverage.unparsed_javascript(relative)
        return []
    unique = {(f.rule_id, f.line, f.column): f for f in findings}
    return demote_test_findings(list(unique.values()), relative)
