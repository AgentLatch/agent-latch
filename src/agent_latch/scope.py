"""Tool argument scoping checks that work from source code alone (gate ALR17).

A function exposed to the model as a tool is called with arguments the model chose, and the model
can be steered by anything it reads. Two things go wrong when such an argument reaches an
operation without a limit:

- ALR17-S01: the argument is used as the URL of an outbound request, with no host allowlist and
  no private-address check, so the agent can be pointed at internal services or a cloud metadata
  endpoint (server-side request forgery).
- ALR17-S02: the argument is used as a file path, with no containment check, so ``../`` or an
  absolute path reaches files outside the folder the tool was meant to serve (path traversal).

                                 (ASI02 Tool Misuse and Exploitation; ASI03 Identity and Privilege Abuse)

The tool detection is shared with AG004 (`agent_code._ToolAnalysis`), which finds decorated tools,
`BaseTool` subclasses and functions handed to agent factories. Taint is deliberately small: the
tool's own parameters, and variables assigned from an expression that uses them, inside that
function and one level of same-file helpers. Single-file, name-based heuristics over the AST.
Nothing is imported or executed.

Known blind spots: a guard that lives in another file or a wrapper (the check is not seen, so the
tool is reported); a guard that only looks like one (a function named ``is_allowed`` that does
nothing silences the finding, as an approval call silences AG004); arguments passed through
objects, dictionaries or ``**kwargs``; URLs read from a config file; DNS rebinding and redirects,
which a source check cannot see.
"""

from __future__ import annotations

import ast
import re
from collections.abc import Iterable, Mapping, Sequence

from agent_latch.astutil import walk
from agent_latch.findings import Finding

# Finding(...) calls below spell the rule ID and categories as literals, because a test reads them
# from the source and checks them against owasp.RULE_CATEGORIES.

_FunctionNode = ast.FunctionDef | ast.AsyncFunctionDef
Tool = tuple[str, ast.AST, list[_FunctionNode]]

# Parameters the framework fills in, not the model.
_FRAMEWORK_PARAMS = {"self", "cls", "run_manager", "callbacks", "config", "runtime", "ctx", "context"}

_HTTP_LIBRARIES = ("requests.", "httpx.", "urllib.request.", "urllib3.", "aiohttp.")
_HTTP_METHODS = {
    "get", "post", "put", "patch", "delete", "head", "options", "request", "stream", "urlopen",
    "fetch", "goto",
}
_CLIENT_NAME = re.compile(r"(?i)session|client|http")
_URL_LOADERS = {
    "WebBaseLoader", "AsyncHtmlLoader", "UnstructuredURLLoader", "RecursiveUrlLoader",
    "SeleniumURLLoader", "PlaywrightURLLoader", "AsyncChromiumLoader",
}
_URL_KEYWORDS = {"url", "urls", "uri", "web_path", "web_paths", "endpoint", "link"}
# A constant that already fixes the host: "https://api.example.com/..." followed by a delimiter.
# "{" and "%" are excluded from the host: they are placeholders ("https://{}/x".format(v),
# "https://%s/x" % v), so the value fills in the host and the model chooses it.
_FIXED_HOST = re.compile(r"^https?://[^/?#{}%\s]+[/?#]", re.IGNORECASE)
_URL_GUARD_CALL = re.compile(
    r"(?i)allow|whitelist|safe_?url|ssrf|private|is_global|is_loopback|is_internal|"
    r"valid(?:ate)?_?(?:url|host|domain|address)|check_?(?:url|host)|ipaddress|getaddrinfo|"
    r"gethostbyname"
)
_URL_GUARD_NAME = re.compile(r"(?i)^(?:allowed|allowlist|whitelist|safe|trusted)_?(?:hosts?|domains?|urls?)$")
_HOST_ATTRS = {"hostname", "netloc", "host"}

_FILE_METHODS_READ = {"read_text", "read_bytes", "open", "iterdir", "glob", "rglob"}
_FILE_METHODS_WRITE = {"write_text", "write_bytes", "unlink", "mkdir", "touch", "rmdir"}
_FILE_CALLS = {
    "os.listdir", "os.scandir", "os.walk", "shutil.copy", "shutil.copyfile", "shutil.copy2",
    "shutil.copytree", "shutil.move", "shutil.make_archive", "send_file",
}
_FILE_WRITE_CALLS = {"shutil.move", "shutil.copy", "shutil.copyfile", "shutil.copy2",
                     "shutil.copytree"}
_PATH_GUARD_CALL = re.compile(
    r"(?i)relative_to|commonpath|secure_filename|safe_join|basename|samefile|within|inside|"
    r"contain|sandbox|safe_?path|valid(?:ate)?_?path|check_?path|allowed_?path|is_allowed|jail|"
    r"chroot"
)
_RESOLVERS = {"resolve", "realpath", "abspath"}


def _straight_line(body: list[ast.stmt]) -> set[int]:
    """Statements that always run when the function does: its body, and ``with`` blocks in it."""
    ids: set[int] = set()
    for statement in body:
        ids.add(id(statement))
        if isinstance(statement, ast.With | ast.AsyncWith):
            ids |= _straight_line(statement.body)
    return ids


def _dotted(node: ast.AST | None) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = _dotted(node.value)
        return f"{base}.{node.attr}" if base else node.attr
    if isinstance(node, ast.Call):
        return _dotted(node.func)
    return ""


def _last(name: str) -> str:
    return name.rsplit(".", 1)[-1]


def _names(node: ast.AST | None) -> set[str]:
    if node is None:
        return set()
    return {item.id for item in ast.walk(node) if isinstance(item, ast.Name)}


def _leading_constant(node: ast.AST | None) -> str | None:
    """The literal text a string expression starts with, if it starts with one."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.JoinedStr) and node.values:
        return _leading_constant(node.values[0])
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add | ast.Mod):
        return _leading_constant(node.left)
    if (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "format"
    ):
        return _leading_constant(node.func.value)
    return None


def _host_is_fixed(node: ast.AST | None) -> bool:
    text = _leading_constant(node)
    return bool(text and _FIXED_HOST.match(text))


class _Scope:
    """Parameters and the variables derived from them for one tool, across its bodies."""

    def __init__(self, bodies: Sequence[_FunctionNode], helpers: Mapping[str, _FunctionNode]) -> None:
        self.functions: list[_FunctionNode] = []
        queue = [(body, 0) for body in bodies]
        seen: set[int] = set()
        while queue:
            function, depth = queue.pop()
            if id(function) in seen:
                continue
            seen.add(id(function))
            self.functions.append(function)
            if depth < 1:
                for node in walk(function):
                    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                        helper = helpers.get(node.func.id)
                        if helper is not None:
                            queue.append((helper, depth + 1))
        self.params: set[str] = set()
        for body in bodies:
            arguments = body.args
            for arg in [*arguments.posonlyargs, *arguments.args, *arguments.kwonlyargs]:
                if arg.arg not in _FRAMEWORK_PARAMS:
                    self.params.add(arg.arg)
        # Variables assigned from an expression that uses a parameter.
        # variable -> the tool parameter it came from, so a report names the real argument.
        self.tainted: dict[str, str] = {name: name for name in self.params}
        for _ in range(2):
            for function in self.functions:
                for node in walk(function):
                    self._assign(node)
        # Where each name is assigned, and whether the value leaves the host to the model. Taint is
        # a property of the whole function, but "the host is fixed" depends on which assignment
        # reaches a use, so it is looked up by position (see host_fixed_at).
        self._events: dict[tuple[int, str], list[tuple[tuple[int, int], bool, bool]]] = {}
        for function in self.functions:
            straight = _straight_line(function.body)
            for node in walk(function):
                self._record_events(function, node, straight)

    def _assign(self, node: ast.AST) -> None:
        if isinstance(node, ast.Assign):
            targets, value = node.targets, node.value
        elif (
            isinstance(node, ast.AnnAssign) and node.value is not None
        ) or isinstance(node, ast.NamedExpr):
            targets, value = [node.target], node.value
        else:
            return
        used = _names(value) & self.tainted.keys()
        if not used:
            return
        origin = self.tainted[min(used)]
        for target in targets:
            if isinstance(target, ast.Name):
                self.tainted[target.id] = origin

    def _record_events(self, function: _FunctionNode, node: ast.AST, straight: set[int]) -> None:
        """Note each assignment to a plain name: where it ends, if the host stays fixed, and if it
        replaces the old value (an unconditional plain assignment) or only adds a possibility."""
        if isinstance(node, ast.Assign):
            targets: list[ast.expr] = list(node.targets)
            safe = self._host_safe(node.value)
        elif isinstance(node, ast.AnnAssign) and node.value is not None or isinstance(node, ast.NamedExpr):
            targets, safe = [node.target], self._host_safe(node.value)
        elif isinstance(node, ast.AugAssign | ast.For | ast.AsyncFor):
            # Appended to or re-bound from something else: never treated as a fixed host.
            targets, safe = [node.target], False
        elif isinstance(node, ast.withitem) and node.optional_vars is not None:
            targets, safe = [node.optional_vars], False
        else:
            return
        end = (getattr(node, "end_lineno", None) or getattr(node, "lineno", 0),
               getattr(node, "end_col_offset", None) or getattr(node, "col_offset", 0))
        replaces = id(node) in straight and isinstance(node, ast.Assign | ast.AnnAssign)
        for target in targets:
            for name in ast.walk(target):
                if isinstance(name, ast.Name):
                    self._events.setdefault((id(function), name.id), []).append(
                        (end, safe, replaces and isinstance(target, ast.Name))
                    )

    def _host_safe(self, value: ast.AST) -> bool:
        """The value cannot let the model choose a host: a fixed-host URL or nothing tainted."""
        return _host_is_fixed(value) or not (_names(value) & self.tainted.keys())

    def host_fixed_at(self, function: _FunctionNode, name: str, use: ast.AST) -> bool:
        """True when the host in ``name`` is fixed where ``use`` happens.

        Only assignments before the use count, so a later safe assignment never clears an earlier
        request. An unconditional ``name = ...`` replaces what came before it. An assignment in a
        branch, loop or ``+=`` only adds a possibility, so it must be host-safe too. A name that
        no unconditional assignment has set (a parameter) is not fixed.
        """
        position = (getattr(use, "lineno", 0), getattr(use, "col_offset", 0))
        earlier = sorted(
            (item for item in self._events.get((id(function), name), ()) if item[0] <= position),
            key=lambda item: item[0],
        )
        last_replacing = max((i for i, item in enumerate(earlier) if item[2]), default=None)
        if last_replacing is None:
            return False
        return all(safe for _, safe, _ in earlier[last_replacing:])

    def uses_parameter(self, node: ast.AST | None) -> str | None:
        """The tool parameter a tainted variable in the expression came from, if any."""
        used = _names(node) & self.tainted.keys()
        if not used:
            return None
        direct = used & self.params
        return min(direct) if direct else self.tainted[min(used)]

    def calls(self) -> Iterable[ast.Call]:
        for function in self.functions:
            for node in walk(function):
                if isinstance(node, ast.Call):
                    yield node

    def function_calls(self) -> Iterable[tuple[_FunctionNode, ast.Call]]:
        for function in self.functions:
            for node in walk(function):
                if isinstance(node, ast.Call):
                    yield function, node

    def call_names(self) -> set[str]:
        return {_last(_dotted(call.func)) for call in self.calls()}

    def mentions(self, pattern: re.Pattern[str]) -> bool:
        for function in self.functions:
            for node in walk(function):
                if isinstance(node, ast.Name) and pattern.match(node.id):
                    return True
        return False

    def compares_host(self) -> bool:
        for function in self.functions:
            for node in walk(function):
                if isinstance(node, ast.Compare) and any(
                    isinstance(part, ast.Attribute) and part.attr in _HOST_ATTRS
                    for part in ast.walk(node)
                ):
                    return True
        return False

    def compares_dotdot(self) -> bool:
        for function in self.functions:
            for node in walk(function):
                if isinstance(node, ast.Compare) and any(
                    isinstance(part, ast.Constant) and part.value == ".."
                    for part in ast.walk(node)
                ):
                    return True
        return False


# ---------------------------------------------------------------- ALR17-S01: URL from a parameter


def _url_argument(call: ast.Call) -> ast.expr | None:
    for keyword in call.keywords:
        if keyword.arg in _URL_KEYWORDS:
            return keyword.value
    return call.args[0] if call.args else None


def _is_request_call(call: ast.Call) -> bool:
    callee = _dotted(call.func)
    last = _last(callee)
    if last in _URL_LOADERS:
        return True
    if last == "urlopen":
        return True
    if last not in _HTTP_METHODS:
        return False
    if callee.startswith(_HTTP_LIBRARIES):
        return True
    receiver = callee.rsplit(".", 1)[0] if "." in callee else ""
    return bool(receiver) and bool(_CLIENT_NAME.search(receiver))


def _url_guarded(scope: _Scope) -> bool:
    return (
        any(_URL_GUARD_CALL.search(name) for name in scope.call_names())
        or scope.mentions(_URL_GUARD_NAME)
        or scope.compares_host()
    )


def _ssrf_findings(name: str, node: ast.AST, scope: _Scope, path: str) -> list[Finding]:
    if _url_guarded(scope):
        return []
    for function, call in scope.function_calls():
        if not _is_request_call(call):
            continue
        argument = _url_argument(call)
        if argument is None or _host_is_fixed(argument):
            continue
        if isinstance(argument, ast.Name) and scope.host_fixed_at(function, argument.id, argument):
            continue
        parameter = scope.uses_parameter(argument)
        if parameter is None:
            continue
        callee = _dotted(call.func) or "request"
        return [
            Finding(
                rule_id="ALR17-S01",
                title="Tool fetches a model-chosen URL without host restrictions",
                severity="medium",
                message=(
                    f"Tool '{name}' sends an outbound request to a URL built from the model's "
                    f"argument '{parameter}', and no host allowlist or private-address check was "
                    "found. Anything the model reads can steer it to internal services or a cloud "
                    "metadata endpoint (server-side request forgery). Allow only expected hosts, "
                    "resolve the address and reject loopback, private and link-local ranges, and "
                    "do not follow redirects blindly."
                ),
                path=path,
                line=call.lineno,
                column=call.col_offset + 1,
                owasp=("ASI02", "ASI03"),
                confidence="medium",
                evidence=f"tool '{name}' passes parameter '{parameter}' to {callee}(); no host check",
            )
        ]
    return []


# ---------------------------------------------------------------- ALR17-S02: path from a parameter


def _open_is_write(call: ast.Call) -> bool:
    mode = next((kw.value for kw in call.keywords if kw.arg == "mode"), None)
    if mode is None and len(call.args) > 1:
        mode = call.args[1]
    return (
        isinstance(mode, ast.Constant)
        and isinstance(mode.value, str)
        and bool(set(mode.value) & set("wax+"))
    )


def _file_operation(call: ast.Call, scope: _Scope) -> tuple[str, str, bool] | None:
    """(tainted name, evidence, writes) when the call reaches a file with a model-chosen path."""
    callee = _dotted(call.func)
    last = _last(callee)
    if callee == "open" and call.args:
        parameter = scope.uses_parameter(call.args[0])
        if parameter:
            return parameter, "open()", _open_is_write(call)
    if callee in _FILE_CALLS and call.args:
        for argument in call.args:
            parameter = scope.uses_parameter(argument)
            if parameter:
                return parameter, f"{callee}()", callee in _FILE_WRITE_CALLS
    if (
        isinstance(call.func, ast.Attribute)
        and last in _FILE_METHODS_READ | _FILE_METHODS_WRITE
    ):
        parameter = scope.uses_parameter(call.func.value)
        if parameter:
            return parameter, f".{last}()", last in _FILE_METHODS_WRITE
    if last.endswith("Loader") and last not in _URL_LOADERS and call.args:
        parameter = scope.uses_parameter(call.args[0])
        if parameter:
            return parameter, f"{last}()", False
    return None


def _ends_with_separator(node: ast.AST) -> bool:
    """The prefix is closed by a path separator: BASE + os.sep, BASE + "/", f"{BASE}/", join(BASE, "")."""
    if isinstance(node, ast.Constant):
        return isinstance(node.value, str) and node.value.endswith(("/", "\\"))
    if isinstance(node, ast.Attribute | ast.Name):
        return _last(_dotted(node)) == "sep"
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        return _ends_with_separator(node.right)
    if isinstance(node, ast.JoinedStr) and node.values:
        tail = node.values[-1]
        return _ends_with_separator(tail.value if isinstance(tail, ast.FormattedValue) else tail)
    if isinstance(node, ast.Call) and _last(_dotted(node.func)) == "join" and node.args:
        final = node.args[-1]
        return isinstance(final, ast.Constant) and final.value == ""
    return False


def _path_guarded(scope: _Scope) -> bool:
    names = scope.call_names()
    if any(_PATH_GUARD_CALL.search(name) for name in names):
        return True
    if names & _RESOLVERS and any(
        _last(_dotted(call.func)) == "startswith" and call.args and _ends_with_separator(call.args[0])
        for call in scope.calls()
    ):
        # str(path.resolve()).startswith(str(BASE) + os.sep). A bare startswith(BASE) is not
        # containment: "/srv/data-other" starts with "/srv/data".
        return True
    return scope.compares_dotdot()


def _path_findings(name: str, node: ast.AST, scope: _Scope, path: str) -> list[Finding]:
    if _path_guarded(scope):
        return []
    # Look at every unrestricted operation, then report the worst one: a tool that reads a path
    # and later writes it is a write-capable tool, whichever call comes first.
    operations = [
        (call, operation)
        for call in scope.calls()
        if (operation := _file_operation(call, scope)) is not None
    ]
    if not operations:
        return []
    call, (parameter, evidence, writes) = next(
        (item for item in operations if item[1][2]), operations[0]
    )
    return [
        Finding(
            rule_id="ALR17-S02",
            title="Tool reads or writes a model-chosen path without a containment check",
            severity="high" if writes else "medium",
            message=(
                f"Tool '{name}' {'writes to' if writes else 'reads'} a file path built from "
                f"the model's argument '{parameter}', and no containment check was found. "
                "A path such as ../../.ssh/id_rsa or an absolute path can leave the folder "
                "the tool was meant to serve. Resolve the path (Path.resolve()) and require "
                "it to be inside an allowed base folder (is_relative_to), and note that "
                "os.path.join does not stop an absolute path."
            ),
            path=path,
            line=call.lineno,
            column=call.col_offset + 1,
            owasp=("ASI02", "ASI03"),
            confidence="medium",
            evidence=f"tool '{name}' passes parameter '{parameter}' to {evidence}; no path check",
        )
    ]


def scan_tool_scope(
    tools: Iterable[Tool], helpers: Mapping[str, _FunctionNode], path: str
) -> list[Finding]:
    """ALR17-S01 and ALR17-S02 for the model-exposed tools of one file."""
    findings: list[Finding] = []
    for name, node, bodies in tools:
        scope = _Scope(bodies, helpers)
        if not scope.params:
            continue
        findings.extend(_ssrf_findings(name, node, scope, path))
        findings.extend(_path_findings(name, node, scope, path))
    return findings
