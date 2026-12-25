"""Human-oversight and runaway-loop checks that work from source code alone.

- AG006: human approval explicitly turned off, so the agent acts without confirmation
  (AutoGen human_input_mode="NEVER" with code execution, auto_approve=True,
  permission_mode="bypassPermissions" or "acceptEdits", require_approval="never", a Claude Agent
  SDK can_use_tool callback that always allows, ...). Options unpacked from a literal `**{...}`
  count too.
                                  (ASI09 Human-Agent Trust Exploitation; ASI02 / ASI05)
- AG007: an agent loop with no effective bound: max_iterations=None, a very high iteration
  or recursion limit, or `while True:` around an agent call with no way out.
                                  (ASI08 Cascading Failures)
- ALR07-S01: a Claude Agent SDK allowed_tools entry that pre-approves a whole tool or MCP server
  ("Bash", "Write", "Edit", "Bash(*)", "mcp__<server>__*", "mcp__<server>").
                                  (ASI02 Tool Misuse and Exploitation; ASI05)

Single-file, name-based heuristics over the AST. Nothing is imported or executed.
"""

from __future__ import annotations

import ast
from dataclasses import dataclass

from agent_latch.astutil import walk
from agent_latch.findings import Finding

# ---------------------------------------------------------------- shared helpers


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


def _literal(node: ast.AST | None) -> object:
    return node.value if isinstance(node, ast.Constant) else ...


def _options(call: ast.Call) -> list[tuple[str, ast.expr]]:
    """The call's named options: its keyword arguments, plus the string keys of a literal
    `**{...}` unpacked into it. A `**dict(...)` needs no unpacking: that dict() call is a call
    with keywords, so the rules already see it on its own."""
    options: list[tuple[str, ast.expr]] = []
    for keyword in call.keywords:
        if keyword.arg is not None:
            options.append((keyword.arg, keyword.value))
        elif isinstance(keyword.value, ast.Dict):
            options.extend(
                (key.value, value)
                for key, value in zip(keyword.value.keys, keyword.value.values)
                if isinstance(key, ast.Constant) and isinstance(key.value, str)
            )
    return options


# ---------------------------------------------------------------- AG006: approval disabled

# Keyword set to True turns off confirmation before tool or code execution.
_AUTO_APPROVE_KWARGS = {
    "auto_approve",
    "auto_approve_tools",
    "auto_confirm",
    "skip_approval",
    "skip_confirmation",
    "bypass_approval",
    "dangerously_skip_permissions",
    "yolo",
}
# Keyword whose string value says "never ask a human".
_APPROVAL_MODE_KWARGS = {"approval_mode", "approval_policy", "permission_mode", "require_approval"}
_NO_APPROVAL_VALUES = {"never", "none", "auto", "always_approve", "bypasspermissions", "full-auto", "yolo"}
# Claude Agent SDK permission modes that skip the human for part of the work, not all of it.
# They are reported at medium severity and say what still decides.
_PARTIAL_PERMISSION_MODES = {
    "acceptedits": "approves file creation, edits and deletion without asking a human.",
    "auto": "lets a model classifier, not a human, approve each tool call.",
}
# A can_use_tool callback may print or log before it answers; anything else counts as a check.
_LOG_METHODS = {"debug", "info", "warning", "warn", "error", "exception", "critical", "log"}


def _code_execution_enabled(options: list[tuple[str, ast.expr]]) -> bool:
    """AutoGen executes code unless code_execution_config is False or None."""
    for name, value in options:
        if name == "code_execution_config":
            return _literal(value) not in (False, None)
        if name == "code_executor":
            return _literal(value) is not None
    return False


def _allows(node: ast.AST | None) -> bool:
    """PermissionResultAllow(...): the Claude Agent SDK's "yes" from a can_use_tool callback."""
    if not isinstance(node, ast.Call) or _last(_dotted(node.func)) != "PermissionResultAllow":
        return False
    # updated_input=clean(tool_input) changes what runs, so the callback does restrict the call.
    return all(
        isinstance(keyword.value, (ast.Name, ast.Constant))
        for keyword in node.keywords
        if keyword.arg == "updated_input"
    )


def _is_log_call(node: ast.AST) -> bool:
    if not isinstance(node, ast.Call):
        return False
    return _dotted(node.func) == "print" or (
        isinstance(node.func, ast.Attribute) and node.func.attr in _LOG_METHODS
    )


def _always_allows(function: ast.FunctionDef | ast.AsyncFunctionDef | ast.Lambda) -> bool:
    """True if the callback can only say yes: a docstring, print or log calls, then
    `return PermissionResultAllow(...)`. Any other statement counts as a real check."""
    if isinstance(function, ast.Lambda):
        return _allows(function.body)
    body = function.body
    if body and isinstance(body[0], ast.Expr) and isinstance(_literal(body[0].value), str):
        body = body[1:]
    if not body or not (isinstance(body[-1], ast.Return) and _allows(body[-1].value)):
        return False
    return all(
        isinstance(statement, ast.Pass)
        or (isinstance(statement, ast.Expr) and _is_log_call(statement.value))
        for statement in body[:-1]
    )


@dataclass(frozen=True)
class _Callables:
    """The functions of one file that a can_use_tool value can name."""

    functions: dict[str, list[ast.FunctionDef | ast.AsyncFunctionDef]]  # not class methods
    methods: dict[str, list[ast.FunctionDef | ast.AsyncFunctionDef]]
    classes: frozenset[str]
    imported: frozenset[str]


def _callables(tree: ast.Module) -> _Callables:
    functions: dict[str, list[ast.FunctionDef | ast.AsyncFunctionDef]] = {}
    methods: dict[str, list[ast.FunctionDef | ast.AsyncFunctionDef]] = {}
    classes: set[str] = set()
    imported: set[str] = set()
    in_class: set[int] = set()
    for node in walk(tree):  # parents come before their children
        if isinstance(node, ast.ClassDef):
            classes.add(node.name)
            in_class.update(id(item) for item in node.body)
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            imported.update(alias.asname or alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            target = methods if id(node) in in_class else functions
            target.setdefault(node.name, []).append(node)
    return _Callables(functions, methods, frozenset(classes), frozenset(imported))


def _always_allow_callback(value: ast.expr, known: _Callables) -> str | None:
    """The name of a can_use_tool callback, defined in this file, that never says no.

    A plain name means a function, never a method; self.x, cls.x, SomeClass.x and Class().x mean
    a method of this file. An imported name is not resolved."""
    if isinstance(value, ast.Lambda):
        return "lambda" if _always_allows(value) else None
    if isinstance(value, ast.Name):
        if value.id in known.imported:
            return None
        definitions = known.functions.get(value.id, [])
        name = value.id
    elif isinstance(value, ast.Attribute):
        owner = value.value.func if isinstance(value.value, ast.Call) else value.value
        if _dotted(owner) not in {"self", "cls"} | known.classes:
            return None
        definitions = known.methods.get(value.attr, [])
        name = value.attr
    else:
        return None
    return name if definitions and all(_always_allows(item) for item in definitions) else None


def _approval_findings(tree: ast.Module, path: str) -> list[Finding]:
    results: list[Finding] = []

    def add(node: ast.AST, severity: str, owasp: tuple[str, ...], evidence: str, why: str) -> None:
        results.append(
            Finding(
                rule_id="AGENTLATCH-AG006",
                title="Human approval disabled for agent actions",
                severity=severity,
                message=(
                    f"{why} A user or reviewer can be steered into trusting actions they never see. "
                    "Keep a human confirmation step for code execution and other high-impact actions."
                ),
                path=path,
                line=node.lineno,
                column=node.col_offset + 1,
                owasp=owasp,
                confidence="high" if severity == "high" else "medium",
                evidence=evidence,
            )
        )

    known = _callables(tree)

    # Each finding points at the call's first line, as AG006 always has: inline ignore comments and
    # .agent-latch-ignore entries match by line, so moving it would break suppressions users already have.
    for node in walk(tree):
        if not isinstance(node, ast.Call):
            continue
        callee = _last(_dotted(node.func)) or "call"
        options = _options(node)
        for name, option in options:
            value = _literal(option)
            mode = value.strip().lower() if isinstance(value, str) else None
            if name == "human_input_mode" and value == "NEVER":
                if _code_execution_enabled(options):
                    add(node, "high", ("ASI09", "ASI05"), f'{callee}(human_input_mode="NEVER", code execution on)',
                        f"{callee} runs model-written code with no human in the loop.")
            elif name in _AUTO_APPROVE_KWARGS and value is True:
                add(node, "high", ("ASI09", "ASI02"), f"{callee}({name}=True)",
                    f"{name}=True approves the agent's actions automatically.")
            elif name == "permission_mode" and mode in _PARTIAL_PERMISSION_MODES:
                add(node, "medium", ("ASI09", "ASI02"), f"{callee}({name}={value!r})",
                    f"{name}={value!r} {_PARTIAL_PERMISSION_MODES[mode]}")
            elif name in _APPROVAL_MODE_KWARGS and mode in _NO_APPROVAL_VALUES:
                add(node, "high", ("ASI09", "ASI02"), f"{callee}({name}={value!r})",
                    f"{name}={value!r} lets the agent act without asking a human.")
            elif name == "can_use_tool" and (callback := _always_allow_callback(option, known)):
                add(node, "high", ("ASI09", "ASI02"), f"{callee}(can_use_tool={callback})",
                    (f"The can_use_tool callback {callback} returns PermissionResultAllow() for every "
                     "tool call, so the approval step never says no."))
    return results


# ---------------------------------------------------------------- AG007: unbounded loops

_LIMIT_KWARGS = {
    "max_iterations",
    "max_iter",
    "max_turns",
    "max_round",
    "max_rounds",
    "max_steps",
    "recursion_limit",
}
# Above this many steps, a limit no longer works as a circuit breaker. LangGraph defaults to 25,
# LangChain AgentExecutor to 15, CrewAI max_iter to 20-25.
_LIMIT_THRESHOLD = 100
_AGENT_METHODS = {"invoke", "ainvoke", "kickoff", "kickoff_async", "initiate_chat", "run_sync"}
# Generic method names count only when the receiver looks like an agent, crew, or graph.
_GENERIC_METHODS = {"run", "arun", "chat", "start", "stream", "astream"}
_AGENT_RECEIVER_HINTS = ("agent", "crew", "graph", "executor", "chain", "app", "team", "runner", "swarm")


def _limit_problem(node: ast.AST | None) -> str | None:
    value = _literal(node)
    if value is None:
        return "None"
    if isinstance(value, (int, float)) and not isinstance(value, bool) and value > _LIMIT_THRESHOLD:
        return str(value)
    if isinstance(node, ast.Attribute) and _dotted(node) in {"math.inf", "sys.maxsize"}:
        return _dotted(node)
    return None


def _is_agent_call(call: ast.Call) -> bool:
    if not isinstance(call.func, ast.Attribute):
        return False
    method = call.func.attr
    if method in _AGENT_METHODS:
        return True
    receiver = _dotted(call.func.value).lower()
    return method in _GENERIC_METHODS and any(hint in receiver for hint in _AGENT_RECEIVER_HINTS)


def _loop_exits(loop: ast.While) -> bool:
    """True if the loop body can leave the loop: break, return, raise, or sys.exit()."""
    stack: list[ast.AST] = list(loop.body)
    while stack:
        node = stack.pop()
        if isinstance(node, (ast.Break, ast.Return, ast.Raise)):
            return True
        if isinstance(node, ast.Call) and _dotted(node.func) in {"sys.exit", "exit", "quit", "os._exit"}:
            return True
        # A break inside a nested loop or function does not leave this loop.
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)):
            continue
        if isinstance(node, (ast.For, ast.AsyncFor, ast.While)):
            stack.extend(child for child in ast.walk(node) if isinstance(child, (ast.Return, ast.Raise)))
            continue
        stack.extend(ast.iter_child_nodes(node))
    return False


def _loop_findings(tree: ast.Module, path: str) -> list[Finding]:
    results: list[Finding] = []
    for node in walk(tree):
        if isinstance(node, ast.Call):
            callee = _last(_dotted(node.func)) or "call"
            for keyword in node.keywords:
                if keyword.arg in _LIMIT_KWARGS:
                    problem = _limit_problem(keyword.value)
                    if problem:
                        results.append(_loop_finding(keyword.value, path, f"{callee}({keyword.arg}={problem})",
                                                     f"{keyword.arg}={problem} gives the agent no effective step limit."))
        elif isinstance(node, ast.Dict):
            for key, value in zip(node.keys, node.values):
                if isinstance(key, ast.Constant) and key.value in _LIMIT_KWARGS:
                    problem = _limit_problem(value)
                    if problem:
                        results.append(_loop_finding(value, path, f'{{"{key.value}": {problem}}}',
                                                     f"{key.value}={problem} gives the agent no effective step limit."))
        elif isinstance(node, ast.While) and _literal(node.test) is True and not _loop_exits(node):
            calls = [child for child in walk(node) if isinstance(child, ast.Call) and _is_agent_call(child)]
            if calls:
                results.append(_loop_finding(node, path, f"while True: ... {_dotted(calls[0].func)}(...) with no exit",
                                             "An agent is called in an endless loop with no break, return, or raise."))
    return results


def _loop_finding(node: ast.AST, path: str, evidence: str, why: str) -> Finding:
    return Finding(
        rule_id="AGENTLATCH-AG007",
        title="Agent loop without an effective limit",
        severity="medium",
        message=(
            f"{why} One bad step can then repeat or fan out without stopping. "
            "Set a small step limit, a timeout, or a circuit breaker."
        ),
        path=path,
        line=node.lineno,
        column=node.col_offset + 1,
        owasp=("ASI08",),
        confidence="medium",
        evidence=evidence,
    )


# ---------------------------------------------------------------- ALR07-S01: wide allowed_tools

# Claude Agent SDK built-in tools that act on the machine. In allowed_tools, the bare name (or a
# rule that matches everything, such as "Bash(*)") pre-approves every input: any command, any path.
_WIDE_BUILTIN_TOOLS = {
    "Bash": "pre-approves every shell command",
    "Write": "pre-approves writing any file",
    "Edit": "pre-approves editing any file",
}


def _matches_everything(rule: str) -> bool:
    """'' (a bare tool), '*', ':*', '**', '/**', '//**' or '~/**'."""
    rule = rule.strip()
    rest = rule.lstrip(":~/")
    return not rule or (bool(rest) and set(rest) == {"*"})


def _wide_entry(entry: str) -> str | None:
    """Why an allowed_tools entry approves a whole tool or MCP server, or None if it is scoped."""
    entry = entry.strip()
    if entry == "*":
        return "pre-approves every tool"
    tool, paren, rule = entry.partition("(")
    if tool in _WIDE_BUILTIN_TOOLS and (not paren or (rule.endswith(")") and _matches_everything(rule[:-1]))):
        return _WIDE_BUILTIN_TOOLS[tool]
    parts = entry.split("__")
    if parts[0] == "mcp" and len(parts) in (2, 3) and parts[1] and (len(parts) == 2 or parts[2] == "*"):
        return f"pre-approves every tool of the {parts[1]} MCP server, including tools it adds later"
    return None


_SDK_MODULES = {"claude_agent_sdk", "claude_code_sdk"}
_SDK_OPTION_CLASSES = {"ClaudeAgentOptions", "ClaudeCodeOptions"}


def _imports_sdk(tree: ast.Module) -> bool:
    for node in walk(tree):
        if isinstance(node, ast.ImportFrom):
            modules = [node.module or ""]
        elif isinstance(node, ast.Import):
            modules = [alias.name for alias in node.names]
        else:
            continue
        if any(module.split(".")[0] in _SDK_MODULES for module in modules):
            return True
    return False


def _denied(entry: str, denied: list[str]) -> bool:
    """Whether a disallowed_tools entry takes back everything this allowed_tools entry grants."""
    tool = entry.strip().partition("(")[0].removesuffix("__*")
    for deny in denied:
        name, paren, rule = deny.strip().partition("(")
        if paren and not (rule.endswith(")") and _matches_everything(rule[:-1])):
            continue  # a narrow deny leaves the rest allowed
        if name == "*" or name.removesuffix("__*") == tool:
            return True
    return False


def _allowed_tools_findings(tree: ast.Module, path: str) -> list[Finding]:
    results: list[Finding] = []
    uses_sdk = _imports_sdk(tree)
    for node in walk(tree):
        if not isinstance(node, ast.Call):
            continue
        callee = _last(_dotted(node.func)) or "call"
        # Other libraries have allowed_tools too, with other meanings.
        if not uses_sdk and callee not in _SDK_OPTION_CLASSES:
            continue
        options = _options(node)
        denied = [
            value
            for name, option in options
            if name == "disallowed_tools" and isinstance(option, (ast.List, ast.Tuple, ast.Set))
            for element in option.elts
            if isinstance(value := _literal(element), str)
        ]
        for name, option in options:
            if name != "allowed_tools" or not isinstance(option, (ast.List, ast.Tuple, ast.Set)):
                continue
            for element in option.elts:
                entry = _literal(element)
                why = _wide_entry(entry) if isinstance(entry, str) else None
                if why is None or _denied(entry, denied):
                    continue
                shell = entry.strip() == "*" or entry.strip().startswith("Bash")
                results.append(
                    Finding(
                        rule_id="ALR07-S01",
                        title="Tool pre-approved for any input",
                        severity="high" if shell else "medium",
                        message=(
                            f"The allowed_tools entry {entry!r} {why}, so the agent uses it without "
                            "asking anyone. Pre-approve narrow rules instead, such as "
                            "'Bash(git status)' or 'mcp__server__fetch', and leave the rest to the "
                            "permission prompt or a can_use_tool check."
                        ),
                        path=path,
                        line=element.lineno,
                        column=element.col_offset + 1,
                        owasp=("ASI02", "ASI05") if shell else ("ASI02",),
                        confidence="high" if shell else "medium",
                        evidence=f"{callee}(allowed_tools=[{entry!r}])",
                    )
                )
    return results


# ---------------------------------------------------------------- entry point


def scan_oversight(tree: ast.Module, path: str) -> list[Finding]:
    """AG006, AG007 and ALR07-S01 for one parsed Python file. scan_python lowers test-file severity."""
    return [*_approval_findings(tree, path), *_loop_findings(tree, path), *_allowed_tools_findings(tree, path)]
