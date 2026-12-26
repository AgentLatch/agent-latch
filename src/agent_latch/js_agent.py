"""The agent checks of the Python rules, applied to JavaScript and TypeScript.

Each one keeps the Python rule's ID and meaning, so a suppression or a dashboard works the same in
both languages: PRM001, PRM002 and ALR01-S01 (prompts), AG004 (risky tool without approval), AG006
(approval off), AG007 (no step limit), ALR03-S01 and ALR12-S01 (endpoints), ALR06-S01 (unsafe
deserialization), ALR07-S01 (tool pre-approved), ALR08-S01 and ALR08-S02 (timeouts, retries), and
ALR14-S01, S02 and S03 (self-change, persistence, runtime installs).

Name-based heuristics over one file's syntax tree. Nothing is executed.
"""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import urlsplit

from agent_latch.agent_code import _APPROVAL_CALL, _KIND_TEXT, _PROMPT_VAR, _SQL_WRITE, _SYSTEM_VAR
from agent_latch.endpoints import (
    _ENDPOINT_KWARGS,
    _LOOPBACK_HOSTS,
    _PLAINTEXT,
    _PUBLIC_BIND_VALUES,
    redacted_url,
)
from agent_latch.findings import Finding
from agent_latch.js_tree import (
    _FUNCTIONS,
    _arguments,
    _field,
    _File,
    _literal_text,
    _property,
    _Scope,
    _string_parts,
    _text,
    _Tool,
    _unwrap,
    _walk,
)
from agent_latch.oversight import _LIMIT_THRESHOLD, _wide_entry
from agent_latch.prompts import check_prompt_text
from agent_latch.rogue import (
    _INSTALL_COMMAND,
    _PERSISTENCE_COMMAND,
    _PERSISTENCE_TARGET,
    _SELF_TARGET,
)

# Finding(...) calls below spell the rule ID and categories as literals, because a test reads them
# from the source and checks them against owasp.RULE_CATEGORIES.

_EXEC_METHODS = {"exec", "execSync", "execFile", "execFileSync", "spawn", "spawnSync", "fork"}
_FS_CHANGES = {
    "writeFile", "appendFile", "createWriteStream", "unlink", "rm", "rmdir", "rename", "copyFile",
    "cp", "truncate", "chmod", "outputFile", "remove",
}
_HTTP_WRITE_VERBS = {"post", "put", "patch", "delete"}
_LIMIT_NAMES = {"maxiterations", "maxiter", "maxturns", "maxrounds", "maxsteps", "recursionlimit"}
_RETRY_NAMES = {"maxretries", "retries", "maxattempts"}
_ENDPOINT_NAMES = {name.replace("_", "") for name in _ENDPOINT_KWARGS}
_AUTO_APPROVE = {
    "autoapprove", "autoapprovetools", "autoconfirm", "skipapproval", "skipconfirmation",
    "bypassapproval", "dangerouslyskippermissions", "allowdangerouslyskippermissions", "yolo",
}
_PARTIAL_MODES = {
    "acceptedits": "approves file creation, edits and deletion without asking a human.",
    "auto": "lets a model classifier, not a human, approve each tool call.",
}
_NO_APPROVAL_VALUES = {"never", "bypasspermissions", "full-auto", "yolo", "always_approve"}
_SYSTEM_KEYS = {"system", "systemprompt", "systemmessage", "instructions", "systeminstruction"}
_PROMPT_KEYS = {"prompt", "userprompt", "template", "prompttemplate"}
_UNICODE_ESCAPE = re.compile(r"\\u\{([0-9a-fA-F]{1,6})\}|\\u([0-9a-fA-F]{4})")


def _flat(name: str) -> str:
    """``systemPrompt``, ``system_prompt`` and ``"system-prompt"`` compare as one name."""
    return name.strip("'\"`").replace("_", "").replace("-", "").lower()


def _at(node: Any) -> tuple[int, int]:
    return node.start_point[0] + 1, node.start_point[1] + 1


def _string(node: Any) -> str | None:
    """The literal value of a string with nothing filled in, else None."""
    node = _unwrap(node)
    if node is None or node.type not in ("string", "template_string", "binary_expression"):
        return None
    parts = _string_parts(node)
    return None if any(text is None for text, _ in parts) else "".join(t for t, _ in parts)


# ---------------------------------------------------------------- prompts


def _prompt_text(node: Any) -> str | None:
    """Prompt text with the source's own line breaks, and ``{name}`` where a value is filled in."""
    node = _unwrap(node)
    if node is None or node.type not in ("string", "template_string", "binary_expression"):
        return None
    pieces: list[str] = []
    for text, expression in _string_parts(node):
        if text is None:
            name = _text(expression).rsplit(".", 1)[-1][:60]
            pieces.append("{" + (name if name.isidentifier() else "expr") + "}")
        else:
            pieces.append(text)
    return "".join(pieces) or None


def _prompts(file: _File, path: str) -> list[Finding]:
    findings: list[Finding] = []
    for node in file.nodes:
        label, system, value = "", False, None
        if node.type == "variable_declarator":
            label, value = _text(_field(node, "name")), _field(node, "value")
            system = bool(_SYSTEM_VAR.search(label))
            if not system and not _PROMPT_VAR.search(label):
                continue
        elif node.type == "pair":
            label, value = _text(_field(node, "key")).strip("'\""), _field(node, "value")
            if label == "content":
                role = _string(_property(node.parent, "role"))
                if role not in ("system", "developer", "user"):
                    continue
                system = role != "user"
            elif _flat(label) in _SYSTEM_KEYS:
                system = True
            elif _flat(label) not in _PROMPT_KEYS:
                continue
        else:
            continue
        text = _prompt_text(value)
        if text is None:
            continue
        line, column = _at(value)
        findings.extend(check_prompt_text(
            text, path, line, f"Prompt {label[:60]!r}", system, base_column=column + 1
        ))
    return findings


# ---------------------------------------------------------------- AG004: risky tool, no approval


def _high_impact(name: str, arguments: list[Any]) -> str | None:
    """The kind of high-impact action a call performs, else None."""
    module, _, method = name.rpartition(".")
    if module == "child_process" and method in _EXEC_METHODS or name in ("eval", "Function"):
        return "code_execution"
    if module == "fs" and method.removesuffix("Sync") in _FS_CHANGES:
        return "filesystem"
    if module in ("axios", "got") and method in _HTTP_WRITE_VERBS:
        return "http_write"
    if name in ("fetch", "axios", "got", "undici.fetch", "undici.request") and arguments:
        options = arguments[-1] if len(arguments) > 1 or name == "axios" else None
        verb = _string(_property(options, "method")) if options is not None else None
        if verb and verb.lower() in _HTTP_WRITE_VERBS:
            return "http_write"
    if method == "sendMail" or name.endswith("emails.send"):
        return "email"
    if method in ("query", "execute", "run", "exec") and arguments:
        sql = _literal_text(arguments[0]) if arguments[0].type != "identifier" else ""
        if sql and _SQL_WRITE.match(sql):
            return "database_write"
    return None


def _unapproved(file: _File, tool: _Tool, path: str) -> list[Finding]:
    scope = _Scope(file, tool.handler)
    kinds: dict[str, str] = {}
    for _, name, arguments, _ in scope.calls():
        last = name.rsplit(".", 1)[-1]
        if last == "elicitInput" or _APPROVAL_CALL.search(last):
            return []
        kind = _high_impact(name, arguments)
        if kind:
            kinds.setdefault(kind, name)
    if not kinds:
        return []
    executes = "code_execution" in kinds
    line, column = _at(tool.handler)
    return [Finding(
        rule_id="AGENTLATCH-AG004",
        title="High-risk agent tool without human approval",
        severity="high" if executes else "medium",
        message=(
            f"Tool {tool.name[:60]!r} lets the model {', '.join(_KIND_TEXT[k] for k in kinds)}, and "
            "no approval step was found in its code (an elicitation or a confirm/approve call). "
            "Require human confirmation for these actions or narrow what the tool can do."
        ),
        path=path, line=line, column=column,
        owasp=("ASI02", "ASI05", "ASI09") if executes else ("ASI02", "ASI03", "ASI09"),
        confidence="medium",
        evidence=f"calls {', '.join(list(kinds.values())[:3])}; no approval gate",
    )]


# ---------------------------------------------------------------- settings and calls


def _always_allows(function: Any) -> bool:
    """A ``canUseTool`` callback whose every answer is allow, with no condition."""
    answers: list[str | None] = []
    for node in _walk(function):
        if node.type in ("if_statement", "switch_statement", "ternary_expression",
                         "throw_statement"):
            return False
        if node.type == "object" and _property(node, "behavior") is not None:
            answers.append(_string(_property(node, "behavior")))
    return bool(answers) and all(answer == "allow" for answer in answers)


def _settings(file: _File, node: Any, path: str) -> list[Finding]:
    """AG006, AG007, ALR03-S01, ALR07-S01, ALR08-S02 and ALR12-S01 from one ``key: value``."""
    raw = _text(_field(node, "key")).strip("'\"")
    key, value = _flat(raw), _unwrap(_field(node, "value"))
    if value is None:
        return []
    text = _string(value)
    line, column = _at(node)
    found: list[Finding] = []

    mode = text.strip().lower() if text else None
    approval: tuple[str, str] | None = None
    if key in _AUTO_APPROVE and value.type == "true":
        approval = ("high", f"{raw}: true approves the agent's actions automatically.")
    elif key == "permissionmode" and mode in _PARTIAL_MODES:
        approval = ("medium", f"{raw}: {mode!r} {_PARTIAL_MODES[mode]}")
    elif key in ("permissionmode", "approvalmode", "approvalpolicy", "requireapproval",
                 "humaninputmode") and mode in _NO_APPROVAL_VALUES:
        approval = ("high", f"{raw}: {mode!r} lets the agent act without asking a human.")
    elif key == "canusetool":
        callback = file.functions.get(_text(value)) if value.type == "identifier" else value
        if callback is not None and callback.type in _FUNCTIONS and _always_allows(callback):
            approval = ("high", "The canUseTool callback allows every call, so it never says no.")
    if approval:
        found.append(Finding(
            rule_id="AGENTLATCH-AG006",
            title="Human approval disabled for agent actions",
            severity=approval[0],
            message=(
                f"{approval[1]} Keep a human confirmation step for code execution and other "
                "high-impact actions."
            ),
            path=path, line=line, column=column,
            owasp=("ASI09", "ASI02"),
            confidence="high" if approval[0] == "high" else "medium",
            evidence=raw,
        ))

    number: float | None = None
    if value.type == "number":
        try:
            number = float(_text(value).replace("_", ""))
        except ValueError:
            number = None
    unbounded = _text(value) in ("Infinity", "Number.MAX_SAFE_INTEGER", "Number.POSITIVE_INFINITY")
    huge = unbounded or (number is not None and number > _LIMIT_THRESHOLD)
    if key in _LIMIT_NAMES and huge:
        found.append(Finding(
            rule_id="AGENTLATCH-AG007",
            title="Agent loop without an effective limit",
            severity="medium",
            message=f"{raw} gives the agent no effective step limit. Set a small, finite one.",
            path=path, line=line, column=column,
            owasp=("ASI08",),
            confidence="medium",
            evidence=f"{raw}: {_text(value)[:30]}",
        ))
    if (key in _RETRY_NAMES and huge) or (key == "forever" and value.type == "true"):
        found.append(Finding(
            rule_id="ALR08-S02",
            title="Retry without a limit",
            severity="medium",
            message=(
                f"{raw} retries without a useful limit, so one failure can repeat for ever and "
                "spread. Stop after a few attempts."
            ),
            path=path, line=line, column=column,
            owasp=("ASI08",),
            confidence="medium",
            evidence=f"{raw}: {_text(value)[:30]}",
        ))

    if key in ("host", "hostname") and text in _PUBLIC_BIND_VALUES and _inside_listen(node):
        found.append(_bound(path, line, column, f"{raw}: {text!r}"))
    if key in _ENDPOINT_NAMES and text:
        found.extend(_plaintext(text, raw, path, line, column))
    if key == "allowedtools" and value.type == "array":
        for element in value.named_children:
            entry = _string(element)
            why = _wide_entry(entry) if entry else None
            if why is None:
                continue
            shell = entry.strip() == "*" or entry.strip().startswith("Bash")
            line, column = _at(element)
            found.append(Finding(
                rule_id="ALR07-S01",
                title="Tool pre-approved for any input",
                severity="high" if shell else "medium",
                message=(
                    f"The allowedTools entry {entry[:80]!r} {why}, so the agent uses it without "
                    "asking anyone. Pre-approve narrow rules instead."
                ),
                path=path, line=line, column=column,
                owasp=("ASI02", "ASI05") if shell else ("ASI02",),
                confidence="high" if shell else "medium",
                evidence=f"allowedTools: {entry[:80]!r}",
            ))
    return found


def _inside_listen(pair: Any) -> bool:
    """The object holding ``host`` is passed to a call that starts a server."""
    node = pair.parent
    for _ in range(6):
        if node is None:
            return False
        if node.type == "call_expression":
            callee = _text(_field(_field(node, "function"), "property")) or _text(
                _field(node, "function")
            )
            return callee in ("listen", "start", "serve", "run")
        node = node.parent
    return False


def _bound(path: str, line: int, column: int, evidence: str) -> Finding:
    return Finding(
        rule_id="ALR03-S01",
        title="Agent server bound to every interface",
        severity="medium",
        message=(
            "The server accepts connections from any address, so anyone who can reach this machine "
            "can call the agent and its tools. Bind to 127.0.0.1 unless it is meant to be public."
        ),
        path=path, line=line, column=column,
        owasp=("ASI03", "ASI07"),
        confidence="low",
        evidence=evidence[:80],
    )


def _plaintext(url: str, key: str, path: str, line: int, column: int) -> list[Finding]:
    if not _PLAINTEXT.match(url):
        return []
    try:
        parts = urlsplit(url)
        host = parts.hostname or ""
    except ValueError:
        return []
    if host in _LOOPBACK_HOSTS:
        return []
    endpoint = redacted_url(parts)
    return [Finding(
        rule_id="ALR12-S01",
        title="Plaintext agent endpoint",
        severity="medium",
        message=(
            f"{key} {endpoint} uses an unencrypted scheme for a remote service, so anyone on the "
            "path can read or rewrite agent, tool or model traffic. Use https:// or wss://."
        ),
        path=path, line=line, column=column,
        owasp=("ASI02", "ASI07"),
        confidence="medium",
        evidence=f"{key} {endpoint} over plaintext",
    )]


def _command(arguments: list[Any]) -> str:
    """The literal words of a command and its argument list."""
    words: list[str] = []
    for argument in arguments[:2]:
        argument = _unwrap(argument)
        if argument is not None and argument.type == "array":
            words.extend(_literal_text(item) for item in argument.named_children)
        elif argument is not None and argument.type != "object":
            words.append(_literal_text(argument))
    return " ".join(word for word in words if word)


def _calls(file: _File, path: str) -> list[Finding]:
    """ALR03-S01, ALR06-S01, ALR08-S01, ALR12-S01 and ALR14 from calls."""
    found: list[Finding] = []
    # A client-wide default covers every request made through the library.
    axios_default = any(
        node.type == "call_expression"
        and file.resolve(_field(node, "function")) == "axios.create"
        and _arguments(node) and _property(_arguments(node)[0], "timeout") is not None
        for node in file.nodes
    ) or any(
        node.type == "assignment_expression"
        and _text(_field(node, "left")).endswith("defaults.timeout")
        for node in file.nodes
    )
    for node in file.nodes:
        if node.type != "call_expression":
            continue
        name = file.resolve(_field(node, "function"))
        module, _, method = name.rpartition(".")
        arguments = _arguments(node)
        line, column = _at(node)

        if method == "listen" and len(arguments) > 1:
            host = _string(arguments[1])
            if host in _PUBLIC_BIND_VALUES:
                found.append(_bound(path, line, column, f"listen(..., {host!r})"))

        unsafe = name in ("node-serialize.unserialize", "funcster.deepDeserialize") or (
            name == "js-yaml.load" and any("DEFAULT_FULL_SCHEMA" in _text(a) for a in arguments[1:])
        )
        if unsafe:
            found.append(Finding(
                rule_id="ALR06-S01",
                title="Unsafe deserialization",
                severity="high",
                message=(
                    "This loader builds functions from the data, so a crafted value runs code in "
                    "the server process. Use JSON.parse or a safe schema."
                ),
                path=path, line=line, column=column,
                owasp=("ASI05",),
                confidence="high",
                evidence=name,
            ))

        axios = name == "axios" or (module == "axios" and method in {
            "get", "post", "put", "patch", "delete", "head", "request"})
        if (name == "fetch" or axios) and arguments:
            if axios:
                position = 0 if name == "axios" or method == "request" else (
                    2 if method in ("post", "put", "patch") else 1)
                if name == "axios" and arguments[0].type != "object":
                    position = 1
            else:
                position = 1
            options = arguments[position] if len(arguments) > position else None
            visible = options is None or (
                options.type == "object"
                and not any(c.type == "spread_element" for c in options.named_children)
            )
            limited = options is not None and visible and (
                _property(options, "signal") is not None
                or (axios and _property(options, "timeout") is not None)
            )
            if visible and not limited and not (axios and axios_default):
                found.append(Finding(
                    rule_id="ALR08-S01",
                    title="Outbound request without a timeout",
                    severity="medium",
                    message=(
                        "A request with no time limit can hang the tool and everything waiting on "
                        "it. Pass signal: AbortSignal.timeout(...) or a timeout."
                    ),
                    path=path, line=line, column=column,
                    owasp=("ASI08",),
                    confidence="medium",
                    evidence=name,
                ))
            url = _string(arguments[0])
            if url:
                found.extend(_plaintext(url, name, path, line, column))

        if module == "child_process" and method in _EXEC_METHODS:
            command = _command(arguments)
            install = _INSTALL_COMMAND.search(command)
            if install:
                tool = install.group(0).split()[0]
                found.append(Finding(
                    rule_id="ALR14-S03",
                    title="Agent installs packages at runtime",
                    severity="medium",
                    message=(
                        f"The code runs a package install while running ({tool!r}), so unreviewed "
                        "code joins the process. Add the dependency to the project instead."
                    ),
                    path=path, line=line, column=column,
                    owasp=("ASI10",),
                    confidence="medium",
                    evidence=f"runtime {tool} install",
                ))
            persists = _PERSISTENCE_TARGET.search(command) or _PERSISTENCE_COMMAND.search(command)
            if persists:
                found.append(_persistence(path, line, column, persists.group(0)))

        if module == "fs" and method.removesuffix("Sync") in _FS_CHANGES and arguments:
            target = " ".join(
                _literal_text(item) for item in _walk(arguments[0])
                if item.type in ("string", "template_string")
            )
            persists = _PERSISTENCE_TARGET.search(target)
            if persists:
                found.append(_persistence(path, line, column, persists.group(0)))
            elif match := _SELF_TARGET.search(target):
                found.append(Finding(
                    rule_id="ALR14-S01",
                    title="Agent rewrites its own prompts or settings",
                    severity="high",
                    message=(
                        "The code writes to its own instructions or settings, so one bad run can "
                        "change every later one. Keep prompts and configuration read-only."
                    ),
                    path=path, line=line, column=column,
                    owasp=("ASI10",),
                    confidence="medium",
                    evidence=f"write to a *{match.group(0)}* path",
                ))
    return found


def _persistence(path: str, line: int, column: int, what: str) -> Finding:
    return Finding(
        rule_id="ALR14-S02",
        title="Agent installs persistence on the host",
        severity="high",
        message=(
            f"The code makes itself run again after it is stopped ({what[:40]!r}). Remove the step "
            "and let the operator schedule the job."
        ),
        path=path, line=line, column=column,
        owasp=("ASI10",),
        confidence="medium",
        evidence=f"persistence via {what[:40]!r}",
    )


def agent_findings(file: _File, tools: list[_Tool], path: str) -> list[Finding]:
    findings = [*_prompts(file, path), *_calls(file, path)]
    for node in file.nodes:
        if node.type == "pair":
            findings.extend(_settings(file, node, path))
    for tool in tools:
        findings.extend(_unapproved(file, tool, path))
    return findings
