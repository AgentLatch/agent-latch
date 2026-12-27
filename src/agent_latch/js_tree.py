"""Tree helpers, registrations and taint for the JavaScript and TypeScript checks.

Every walk uses a stack, not recursion, because a scanned file can be nested as deeply as its
author likes. Nothing is executed.
"""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any

from agent_latch.scope import _FIXED_HOST, _PATH_GUARD_CALL, _URL_GUARD_CALL, _URL_GUARD_NAME

MAX_TOOLS_PER_FILE = 300
# Syntax nodes analysed per file across all its tools. Tools that share a large helper read it once
# each, so the tool cap alone does not bound the work.
MAX_TOOL_NODES = 500_000

_FUNCTIONS = {
    "arrow_function", "function_expression", "function_declaration", "method_definition",
    "function", "generator_function", "generator_function_declaration",
}
# Wrappers that change a value's type, not the value.
_TRANSPARENT = {
    "parenthesized_expression", "as_expression", "non_null_expression", "satisfies_expression",
    "await_expression", "type_assertion",
}
_MODULES = {
    "child_process": "child_process", "fs": "fs", "fs/promises": "fs", "fs-extra": "fs",
    "vm": "vm", "http": "http", "https": "http", "axios": "axios", "got": "got",
    "undici": "undici", "node-fetch": "fetch", "util": "util", "node-serialize": "node-serialize",
    "funcster": "funcster", "js-yaml": "js-yaml",
}
_TOOL_NAME_TYPES = ("string", "template_string", "identifier", "member_expression")
_TOOL_METHODS = {"tool", "registerTool", "addTool", "setRequestHandler"}
_HOST_PROPERTIES = {"hostname", "host", "origin"}
_ESCAPES = {"n": "\n", "r": "\r", "t": "\t", "b": "\b", "f": "\f", "v": "\v", "0": "\0"}


# ---------------------------------------------------------------- tree helpers


def _walk(node: Any) -> Iterator[Any]:
    """Every named node under ``node``, itself included, in source order."""
    stack = [node]
    while stack:
        current = stack.pop()
        yield current
        stack.extend(reversed(current.named_children))


def _field(node: Any, name: str) -> Any:
    return None if node is None else node.child_by_field_name(name)


def _text(node: Any) -> str:
    return "" if node is None else node.text.decode("utf-8", errors="replace")


def _unwrap(node: Any) -> Any:
    while node is not None and node.type in _TRANSPARENT:
        children = node.named_children
        if not children:
            return node
        # "<T>value" puts the type first; every other wrapper puts the value first.
        node = children[-1] if node.type == "type_assertion" else children[0]
    return node


def _arguments(call: Any) -> list[Any]:
    arguments = _field(call, "arguments")
    if arguments is None or arguments.type != "arguments":
        return []
    return [item for item in arguments.named_children if item.type != "comment"]


def _decode_escape(text: str) -> str:
    body = text[1:]
    if not body:
        return ""
    if body[0] in "ux" and len(body) > 1:
        try:
            return chr(int(body[1:].strip("{}"), 16))
        except (ValueError, OverflowError):
            return body
    return _ESCAPES.get(body[0], body)


def _string_parts(node: Any) -> list[tuple[str | None, Any]]:
    """A string expression as ``(literal text, None)`` and ``(None, expression)`` pieces."""
    parts: list[tuple[str | None, Any]] = []
    stack = [node]
    while stack:
        current = _unwrap(stack.pop())
        if current is None:
            continue
        if current.type in ("string", "template_string"):
            for child in current.named_children:
                if child.type == "string_fragment":
                    parts.append((_text(child), None))
                elif child.type == "escape_sequence":
                    parts.append((_decode_escape(_text(child)), None))
                elif child.type == "template_substitution" and child.named_children:
                    parts.append((None, child.named_children[0]))
        elif current.type == "binary_expression" and _text(_field(current, "operator")) == "+":
            stack.append(_field(current, "right"))
            stack.append(_field(current, "left"))
        else:
            parts.append((None, current))
    return parts


def _is_literal(node: Any) -> bool:
    """A value fixed in the source: a number, or a string with nothing filled in."""
    node = _unwrap(node)
    if node is None or node.type in ("number", "true", "false", "null", "undefined"):
        return True
    if node.type == "array":
        return all(item.type in ("string", "number") for item in node.named_children)
    return all(text is not None for text, _ in _string_parts(node))


def _literal_text(node: Any) -> str:
    return "".join(text for text, _ in _string_parts(node) if text is not None)


def _names(node: Any) -> set[str]:
    """Variables read in an expression (property names are a different node type)."""
    if node is None:
        return set()
    return {
        _text(item) for item in _walk(node)
        if item.type in ("identifier", "shorthand_property_identifier")
    }


def _pattern_names(node: Any) -> set[str]:
    """Names bound by a parameter or destructuring pattern."""
    if node is None:
        return set()
    found: set[str] = set()
    stack = [node]
    while stack:
        current = stack.pop()
        kind = current.type
        if kind in ("identifier", "shorthand_property_identifier_pattern"):
            found.add(_text(current))
        elif kind in ("required_parameter", "optional_parameter"):
            stack.append(_field(current, "pattern") or current)
            if stack[-1] is current:
                stack.pop()
        elif kind == "pair_pattern":
            stack.append(_field(current, "value"))
        elif kind in ("assignment_pattern", "object_assignment_pattern"):
            stack.append(_field(current, "left"))
        elif kind in ("object_pattern", "array_pattern", "rest_pattern", "formal_parameters"):
            stack.extend(current.named_children)
    return found


def _parameters(function: Any) -> list[Any]:
    single = _field(function, "parameter")
    if single is not None:
        return [single]
    parameters = _field(function, "parameters")
    if parameters is None:
        return []
    return [item for item in parameters.named_children if item.type != "comment"]


def _property(obj: Any, name: str) -> Any:
    """The value of ``name`` in an object literal (the method itself for ``name() {}``)."""
    obj = _unwrap(obj)
    if obj is None or obj.type != "object":
        return None
    for entry in obj.named_children:
        if entry.type == "pair" and _text(_field(entry, "key")).strip("'\"") == name:
            return _field(entry, "value")
        if entry.type == "method_definition" and _text(_field(entry, "name")) == name:
            return entry
        if entry.type == "shorthand_property_identifier" and _text(entry) == name:
            return entry
    return None


def _first_time(node: Any, seen: set[tuple[int, int]]) -> bool:
    """True the first time this exact piece of source is met."""
    if node is None:
        return False
    key = (node.start_byte, node.end_byte)
    if key in seen:
        return False
    seen.add(key)
    return True


# ---------------------------------------------------------------- one file


@dataclass
class _Tool:
    name: str
    handler: Any


class _File:
    def __init__(self, root: Any) -> None:
        self.nodes = list(_walk(root))
        self.aliases: dict[str, str] = {}
        self.functions: dict[str, Any] = {}
        self.constants: dict[str, Any] = {}
        for node in self.nodes:
            self._declare(node)

    def _declare(self, node: Any) -> None:
        if node.type == "import_statement":
            self._imported(node)
        elif node.type == "function_declaration":
            self.functions[_text(_field(node, "name"))] = node
        elif node.type == "variable_declarator":
            name, value = _field(node, "name"), _unwrap(_field(node, "value"))
            if name is None or value is None:
                return
            if value.type in _FUNCTIONS and name.type == "identifier":
                self.functions[_text(name)] = value
                return
            if name.type == "identifier":
                self.constants[_text(name)] = value
            self._required(name, value)

    def _imported(self, node: Any) -> None:
        module = _MODULES.get(_literal_text(_field(node, "source")).removeprefix("node:"))
        if module is None:
            return
        for item in _walk(node):
            if item.type == "import_specifier":
                name = _text(_field(item, "name"))
                local = _text(_field(item, "alias")) or name
                self.aliases[local] = module if name in ("default", "promises") else (
                    f"{module}.{name}"
                )
            elif item.type in ("namespace_import", "import_clause"):
                for child in item.named_children:
                    if child.type == "identifier":
                        self.aliases[_text(child)] = module

    def _required(self, name: Any, value: Any) -> None:
        if value.type == "call_expression":
            callee = _text(_field(value, "function"))
            arguments = _arguments(value)
            if callee == "promisify" or callee.endswith(".promisify"):
                target = self.resolve(arguments[0]) if arguments else ""
                if name.type == "identifier" and "." in target:
                    self.aliases[_text(name)] = target
                return
        target = self.resolve(value)
        if target not in _MODULES.values():
            return
        if name.type == "identifier":
            self.aliases[_text(name)] = target
        elif name.type == "object_pattern":
            for item in name.named_children:
                if item.type == "shorthand_property_identifier_pattern":
                    key = local = _text(item)
                elif item.type == "pair_pattern":
                    key, local = _text(_field(item, "key")), _text(_field(item, "value"))
                else:
                    continue
                self.aliases[local] = target if key == "promises" else f"{target}.{key}"

    def resolve(self, node: Any) -> str:
        """The dotted name of a callee, with imported names replaced by their module."""
        parts: list[str] = []
        node = _unwrap(node)
        while node is not None and node.type == "member_expression":
            parts.append(_text(_field(node, "property")))
            node = _unwrap(_field(node, "object"))
        if node is None:
            return ""
        if node.type == "call_expression" and _text(_field(node, "function")) == "require":
            arguments = _arguments(node)
            module = _literal_text(arguments[0]).removeprefix("node:") if arguments else ""
            root = _MODULES.get(module, "")
        elif node.type == "identifier":
            root = self.aliases.get(_text(node), _text(node))
        else:
            root = ""
        dotted = ".".join([root, *reversed(parts)])
        return dotted.replace("fs.promises.", "fs.")

    # -------------------------------------------------------- MCP registrations

    def tools(self) -> tuple[list[_Tool], list[tuple[Any, str]]]:
        """Handlers the model can call, and the descriptions the model reads."""
        tools: list[_Tool] = []
        self.truncated = False
        covered = 0  # end of the last handler; a registration inside one is already read with it
        # A schema, config or handler shared by many registrations is read once.
        configs: set[tuple[int, int]] = set()
        schemas: set[tuple[int, int]] = set()
        handled: set[tuple[int, int]] = set()
        sizes: dict[tuple[int, int], int] = {}
        analysed = 0
        descriptions: list[tuple[Any, str]] = []
        for node in self.nodes:
            if node.type == "object":
                # A tool listed by a ListTools handler: {name, description, inputSchema}.
                if _property(node, "inputSchema") is not None and _property(node, "name"):
                    description = _property(node, "description")
                    if description is not None:
                        descriptions.append((description, "Tool description"))
                continue
            if node.type != "call_expression":
                continue
            callee = _unwrap(_field(node, "function"))
            if callee is None or callee.type != "member_expression":
                continue
            method = _text(_field(callee, "property"))
            arguments = _arguments(node)
            if method not in _TOOL_METHODS or not arguments:
                continue
            name, description, handler = "", None, None
            if method == "addTool":
                config = arguments[0]
                name = _literal_text(_property(config, "name"))
                description = _property(config, "description")
                handler = _property(config, "execute")
                descriptions.extend(self._parameter_descriptions(config))
            elif method == "setRequestHandler":
                if not _text(arguments[0]).endswith("CallToolRequestSchema"):
                    continue
                name, handler = "call_tool", arguments[-1]
            else:
                if arguments[0].type not in _TOOL_NAME_TYPES or len(arguments) < 2:
                    continue
                name, handler = self._tool_name(arguments[0]), arguments[-1]
                if method == "registerTool":
                    config = self._constant(arguments[1])
                    if _first_time(config, configs):
                        description = _property(config, "description")
                elif len(arguments) > 2 and arguments[1].type in (
                    "string", "template_string", "binary_expression", "identifier",
                ):
                    description = arguments[1]
                for argument in arguments[1:-1]:
                    schema = self._constant(argument)
                    if _first_time(schema, schemas):
                        descriptions.extend(self._parameter_descriptions(schema))
            if description is not None:
                descriptions.append((description, "Tool description"))
            handler = _unwrap(handler)
            if handler is not None and handler.type == "identifier":
                handler = self.functions.get(_text(handler))
            if handler is None or handler.type not in _FUNCTIONS or (
                node.start_byte < covered
            ):
                continue
            covered = max(covered, node.end_byte)
            if not _first_time(handler, handled):
                continue
            if len(tools) >= MAX_TOOLS_PER_FILE:
                self.truncated = True
                continue
            analysed += self._cost(handler, sizes)
            if analysed > MAX_TOOL_NODES:
                self.truncated = True
                continue
            tools.append(_Tool(name, handler))
        return tools, descriptions

    def _cost(self, handler: Any, sizes: dict[tuple[int, int], int]) -> int:
        """Nodes read for one tool: its handler and the same-file helpers it calls."""

        def size(function: Any) -> int:
            key = (function.start_byte, function.end_byte)
            if key not in sizes:
                sizes[key] = sum(1 for _ in _walk(function))
            return sizes[key]

        helpers: dict[tuple[int, int], Any] = {}
        for node in _walk(handler):
            if node.type == "call_expression":
                callee = _field(node, "function")
                helper = self.functions.get(_text(callee)) if callee.type == "identifier" else None
                if helper is not None:
                    helpers[(helper.start_byte, helper.end_byte)] = helper
        return size(handler) + sum(size(helper) for helper in helpers.values())

    def _constant(self, node: Any) -> Any:
        """The value a name was declared with in this file, or the node itself."""
        value = _unwrap(node)
        if value is not None and value.type == "identifier":
            return self.constants.get(_text(value), value)
        return value

    def _tool_name(self, node: Any) -> str:
        value = self._constant(node)
        if value is not None and value.type in ("string", "template_string"):
            return _literal_text(value)
        return _text(node)

    def _parameter_descriptions(self, schema: Any) -> Iterator[tuple[Any, str]]:
        """``z.string().describe("...")`` inside a tool's schema."""
        for node in _walk(schema):
            if node.type == "call_expression":
                callee = _field(node, "function")
                if _text(_field(callee, "property")) == "describe" and _arguments(node):
                    yield _arguments(node)[0], "Parameter description"


# ---------------------------------------------------------------- taint inside one tool


class _Scope:
    def __init__(self, file: _File, handler: Any) -> None:
        self.file = file
        self._locals: dict[str, Any] | None = None
        parameters = _parameters(handler)
        tainted = _pattern_names(parameters[0]) if parameters else set()
        self.bodies: list[tuple[Any, set[str]]] = [(handler, self._spread(handler, tainted))]
        seen: set[tuple[int, int]] = {(handler.start_byte, handler.end_byte)}
        for node in _walk(handler):
            if node.type != "call_expression":
                continue
            callee = _field(node, "function")
            helper = file.functions.get(_text(callee)) if callee.type == "identifier" else None
            if helper is None or (helper.start_byte, helper.end_byte) in seen:
                continue
            passed: set[str] = set()
            for argument, parameter in zip(_arguments(node), _parameters(helper), strict=False):
                if _names(argument) & self.bodies[0][1]:
                    passed |= _pattern_names(parameter)
            if passed:
                seen.add((helper.start_byte, helper.end_byte))
                self.bodies.append((helper, self._spread(helper, passed)))

    @staticmethod
    def _spread(function: Any, tainted: set[str]) -> set[str]:
        assignments: list[tuple[set[str], set[str]]] = []
        for node in _walk(function):
            if node.type == "variable_declarator":
                target, value = _field(node, "name"), _field(node, "value")
            elif node.type == "assignment_expression" or node.type == "for_in_statement":
                target, value = _field(node, "left"), _field(node, "right")
            else:
                continue
            if value is not None and _unwrap(value).type not in _FUNCTIONS:
                assignments.append((_pattern_names(target), _names(value)))
        for _ in range(3):
            for targets, used in assignments:
                if used & tainted:
                    tainted = tainted | targets
        return tainted

    def calls(self) -> Iterator[tuple[Any, str, list[Any], set[str]]]:
        for function, tainted in self.bodies:
            for node in _walk(function):
                if node.type in ("call_expression", "new_expression"):
                    callee = _field(node, "function") or _field(node, "constructor")
                    yield node, self.file.resolve(callee), _arguments(node), tainted

    def host_is_fixed(self, value: Any, tainted: set[str]) -> bool:
        """True when the model cannot choose where the request goes."""
        for _ in range(5):  # follow "const url = `...`" a few steps
            value = _unwrap(value)
            if value is None:
                return True
            if value.type == "identifier":
                declared = self._declared(_text(value))
                if declared is None:
                    return _text(value) not in tainted
                value = declared
                continue
            if value.type == "new_expression" and _text(_field(value, "constructor")) == "URL":
                arguments = _arguments(value)
                if len(arguments) == 2 and not _names(arguments[1]) & tainted:
                    lead = _string_parts(arguments[0])
                    start = lead[0][0] if lead else None
                    if start and start.startswith("/") and not start.startswith("//"):
                        return True
                value = arguments[0] if arguments else None
                continue
            break
        parts = [part for part in _string_parts(value) if part != ("", None)]
        if not parts:
            return True
        first, expression = parts[0]
        if first is not None:
            return bool(_FIXED_HOST.match(first)) or not _names(value) & tainted
        if _names(expression) & tainted:
            return False
        # `${BASE}/users/${id}`, `${BASE}${PATH}?q=${id}`: the base is not the model's, and a "/"
        # or "?" ends the host before anything the model chooses. "//" would start a new host.
        for text, expression in parts[1:]:
            if text is None:
                if _names(expression) & tainted:
                    break
            elif text.startswith(("/", "?")) and not text.startswith("//"):
                return True
        return not _names(value) & tainted

    def _declared(self, name: str) -> Any:
        if self._locals is None:
            self._locals = {}
            for function, _ in self.bodies:
                for node in _walk(function):
                    if node.type == "variable_declarator":
                        key = _text(_field(node, "name"))
                        self._locals.setdefault(key, _field(node, "value"))
        return self._locals.get(name, self.file.constants.get(name))

    def guards_url(self) -> bool:
        for function, _ in self.bodies:
            for node in _walk(function):
                if node.type == "identifier" and _URL_GUARD_NAME.match(_text(node)):
                    return True
                if node.type == "call_expression":
                    name = self.file.resolve(_field(node, "function"))
                    last = name.rsplit(".", 1)[-1]
                    if _URL_GUARD_CALL.search(last):
                        return True
                    arguments = _arguments(node)
                    if last == "startsWith" and arguments and _FIXED_HOST.match(
                        _literal_text(arguments[0])
                    ):
                        return True
                    if last in ("includes", "has") and any(
                        _text(_field(item, "property")) in _HOST_PROPERTIES for item in arguments
                    ):
                        return True
                if node.type == "binary_expression" and any(
                    _text(_field(_unwrap(_field(node, side)), "property")) in _HOST_PROPERTIES
                    for side in ("left", "right")
                ):
                    return True
        return False

    def guards_path(self) -> bool:
        for _, resolved, arguments, _ in self.calls():
            last = resolved.rsplit(".", 1)[-1]
            if last in ("startsWith", "relative") or _PATH_GUARD_CALL.search(last):
                return True
            if last == "includes" and arguments and _literal_text(arguments[0]) == "..":
                return True
        return False
