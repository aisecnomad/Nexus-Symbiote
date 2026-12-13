"""Read a low-level MCP list handler as declarations, without evaluating its body."""

from __future__ import annotations

import ast
from collections import Counter
from collections.abc import Callable
from typing import NamedTuple

from nexus_symbiote.scanners.base import KnownValues, declared_server_name

_SERVERS = frozenset({"mcp.server", "mcp.server.lowlevel", "mcp.server.lowlevel.server"})
_MODULES = _SERVERS | {"mcp.types", "enum"}


class ToolList(NamedTuple):
    server: ast.Assign
    constructor: ast.Call
    imported: ast.ImportFrom
    tools: list[tuple[ast.Call, str]]
    entry_count: int


def _enum_constants(
    statements: list[ast.stmt],
    enum_imports: dict[str, tuple[str, int]],
    bindings: Counter[str],
) -> dict[tuple[str, str], str]:
    """Only plain string enums with a literal assignment for every member."""
    result: dict[tuple[str, str], str] = {}
    for cls in statements:
        if not isinstance(cls, ast.ClassDef) or cls.decorator_list or cls.keywords:
            continue
        if bindings[cls.name] != 1 or not cls.bases or getattr(cls, "type_params", None):
            continue
        last = cls.bases[-1]
        if not isinstance(last, ast.Name) or last.id not in enum_imports:
            continue
        kind, line = enum_imports[last.id]
        if line >= cls.lineno:
            continue
        if len(cls.bases) == 2:
            first = cls.bases[0]
            if (
                not isinstance(first, ast.Name)
                or first.id != "str"
                or bindings["str"]
                or kind != "Enum"
            ):
                continue
        elif len(cls.bases) != 1 or kind != "StrEnum":
            continue
        members: dict[str, str] = {}
        for stmt in cls.body:
            if (
                not isinstance(stmt, ast.Assign)
                or len(stmt.targets) != 1
                or not isinstance(stmt.targets[0], ast.Name)
                or stmt.targets[0].id.startswith("_")
                or stmt.targets[0].id in members
                or not isinstance(stmt.value, ast.Constant)
                or not isinstance(stmt.value.value, str)
            ):
                break
            members[stmt.targets[0].id] = stmt.value.value
        else:
            result.update({(cls.name, key): value for key, value in members.items()})
    return result


def _tool_name(
    call: ast.Call,
    constants: dict[tuple[str, str], str],
    known: KnownValues | None,
) -> str | None:
    arguments = {kw.arg: kw.value for kw in call.keywords}
    if call.args or None in arguments or len(arguments) != len(call.keywords):
        return None
    name = arguments.get("name")
    if isinstance(name, ast.Constant):
        literal = name.value
    elif (
        isinstance(name, ast.Attribute)
        and name.attr == "value"
        and isinstance(name.value, ast.Attribute)
        and isinstance(name.value.value, ast.Name)
    ):
        literal = constants.get((name.value.value.id, name.value.attr))
    else:
        return None
    safe = declared_server_name(literal, known)
    return safe if safe and " " not in safe else None


def literal_tool_list(
    tree: ast.Module,
    nodes: list[ast.AST],
    parents: dict[ast.AST, ast.AST],
    bindings: Counter[str],
    shadows: Callable[[str, str], bool] | None,
    known: KnownValues | None,
) -> ToolList | None:
    """Accept a single direct list handler at module level or inside one setup function."""
    registrations = [n for n in nodes if isinstance(n, ast.Attribute) and n.attr == "list_tools"]
    if len(registrations) != 1 or bindings["*"]:
        return None
    registration = registrations[0]
    receiver = registration.value
    decorator = parents.get(registration)
    if not isinstance(receiver, ast.Name) or bindings[receiver.id] != 1:
        return None
    if (
        not isinstance(decorator, ast.Call)
        or decorator.func is not registration
        or decorator.args
        or decorator.keywords
    ):
        return None
    handler = parents.get(decorator)
    if not isinstance(handler, ast.AsyncFunctionDef) or handler.decorator_list != [decorator]:
        return None
    body = handler.body[1:] if ast.get_docstring(handler, clean=False) is not None else handler.body
    if (
        len(body) != 1
        or not isinstance(body[0], ast.Return)
        or not isinstance(body[0].value, ast.List)
    ):
        return None
    entries = body[0].value.elts
    scope = parents.get(handler)
    if isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef)) and parents.get(scope) is tree:
        before = tree.body[: tree.body.index(scope)]
    elif isinstance(scope, ast.Module):
        before = tree.body[: tree.body.index(handler)]
    else:
        return None
    factories: dict[str, ast.ImportFrom] = {}
    tools: set[str] = set()
    enums: dict[str, tuple[str, int]] = {}
    for stmt in before:
        if (
            not isinstance(stmt, ast.ImportFrom)
            or stmt.level
            or stmt.module is None
            or stmt.module not in _MODULES
        ):
            continue
        for alias in stmt.names:
            name = alias.asname or alias.name
            if bindings[name] != 1 or (shadows and shadows(stmt.module, alias.name)):
                continue
            if stmt.module in _SERVERS and alias.name == "Server":
                factories[name] = stmt
            elif stmt.module == "mcp.types" and alias.name == "Tool":
                tools.add(name)
            elif stmt.module == "enum" and alias.name in {"Enum", "StrEnum"}:
                enums[name] = (alias.name, stmt.lineno)
    if not factories or not tools:
        return None
    server = None
    for statement in scope.body[: scope.body.index(handler)]:
        if isinstance(statement, (ast.Return, ast.Raise)):
            return None
        if (
            isinstance(statement, ast.Assign)
            and len(statement.targets) == 1
            and isinstance(statement.targets[0], ast.Name)
            and statement.targets[0].id == receiver.id
        ):
            server = statement
    if server is None or not isinstance(server.value, ast.Call):
        return None
    call = server.value
    if not isinstance(call.func, ast.Name) or call.func.id not in factories:
        return None
    constants = _enum_constants(before, enums, bindings)
    protected = {receiver.id, call.func.id, *tools, *enums, *(c for c, _ in constants)}
    for node in nodes:
        if isinstance(node, ast.Name) and node.id == receiver.id and isinstance(node.ctx, ast.Load):
            use = parents.get(node)
            if not isinstance(use, ast.Attribute) or use.attr not in {
                "list_tools",
                "call_tool",
                "create_initialization_options",
                "run",
            }:
                return None
            invocation = parents.get(use)
            if not isinstance(invocation, ast.Call) or invocation.func is not use:
                return None
        if isinstance(node, ast.Attribute) and isinstance(node.ctx, (ast.Store, ast.Del)):
            root = node.value
            while isinstance(root, ast.Attribute):
                root = root.value
            if isinstance(root, ast.Name) and root.id in protected:
                return None

    declarations = []
    for entry in entries:
        if (
            isinstance(entry, ast.Call)
            and isinstance(entry.func, ast.Name)
            and entry.func.id in tools
        ):
            name_value = _tool_name(entry, constants, known)
            if name_value is not None:
                declarations.append((entry, name_value))
    if not declarations:
        return None
    return ToolList(server, call, factories[call.func.id], declarations, len(entries))
