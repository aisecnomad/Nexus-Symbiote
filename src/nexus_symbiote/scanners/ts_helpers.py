"""Follow a collected MCP server into simple, directly imported registration helpers.

Inspect named ES imports by exact repository path only. A helper can forward
its first parameter to a named import once more. Keep only pre-budgeted source
bytes between passes and process one parsed module at a time.
"""

from __future__ import annotations

import posixpath
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING

from nexus_symbiote import limits
from nexus_symbiote.core.hashing import hash_bytes
from nexus_symbiote.core.models import MCPServerComponent, ToolComponent
from nexus_symbiote.scanners import ts_tools as ts
from nexus_symbiote.scanners.base import KnownValues, ScanResult

if TYPE_CHECKING:
    from tree_sitter import Node

_HOPS = 2
_GAP = "imported MCP registration helper unresolved"
_Target = tuple[Path, str]
_Pending = dict[Path, list[tuple[str, MCPServerComponent]]]


def _imports(path: Path, root: Node) -> dict[str, _Target | None]:
    """Map named local imports to exact paths. No filesystem or bundler resolution."""
    imports: dict[str, _Target | None] = {}
    for declaration in root.named_children:
        if declaration.type != "import_statement" or ts._type_only(declaration):
            continue
        module = ts._string_value(declaration.child_by_field_name("source"))
        if not module or not module.startswith(("./", "../")):
            continue
        target = Path(posixpath.normpath(posixpath.join(path.parent.as_posix(), module)))
        valid = (
            ".." not in target.parts
            and not any(c in module for c in ("?", "#", "%", "\\", "\0"))
            and target.suffix in ts.SCRIPT_SUFFIXES
        )
        for spec in ts._nodes(declaration, limits.bound("ts-nodes")):
            if spec.type in {"import_clause", "namespace_import"}:
                # A default or namespace import used as a helper is still a gap.
                for part in spec.named_children:
                    if part.type == "identifier":
                        imports[ts._name(part)] = None
            if spec.type != "import_specifier" or ts._type_only(spec):
                continue
            name = ts._identifier(spec.child_by_field_name("name"))
            alias = ts._identifier(spec.child_by_field_name("alias")) or name
            if alias:
                imports[alias] = (target, name) if name and valid else None
    return imports


def _callee(
    call: Node, root: Node, resolver: ts._Resolver, imports: dict[str, _Target | None]
) -> str | None:
    fn = ts._operand(call.child_by_field_name("function"), ts._REFERENCE_WRAPPERS)
    if fn is not None and fn.type in {"member_expression", "subscript_expression"}:
        namespace = fn.child_by_field_name("object")
        if imports.get(ts._identifier(namespace) or "") is not None:
            return None
        fn = namespace
    name = ts._identifier(fn)
    if fn is None or name not in imports or not resolver.bound_in(fn, root):
        return None
    return name if resolver.lookup(fn) == "other" else None


def _exports(index: ts._Index, resolver: ts._Resolver) -> dict[str, Node]:
    """Index a named function or a const arrow exported once under that name."""
    root = index.nodes[0]
    exports: dict[str, str | None] = {}
    functions: dict[str, Node] = {}
    writes: set[str] = set()

    def expose(name: str, local: str) -> None:
        exports[name] = local if name not in exports else None

    for statement in root.named_children:
        public = statement.type == "export_statement"
        declaration = statement.child_by_field_name("declaration") if public else statement
        if declaration is None:
            if statement.child_by_field_name("source") is None:
                for clause in statement.named_children:
                    if clause.type != "export_clause":
                        continue
                    for spec in clause.named_children:
                        if spec.type != "export_specifier" or spec.id in index.erased:
                            continue
                        name = ts._identifier(spec.child_by_field_name("name"))
                        alias = ts._identifier(spec.child_by_field_name("alias"))
                        if name:
                            expose(alias or name, name)
            continue
        if declaration.id in index.erased or (
            public and any(c.type == "default" for c in statement.children)
        ):
            continue
        for item in (
            ts._parts(declaration) if declaration.type == "lexical_declaration" else [declaration]
        ):
            name = ts._identifier(item.child_by_field_name("name"))
            if not name or resolver.bindings.get((root.id, name)) == "ambiguous":
                continue
            if item.type == "function_declaration":
                functions[name] = item
            elif item.type == "variable_declarator" and declaration.children[0].type == "const":
                value = item.child_by_field_name("value")
                if value is None or value.type != "arrow_function":
                    continue
                functions[name] = value
            else:
                continue
            if public:
                expose(name, name)

    for node in index.nodes:
        if node.type in {
            "assignment_expression",
            "augmented_assignment_expression",
            "for_in_statement",
        }:
            writes.update(
                ts._pattern_names(
                    ts._operand(node.child_by_field_name("left"), ts._REFERENCE_WRAPPERS)
                )
            )
        elif node.type == "update_expression":
            writes.update(
                ts._pattern_names(
                    ts._operand(node.child_by_field_name("argument"), ts._REFERENCE_WRAPPERS)
                )
            )
    return {
        name: functions[local]
        for name, local in exports.items()
        if local is not None and local in functions and local not in writes
    }


def _first_parameter(fn: Node) -> Node | None:
    param = fn.child_by_field_name("parameter")
    params = fn.child_by_field_name("parameters")
    if params is not None and (items := ts._parts(params)):
        param = items[0].child_by_field_name("pattern")
    return param if param is not None and param.type == "identifier" else None


def _actions(
    fn: Node, root: Node, resolver: ts._Resolver, imports: dict[str, _Target | None]
) -> list[Node | _Target] | None:
    """Read straight-line registrations only. Reject any other use of the parameter."""
    param = _first_parameter(fn)
    body = fn.child_by_field_name("body")
    if param is None or body is None or resolver.lookup(param) != "parameter":
        return None
    parameter = ts._name(param)
    seen = {param.id}
    actions: list[Node | _Target] = []
    for statement in ts._parts(body) if body.type == "statement_block" else [body]:
        call = statement
        for kind in ("expression_statement", "await_expression"):
            if call.type == kind:
                parts = ts._parts(call)
                if len(parts) != 1:
                    return None
                call = parts[0]
        if call.type != "call_expression":
            return None
        member = call.child_by_field_name("function")
        if member is None:
            return None
        callee = _callee(call, root, resolver, imports)
        receiver: Node | None
        if callee is not None:
            target = imports[callee]
            args = call.child_by_field_name("arguments")
            if target is None or args is None or not (values := ts._parts(args)):
                return None
            receiver = values[0]
            actions.append(target)
        elif member.type in {"member_expression", "subscript_expression"}:
            method = ts._called_method(member)
            if method in {"registerTool", "tool"}:
                actions.append(call)
            elif method not in {"registerPrompt", "prompt", "registerResource", "resource"}:
                return None
            receiver = member.child_by_field_name("object")
        else:
            return None
        if (
            receiver is None
            or ts._identifier(receiver) != parameter
            or not resolver.bound_in(receiver, fn)
        ):
            return None
        seen.add(receiver.id)
    # Also account for reads/writes inside defaults, handlers and other arguments.
    for node in ts._nodes(fn, limits.bound("ts-nodes")):
        if (
            node.id not in seen
            and node.type
            in {
                "identifier",
                "shorthand_property_identifier",
                "shorthand_property_identifier_pattern",
            }
            and resolver.bound_in(node, fn)
            and ts._name(node) == parameter
        ):
            return None
    return actions


@dataclass
class ImportedHelpers:
    """An import queue bounded by the same count as a file of direct registrations."""

    sources: dict[Path, bytes] = field(default_factory=dict)
    refused: dict[Path, str] = field(default_factory=dict)
    _pending: _Pending = field(default_factory=dict)
    _steps: int = 0
    _unresolved: dict[tuple[Path, int], str] = field(default_factory=dict)

    def defer_receiver(self, path: Path, offset: int, gap: str) -> bool:
        """A typed helper may also be a direct scan candidate. Reconcile by exact call."""
        if path not in self.sources or len(self._unresolved) >= ts.MAX_REGISTRATIONS:
            return False
        self._unresolved[path, offset] = gap
        return True

    def _admit(self, result: ScanResult) -> bool:
        self._steps += 1
        if self._steps == ts.MAX_REGISTRATIONS + 1:
            result.scan_failures.append(
                f"more than {ts.MAX_REGISTRATIONS} imported MCP helper calls and registrations"
            )
        return self._steps <= ts.MAX_REGISTRATIONS

    def discover(
        self, path: Path, index: ts._Index, resolver: ts._Resolver, result: ScanResult
    ) -> None:
        root = index.nodes[0]
        imports = _imports(path, root)
        if not imports:
            return
        for call in index.nodes:
            if call.type != "call_expression" or call.id in index.erased:
                continue
            name = _callee(call, root, resolver, imports)
            args = call.child_by_field_name("arguments")
            if name is None or args is None or not (params := ts._parts(args)):
                continue
            for position, param in enumerate(params):
                binding = resolver.lookup(ts._operand(param, ts._REFERENCE_WRAPPERS))
                if not isinstance(binding, tuple):
                    continue
                if not self._admit(result):
                    return
                server, declared_at = binding
                target = imports[name]
                if not target or position or call.start_byte < declared_at:
                    result.surfaces_excluded.append(f"{path}:{call.start_point.row + 1} ({_GAP})")
                    continue
                self._queue(target, server, path, result)

    def _queue(
        self, target: _Target, server: MCPServerComponent, caller: Path, result: ScanResult
    ) -> None:
        path, name = target
        # Never publish an unconfirmed import string supplied by source code.
        if path not in self.sources and path not in self.refused:
            result.surfaces_excluded.append(f"{caller}: {_GAP}")
            return
        self._pending.setdefault(path, []).append((name, server))

    def collect(self, result: ScanResult, known: KnownValues | None, surfaces: list[str]) -> None:
        reached: dict[tuple[Path, int], str] = {}
        for depth in range(_HOPS):
            pending, self._pending = self._pending, {}
            for path, requests in pending.items():
                location = path.as_posix()
                if path in self.refused:
                    result.scan_failures.append(f"{location}: {self.refused[path]}")
                    continue
                surfaces.append(location)
                try:
                    self._read(path, requests, result, known, reached, depth)
                except ts._RefusedError as exc:
                    result.scan_failures.append(f"{location}: {exc}")
                except (ImportError, ValueError):
                    result.scan_failures.append(f"{location}: TypeScript helper analysis refused")

        result.surfaces_excluded.extend(self._unresolved.values())
        surfaces.extend(dict.fromkeys(path.as_posix() for path, _ in self._unresolved))

    def _read(
        self,
        path: Path,
        requests: list[tuple[str, MCPServerComponent]],
        result: ScanResult,
        known: KnownValues | None,
        reached: dict[tuple[Path, int], str],
        depth: int,
    ) -> None:
        content = self.sources[path]
        index = ts._parse_index(content, path, result)
        if index is None:
            return
        root = index.nodes[0]
        resolver = ts._Resolver(root, ts._bindings(index, root).bindings)
        imports = _imports(path, root)
        exports = _exports(index, resolver)
        digest = hash_bytes(content)
        location = path.as_posix()
        handlers: list[tuple[ToolComponent, Node, int]] = []
        for name, server in requests:
            fn = exports.get(name)
            if fn is None:
                result.surfaces_excluded.append(f"{location}: {_GAP}")
                continue
            key = (path, fn.start_byte)
            if key in reached:
                if reached[key] != server.bom_ref:
                    result.surfaces_excluded.append(
                        f"{location}: helper reused by multiple MCP servers"
                    )
                continue
            reached[key] = server.bom_ref
            actions = _actions(fn, root, resolver, imports)
            if actions is None:
                result.surfaces_excluded.append(f"{location}:{fn.start_point.row + 1} ({_GAP})")
                continue
            for action in actions:
                if not self._admit(result):
                    break
                if isinstance(action, tuple):
                    if depth + 1 == _HOPS or action[0] == path:
                        result.surfaces_excluded.append(f"{location}: {_GAP}")
                        continue
                    self._queue(action, server, path, result)
                elif (
                    tool := ts._register_tool(
                        action,
                        server,
                        location,
                        digest,
                        result,
                        handlers,
                        via_helper=True,
                        known=known,
                    )
                ) is not None:
                    self._unresolved.pop((path, action.start_byte), None)
                    result.components.append(tool)
        ts._classify_handlers(index, handlers, location, result)
