"""Declared relationships of a named LangGraph compile; what the reader cannot follow is a gap."""

from __future__ import annotations

import ast
import hashlib
import re
from collections import Counter, defaultdict
from collections.abc import Callable
from pathlib import PurePosixPath
from urllib.parse import quote

from nexus_symbiote.core.aibom import AIBOM, DependencyEdge, Relationship
from nexus_symbiote.core.models import AgentComponent
from nexus_symbiote.scanners.base import ScanResult
from nexus_symbiote.scanners.source_python_tables import AI_ROOTS
from nexus_symbiote.scanners.source_references import unchanged_by_redaction

Function = ast.FunctionDef | ast.AsyncFunctionDef
Target = tuple[Relationship, str]
# A read's scope, the values the file binds it to there, and whether the module also imports it.
Binding = tuple[object, list[ast.AST], bool]
_METHODS = {"invoke", "ainvoke", "stream", "astream", "batch", "abatch"}
# Options of a chat call, or of its tool binding, that cannot name another model.
_OPTIONS = {"input", "inputs", "config", "stop", "return_exceptions", "tools", "tool_choice"}
# Calls that read a chat model, or make a new runnable of it, and leave the model as built.
_READS = _METHODS | {"bind", "bind_tools", "with_config", "with_retry", "with_structured_output"}
_BUILDER_ORIGINS = {"langgraph.graph.StateGraph", "langgraph.graph.state.StateGraph"}
_ROUTERS = {"add_conditional_edges": 1, "set_conditional_entry_point": 0}
_OPERATIONS = {*_ROUTERS, "add_node", "add_edge", "add_sequence", "set_entry_point", "compile"}
_OPERATIONS.add("set_finish_point")
_PREBUILT = {"langgraph.prebuilt.tools_condition", "langgraph.prebuilt.tool_node.tools_condition"}
_NESTED = (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)
_DEFERRED = (*_NESTED, ast.GeneratorExp, ast.ListComp, ast.SetComp, ast.DictComp, ast.IfExp)
_SIMPLE = (ast.Expr, ast.Assign, ast.AnnAssign, ast.AugAssign, ast.Return, *_NESTED)
_OUTSIDE = "workflow operation outside direct same-scope registration"
# A statement holding one of these may leave its callable, or never finish, before the next.
_EXITS = (ast.Return, ast.Raise, ast.Assert, ast.While)
_LABEL = re.compile(r"[A-Za-z0-9_.-]{1,128}")
_WORKFLOW_NAME = re.compile(r"[A-Za-z0-9_.-](?:[A-Za-z0-9_. -]{0,126}[A-Za-z0-9_.-])?")


def _label(node: ast.AST | None, *, pattern: re.Pattern[str] = _LABEL) -> str | None:
    value = node.value if isinstance(node, ast.Constant) else None
    if isinstance(value, str) and pattern.fullmatch(value) and unchanged_by_redaction(value):
        return value
    return None


def _keyword(call: ast.Call, key: str) -> ast.expr | None:
    return next((kw.value for kw in call.keywords if kw.arg == key), None)


def _spread(call: ast.Call) -> bool:
    starred = any(isinstance(arg, ast.Starred) for arg in call.args)
    return starred or any(kw.arg is None for kw in call.keywords)


def _unusual(call: ast.AST | None, positional: int) -> bool:
    if not isinstance(call, ast.Call):
        return True
    options = {kw.arg for kw in call.keywords}
    return len(call.args) > positional or _spread(call) or not options <= _OPTIONS


def _method(node: ast.AST | None) -> str:
    func = node.func if isinstance(node, ast.Call) else None
    return func.attr if isinstance(func, ast.Attribute) else ""


class WorkflowReader:
    """Read the graphs one file builds, using the source reader's scope index."""

    def __init__(
        self,
        path: str,
        origin: Callable[[ast.AST], str | None],
        binding: Callable[[ast.Name], Binding | None],
        models: dict[ast.AST, set[str]],
        result: ScanResult,
    ) -> None:
        self.path = path
        self.origin = origin
        self.binding = binding
        self.models = models
        self.result = result
        self.steps = 0
        self.direct: set[ast.AST] = set()
        # Each top-level statement up to its scope's first return or raise, by scope and place.
        self.statements: dict[ast.AST | None, tuple[str, int]] = {}
        self.parents: dict[ast.AST | None, ast.AST] = {}
        self.references: defaultdict[object, list[ast.Name]] = defaultdict(list)
        self.keys: defaultdict[ast.AST, set[object]] = defaultdict(set)
        self.ambiguous: set[object] = set()
        self.mutable_uses: Counter[ast.AST] = Counter()
        self.confined: dict[ast.AST | None, bool] = {}
        self.handled: dict[ast.AST, tuple[set[Target], bool]] = {}
        self.operations: dict[ast.AST | None, tuple[ast.Call, ast.AST | None]] = {}
        self.changed: set[ast.AST] = set()

    def _gap(self, line: int, reason: str) -> None:
        self.result.surfaces_excluded.append(f"{self.path}:{line}: {reason}")

    def _step(self) -> None:
        self.steps -= 1
        if self.steps < 0:
            raise _LimitReachedError

    def _value(self, node: ast.AST | None) -> ast.AST | None:
        """The one value a name holds: bound once, directly, and before it is read."""
        while isinstance(node, ast.Name):
            self._step()
            bound = self.binding(node)
            if bound is None or not bound[2] or len(bound[1]) != 1:
                return None
            value = bound[1][0]
            end = (getattr(value, "end_lineno", 0), getattr(value, "end_col_offset", 0))
            if value not in self.direct or end > (node.lineno, node.col_offset):
                return None
            node = value
        return node

    def _reads(self, name: ast.Name, methods: set[str]) -> bool:
        parent = self.parents.get(name)
        return (
            isinstance(name.ctx, ast.Load)
            and isinstance(parent, ast.Attribute)
            and isinstance(parent.ctx, ast.Load)
            and parent.attr in methods
            and getattr(self.parents.get(parent), "func", None) is parent
        )

    def _held(self, node: ast.AST | None) -> ast.AST | None:
        """A chat client, when a name holds it, bound to a name only read in place."""
        value = self._value(node)
        if value is not node and value not in self.confined:
            keys = self.keys.get(value, set()) if value is not None else set()
            names = [name for key in keys for name in self.references[key]]
            self.confined[value] = len(keys) <= 1 and not keys & self.ambiguous
            self.confined[value] &= all(self._reads(name, _READS) for name in names)
        return value if value is node or self.confined[value] else None

    def _model_use(self, call: ast.Call) -> str | None:
        """The one model a chat call runs, when the file shows the whole client."""
        if _method(call) not in _METHODS or _unusual(call, 2):
            return None
        model = self._held(getattr(call.func, "value", None))
        if _method(model) == "bind_tools" and not _unusual(model, 1):
            model = self._held(getattr(getattr(model, "func", None), "value", None))
        origin = (self.origin(model.func) if isinstance(model, ast.Call) else None) or ""
        if (
            not isinstance(model, ast.Call)
            or not origin.startswith("langchain_")
            or origin.partition(".")[0] not in AI_ROOTS
            or not origin.rpartition(".")[2].startswith("Chat")
            or model.args
            or any(kw.arg in (None, "extra_body") for kw in model.keywords)
        ):
            return None
        arguments = [kw.value for kw in model.keywords if kw.arg in ("model", "model_name")]
        literal = self._value(arguments[0]) if len(arguments) == 1 else None
        if not (isinstance(literal, ast.Constant) and isinstance(literal.value, str)):
            return None
        refs = self.models.get(arguments[0], set())
        return next(iter(refs)) if len(refs) == 1 else None

    def _tools(self, call: ast.Call) -> set[Target]:
        members: ast.AST | None = call.args[0] if call.args else _keyword(call, "tools")
        values: set[Target] = set()
        if isinstance(members, ast.Name):
            # A list bound earlier can be changed in another function; a tuple holds
            # the original callables throughout this binding's lifetime.
            bound = self._value(members)
            members = bound if isinstance(bound, ast.Tuple) else None
        if isinstance(members, (ast.List, ast.Tuple)):
            for item in members.elts:
                self._step()
                function = self._value(item)
                if not isinstance(function, Function) or len(function.decorator_list) != 1:
                    continue
                deco = function.decorator_list[0]
                base = deco.func if isinstance(deco, ast.Call) else deco
                if self.origin(base) not in {"langchain_core.tools.tool", "langchain.tools.tool"}:
                    continue
                name = function.name
                if isinstance(deco, ast.Call):
                    # Options other than a name and a runnable keep the function's name.
                    given = deco.args[0] if deco.args else _keyword(deco, "name_or_callable")
                    if _spread(deco) or len(deco.args) > 1 or _keyword(deco, "runnable"):
                        continue
                    name = function.name if given is None else _label(given) or ""
                if _LABEL.fullmatch(name) and unchanged_by_redaction(name):
                    values.add(("invokes", f"tool:python:{quote(self.path, safe='')}/{name}"))
        if not isinstance(members, (ast.List, ast.Tuple)) or len(values) != len(members.elts):
            self._gap(call.lineno, "workflow tool registration unresolved")
        return values

    def _prompt_inputs(self, args: list[ast.expr]) -> set[Target]:
        pending: list[ast.AST] = list(args)
        visited: set[ast.AST] = set()
        found: set[Target] = set()
        while pending:
            self._step()
            expression = pending.pop()
            current = self._value(expression)
            if (
                isinstance(expression, ast.Name)
                and isinstance(current, (ast.List, ast.Dict))
                and self.mutable_uses[current] != 1
            ):
                # Another read can mutate the collection or pass an alias to a helper.
                continue
            if current is None or current in visited:
                continue
            visited.add(current)
            if isinstance(
                current, (ast.List, ast.Tuple, ast.Dict, ast.JoinedStr, ast.FormattedValue)
            ):
                pending.extend(ast.iter_child_nodes(current))
            if not isinstance(current, ast.Call) or not isinstance(current.func, ast.Attribute):
                continue
            receiver = current.func.value
            if (
                current.func.attr != "read_text"
                or not isinstance(receiver, ast.Call)
                or self.origin(receiver.func) != "pathlib.Path"
                or len(receiver.args) != 1
            ):
                continue
            part = receiver.args[0]
            if isinstance(part, ast.Constant) and isinstance(part.value, str):
                path = PurePosixPath(part.value)
                if (
                    not path.is_absolute()
                    and ".." not in path.parts
                    and len(part.value) <= 1024
                    and all(_LABEL.fullmatch(p) and unchanged_by_redaction(p) for p in path.parts)
                ):
                    found.add(("reads-instructions", f"prompt:{path.as_posix()}"))
        return found

    def _handler(self, fn: Function) -> tuple[set[Target], bool]:
        """What a registered callable uses whenever it runs to completion, and whether that is
        every chat-shaped call in it: none in a branch, loop, nested code or generator, or after
        a statement that may leave or never finish, is established."""
        if fn in self.handled:
            return self.handled[fn]
        found: set[Target] = set()
        established: set[ast.AST] = set()
        # Calling a generator function runs none of its body.
        generator = any(isinstance(node, (ast.Yield, ast.YieldFrom)) for node in ast.walk(fn))
        for statement in () if generator else fn.body:
            if isinstance(statement, (ast.Return, ast.Assign, ast.AnnAssign, ast.Expr)):
                self._calls(statement.value, found, established)
            # Stop at a statement holding an exit outside the code it defines.
            pending: list[ast.AST] = [statement]
            while pending and not isinstance(pending[-1], _EXITS):
                self._step()
                node = pending.pop()
                pending.extend(() if isinstance(node, _NESTED) else ast.iter_child_nodes(node))
            if pending:
                break
        unestablished = (
            _method(node) in _METHODS and node not in established for node in ast.walk(fn)
        )
        self.handled[fn] = found, not generator and not any(unestablished)
        return self.handled[fn]

    def _calls(self, root: ast.AST | None, found: set[Target], established: set[ast.AST]) -> None:
        pending = [root] if root is not None else []
        while pending:
            self._step()
            node = pending.pop()
            if isinstance(node, (*_DEFERRED, ast.BoolOp)):
                continue
            if isinstance(node, ast.Compare) and len(node.comparators) > 1:
                pending.extend((node.left, node.comparators[0]))
                continue
            pending.extend(ast.iter_child_nodes(node))
            target = self._model_use(node) if isinstance(node, ast.Call) else None
            if target is None or not isinstance(node, ast.Call):
                continue
            established.add(node)
            found.add(("uses-model", target))
            key = "inputs" if _method(node) in {"batch", "abatch"} else "input"
            invocation_input = node.args[0] if node.args else _keyword(node, key)
            if invocation_input is not None:
                found.update(self._prompt_inputs([invocation_input]))

    def read(self, tree: ast.Module, nodes: list[ast.AST], *, starred: bool = False) -> None:
        if starred:
            # Any name of the module may come from the other module instead.
            if "StateGraph" in {getattr(n, "id", getattr(n, "attr", None)) for n in nodes}:
                self._gap(1, "workflow analysis skipped for an import with *")
            return
        self.steps = min(100_000, 1000 + 6 * len(nodes))
        # Scope and name survive line shifts; an ordinal distinguishes repeated declarations.
        scopes: list[tuple[ast.Module | Function, str]] = [(tree, self.path)]
        for scope, scope_key in scopes:
            definitions: Counter[str] = Counter()
            for index, stmt in enumerate(scope.body):
                self.statements[stmt] = (scope_key, index)
                if isinstance(stmt, (ast.Return, ast.Raise)):
                    break
                if isinstance(stmt, (ast.Assign, ast.AnnAssign)) and stmt.value:
                    self.direct.add(stmt.value)
                elif isinstance(stmt, Function):
                    self.direct.add(stmt)
                    definitions[stmt.name] += 1
                    key = f"{scope_key}\0{stmt.name}\0{definitions[stmt.name]}"
                    scopes.append((stmt, hashlib.sha256(key.encode()).hexdigest()))
        self.parents = {child: node for node in nodes for child in ast.iter_child_nodes(node)}
        try:
            for node in nodes:
                if not isinstance(node, ast.Name) or isinstance(node.ctx, ast.Store):
                    continue
                self._step()
                bound = self.binding(node)
                if bound is None:
                    continue
                if bound[0] not in self.references:
                    for value in bound[1]:
                        self.keys[value].add(bound[0])
                self.references[bound[0]].append(node)
                if not bound[2] or len(bound[1]) != 1:
                    self.ambiguous.add(bound[0])
                held = self._value(node) if isinstance(node.ctx, ast.Load) else None
                if isinstance(held, (ast.List, ast.Dict)):
                    self.mutable_uses[held] += 1
            self._builders(nodes)
            for scope, scope_key in scopes:
                self._scope(scope.body, scope_key)
        except _LimitReachedError:
            self.result.surfaces_excluded.append(f"{self.path}: workflow analysis limit reached")

    def _builders(self, nodes: list[ast.AST]) -> None:
        aliases = [node for node in nodes if isinstance(node, ast.alias) and node.asname]
        names = {"StateGraph", *(a.asname for a in aliases if a.name.endswith("StateGraph"))}
        for node in nodes:
            built = self.parents.get(node)
            spelled = getattr(node, "id", getattr(node, "attr", None))
            if spelled not in names or not isinstance(built, ast.Call) or built.func is not node:
                continue
            self._step()
            if self.origin(node) not in _BUILDER_ORIGINS:
                continue
            statement = self.parents.get(built)
            targets = getattr(statement, "targets", [getattr(statement, "target", None)])
            keys = self.keys.get(built, set())
            if statement in self.statements and len(targets) == 1 and len(keys) <= 1:
                if isinstance(targets[0], ast.Name) and not keys & self.ambiguous:
                    for name in [name for key in keys for name in self.references[key]]:
                        self._step()
                        self._use(built, name, self.statements[statement])
                    continue
            fluent = isinstance(statement, ast.Attribute)
            self._gap(built.lineno, _OUTSIDE if fluent else "workflow builder binding unresolved")

    def _use(self, builder: ast.Call, name: ast.Name, placed: tuple[str, int]) -> None:
        """Classify a read of a builder's name: a direct operation of its own scope; another
        that only adds to the graph or compiles it; or a use that other code may change."""
        attribute = self.parents.get(name)
        call = self.parents.get(attribute)
        statement = self.parents.get(call)
        here = self.statements.get(statement, ("", -1))
        direct = here[0] == placed[0] and here[1] > placed[1]
        if self._reads(name, _OPERATIONS) and (
            isinstance(statement, ast.Expr) or getattr(attribute, "attr", "") == "compile"
        ):
            if direct and getattr(statement, "value", None) is call:
                self.operations[statement] = builder, call
                return
            while statement is not None and statement not in self.statements:
                statement = self.parents.get(statement)
            nested = self.statements.get(statement, ("",))[0] == placed[0]
            nested = nested and not isinstance(statement, _SIMPLE)
            self._gap(
                name.lineno, "conditional workflow registration unresolved" if nested else _OUTSIDE
            )
            return
        if isinstance(getattr(attribute, "ctx", None), (ast.Store, ast.Del)):
            reason = "workflow method reassigned; ownership unresolved"
        elif isinstance(attribute, (ast.Call, ast.keyword, ast.Starred)):
            reason = "workflow builder passed to another call"
        else:
            # A kept or chained addition returns the builder, which may be changed later.
            fluent = isinstance(statement, ast.Attribute)
            reason = _OUTSIDE if fluent else "workflow builder use unresolved"
        self.changed.add(builder)
        self._gap(name.lineno, reason)

    def _scope(self, statements: list[ast.stmt], scope_key: str) -> None:
        declarations: Counter[str] = Counter()
        targets: defaultdict[ast.Call, set[Target]] = defaultdict(set)
        for stmt in statements:
            builder, call = self.operations.get(stmt, (None, None))
            method = _method(call)
            if builder is None or not isinstance(call, ast.Call):
                continue
            if method == "add_sequence" or (method in {*_ROUTERS, "add_node"} and _spread(call)):
                self._gap(call.lineno, "workflow node ownership unresolved")
            elif method == "add_node":
                handler = _keyword(call, "action")
                handler = handler or (call.args[-1] if call.args else _keyword(call, "node"))
                self._register(call, handler, targets[builder])
            elif method in _ROUTERS:
                index = _ROUTERS[method]
                path = call.args[index] if len(call.args) > index else _keyword(call, "path")
                if path is None or self.origin(path) not in _PREBUILT:
                    self._register(call, path, targets[builder])
            if method != "compile":
                continue
            name = _label(_keyword(call, "name"), pattern=_WORKFLOW_NAME)
            if name is None or any(kw.arg is None for kw in call.keywords):
                self._gap(call.lineno, "compiled workflow name unresolved")
                continue
            declarations[name] += 1
            identity = f"{scope_key}\0{name}\0{declarations[name]}"
            ref = "agent:langgraph:" + hashlib.sha256(identity.encode()).hexdigest()
            self.result.components.append(
                AgentComponent(
                    bom_ref=ref,
                    name=name,
                    framework="LangGraph",
                    source_path=self.path,
                    properties={"declaration_line": call.lineno, "method": "python-ast"},
                )
            )
            for kind, target in () if builder in self.changed else sorted(targets[builder]):
                self._step()
                conditions = "the registered LangGraph node runs"
                if kind == "reads-instructions":
                    conditions += " with the repository root as its working directory"
                self.result.workflow_edges.append(
                    DependencyEdge(
                        source_ref=ref,
                        target_ref=target,
                        relationship=kind,
                        assurance_level="declared",
                        conditions=conditions,
                    )
                )

    def _register(self, call: ast.Call, handler: ast.AST | None, targets: set[Target]) -> None:
        value = self._value(handler)
        if isinstance(value, Function) and not value.decorator_list:
            found, complete = self._handler(value)
            targets.update(found)
            if not complete:
                self._gap(call.lineno, "workflow node model use unresolved")
        elif (
            _method(call) == "add_node"
            and isinstance(value, ast.Call)
            and (self.origin(value.func) == "langgraph.prebuilt.ToolNode")
        ):
            targets.update(self._tools(value))
        else:
            self._gap(call.lineno, "workflow node ownership unresolved")


class _LimitReachedError(Exception):
    """End the bounded per-file walk and record the incomplete surface."""


def join_workflow_edges(bom: AIBOM, candidates: list[DependencyEdge]) -> None:
    """Join only to independently collected local evidence, after every selected collector ran."""
    if not candidates:
        return
    index = {item.bom_ref: item for item in bom.components}
    for edge in candidates:
        owner = index.get(edge.source_ref)
        target = index.get(edge.target_ref)
        if not isinstance(owner, AgentComponent) or target is None:
            continue
        presence = target.claims.get("repository_presence")
        if presence is None:
            continue
        if edge.relationship == "uses-model" and presence.collector == "source":
            owner.model_refs.append(target.bom_ref)
        elif edge.relationship == "invokes" and presence.collector == "mcp":
            owner.tool_refs.append(target.bom_ref)
        elif edge.relationship == "reads-instructions" and presence.collector == "prompt":
            owner.prompt_refs.append(target.bom_ref)
        else:
            continue
        bom.add_dependency(edge)
