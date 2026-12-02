"""Declared relationships of a named LangGraph compile, resolved inside one Python file."""

from __future__ import annotations

import ast
import hashlib
import re
from collections import Counter, defaultdict
from collections.abc import Callable, Iterator
from pathlib import PurePosixPath
from urllib.parse import quote

from nexus_symbiote.core.aibom import AIBOM, DependencyEdge, Relationship
from nexus_symbiote.core.models import AgentComponent
from nexus_symbiote.scanners.base import ScanResult
from nexus_symbiote.scanners.source_python_tables import AI_ROOTS
from nexus_symbiote.scanners.source_references import unchanged_by_redaction

Function = ast.FunctionDef | ast.AsyncFunctionDef
Target = tuple[Relationship, str]
_METHODS = {"invoke", "ainvoke", "stream", "astream", "batch", "abatch"}
_BUILDER_ORIGINS = {"langgraph.graph.StateGraph", "langgraph.graph.state.StateGraph"}
_WORKFLOW_OPERATIONS = {"add_node", "compile"}
_FLUENT_METHODS = {
    "add_node",
    "add_edge",
    "add_conditional_edges",
    "set_entry_point",
    "set_finish_point",
    "set_conditional_entry_point",
    "add_sequence",
}
_LABEL = re.compile(r"[A-Za-z0-9_.-]{1,128}")
_WORKFLOW_NAME = re.compile(r"[A-Za-z0-9_.-](?:[A-Za-z0-9_. -]{0,126}[A-Za-z0-9_.-])?")


def _label(node: ast.AST | None, *, pattern: re.Pattern[str] = _LABEL) -> str | None:
    value = node.value if isinstance(node, ast.Constant) else None
    if isinstance(value, str) and pattern.fullmatch(value) and unchanged_by_redaction(value):
        return value
    return None


def _keyword(call: ast.Call, key: str) -> ast.expr | None:
    return next((kw.value for kw in call.keywords if kw.arg == key), None)


def _statements(body: list[ast.stmt]) -> Iterator[ast.stmt]:
    for stmt in body:
        yield stmt
        if isinstance(stmt, (ast.Return, ast.Raise)):
            return


class WorkflowReader:
    """Read direct registrations on a single builder, using the source reader's scope index."""

    def __init__(
        self,
        path: str,
        origin: Callable[[ast.AST], str | None],
        binding: Callable[[ast.Name], ast.AST | None],
        models: dict[ast.AST, set[str]],
        result: ScanResult,
    ) -> None:
        self.path = path
        self.origin = origin
        self.binding = binding
        self.models = models
        self.result = result
        self.direct: set[ast.AST] = set()
        self.assignment_scopes: dict[ast.AST, str] = {}
        self.steps = 0
        self.overridden: set[tuple[ast.AST, str]] = set()
        self.mutable_uses: Counter[ast.AST] = Counter()

    def _value(self, node: ast.AST) -> ast.AST | None:
        while isinstance(node, ast.Name):
            self._step()
            value = self.binding(node)
            if (
                value is None
                or value not in self.direct
                or getattr(value, "lineno", node.lineno) >= node.lineno
            ):
                return None
            node = value
        return node

    def _builder(self, node: ast.AST) -> ast.Call | None:
        """Recognize an SDK builder behind a direct or fluent receiver for coverage checks."""
        while isinstance((value := self._value(node)), ast.Call):
            if self.origin(value.func) in _BUILDER_ORIGINS:
                return value
            if not isinstance(value.func, ast.Attribute) or value.func.attr not in _FLUENT_METHODS:
                return None
            self._step()
            node = value.func.value
        return None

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
                if isinstance(deco, ast.Call) and (deco.args or deco.keywords):
                    name = _label(deco.args[0] if deco.args else _keyword(deco, "name")) or ""
                if _LABEL.fullmatch(name) and unchanged_by_redaction(name):
                    values.add(("invokes", f"tool:python:{quote(self.path, safe='')}/{name}"))
        if not isinstance(members, (ast.List, ast.Tuple)) or len(values) != len(members.elts):
            self.result.surfaces_excluded.append(
                f"{self.path}:{call.lineno}: workflow tool registration unresolved"
            )
        return values

    def _step(self) -> None:
        self.steps -= 1
        if self.steps < 0:
            raise _LimitReachedError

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

    def _handler(self, fn: Function) -> set[Target]:
        found: set[Target] = set()
        # Only unconditional statements of this callable. A nested, uncalled function, or
        # a model constructed beside a handler, establishes no use by the registered node.
        for statement in _statements(fn.body):
            if (
                not isinstance(statement, (ast.Return, ast.Assign, ast.AnnAssign, ast.Expr))
                or statement.value is None
            ):
                continue
            pending: list[ast.AST] = [statement.value]
            while pending:
                self._step()
                node = pending.pop()
                if isinstance(
                    node,
                    (
                        ast.Lambda,
                        ast.GeneratorExp,
                        ast.ListComp,
                        ast.SetComp,
                        ast.DictComp,
                        ast.BoolOp,
                        ast.IfExp,
                    ),
                ):
                    continue
                if isinstance(node, ast.Compare) and len(node.comparators) > 1:
                    pending.extend((node.left, node.comparators[0]))
                    continue
                pending.extend(ast.iter_child_nodes(node))
                if (
                    not isinstance(node, ast.Call)
                    or not isinstance(node.func, ast.Attribute)
                    or node.func.attr not in _METHODS
                ):
                    continue
                model = self._value(node.func.value)
                if model is None or (model, node.func.attr) in self.overridden:
                    continue
                if (
                    isinstance(model, ast.Call)
                    and isinstance(model.func, ast.Attribute)
                    and model.func.attr == "bind_tools"
                ):
                    model = self._value(model.func.value)
                    if model is None or (model, "bind_tools") in self.overridden:
                        continue
                if not isinstance(model, ast.Call):
                    continue
                origin = self.origin(model.func) or ""
                if not (
                    origin.startswith("langchain_")
                    and origin.partition(".")[0] in AI_ROOTS
                    and origin.rpartition(".")[2].startswith("Chat")
                ):
                    continue
                argument = _keyword(model, "model") or _keyword(model, "model_name")
                refs = self.models.get(argument) if argument is not None else None
                if refs and len(refs) == 1:
                    found.add(("uses-model", next(iter(refs))))
                    invocation_input = (
                        node.args[0]
                        if node.args
                        else _keyword(
                            node, "inputs" if node.func.attr in {"batch", "abatch"} else "input"
                        )
                    )
                    if invocation_input is not None:
                        found.update(self._prompt_inputs([invocation_input]))
        return found

    def read(self, tree: ast.Module, nodes: list[ast.AST]) -> None:
        self.steps = min(100_000, 1000 + 6 * len(nodes))
        # Scope and name survive line shifts; an ordinal distinguishes repeated declarations.
        scopes: list[tuple[ast.Module | Function, str]] = [(tree, self.path)]
        for scope, scope_key in scopes:
            definitions: Counter[str] = Counter()
            for stmt in _statements(scope.body):
                if isinstance(stmt, (ast.Assign, ast.AnnAssign)) and stmt.value:
                    self.direct.add(stmt.value)
                    self.assignment_scopes[stmt.value] = scope_key
                elif isinstance(stmt, Function):
                    self.direct.add(stmt)
                    definitions[stmt.name] += 1
                    key = f"{scope_key}\0{stmt.name}\0{definitions[stmt.name]}"
                    scopes.append((stmt, hashlib.sha256(key.encode()).hexdigest()))
        try:
            for node in nodes:
                if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
                    bound = self._value(node)
                    if isinstance(bound, (ast.List, ast.Dict)):
                        self.mutable_uses[bound] += 1
                if isinstance(node, ast.Attribute) and isinstance(node.ctx, (ast.Store, ast.Del)):
                    receiver = self._value(node.value)
                    if receiver is not None:
                        self.overridden.add((receiver, node.attr))
            for scope, scope_key in scopes:
                self._scope(scope.body, scope_key)
        except _LimitReachedError:
            self.result.surfaces_excluded.append(f"{self.path}: workflow analysis limit reached")

    def _scope(self, statements: list[ast.stmt], scope_key: str) -> None:
        declarations: Counter[str] = Counter()
        builders: dict[ast.AST, set[Target]] = defaultdict(set)
        for stmt in _statements(statements):
            if isinstance(
                stmt,
                (
                    ast.If,
                    ast.For,
                    ast.AsyncFor,
                    ast.While,
                    ast.Try,
                    ast.TryStar,
                    ast.With,
                    ast.AsyncWith,
                    ast.Match,
                ),
            ):
                for nested in ast.walk(stmt):
                    self._step()
                    if (
                        isinstance(nested, ast.Call)
                        and isinstance(nested.func, ast.Attribute)
                        and nested.func.attr in _WORKFLOW_OPERATIONS
                        and self._builder(nested.func.value) is not None
                    ):
                        self.result.surfaces_excluded.append(
                            f"{self.path}:{nested.lineno}: conditional workflow registration unresolved"
                        )
                continue
            if not isinstance(stmt, (ast.Expr, ast.Return, ast.Assign, ast.AnnAssign)):
                continue
            call = stmt.value
            if not isinstance(call, ast.Call):
                continue
            if (
                not isinstance(call.func, ast.Attribute)
                or call.func.attr not in _WORKFLOW_OPERATIONS
            ):
                arguments = [*call.args, *(kw.value for kw in call.keywords)]
                if any(self._builder(value) is not None for value in arguments):
                    self.result.surfaces_excluded.append(
                        f"{self.path}:{call.lineno}: workflow builder passed to another call"
                    )
                continue
            method = call.func.attr
            receiver = self._value(call.func.value)
            builder = self._builder(receiver) if receiver is not None else None
            if builder is None:
                continue
            if (
                receiver is not builder
                or self.assignment_scopes.get(builder, scope_key) != scope_key
            ):
                self.result.surfaces_excluded.append(
                    f"{self.path}:{call.lineno}: workflow operation outside direct same-scope registration"
                )
                continue
            if (builder, method) in self.overridden:
                self.result.surfaces_excluded.append(
                    f"{self.path}:{call.lineno}: workflow method reassigned; ownership unresolved"
                )
                continue
            if method == "add_node":
                handler = call.args[1] if len(call.args) == 2 else _keyword(call, "action")
                if handler is None and len(call.args) == 1:
                    handler = call.args[0]
                value = self._value(handler) if handler is not None else None
                if isinstance(value, Function) and not value.decorator_list:
                    builders[builder].update(self._handler(value))
                elif (
                    isinstance(value, ast.Call)
                    and self.origin(value.func) == "langgraph.prebuilt.ToolNode"
                ):
                    builders[builder].update(self._tools(value))
                else:
                    self.result.surfaces_excluded.append(
                        f"{self.path}:{call.lineno}: workflow node ownership unresolved"
                    )
                continue
            name = _label(_keyword(call, "name"), pattern=_WORKFLOW_NAME)
            if name is None or any(kw.arg is None for kw in call.keywords):
                self.result.surfaces_excluded.append(
                    f"{self.path}:{call.lineno}: compiled workflow name unresolved"
                )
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
            for kind, target in sorted(builders[builder]):
                self._step()
                self.result.workflow_edges.append(
                    DependencyEdge(
                        source_ref=ref,
                        target_ref=target,
                        relationship=kind,
                        assurance_level="declared",
                        conditions=(
                            "when the registered LangGraph node runs with the repository root as its working directory"
                            if kind == "reads-instructions"
                            else "when the registered LangGraph node runs"
                        ),
                    )
                )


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
