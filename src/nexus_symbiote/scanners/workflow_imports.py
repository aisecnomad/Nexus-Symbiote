"""Resolve LangGraph tool imports from bounded source snapshots without executing code."""

from __future__ import annotations

import ast
import hashlib
import re
from collections import Counter
from dataclasses import dataclass, field
from pathlib import PurePosixPath

from nexus_symbiote import limits
from nexus_symbiote.core.models import ClaimEvidence, ToolComponent
from nexus_symbiote.scanners.base import ScanResult, parse_python
from nexus_symbiote.scanners.source_references import MAX_RECORDS, unchanged_by_redaction

_FUNCTION = (ast.FunctionDef, ast.AsyncFunctionDef)
_NAME = re.compile(r"[a-zA-Z_][a-zA-Z_0-9]{0,127}")
_DYNAMIC = frozenset(
    {"__import__", "globals", "locals", "vars", "exec", "eval", "setattr", "delattr"}
)


@dataclass(frozen=True)
class CallableTool:
    path: str
    name: str
    line: int
    digest: str

    @property
    def ref(self) -> str:
        key = hashlib.sha256(f"{self.path}\0{self.name}".encode()).hexdigest()
        return f"tool:langgraph:{key}"

    def component(self) -> ToolComponent:
        return ToolComponent(
            bom_ref=self.ref,
            name=self.name,
            source_path=self.path,
            properties={
                "method": "python-ast",
                "collection_mode": "static-source-declaration",
                "framework": "LangGraph",
                "declaration_line": self.line,
                "decoded_source_sha256": self.digest,
            },
            claims={
                "tool_definition": ClaimEvidence(
                    method="not-collected",
                    scope="source-declaration",
                    unknown_reason="Effective descriptor requires runtime evidence",
                )
            },
        )


@dataclass
class Exports:
    functions: dict[str, CallableTool] = field(default_factory=dict)
    groups: dict[str, tuple[CallableTool, ...]] = field(default_factory=dict)
    chat_factories: set[str] = field(default_factory=set)


def _chat_factory(fn: ast.FunctionDef | ast.AsyncFunctionDef, constructors: set[str]) -> bool:
    """A synchronous, straight-line factory returning a LangChain chat constructor."""
    if not isinstance(fn, ast.FunctionDef) or not isinstance(fn.body[-1], ast.Return):
        return False
    for stmt in fn.body[:-1]:
        if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant):
            continue
        if not isinstance(stmt, (ast.Assign, ast.AnnAssign)):
            return False
    value = fn.body[-1].value
    return (
        isinstance(value, ast.Call)
        and isinstance(value.func, ast.Name)
        and value.func.id in constructors
        and not any(isinstance(node, (ast.Yield, ast.YieldFrom)) for node in ast.walk(fn))
    )


_EXECUTABLE_EXPR = (
    ast.Call,
    ast.Await,
    ast.Yield,
    ast.YieldFrom,
    ast.Lambda,
    ast.ListComp,
    ast.SetComp,
    ast.DictComp,
    ast.GeneratorExp,
    ast.NamedExpr,
)


def _has_executable_expr(node: ast.AST | None) -> bool:
    """Whether an import-time expression can execute arbitrary code or side effects."""
    if node is None:
        return False
    return any(isinstance(child, _EXECUTABLE_EXPR) for child in ast.walk(node))


def _function_header_executes(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    """Whether decorators, defaults, or annotations execute code at definition time."""
    if any(_has_executable_expr(dec) for dec in fn.decorator_list):
        return True
    if any(_has_executable_expr(expr) for expr in (*fn.args.defaults, *fn.args.kw_defaults)):
        return True
    if _has_executable_expr(fn.returns):
        return True
    all_args = (
        *fn.args.posonlyargs,
        *fn.args.args,
        *fn.args.kwonlyargs,
        *(a for a in (fn.args.vararg, fn.args.kwarg) if a is not None),
    )
    return any(_has_executable_expr(arg.annotation) for arg in all_args)


def _package_names(text: str) -> set[str] | None:
    """A package may publish an object with the name of an apparent submodule."""
    try:
        tree = parse_python(text)
    except (SyntaxError, ValueError):
        return None
    named: set[str] = set()
    for count, node in enumerate(ast.walk(tree), 1):
        if count > limits.current().python_nodes:
            return None
        if isinstance(node, ast.alias):
            if node.name == "*":
                return None
            named.add(node.asname or node.name.partition(".")[0])
        elif isinstance(node, ast.Name) and not isinstance(node.ctx, ast.Load):
            named.add(node.id)
        elif isinstance(node, (ast.ExceptHandler, ast.MatchStar, ast.MatchAs)) and node.name:
            named.add(node.name)
        elif isinstance(node, ast.MatchMapping) and node.rest:
            named.add(node.rest)
        elif isinstance(node, (ast.Call, ast.ClassDef, *_FUNCTION)):
            return None
    return named


def _summary(path: str, text: str) -> Exports:
    try:
        tree = parse_python(text)
    except (SyntaxError, ValueError):
        return Exports()
    writes: Counter[str] = Counter()
    reads: Counter[str] = Counter()
    for count, node in enumerate(ast.walk(tree), 1):
        if count > limits.current().python_nodes:
            return Exports()
        if isinstance(node, ast.Name):
            if node.id in _DYNAMIC:
                return Exports()
            if isinstance(node.ctx, ast.Load):
                reads[node.id] += 1
            else:
                writes[node.id] += 1
        elif isinstance(node, ast.alias):
            if node.name == "*" or node.name.split(".", 1)[0] in {"builtins", "importlib", "sys"}:
                return Exports()
            writes[node.asname or node.name.split(".", 1)[0]] += 1
        elif isinstance(node, (*_FUNCTION, ast.ClassDef)):
            writes[node.name] += 1
        elif isinstance(node, ast.arg):
            writes[node.arg] += 1
        elif isinstance(node, (ast.Global, ast.Nonlocal)):
            return Exports()
        elif isinstance(node, (ast.ExceptHandler, ast.MatchStar, ast.MatchAs)) and node.name:
            writes[node.name] += 1
        elif isinstance(node, ast.MatchMapping) and node.rest:
            writes[node.rest] += 1

    digest = "sha256:" + hashlib.sha256(text.encode()).hexdigest()
    result = Exports()
    initializers: set[str] = set()
    groups: dict[str, tuple[ast.List | ast.Tuple, int]] = {}
    for stmt in tree.body:
        if isinstance(stmt, ast.ImportFrom):
            if not stmt.level and stmt.module == "langchain.chat_models":
                for alias in stmt.names:
                    local = alias.asname or alias.name
                    if alias.name == "init_chat_model" and writes[local] == reads[local] == 1:
                        initializers.add(local)
        elif isinstance(stmt, _FUNCTION):
            if _function_header_executes(stmt):
                return Exports()
            if stmt.decorator_list or writes[stmt.name] != 1:
                continue
            if _chat_factory(stmt, initializers):
                result.chat_factories.add(stmt.name)
            if _NAME.fullmatch(stmt.name) and unchanged_by_redaction(stmt.name):
                result.functions[stmt.name] = CallableTool(path, stmt.name, stmt.lineno, digest)
        elif isinstance(stmt, (ast.Assign, ast.AnnAssign)):
            lhs_targets: list[ast.expr] = (
                [stmt.target] if isinstance(stmt, ast.AnnAssign) else stmt.targets
            )
            if (
                any(not isinstance(t, ast.Name) for t in lhs_targets)
                or _has_executable_expr(stmt.value)
                or (isinstance(stmt, ast.AnnAssign) and _has_executable_expr(stmt.annotation))
            ):
                return Exports()
            if len(lhs_targets) != 1:
                continue
            target = lhs_targets[0]
            if not isinstance(target, ast.Name) or not isinstance(
                stmt.value, (ast.List, ast.Tuple)
            ):
                continue
            if reads[target.id] or writes[target.id] != 1:
                continue
            groups[target.id] = stmt.value, stmt.lineno
        elif not isinstance(stmt, ast.Import) and not (
            isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant)
        ):
            # A conditional definition or module-level call can replace an export.
            return Exports()

    # A use outside a literal collection can mutate or alias the callable.
    for collection, _ in groups.values():
        for item in collection.elts:
            if isinstance(item, ast.Name):
                reads[item.id] -= 1
    result.functions = {k: v for k, v in result.functions.items() if not reads[k]}
    result.chat_factories = {k for k in result.chat_factories if not reads[k]}
    for name, (collection, line) in groups.items():
        targets = [
            result.functions[item.id]
            for item in collection.elts
            if isinstance(item, ast.Name)
            and item.id in result.functions
            and result.functions[item.id].line < line
        ]
        if targets and len(targets) == len(set(targets)) == len(collection.elts):
            result.groups[name] = tuple(targets)
    return result


class WorkflowCatalog:
    """Share bounded export summaries and one tool identity per provider and function."""

    def __init__(self, sources: dict[str, str]) -> None:
        self.sources = sources
        self._summaries: dict[str, Exports] = {}
        self._emitted: set[str] = set()
        self._packages: dict[str, set[str] | None] = {}
        self._remaining = MAX_RECORDS

    def exposes_module(self, init: str, stem: str) -> bool:
        if init not in self.sources:
            return False
        if init not in self._packages:
            names = _package_names(self.sources[init])
            if names is not None:
                if len(names) > self._remaining:
                    names = None
                else:
                    self._remaining -= len(names)
            self._packages[init] = names
        known = self._packages[init]
        return known is not None and stem not in known

    def provider(self, path: str) -> Exports | None:
        if path not in self.sources or PurePosixPath(path).name == "__init__.py":
            return None
        if path not in self._summaries:
            if len(self._summaries) >= MAX_RECORDS:
                return None
            exports = _summary(path, self.sources[path])
            size = (
                len(exports.functions)
                + len(exports.chat_factories)
                + sum(map(len, exports.groups.values()))
            )
            if size > self._remaining:
                exports = Exports()
            else:
                self._remaining -= size
            self._summaries[path] = exports
        return self._summaries[path]

    def emit(self, result: ScanResult, tool: CallableTool) -> bool:
        if tool.ref not in self._emitted:
            if len(self._emitted) >= MAX_RECORDS:
                return False
            result.components.append(tool.component())
            self._emitted.add(tool.ref)
        return True
