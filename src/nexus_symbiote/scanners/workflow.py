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
from nexus_symbiote.core.models import AgentComponent, ToolComponent
from nexus_symbiote.scanners.base import ScanResult
from nexus_symbiote.scanners.source_python_tables import AI_ROOTS
from nexus_symbiote.scanners.source_references import unchanged_by_redaction
from nexus_symbiote.scanners.workflow_imports import CallableTool, WorkflowCatalog

Function = ast.FunctionDef | ast.AsyncFunctionDef
Target = tuple[Relationship, str]
# A read's scope, the values the file binds it to there, and whether the module also imports it.
Binding = tuple[object, list[ast.AST], bool]
_METHODS = {"invoke", "ainvoke", "stream", "astream", "batch", "abatch"}
# Options of a chat call, or of its tool binding, that cannot name another model.
_OPTIONS = {"input", "inputs", "config", "stop", "return_exceptions", "tools", "tool_choice"}
# Calls that read a chat model, or make a new runnable of it, and leave the model as built.
_WRAPPERS = {"bind", "bind_tools", "with_config", "with_retry", "with_structured_output"}
_READS = _METHODS | _WRAPPERS
_BUILDER_ORIGINS = {"langgraph.graph.StateGraph", "langgraph.graph.state.StateGraph"}
_ROUTERS = {"add_conditional_edges": 1, "set_conditional_entry_point": 0}
_OPERATIONS = {*_ROUTERS, "add_node", "add_edge", "add_sequence", "set_entry_point", "compile"}
_OPERATIONS.add("set_finish_point")
# The methods and graph attributes on which recorded ownership edges depend.
_WORKFLOW_MEMBERS = _READS | _OPERATIONS | {"nodes", "bound"}
_PREBUILT = {"langgraph.prebuilt.tools_condition", "langgraph.prebuilt.tool_node.tools_condition"}
_NESTED = (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)
_DEFERRED = (*_NESTED, ast.GeneratorExp, ast.ListComp, ast.SetComp, ast.DictComp, ast.IfExp)
_SIMPLE = (ast.Expr, ast.Assign, ast.AnnAssign, ast.AugAssign, ast.Return, *_NESTED)
_OUTSIDE = "workflow operation outside direct same-scope registration"
# A statement holding one of these may leave its callable, or never finish, before the next.
_EXITS = (ast.Return, ast.Raise, ast.Assert, ast.While)
_EXIT_CALLS = frozenset(
    {
        "_thread.interrupt_main",
        "builtins.exit",
        "builtins.quit",
        "os._exit",
        "os.abort",
        "os.kill",
        "signal.raise_signal",
        "sys.exit",
    }
)
_MODULE_REFLECTION = frozenset(
    {
        "__import__",
        "__builtins__",
        "__build_class__",
        "builtins",
        "compile",
        "eval",
        "exec",
        "globals",
        "importlib",
        "vars",
    }
)
_REWRITE_CALLS = frozenset(
    {
        "builtins.delattr",
        "builtins.setattr",
        "builtins.object.__delattr__",
        "builtins.object.__setattr__",
        "builtins.type.__delattr__",
        "builtins.type.__setattr__",
    }
)
_REWRITE_ATTRS = frozenset(
    {
        "__bases__",
        "__class__",
        "__closure__",
        "__code__",
        "__defaults__",
        "__dict__",
        "__func__",
        "__globals__",
        "__kwdefaults__",
        "__mro__",
        "__setattr__",
        "__delattr__",
    }
)
_MUTATING_METHODS = frozenset({"clear", "pop", "popitem", "setdefault", "update"})
_MAX_HELPER_DEPTH = 4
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
        symbol_origin: Callable[[ast.AST], str | None],
        binding: Callable[[ast.Name], Binding | None],
        models: dict[ast.AST, set[str]],
        result: ScanResult,
        catalog: WorkflowCatalog,
        project_symbol: Callable[[ast.expr, bool], tuple[str, str] | None],
    ) -> None:
        self.path = path
        self.origin = origin
        self.symbol_origin = symbol_origin
        self.binding = binding
        self.models = models
        self.result = result
        self.catalog = catalog
        self.project_symbol = project_symbol
        self.tool_declarations: dict[str, CallableTool] = {}
        self.imports: dict[str, ast.alias] = {}
        self.providers: defaultdict[str, set[ast.AST]] = defaultdict(set)
        self.duplicate_imports: set[ast.AST] = set()
        self.imported_packages: defaultdict[str, set[ast.AST]] = defaultdict(set)
        self.import_names: set[str] = set()
        self.import_uses: defaultdict[str, list[ast.Name]] = defaultdict(list)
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
        self.handled: dict[ast.AST, tuple[set[Target], bool, bool]] = {}
        self.operations: dict[ast.AST | None, tuple[ast.Call, ast.AST | None]] = {}
        self.changed: set[ast.AST] = set()
        self.file_rewritten = False
        self.file_rewrite_reason = ""
        self.local_annotations: defaultdict[ast.AST, set[str]] = defaultdict(set)
        self.func_declared: defaultdict[ast.AST, set[str]] = defaultdict(set)
        self.chat_cache: dict[ast.AST, bool] = {}
        self.parameter_writes: dict[Function, set[str]] = {}
        self.rewritten_targets: dict[ast.AST, bool] = {}

    def _gap(self, line: int, reason: str) -> None:
        self.result.surfaces_excluded.append(f"{self.path}:{line}: {reason}")

    def _step(self) -> None:
        self.steps -= 1
        if self.steps < 0:
            raise _LimitReachedError

    def _is_ancestor(self, ancestor: ast.AST, node: ast.AST) -> bool:
        current: ast.AST | None = node
        while current is not None:
            if current is ancestor:
                return True
            current = self.parents.get(current)
        return False

    def _shadowed_by_annotation(self, node: ast.Name, bound_scope_id: object) -> bool:
        """True when an enclosing function declares ``node.id`` via a bare annotation."""
        current: ast.AST | None = self.parents.get(node)
        while current is not None:
            if isinstance(current, Function):
                if node.id in self.local_annotations.get(
                    current, set()
                ) and node.id not in self.func_declared.get(current, set()):
                    return bound_scope_id != id(current)
            current = self.parents.get(current)
        return False

    def _value(self, node: ast.AST | None) -> ast.AST | None:
        """The one value a name holds: bound once, directly, and before it is read."""
        while isinstance(node, ast.Name):
            self._step()
            bound = self.binding(node)
            if bound is None or not bound[2] or len(bound[1]) != 1:
                return None
            if (
                isinstance(bound[0], tuple)
                and bound[0]
                and self._shadowed_by_annotation(node, bound[0][0])
            ):
                return None
            value = bound[1][0]
            end = (getattr(value, "end_lineno", 0), getattr(value, "end_col_offset", 0))
            if value not in self.direct or end > (node.lineno, node.col_offset):
                return None
            node = value
        return node

    def _helper_function(self, node: ast.AST | None) -> Function | None:
        """Resolve a callee name to a direct ``Function`` definition, even if defined below."""
        if not isinstance(node, ast.Name):
            return None
        self._step()
        bound = self.binding(node)
        if bound is None or not bound[2] or len(bound[1]) != 1:
            return None
        if (
            isinstance(bound[0], tuple)
            and bound[0]
            and self._shadowed_by_annotation(node, bound[0][0])
        ):
            return None
        value = bound[1][0]
        return value if isinstance(value, Function) and value in self.direct else None

    def _member_chain(self, node: ast.AST) -> list[ast.Attribute | ast.Subscript]:
        members: list[ast.Attribute | ast.Subscript] = []
        parent = self.parents.get(node)
        while isinstance(parent, (ast.Attribute, ast.Subscript)) and parent.value is node:
            self._step()
            members.append(parent)
            node = parent
            parent = self.parents.get(node)
        return members

    def _reflective_member(self, node: ast.Attribute) -> bool:
        if node.attr not in _REWRITE_ATTRS:
            return False
        parent = self.parents.get(node)
        return not (
            node.attr == "__class__"
            and isinstance(parent, ast.Attribute)
            and isinstance(parent.ctx, ast.Load)
            and parent.attr in {"__name__", "__qualname__", "__module__"}
        )

    def _argument_rewritten(self, value: ast.AST) -> bool:
        parent = self.parents.get(value)
        call = self.parents.get(parent) if isinstance(parent, ast.keyword) else parent
        if not isinstance(call, ast.Call):
            return False
        if call.args and call.args[0] is value and self.symbol_origin(call.func) in _REWRITE_CALLS:
            return True
        fn = self._helper_function(call.func)
        if fn is None:
            # An ambiguous local callable can change the object we pass it. Only direct
            # definitions have a parameter-mutation summary.
            return self._unresolved_helper(call.func)
        if fn not in self.parameter_writes:
            writes: set[str] = set()
            pending: list[ast.AST] = list(fn.body)
            while pending:
                self._step()
                node = pending.pop()
                if isinstance(node, _NESTED):
                    continue
                pending.extend(ast.iter_child_nodes(node))
                target: ast.AST | None = None
                if isinstance(node, (ast.Attribute, ast.Subscript)) and isinstance(
                    node.ctx, (ast.Store, ast.Del)
                ):
                    target = node.value
                elif (
                    isinstance(node, ast.Call)
                    and node.args
                    and (self.symbol_origin(node.func) in _REWRITE_CALLS)
                ):
                    target = node.args[0]
                if isinstance(target, (ast.Attribute, ast.Subscript)):
                    while isinstance(target, (ast.Attribute, ast.Subscript)):
                        self._step()
                        target = target.value
                if isinstance(target, ast.Name):
                    writes.add(target.id)
            self.parameter_writes[fn] = writes
        writes = self.parameter_writes[fn]
        if not writes:
            return False
        if isinstance(parent, ast.keyword):
            for parameter in (*fn.args.args, *fn.args.kwonlyargs):
                self._step()
                if parameter.arg == parent.arg:
                    return parameter.arg in writes
            return fn.args.kwarg is not None and fn.args.kwarg.arg in writes
        params = fn.args.posonlyargs + fn.args.args
        variadic = fn.args.vararg
        spread_before = False
        for index, argument in enumerate(call.args):
            self._step()
            if argument is value:
                if spread_before:
                    return any(param.arg in writes for param in params) or (
                        variadic is not None and variadic.arg in writes
                    )
                bound = params[index] if index < len(params) else variadic
                return bound is not None and bound.arg in writes
            spread_before |= isinstance(argument, ast.Starred)
        return False

    def _is_rewritten(self, target: ast.AST) -> bool:
        """True when a bound function or tool has its attributes or internals mutated."""
        if target not in self.rewritten_targets:
            self.rewritten_targets[target] = any(
                self._reference_rewritten(name) or self._foreign_tool_binding(name)
                for key in self.keys.get(target, ())
                for name in self.references[key]
            )
        return self.rewritten_targets[target]

    def _reference_rewritten(
        self, name: ast.AST, *, compiled: bool = False, naming: ast.Attribute | None = None
    ) -> bool:
        pending = [name]
        seen: set[ast.AST] = set()
        while pending:
            root = pending.pop()
            self._step()
            if root in seen:
                continue
            seen.add(root)
            if self._argument_rewritten(root):
                return True
            for key in self.keys.get(root, ()):
                for alias in self.references[key]:
                    self._step()
                    pending.append(alias)
            accessor = self.parents.get(root)
            if (
                isinstance(accessor, ast.Call)
                and len(accessor.args) >= 2
                and accessor.args[0] is root
            ):
                field = self._value(accessor.args[1])
                if (
                    isinstance(field, ast.Constant)
                    and field.value == "bound"
                    and self.symbol_origin(accessor.func) == "builtins.getattr"
                ):
                    pending.append(accessor)
            for member in self._member_chain(root):
                if member is naming:
                    continue
                if isinstance(member.ctx, (ast.Store, ast.Del)) or self._argument_rewritten(member):
                    return True
                if not isinstance(member, ast.Attribute):
                    continue
                call = self.parents.get(member)
                invoked = isinstance(call, ast.Call) and call.func is member
                if self._reflective_member(member) or (
                    compiled and invoked and member.attr in _MUTATING_METHODS
                ):
                    return True
                if invoked and member.attr in _WRAPPERS and isinstance(call, ast.Call):
                    pending.append(call)
                elif member.attr == "bound":
                    pending.append(member)
        return False

    def _foreign_tool_binding(self, name: ast.Name) -> bool:
        container = self.parents.get(name)
        if not isinstance(container, (ast.Tuple, ast.List)):
            return False
        uses: list[ast.AST] = [container]
        for key in self.keys.get(container, ()):
            uses.extend(self.references[key])
        for use in uses:
            self._step()
            if self._argument_rewritten(use):
                return True
            caller = self.parents.get(use)
            if isinstance(caller, ast.keyword):
                caller = self.parents.get(caller)
            if isinstance(caller, ast.Call) and _method(caller) == "bind_tools":
                receiver = self._held(getattr(caller.func, "value", None))
                origin = self.origin(receiver.func) if isinstance(receiver, ast.Call) else None
                if not self._is_chat_origin(origin):
                    return True
        return False

    def _compiled_modified(self, stmt: ast.stmt, naming: ast.Attribute | None) -> bool:
        """True when the compiled graph bound by ``stmt`` is mutated afterwards."""
        value = getattr(stmt, "value", None)
        if not isinstance(value, ast.AST):
            return False
        pending = [value]
        seen: set[ast.AST] = set()
        while pending:
            value = pending.pop()
            self._step()
            if value in seen:
                continue
            seen.add(value)
            if self._reference_rewritten(value, compiled=True, naming=naming):
                return True
            for key in self.keys.get(value, ()):
                for name in self.references[key]:
                    self._step()
                    pending.append(name)
            parent = self.parents.get(value)
            if isinstance(parent, ast.Return):
                owner = self.parents.get(parent)
                if isinstance(owner, Function):
                    for key in self.keys.get(owner, ()):
                        for name in self.references[key]:
                            self._step()
                            call = self.parents.get(name)
                            if isinstance(call, ast.Call) and call.func is name:
                                pending.append(call)
        return False

    def _is_workflow_sdk_origin(self, origin: str | None) -> bool:
        if not origin:
            return False
        if origin in _BUILDER_ORIGINS or origin in {
            "langgraph.graph",
            "langgraph.graph.state",
            "langgraph.prebuilt",
            "langgraph.prebuilt.ToolNode",
            "langchain_core.tools",
            "langchain.tools",
        }:
            return True
        return self._is_chat_origin(origin)

    @staticmethod
    def _is_chat_origin(origin: str | None) -> bool:
        return (
            origin is not None
            and origin.startswith("langchain_")
            and origin.partition(".")[0] in AI_ROOTS
            and origin.rpartition(".")[2].startswith("Chat")
        )

    def _sdk_instance(self, node: ast.AST) -> bool:
        held = self._value(node)
        return isinstance(held, ast.Call) and self._is_workflow_sdk_origin(self.origin(held.func))

    def _sdk_class(self, node: ast.AST) -> bool:
        return self._is_workflow_sdk_origin(self.symbol_origin(node)) or (
            isinstance(node, ast.Call)
            and self.origin(node.func) == "builtins.type"
            and len(node.args) == 1
            and self._sdk_instance(node.args[0])
        )

    def _parameter(self, node: ast.AST) -> ast.arg | None:
        if isinstance(node, ast.Name):
            bound = self.binding(node)
            if bound is not None and len(bound[1]) == 1 and isinstance(bound[1][0], ast.arg):
                return bound[1][0]
        return None

    def _own_instance(self, parameter: ast.arg | None) -> bool:
        """Whether the target is the implicit instance of an undecorated local method."""
        if parameter is None:
            return False
        arguments = self.parents.get(parameter)
        owner = self.parents.get(arguments)
        if not isinstance(arguments, ast.arguments) or not isinstance(owner, Function):
            return False
        positional = arguments.posonlyargs or arguments.args
        return bool(
            positional
            and positional[0] is parameter
            and not owner.decorator_list
            and isinstance(self.parents.get(owner), ast.ClassDef)
        )

    def _check_file_rewrites(self, nodes: list[ast.AST]) -> list[tuple[int, str]]:
        """Detect module-level reflection, SDK patching, or SDK subclassing."""
        extra_gaps: list[tuple[int, str]] = []
        member_written = False
        own_stem = PurePosixPath(self.path).stem
        builder_imports = {
            (alias.asname or alias.name, node.lineno)
            for node in nodes
            if isinstance(node, ast.ImportFrom)
            for alias in node.names
            if f"{node.module}.{alias.name}" in _BUILDER_ORIGINS
        }
        for node in nodes:
            self._step()
            if isinstance(node, ast.Name) and (
                node.id in _MODULE_REFLECTION
                or (node.id == "locals" and self._at_module_scope(node))
            ):
                self.file_rewritten = True
                self.file_rewrite_reason = (
                    "workflow ownership unresolved due to module reflection or dynamic rewrite"
                )
            elif isinstance(node, ast.Attribute):
                if (
                    isinstance(node.ctx, (ast.Store, ast.Del))
                    and node.attr in _WORKFLOW_MEMBERS
                    and not self._own_instance(self._parameter(node.value))
                ):
                    member_written = True
                root: ast.AST = node.value
                while isinstance(root, (ast.Attribute, ast.Subscript)):
                    self._step()
                    root = root.value
                reflection = self._reflective_member(node)
                if (isinstance(node.ctx, (ast.Store, ast.Del)) or reflection) and (
                    self._sdk_class(node.value)
                    or (root is not node.value and self._sdk_class(root))
                    or (reflection and self._sdk_instance(root))
                ):
                    self.file_rewritten = True
                    self.file_rewrite_reason = (
                        "workflow ownership unresolved due to SDK class patching"
                    )
                if self.origin(node) == "sys.modules" or node.attr in {"f_globals", "f_back"}:
                    self.file_rewritten = True
                    self.file_rewrite_reason = (
                        "workflow ownership unresolved due to module reflection or dynamic rewrite"
                    )
            elif isinstance(node, ast.Call):
                origin = self.symbol_origin(node.func)
                if origin == "builtins.getattr" and len(node.args) >= 2:
                    field = node.args[1]
                    if isinstance(field, ast.Constant) and field.value in {
                        "__globals__",
                        "__builtins__",
                        "f_globals",
                        "f_back",
                    }:
                        self.file_rewritten = True
                        self.file_rewrite_reason = "workflow ownership unresolved due to module reflection or dynamic rewrite"
                if origin in {"builtins.type", "types.new_class", "types.prepare_class"}:
                    bases_arg = node.args[1] if len(node.args) >= 2 else _keyword(node, "bases")
                    bases = self._value(bases_arg)
                    # Positional spreads may supply the entire dynamic class signature.
                    candidates: list[ast.AST] = [
                        arg.value for arg in node.args if isinstance(arg, ast.Starred)
                    ]
                    if bases is not None:
                        candidates.append(bases)
                    while candidates:
                        self._step()
                        raw = candidates.pop()
                        value = self._value(raw) or raw
                        if isinstance(value, (ast.List, ast.Tuple)):
                            candidates.extend(value.elts)
                        elif isinstance(value, ast.Starred):
                            candidates.append(value.value)
                        elif self._sdk_class(value):
                            self.file_rewritten = True
                            self.file_rewrite_reason = "workflow SDK subclass unresolved"
                            extra_gaps.append((node.lineno, self.file_rewrite_reason))
                            break
                if len(node.args) >= 2 and origin in _REWRITE_CALLS:
                    target = self._parameter(node.args[0])
                    attr = self._value(node.args[1])
                    if isinstance(attr, ast.Constant):
                        risky = isinstance(attr.value, str) and attr.value in _WORKFLOW_MEMBERS
                    else:
                        # An opaque field on a helper argument may replace a workflow method.
                        # A field copied to another local object gives no such evidence.
                        risky = target is not None
                    if risky and not self._own_instance(target):
                        member_written = True
                if any(
                    isinstance(arg, (ast.Name, ast.Attribute, ast.Call))
                    and self._argument_rewritten(arg)
                    and self._sdk_class(arg)
                    for arg in (*node.args, *(kw.value for kw in node.keywords))
                ):
                    self.file_rewritten = True
                    self.file_rewrite_reason = (
                        "workflow ownership unresolved due to SDK class patching"
                    )
            elif isinstance(node, ast.Import):
                if own_stem and any(
                    alias.name == own_stem
                    or (alias.name.endswith(f".{own_stem}") and alias.name != "langgraph.graph")
                    for alias in node.names
                ):
                    self.file_rewritten = True
                    self.file_rewrite_reason = (
                        "workflow ownership unresolved due to module self-import"
                    )
            elif isinstance(node, ast.ImportFrom):
                mod = node.module or ""
                if own_stem and (
                    (node.level > 0 and not mod and any(a.name == own_stem for a in node.names))
                    or mod == own_stem
                    or (mod.endswith(f".{own_stem}") and (node.level or mod != "langgraph.graph"))
                ):
                    self.file_rewritten = True
                    self.file_rewrite_reason = (
                        "workflow ownership unresolved due to module self-import"
                    )
            elif isinstance(node, ast.ClassDef):
                for base in node.bases:
                    base_origin = self.symbol_origin(base)
                    # The class body binds its own spelling only after the bases are evaluated.
                    shadows_builder = (
                        isinstance(base, ast.Name)
                        and base.id == node.name
                        and any(
                            name == base.id and line < node.lineno for name, line in builder_imports
                        )
                    )
                    if self._is_workflow_sdk_origin(base_origin) or shadows_builder:
                        self.file_rewritten = True
                        self.file_rewrite_reason = "workflow SDK subclass unresolved"
                        extra_gaps.append((node.lineno, "workflow SDK subclass unresolved"))
                        break
        if member_written and not self.file_rewritten:
            self.file_rewritten = True
            self.file_rewrite_reason = (
                "workflow ownership unresolved due to a workflow member write"
            )
        return extra_gaps

    def _at_module_scope(self, node: ast.AST) -> bool:
        current = self.parents.get(node)
        while current is not None:
            self._step()
            if isinstance(current, _DEFERRED):
                return False
            current = self.parents.get(current)
        return True

    def _reads(self, name: ast.Name, methods: set[str]) -> bool:
        parent = self.parents.get(name)
        return (
            isinstance(name.ctx, ast.Load)
            and isinstance(parent, ast.Attribute)
            and isinstance(parent.ctx, ast.Load)
            and parent.attr in methods
            and (parent.attr not in _WRAPPERS or not self._reference_rewritten(name))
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
            or not self._is_chat_origin(origin)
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

    def _chat_binding(self, call: ast.Call) -> bool:
        """Only infer binding on a chat constructor, or a direct local factory thereof."""
        if _method(call) != "bind_tools" or not isinstance(call.func, ast.Attribute):
            return False
        receiver = self._held(call.func.value)
        if not isinstance(receiver, ast.Call):
            return False
        if self._is_chat_origin(self.origin(receiver.func)):
            return True
        symbol = self._export(receiver.func, factory=True)
        if symbol is None:
            return False
        path, name = symbol
        provider = self.catalog.provider(path)
        return provider is not None and name in provider.chat_factories

    def _export(self, value: ast.AST, *, factory: bool = False) -> tuple[str, str] | None:
        """Direct module imports only. Reject aliases or uses that may change the export."""
        if not isinstance(value, (ast.Name, ast.Attribute)):
            return None
        root = value.value if isinstance(value, ast.Attribute) else value
        if not isinstance(root, ast.Name) or root.id not in self.imports:
            return None
        if self.imports[root.id].lineno >= root.lineno:
            return None
        symbol = self.project_symbol(value, factory)
        if symbol is None:
            return None
        # A second import can hold another name for a mutable group or its member.
        provider = PurePosixPath(symbol[0]).stem
        statement = self.parents[self.imports[root.id]]
        if statement in self.duplicate_imports or self.providers[provider] != {statement}:
            return None
        # A parent package can reach this module without a second import of its stem.
        for directory in PurePosixPath(symbol[0]).parts[:-1]:
            self._step()
            bindings = self.imported_packages.get(directory)
            if bindings and bindings != {statement}:
                return None
        if isinstance(statement, ast.ImportFrom) and isinstance(value, ast.Name):
            for sibling in statement.names:
                self._step()
                if sibling is not self.imports[root.id] and self.import_uses.get(
                    sibling.asname or sibling.name
                ):
                    return None
        for use in self.import_uses[root.id]:
            self._step()
            parent = self.parents.get(use)
            expr: ast.AST = use
            if isinstance(value, ast.Attribute):
                if not isinstance(parent, ast.Attribute) or not isinstance(parent.ctx, ast.Load):
                    return None
                expr = parent
                parent = self.parents.get(expr)
            if isinstance(parent, ast.Call) and parent.func is expr:
                continue
            if factory:
                return None
            if isinstance(parent, (ast.Tuple, ast.List)):
                parent = self.parents.get(parent)
            if isinstance(parent, ast.keyword) and parent.arg == "tools":
                parent = self.parents.get(parent)
            if not isinstance(parent, ast.Call) or (
                self.origin(parent.func) != "langgraph.prebuilt.ToolNode"
                and not self._chat_binding(parent)
            ):
                return None
        return symbol

    def _imported_tools(self, members: ast.AST | None) -> set[Target]:
        if isinstance(members, (ast.List, ast.Tuple)):
            items = members.elts
            collection = False
        elif isinstance(members, (ast.Name, ast.Attribute)):
            items = [members]
            collection = True
        else:
            return set()
        resolved: list[CallableTool] = []
        for item in items:
            self._step()
            symbol = self._export(item)
            if symbol is None:
                return set()
            path, name = symbol
            provider = self.catalog.provider(path)
            if provider is None:
                return set()
            if collection:
                for member in provider.groups.get(name, ()):
                    self._step()
                    resolved.append(member)
            elif name in provider.functions:
                resolved.append(provider.functions[name])
            else:
                return set()
        if len({tool.name for tool in resolved}) != len(resolved):
            return set()
        targets: set[Target] = set()
        for tool in resolved:
            self.tool_declarations[tool.ref] = tool
            targets.add(("configured-with", tool.ref))
        return targets

    def _tools(self, call: ast.Call) -> set[Target]:
        members: ast.AST | None = call.args[0] if call.args else _keyword(call, "tools")
        if (
            not _spread(call)
            and len(call.args) <= 1
            and not (call.args and _keyword(call, "tools"))
        ):
            imported = self._imported_tools(members)
            if imported:
                return imported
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
                if (
                    not isinstance(function, Function)
                    or len(function.decorator_list) != 1
                    or self._is_rewritten(function)
                ):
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
                    bool(path.parts)
                    and not path.is_absolute()
                    and ".." not in path.parts
                    and len(part.value) <= 1024
                    and all(_LABEL.fullmatch(p) and unchanged_by_redaction(p) for p in path.parts)
                ):
                    found.add(("reads-instructions", f"prompt:{path.as_posix()}"))
        return found

    def _contains_chat_call(
        self, fn: Function, depth: int = 0, seen: frozenset[ast.AST] = frozenset()
    ) -> bool:
        if depth == 0 and fn in self.chat_cache:
            return self.chat_cache[fn]
        if fn in seen or depth > _MAX_HELPER_DEPTH:
            return True
        next_seen = seen | {fn}
        result = False
        for node in ast.walk(fn):
            self._step()
            if _method(node) in _METHODS:
                result = True
                break
            if isinstance(node, ast.Call):
                callee = self._helper_function(node.func)
                if (
                    callee is not None
                    and callee is not fn
                    and not self._is_ancestor(fn, callee)
                    and self._contains_chat_call(callee, depth + 1, next_seen)
                ):
                    result = True
                    break
                if callee is None and self._unresolved_helper(node.func):
                    result = True
                    break
        if depth == 0:
            self.chat_cache[fn] = result
        return result

    def _may_exit_function(
        self, fn: Function, depth: int = 0, seen: frozenset[ast.AST] = frozenset()
    ) -> bool:
        if fn in seen or depth > _MAX_HELPER_DEPTH:
            return True
        next_seen = seen | {fn}
        pending: list[ast.AST] = list(fn.body)
        while pending:
            self._step()
            node = pending.pop()
            if isinstance(node, _NESTED):
                continue
            if isinstance(node, ast.Raise):
                return True
            if isinstance(node, ast.Call):
                if self.origin(node.func) in _EXIT_CALLS:
                    return True
                callee = self._helper_function(node.func)
                if callee is not None and self._may_exit_function(callee, depth + 1, next_seen):
                    return True
            pending.extend(ast.iter_child_nodes(node))
        return False

    def _unresolved_helper(self, func: ast.expr) -> bool:
        """Recognize opaque same-file callables without treating every call as a helper."""
        if isinstance(func, ast.Name):
            bound = self.binding(func)
            return bound is not None and any(
                isinstance(value, (Function, ast.Lambda)) for value in bound[1]
            )
        if isinstance(func, ast.Subscript):
            return isinstance(func.value, ast.Name) and self.binding(func.value) is not None
        if not isinstance(func, ast.Attribute):
            return False
        receiver = self._value(func.value)
        constructor = receiver.func if isinstance(receiver, ast.Call) else func.value
        if not isinstance(constructor, ast.Name):
            return False
        bound = self.binding(constructor)
        return bound is not None and any(isinstance(value, ast.ClassDef) for value in bound[1])

    def _effect_call_is_known(self, call: ast.Call) -> bool:
        if self._helper_function(call.func) is not None:
            return True
        origin = self.origin(call.func)
        if origin == "builtins.print" or (origin and origin.startswith("logging.")):
            return True
        if isinstance(call.func, ast.Attribute):
            receiver = self._value(call.func.value)
            if isinstance(receiver, ast.List):
                return call.func.attr in {"append", "extend", "clear"}
            if isinstance(receiver, ast.Dict):
                return call.func.attr in {"update", "setdefault", "clear"}
            if isinstance(receiver, ast.Call) and self.origin(receiver.func) == "logging.getLogger":
                return call.func.attr in {"debug", "info", "warning", "error", "critical", "log"}
        return False

    def _handler(
        self, fn: Function, depth: int = 0, stack: frozenset[ast.AST] = frozenset()
    ) -> tuple[set[Target], bool, bool]:
        """What a registered callable uses whenever it runs to completion, whether that is
        every chat-shaped call in it, and whether it may exit via raise/sys.exit."""
        if depth == 0 and fn in self.handled:
            return self.handled[fn]
        if fn in stack or depth > _MAX_HELPER_DEPTH:
            return set(), False, True
        if self._is_rewritten(fn) or fn.decorator_list:
            return set(), False, False
        found: set[Target] = set()
        established: set[ast.AST] = set()
        visited_calls: set[ast.AST] = set()
        helper_incomplete = False
        may_exit = False
        # Calling a generator function runs none of its body.
        in_scope: list[ast.AST] = list(fn.body)
        generator = False
        while in_scope:
            self._step()
            node = in_scope.pop()
            if isinstance(node, (ast.Yield, ast.YieldFrom)):
                generator = True
                break
            if not isinstance(node, _NESTED):
                in_scope.extend(ast.iter_child_nodes(node))
        for statement in () if generator else fn.body:
            stmt_exits = False
            if isinstance(statement, (ast.Return, ast.Assign, ast.AnnAssign, ast.Expr)):
                stmt_found: set[Target] = set()
                stmt_established: set[ast.AST] = set()
                h_inc, h_exits = self._calls(
                    statement.value,
                    fn,
                    stmt_found,
                    stmt_established,
                    visited_calls,
                    depth,
                    stack,
                )
                if h_inc:
                    helper_incomplete = True
                direct_call = statement.value
                if isinstance(statement, ast.Expr) and isinstance(direct_call, ast.Await):
                    direct_call = direct_call.value
                if (
                    isinstance(statement, ast.Expr)
                    and isinstance(direct_call, ast.Call)
                    and direct_call not in stmt_established
                    and _method(direct_call) not in _METHODS
                    and not self._effect_call_is_known(direct_call)
                ):
                    h_exits = helper_incomplete = True
                if h_exits:
                    stmt_exits = True
                    may_exit = True
                else:
                    found.update(stmt_found)
                    established.update(stmt_established)
            # Stop at a statement holding an exit outside the code it defines.
            pending: list[ast.AST] = [statement]
            while pending and not stmt_exits:
                self._step()
                node = pending.pop()
                if isinstance(node, _EXITS):
                    stmt_exits = True
                    if isinstance(node, ast.Raise):
                        may_exit = True
                    break
                if isinstance(node, ast.Call):
                    if self.origin(node.func) in _EXIT_CALLS:
                        stmt_exits = True
                        may_exit = True
                        break
                    callee = self._helper_function(node.func)
                    if callee is not None and self._may_exit_function(callee):
                        stmt_exits = True
                        may_exit = True
                        break
                pending.extend(() if isinstance(node, _NESTED) else ast.iter_child_nodes(node))
            if stmt_exits:
                break
        unestablished = False
        for node in ast.walk(fn):
            if _method(node) in _METHODS and node not in established:
                unestablished = True
                break
            if isinstance(node, ast.Call) and node not in visited_calls:
                callee = self._helper_function(node.func)
                if (
                    callee is not None
                    and callee is not fn
                    and not self._is_ancestor(fn, callee)
                    and (self._is_rewritten(callee) or self._contains_chat_call(callee))
                ):
                    unestablished = True
                    break
                if callee is None and self._unresolved_helper(node.func):
                    unestablished = True
                    break
        result = (found, not generator and not unestablished and not helper_incomplete, may_exit)
        if depth == 0:
            self.handled[fn] = result
        return result

    def _calls(
        self,
        root: ast.AST | None,
        owner_fn: Function,
        found: set[Target],
        established: set[ast.AST],
        visited_calls: set[ast.AST],
        depth: int,
        stack: frozenset[ast.AST],
    ) -> tuple[bool, bool]:
        pending = [root] if root is not None else []
        helper_incomplete = False
        stmt_exits = False
        while pending:
            self._step()
            node = pending.pop()
            if isinstance(node, (*_DEFERRED, ast.BoolOp)):
                continue
            if isinstance(node, ast.Compare) and len(node.comparators) > 1:
                pending.extend((node.left, node.comparators[0]))
                continue
            pending.extend(ast.iter_child_nodes(node))
            if not isinstance(node, ast.Call):
                continue
            visited_calls.add(node)
            if self.origin(node.func) in _EXIT_CALLS:
                stmt_exits = True
                continue
            callee = self._helper_function(node.func)
            if callee is not None and callee is not owner_fn:
                if isinstance(callee, ast.AsyncFunctionDef) and not isinstance(
                    self.parents.get(node), ast.Await
                ):
                    helper_incomplete = True
                    continue
                if self._is_ancestor(owner_fn, callee):
                    if self._may_exit_function(callee):
                        stmt_exits = True
                else:
                    h_found, h_complete, h_exits = self._handler(
                        callee, depth + 1, stack | {owner_fn}
                    )
                    if h_exits:
                        stmt_exits = True
                    else:
                        found.update(h_found)
                    if not h_complete:
                        helper_incomplete = True
                continue
            if callee is None and self._unresolved_helper(node.func):
                helper_incomplete = True
            if _method(node) in _METHODS and isinstance(node.func, ast.Attribute):
                bound = self._held(node.func.value)
                if isinstance(bound, ast.Call) and self._chat_binding(bound):
                    if _unusual(bound, 1) or (bound.args and _keyword(bound, "tools")):
                        flagged = False
                        for expr in (*bound.args, *(kw.value for kw in bound.keywords)):
                            for item in ast.walk(expr):
                                self._step()
                                if isinstance(item, ast.Name) and item.id in self.import_names:
                                    self._gap(bound.lineno, "workflow tool binding unresolved")
                                    flagged = True
                                    break
                            if flagged:
                                break
                    else:
                        members = bound.args[0] if bound.args else _keyword(bound, "tools")
                        linked = self._imported_tools(members)
                        if not linked and members is not None:
                            for item in ast.walk(members):
                                self._step()
                                if isinstance(item, ast.Name) and item.id in self.import_names:
                                    self._gap(bound.lineno, "workflow tool binding unresolved")
                                    break
                        found.update(linked)
            target = self._model_use(node)
            if target is None:
                continue
            established.add(node)
            found.add(("uses-model", target))
            key = "inputs" if _method(node) in {"batch", "abatch"} else "input"
            invocation_input = node.args[0] if node.args else _keyword(node, key)
            if invocation_input is not None:
                found.update(self._prompt_inputs([invocation_input]))
        return helper_incomplete, stmt_exits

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
        for node in nodes:
            if isinstance(node, Function):
                for inner in ast.walk(node):
                    if inner is not node and isinstance(inner, Function):
                        continue
                    if isinstance(inner, (ast.Global, ast.Nonlocal)):
                        owner: ast.AST | None = self.parents.get(inner)
                        while owner is not None and not isinstance(owner, Function):
                            owner = self.parents.get(owner)
                        if owner is node:
                            self.func_declared[node].update(inner.names)
                    elif (
                        isinstance(inner, ast.AnnAssign)
                        and inner.value is None
                        and inner.simple
                        and isinstance(inner.target, ast.Name)
                    ):
                        owner = self.parents.get(inner)
                        while owner is not None and not isinstance(owner, Function):
                            owner = self.parents.get(owner)
                        if owner is node:
                            self.local_annotations[node].add(inner.target.id)
        if self.catalog.sources:
            aliases: Counter[str] = Counter()
            seen_aliases: set[tuple[ast.AST, str]] = set()
            for node in nodes:
                if isinstance(node, ast.alias):
                    local = node.asname or node.name.partition(".")[0]
                    aliases[local] += 1
                    statement = self.parents[node]
                    if (statement, node.name) in seen_aliases:
                        self.duplicate_imports.add(statement)
                    seen_aliases.add((statement, node.name))
                    self.import_names.add(local)
                    package = node.name.rpartition(".")[2]
                    if isinstance(statement, ast.Import) and not node.asname:
                        package = local
                    self.imported_packages[package].add(statement)
                    if isinstance(statement, ast.ImportFrom) and statement.module:
                        self.providers[statement.module.rpartition(".")[2]].add(statement)
                    self.providers[node.name.rpartition(".")[2]].add(statement)
                    if isinstance(self.parents.get(statement), ast.Module):
                        self.imports[local] = node
                elif isinstance(node, ast.Name):
                    if isinstance(node.ctx, ast.Load):
                        self.import_uses[node.id].append(node)
                    else:
                        aliases[node.id] += 1
                elif isinstance(node, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
                    aliases[node.name] += 1
                elif isinstance(node, ast.arg):
                    aliases[node.arg] += 1
                elif (
                    isinstance(node, (ast.ExceptHandler, ast.MatchStar, ast.MatchAs)) and node.name
                ):
                    aliases[node.name] += 1
                elif isinstance(node, ast.MatchMapping) and node.rest:
                    aliases[node.rest] += 1
            self.imports = {k: v for k, v in self.imports.items() if aliases[k] == 1}
        try:
            extra_gaps = self._check_file_rewrites(nodes)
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
            for line, reason in extra_gaps:
                self._gap(line, reason)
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

    def _post_compile_name(
        self, stmt: ast.stmt, following: ast.stmt | None, call: ast.Call
    ) -> tuple[str | None, ast.Attribute | None]:
        """Only a unique compile result named by the very next statement."""
        if (
            not isinstance(stmt, ast.Assign)
            or len(stmt.targets) != 1
            or not isinstance(stmt.targets[0], ast.Name)
            or not isinstance(following, ast.Assign)
            or len(following.targets) != 1
            or _keyword(call, "name") is not None
            or _spread(call)
        ):
            return None, None
        target = following.targets[0]
        if (
            not isinstance(target, ast.Attribute)
            or target.attr != "name"
            or not isinstance(target.value, ast.Name)
            or target.value.id != stmt.targets[0].id
            or self._value(target.value) is not call
        ):
            return None, None
        return _label(following.value, pattern=_WORKFLOW_NAME), target

    def _scope(self, statements: list[ast.stmt], scope_key: str) -> None:
        declarations: Counter[str] = Counter()
        targets: defaultdict[ast.Call, set[Target]] = defaultdict(set)
        for idx, stmt in enumerate(statements):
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
            naming = None
            if name is None:
                following = statements[idx + 1] if idx + 1 < len(statements) else None
                name, naming = self._post_compile_name(stmt, following, call)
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
            modified = self._compiled_modified(stmt, naming)
            if self.file_rewritten:
                self._gap(call.lineno, self.file_rewrite_reason)
            if modified:
                self._gap(
                    call.lineno, "compiled workflow modified after compile; ownership unresolved"
                )
            for kind, target in (
                ()
                if (builder in self.changed or self.file_rewritten or modified)
                else sorted(targets[builder])
            ):
                self._step()
                conditions = "the registered LangGraph node runs"
                if kind == "configured-with":
                    if not self.catalog.emit(self.result, self.tool_declarations[target]):
                        self._gap(call.lineno, "workflow tool declaration limit reached")
                        continue
                    conditions = "the registered LangGraph node uses its declared tool binding"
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
            if self._is_rewritten(value):
                self._gap(call.lineno, "workflow node ownership unresolved")
                return
            found, complete, _ = self._handler(value)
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
        elif (
            edge.relationship == "invokes"
            and presence.collector == "mcp"
            or (
                edge.relationship == "configured-with"
                and presence.collector == "source"
                and isinstance(target, ToolComponent)
                and target.bom_ref.startswith("tool:langgraph:")
            )
        ):
            owner.tool_refs.append(target.bom_ref)
        elif edge.relationship == "reads-instructions" and presence.collector == "prompt":
            owner.prompt_refs.append(target.bom_ref)
        else:
            continue
        bom.add_dependency(edge)
