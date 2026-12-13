"""Read the model and dataset identifiers Python gives an SDK without importing or running it.

Files can import an SDK or a project class that extends its loader; ``docs/collectors.md`` says what is read
and what is a gap. A model argument is followed within its file to each text it may hold.
Each name in each scope is worked out once, so the work is linear.
"""

from __future__ import annotations

import ast
import builtins
import sys
from collections.abc import Callable, Iterable, Iterator, Sequence
from dataclasses import dataclass, field
from pathlib import PurePosixPath
from typing import TypeGuard, TypeVar

from nexus_symbiote import limits
from nexus_symbiote.scanners.base import parse_python
from nexus_symbiote.scanners.source_datasets import DATASET_LOADERS, DatasetDeclarations
from nexus_symbiote.scanners.source_python_tables import (
    AI_ROOTS,
    AI_SUBMODULES,
    CLASS_METHODS,
    DOTTED,
    EMBEDDING_KEYWORDS,
    ENVIRONMENT_READS,
    FORWARDERS,
    IMPORTED,
    MODEL_CALLS,
    MODEL_KEYWORDS,
    POSITIONAL_FLAGS,
    POSITIONAL_MODELS,
    POSITIONAL_OPTIONS,
    REPO_ID_CLASSES,
    ROUTERS,
    TEXT_CALLS,
    WEIGHT_CLASSES,
    WEIGHT_ROOTS,
)
from nexus_symbiote.scanners.source_references import (
    Declarations,
    environment_name,
    model_identifier,
    placeholder,
)
from nexus_symbiote.scanners.workflow_imports import WorkflowCatalog

METHOD = "python-ast"
LOCAL = "<project>"
# What a callee is, is followed this far: each step is one attribute, call or alias.
MAX_ORIGIN_DEPTH = 32
# A model argument is followed this far through names and conditionals, to at most so
# many values; joined text keeps at most so many texts of at most so many characters.
MAX_DEPTH = 12
MAX_CANDIDATES = 16
MAX_STRINGS = 16
MAX_TEXT = 256
# Environment variables that may override one text, past which the rest are cut.
MAX_VARIABLES = 16
MAX_STEPS = 2_000_000
# A dotted name longer than this is not followed, so no read costs a long name's length.
MAX_ORIGIN = 256
# How far above the importing file, and how deep into a package, a module is looked for.
MAX_ANCESTORS = 32
MAX_PACKAGES = 8
MAX_CACHED = 100_000
_FUNCTIONS = (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)
_COMPREHENSIONS = (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)
_SCOPES = (*_FUNCTIONS, ast.ClassDef, *_COMPREHENSIONS)
_DEFINITIONS = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)
# ``type M = int``, from Python 3.12, binds ``M`` to a type.
_TYPE_ALIASES = tuple(kind for kind in (getattr(ast, "TypeAlias", None),) if kind is not None)
_DISPLAYS: dict[type[ast.AST], str] = {
    ast.List: "list", ast.ListComp: "list", ast.Dict: "dict", ast.DictComp: "dict",
    ast.Set: "set", ast.SetComp: "set", ast.Tuple: "tuple", ast.JoinedStr: "str",
}  # fmt: skip
_TRANSFORMS: dict[str, Callable[[str], str]] = {
    "lower": str.lower, "strip": str.strip, "upper": str.upper,
}  # fmt: skip
_BUILTINS = frozenset(dir(builtins))
_ANYTHING = frozenset({"builtins.object", "typing.Any", "typing_extensions.Any"})
MAX_INHERITANCE = 4
# The origin of a name that ``type(name, bases, namespace)`` made a class of.
_TYPED = "builtins.type()"
# What reads an attribute by its name, or changes or deletes one, and what a getter or setter
# object gives a class or module to: the attribute they reach is not one the reader sees.
_REFLECTORS = frozenset(
    {
        "builtins.delattr", "builtins.getattr", "builtins.object.__delattr__",
        "builtins.object.__setattr__", "builtins.setattr", "builtins.type.__delattr__",
        "builtins.type.__setattr__",
    }
)  # fmt: skip
_GETTERS = frozenset({"operator.attrgetter()", "operator.methodcaller()"})
# Calls that run what they are given on their own: a thread, a process, a pool or an executor.
_RUNNERS = frozenset({"builtins.map", "itertools.starmap", "multiprocessing.Process",
                      "threading.Thread", "threading.Timer"})  # fmt: skip
_RUNNING = frozenset({"apply", "apply_async", "imap", "imap_unordered", "map", "map_async",
                      "run_in_executor", "starmap", "starmap_async", "submit"})  # fmt: skip
# What a loader may be given to without a later call of it: a test of what it is, text, or ``cast``.
_INSPECTORS = frozenset(
    {
        "builtins.callable", "builtins.dir", "builtins.hasattr", "builtins.help", "builtins.id",
        "builtins.isinstance", "builtins.issubclass", "builtins.print", "builtins.repr",
        "builtins.str", "builtins.type", "inspect.getsource", "inspect.isfunction",
        "inspect.ismethod", "inspect.signature", "typing.cast", "typing_extensions.cast",
    }
)  # fmt: skip
# The attributes of a weights loader that a call loads a model through: assigning one changes it.
_LOADING = CLASS_METHODS | MODEL_CALLS | frozenset({"__new__"})
_ACCESSORS = frozenset({"builtins.getattr", "typing.cast", "typing_extensions.cast"})
# What Python's containers, copy, next, min and max give, or a stub's class names, may be anything.
_TAKES = (".choice", ".copy", ".deepcopy", ".get", ".max", ".min", ".next", ".pop", ".popitem",
          ".popleft", ".setdefault")  # fmt: skip
_STUBS = ("botocore.", "mypy_boto3", "types_boto3")
# Keywords that hold the options a model is loaded with, and what may hold such a dict.
_KWARGS = ("config_kwargs", "huggingface_pipeline_kwargs", "model_kwargs", "pipeline_kwargs",
           "processor_kwargs", "tokenizer_kwargs")  # fmt: skip
_DICTS = (ast.Dict, ast.Call)
# Keywords whose value a call reads as options, as it reads a ``**`` spread.
_OPTIONS_KEYWORDS = (None, *_KWARGS)
# Roots whose objects are not another library's: what they make may be text.
_NOT_LIBRARIES = frozenset({"builtins", *sys.stdlib_module_names})
_T = TypeVar("_T")
_K = TypeVar("_K")
_SHADOWED = "imports an SDK by a name that a module of the project also has; not read as the SDK"
_CUT = (
    "Python source binds more names or values than the collector follows; "
    "some declarations were not read"
)
_NODES = "Python source has more syntax nodes than the python-nodes limit; not read"
_PREFIXES = "Python source imports dotted names of more parts than the collector reads; not read"
_UNREAD = "bound to a value the collector cannot read as a model"
_GIVEN = "given to a callee the project defines, which is not followed"
_THROUGH = (
    "given to a class of the project that is read through its bases in this file only, and "
    "another module may change it"
)
_ELSEWHERE = (
    "model argument is bound in another module of the project, which the collector does "
    "not follow; not inventoried"
)
_OPTIONS = (
    "a model is loaded with options the collector cannot read; whether it may run its own "
    "code is not known"
)
_REFLECTED = (
    "an SDK name is reached with getattr or setattr, so the call it makes is not read; "
    "not inventoried"
)
_REPLACED = (
    "an attribute of an SDK loader is assigned, so a call through it is not read; not inventoried"
)
_DEFERRED = (
    "a model loader is bound with functools.partial, whose later call may set options the "
    "collector cannot read; whether it may run its own code is not known"
)
_PASSED = (
    "a model loader of an SDK, or of a class of the project that extends one, is given to a call "
    "that runs it later, so what it loads is not read; not inventoried"
)
_UNRESOLVED = (
    "a model is loaded by a loader method of an object the collector cannot resolve, so what "
    "it loads is not read; not inventoried"
)


@dataclass(eq=False)
class Module:
    """One parsed file: its imports, the scope of each node and what each scope binds."""

    path: str
    tree: ast.Module
    nodes: list[ast.AST] = field(default_factory=list)
    imports: dict[str, str] = field(default_factory=dict)
    imported: dict[ast.alias, str] = field(default_factory=dict)
    relative_names: set[str] = field(default_factory=set)
    # The modules its import statements name, and the names they import from them.
    modules: set[str] = field(default_factory=set)
    imports_weights: bool = False
    members: set[str] = field(default_factory=set)
    scopes: dict[ast.AST, ast.AST | None] = field(default_factory=dict)
    # Names a scope declares ``global`` or ``nonlocal``, which bind in another scope.
    declared: dict[ast.AST | None, dict[str, str]] = field(default_factory=dict)
    bindings: dict[ast.AST | None, dict[str, list[ast.AST]]] = field(default_factory=dict)
    nonlocal_writes: dict[tuple[ast.AST, str], list[ast.AST]] = field(default_factory=dict)
    parameters: dict[ast.AST, dict[str, ast.arg]] = field(default_factory=dict)
    # Names the file reads other than by spreading them into a call with ``**`` or giving
    # them as a call's options, or binds where something else holds the same value, and
    # whether an import with ``*`` may bind any name.
    touched: set[str] = field(default_factory=set)
    spread: set[int] = field(default_factory=set)
    starred: bool = False
    star_paths: set[str] = field(default_factory=set)
    star_loaders: dict[tuple[str, str | None], str | None] = field(default_factory=dict)
    descriptor_owners: dict[ast.ClassDef, bool] = field(default_factory=dict)
    # Names an import binds by a path too long to follow: not in ``imports``, still not the file's own.
    unfollowed: set[str] = field(default_factory=set)
    # Whether the file may change what a class it defines is made or called as in a way the
    # reader does not follow, so that no class of it is read through the bases it names.
    loud: bool = False
    # Names the file stores as an attribute of anything but an instance (``module.Mine = ...``,
    # ``setattr(module, "Mine", ...)``), which may bind the name of one of its classes anew.
    stored: set[str] = field(default_factory=set)
    # The calls each name is given to as options, which may change the dict they are given.
    options: dict[str, list[ast.Call]] = field(default_factory=dict)
    # Names the module imports from two places, so which one Python binds last is not known.
    reimported: set[str] = field(default_factory=set)
    # ``_Class__name``: what Python binds or reads for ``__name`` in a class, not followed.
    mangled: set[str] = field(default_factory=set)
    # Each parameter's default, and the innermost class around each scope, once worked out.
    defaults: dict[ast.arg, ast.expr] = field(default_factory=dict)
    classes: dict[ast.AST, ast.ClassDef | None] = field(default_factory=dict)
    # Names bound to a class, to another name or to a call's result, which a call may construct,
    # and the scope around each comprehension that is none, once worked out.
    classy: set[str] = field(default_factory=set)
    around: dict[ast.AST, ast.AST | None] = field(default_factory=dict)
    class_bindings: dict[_Scoped, bool] = field(default_factory=dict)
    super_bases: dict[tuple[ast.ClassDef, str | None], tuple[str | None, bool]] = field(
        default_factory=dict
    )
    receiver_names: set[str] = field(default_factory=set)
    receivers: dict[ast.arg, tuple[ast.ClassDef, bool] | None] = field(default_factory=dict)


@dataclass(frozen=True, eq=False)
class _Value:
    module: Module
    node: ast.AST
    # Environment variables that, when set, give the value in place of this one.
    variables: frozenset[str] = frozenset()


_Scoped = tuple[int, str]
# The texts an expression spells, each with the variables that may override it, and
# whether that is all it can hold.
_Text = tuple[str, frozenset[str]]
_Spelling = tuple[tuple[_Text, ...], bool]


def _split(origin: str) -> tuple[str, str, str | None]:
    """The module, symbol and class method an origin names."""
    parts = origin.split(".")
    if len(parts) >= 2 and parts[-1] in CLASS_METHODS:
        return ".".join(parts[:-2]), parts[-2], parts[-1]
    return ".".join(parts[:-1]), parts[-1], None


def _under(origin: str, prefix: str) -> bool:
    return origin == prefix or origin.startswith(prefix + ".")


def _row(origin: str | None, table: dict[tuple[str, str], _T]) -> _T | None:
    """The row of ``table`` for the constructor or function ``origin`` names."""
    if origin is None or "(" in origin or origin.startswith(LOCAL):
        return None
    module, symbol, method = _split(origin)
    names = [f"{symbol}.{method}", symbol, method] if method else [symbol]
    for name in names:
        for (prefix, wanted), row in table.items():
            if wanted in (name, "*") and _under(module, prefix):
                return row
    return None


def _keywords(call: ast.Call) -> dict[str, ast.expr]:
    return {keyword.arg: keyword.value for keyword in call.keywords if keyword.arg is not None}


def _constant(node: ast.AST | None) -> object:
    return node.value if isinstance(node, ast.Constant) else None


def _written(node: ast.AST) -> bool:
    """Whether an argument is a text written out: a model name or a path."""
    return isinstance(node, ast.Constant) and isinstance(node.value, str) and bool(node.value)


def _unset(node: ast.AST) -> bool:
    """Whether a keyword is written as nothing: None, an empty text or another false constant."""
    return isinstance(node, ast.Constant) and not node.value


def _ai_import(dotted: str) -> bool:
    root = dotted.split(".", 1)[0]
    if root not in AI_ROOTS:
        return False
    parts = AI_SUBMODULES.get(root)
    return parts is None or any(_under(dotted, part) for part in parts)


def _sdk(origin: str | None) -> bool:
    """Whether a callee whose origin is known is part of an SDK."""
    return origin is not None and _ai_import(origin.split("()", 1)[0])


def _library(origin: str | None) -> bool:
    """Whether an origin is another library's, outside the SDKs, the project and Python."""
    if origin is None or origin.startswith(LOCAL) or _sdk(origin):
        return False
    return not _python(origin)


def _python(origin: str | None) -> bool:
    """Whether an origin is a builtin's or the standard library's."""
    return origin is not None and origin.split(".", 1)[0].split("(", 1)[0] in _NOT_LIBRARIES


def _hops(node: ast.AST) -> int:
    """The attributes read on the way to a callee: one is a method, more a container."""
    count = 0
    while isinstance(node, ast.Attribute):
        node, count = node.value, count + 1
    return count


def _class_member(dotted: str) -> bool:
    """Whether a dotted name reaches its last part through a class, named in CapWords."""
    return any(part[:1].isupper() and not part.isupper() for part in dotted.split(".")[:-1])


def _model_call(function: ast.expr) -> bool:
    """Whether a callee is a bare name or unknown, or is reached through names SDK calls use."""
    if isinstance(function, (ast.Name, ast.Starred)):
        return True
    while isinstance(function, ast.Attribute):
        if function.attr in MODEL_CALLS:
            return True
        function = function.value
    return False


def _loads_weights(origin: str) -> bool:
    """Whether a call is a weights library's loader, not a method of what one made."""
    _, symbol, _ = _split(origin)
    loads = symbol in WEIGHT_CLASSES or any(_under(origin, root) for root in WEIGHT_ROOTS)
    return loads and "(" not in origin


def _own(owner: ast.ClassDef) -> Iterator[ast.AST]:
    """The nodes a class body runs as the class is made, those of a nested ``if``, ``try`` or
    loop too, and what a method, a lambda, a comprehension or a nested class has the body
    evaluate (a default, a decorator, a base), but not what runs when they are called."""
    stack: list[ast.AST] = list(owner.body)
    while stack:
        node = stack.pop()
        yield node
        stack.extend(_outside(node) if isinstance(node, _SCOPES) else ast.iter_child_nodes(node))


def _binds(node: ast.AST) -> str | None:
    """The name a node of a class body binds by name, if it binds one."""
    if isinstance(node, (*_FUNCTIONS, ast.ClassDef, ast.ExceptHandler, ast.MatchAs, ast.MatchStar)):
        return getattr(node, "name", None)
    if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store):
        return node.id
    if isinstance(node, ast.alias):
        return node.asname or node.name.split(".")[0]
    if isinstance(node, ast.MatchMapping):
        return node.rest
    return None


def _bound(owner: ast.ClassDef) -> frozenset[str]:
    """The names a class body binds as the class is made."""
    return frozenset(name for node in _own(owner) if (name := _binds(node)) is not None)


# Methods a class has another class run, or call, as it is made: a base's, a descriptor's, a
# subscripted base's. They may give the class a constructor, or a base, of their own.
_HOOKS = frozenset(
    {"__class_getitem__", "__init_subclass__", "__mro_entries__", "__prepare__", "__set_name__"}
)
# What storing on a class may change about what it is made as, or what a loader makes of it.
_CHANGES = _HOOKS | CLASS_METHODS | frozenset({"__bases__", "__class__", "__init__", "__new__"})
# What stores on a class, a module or a namespace by a route the reader does not follow, and that
# a file need only mention to use, as ``functools.partial(setattr, Mine, "__init__")`` does.
_RISKY = frozenset(
    {
        "__build_class__", "__builtins__", "__import__", "builtins", "compile", "delattr", "eval",
        "exec", "globals", "importlib", "locals", "setattr", "vars",
    }
)  # fmt: skip
_RISKY_ATTRIBUTES = frozenset(
    {"__build_class__", "__delattr__", "__dict__", "__setattr__", "__setitem__"}
)
_RISKY_MODULES = frozenset({"builtins", "importlib"})


def _itself(node: ast.AST) -> bool:
    """``self`` or ``super()``, which stand for an instance, not for a class of the file."""
    return (isinstance(node, ast.Name) and node.id == "self") or (
        isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "super"
    )


def _reached(node: ast.AST) -> bool:
    """Whether an attribute, or one it is reached through (``Mine.__init__.__defaults__``), is
    one that changes what a class is made or loaded as."""
    while isinstance(node, ast.Attribute):
        if node.attr in _CHANGES:
            return True
        node = node.value
    return False


def _stored(node: ast.AST) -> str | None:
    """The name of an attribute a node stores on anything but an instance, as ``module.Mine = x``
    does: it may bind the name of a class of the file anew."""
    if isinstance(node, ast.Attribute) and isinstance(node.ctx, (ast.Store, ast.Del)):
        return None if _itself(node.value) else node.attr
    return None


def _dynamic(node: ast.AST, own: str) -> bool:
    """Whether a node may change a class the file defines, or what it is made or called as, in a
    way the reader does not follow: a hook that runs as a class is made; a store of a
    constructor, a base, a hook or a loader on anything but an instance; a mention of a name that
    stores by another route (``setattr``, ``globals``, ``eval``, ``__setitem__``, a ``__dict__``
    of anything but an instance); or an import of ``builtins``, ``importlib`` or the file itself,
    which ``own`` names."""
    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
        return node.name in _HOOKS
    if isinstance(node, ast.Name):
        return node.id in _RISKY
    if isinstance(node, ast.Attribute):
        if _itself(node.value):
            return False
        return node.attr in _RISKY_ATTRIBUTES or (
            isinstance(node.ctx, (ast.Store, ast.Del)) and _reached(node)
        )
    modules = _RISKY_MODULES | {own}
    if isinstance(node, ast.Import):
        return any(alias.name.split(".")[0] in modules for alias in node.names)
    if isinstance(node, ast.ImportFrom):
        return node.level == 0 and (node.module or "").split(".")[0] in modules
    return False


# Bases that change no construction: what a class is without one, and what a type hint makes.
_INERT = ("builtins.object", "typing", "typing_extensions", "abc")


def _inert(origin: str | None) -> bool:
    return origin is not None and any(_under(origin, prefix) for prefix in _INERT)


# What is no dict of options: a literal of another kind. A name, a call or a dict may be one.
_NOT_OPTIONS = (ast.List, ast.Tuple, ast.Set, ast.JoinedStr, ast.Lambda)


def _not_a_flag(value: ast.expr) -> bool:
    """Whether an argument at a flag's position is no flag in any release: a false literal,
    which ``trust_remote_code`` reads as unset, or an empty container."""
    if isinstance(value, ast.Constant):
        return not value.value
    if isinstance(value, ast.Dict):
        return not value.keys
    return isinstance(value, (ast.List, ast.Tuple)) and not value.elts


def _another_parameter(value: ast.expr) -> bool:
    """Whether an argument at a flag's position, that is no false literal or empty container, is
    a literal other than ``True``: the flag in a release that has it there, as the libraries read
    the flag by its truth, and in another release a text, a number or a container that a
    parameter of another kind takes."""
    if isinstance(value, ast.Constant):
        return not isinstance(value.value, bool)
    return isinstance(value, (ast.Dict, ast.List, ast.Tuple, ast.Set, ast.JoinedStr, ast.Lambda))


def _private(name: str) -> bool:
    """Whether Python mangles ``name`` in a class: ``__name``, but not ``__name__``."""
    return name.startswith("__") and not name.endswith("__")


def _mangled(owner: ast.ClassDef, name: str) -> str:
    stripped = owner.name.lstrip("_")
    return f"_{stripped}{name}" if stripped else name


def _makes(origin: str | None) -> bool:
    """Whether an origin is an object an SDK makes, not text, a path or what may hold one."""
    return (
        origin is not None
        and origin.endswith("()")
        and _sdk(origin)
        and not _under(origin, "boto3")
        and origin[:-2].rsplit(".", 1)[-1] not in TEXT_CALLS
        and ".types." not in origin
    )


def _outside(node: ast.AST) -> list[ast.AST]:
    """What a function, class or comprehension evaluates in the scope around it."""
    if isinstance(node, _FUNCTIONS):
        arguments = node.args
        parts: list[ast.AST] = [*arguments.defaults, *filter(None, arguments.kw_defaults)]
        if not isinstance(node, ast.Lambda):
            every = [*arguments.posonlyargs, *arguments.args, *arguments.kwonlyargs]
            every += filter(None, (arguments.vararg, arguments.kwarg))
            parts += [*node.decorator_list, *filter(None, (a.annotation for a in every))]
            parts += filter(None, [node.returns])
        return parts
    if isinstance(node, ast.ClassDef):
        return [*node.decorator_list, *node.bases, *(keyword.value for keyword in node.keywords)]
    if isinstance(node, _COMPREHENSIONS):
        return [node.generators[0].iter]
    return []


def _members(annotation: ast.expr | None) -> list[ast.expr] | None:
    """Flatten union annotations within the same bound as other candidate lists."""
    pending = [annotation] if annotation is not None else []
    members: list[ast.expr] = []
    remaining = MAX_CANDIDATES * 3
    while pending:
        remaining -= 1
        if remaining < 0:
            return None
        item = pending.pop()
        if isinstance(item, ast.BinOp) and isinstance(item.op, ast.BitOr):
            pending.extend((item.right, item.left))
        elif isinstance(item, ast.Subscript) and _named(item.value) in ("Optional", "Union"):
            inner = item.slice
            if isinstance(inner, ast.Tuple):
                if len(inner.elts) > MAX_CANDIDATES:
                    return None
                pending.extend(reversed(inner.elts))
            else:
                pending.append(inner)
        elif isinstance(item, ast.Constant):
            if item.value is not None:
                # A quoted forward reference can name any type, including a non-SDK one.
                return []
        else:
            members.append(item)
            if len(members) > MAX_CANDIDATES:
                return None
    return members


def _named(node: ast.expr) -> str | None:
    return (
        node.id
        if isinstance(node, ast.Name)
        else node.attr
        if isinstance(node, ast.Attribute)
        else None
    )


def _falsy(node: ast.AST | None) -> bool:
    """Whether a default is absent or a constant that ``or`` passes over."""
    return node is None or (isinstance(node, ast.Constant) and not node.value)


def _scope_key(module: Module, scope: ast.AST | None, name: str) -> _Scoped:
    # A module's own scope is its tree, so the names of two modules never meet.
    return (id(module.tree if scope is None else scope), name)


class PythonReader:
    """Reads the Python files of one project into a ``Declarations``."""

    def __init__(self, declarations: Declarations, files: frozenset[str]) -> None:
        """``files`` names every Python file of the project, read or not: each may shadow."""
        self._found = declarations
        self._datasets = DatasetDeclarations(declarations)
        self._files = files
        self.export_names: set[str] = set()
        self._star_names: dict[str, frozenset[str] | None] = {}
        self._reexports: dict[str, set[str]] = {}
        self._public_exports: set[str] = set()
        self._descriptors: set[tuple[str, str]] = set()
        self._exported: dict[tuple[str, str, str | None], tuple[str, bool]] = {}
        self._resolved: dict[tuple[str, str], tuple[str | None, bool]] = {}
        self._local: dict[tuple[str, str], tuple[bool, bool]] = {}
        # Kept for one file at a time, keyed by its syntax nodes.
        self._origins: dict[int, str | None] = {}
        self._named: dict[_Scoped, str | None] = {}
        self._scoped: dict[_Scoped, list[_Value] | None] = {}
        self._lookups: dict[_Scoped, tuple[_Scoped, list[_Value]] | None] = {}
        self._reads: dict[int, tuple[str, ast.expr | None] | None] = {}
        self._lineages: dict[tuple[int, str | None, int], tuple[str | None, bool]] = {}
        self._owned: dict[int, frozenset[str]] = {}
        self._spelled: dict[int, _Spelling] = {}
        # Whether every call a name is given to as options is an SDK's, by name.
        self._sdk_options: dict[str, bool] = {}
        self._pending: set[int] = set()
        self._unread: set[tuple[int, int]] = set()
        self._given: set[tuple[int, int]] = set()
        self._workflow_models: dict[ast.AST, set[str]] | None = None
        self._workflow_catalog = WorkflowCatalog({})
        self._through: set[tuple[int, int]] = set()
        self._steps = 0
        self._cut = False
        self._shallow = False

    def index_workflow_tools(self, candidates: list[tuple[str, str, bool, bool]]) -> None:
        """Keep references to admitted snapshots only. No checkout file is reopened."""
        self._workflow_catalog = WorkflowCatalog(
            {path: text for path, text, _, fits in candidates if fits}
        )

    def index_descriptors(self, path: str, text: str) -> None:
        """Index a class that defines the descriptor hook, without running its body."""
        self._cut = self._shallow = False
        module = self._load(path, text)
        if module is None:
            return
        self._steps = self._allowance(module)
        for name, bindings in module.bindings.get(None, {}).items():
            if any(
                isinstance(node, ast.ClassDef) and "__set_name__" in _bound(node)
                for node in bindings
            ):
                self._descriptors.add((path, name))
        self._finish_module(module)

    @staticmethod
    def _starred_names(module: Module) -> frozenset[str] | None:
        """Public names unless a statically readable __all__ explicitly selects others."""
        names = module.bindings.get(None, {})
        exports = names.get("__all__", [])
        if not exports:
            return (
                None
                if module.loud
                else frozenset(name for name in names if not name.startswith("_"))
            )
        if (
            len(exports) == 1
            and isinstance(exports[0], (ast.List, ast.Tuple))
            and "__all__" not in module.touched
            and not module.loud
        ):
            items = [_constant(item) for item in exports[0].elts]
            if all(isinstance(item, str) for item in items):
                return frozenset(item for item in items if isinstance(item, str))
        return None

    def index_classes(self, path: str, text: str) -> None:
        """Index module-level loader class definitions before reading any of their callers."""
        self._cut = self._shallow = False
        module = self._load(path, text)
        if module is None:
            return
        self._steps = self._allowance(module)
        if self._imports_sdk(module):
            self._star_names[path] = self._starred_names(module)
            for name, bindings in module.bindings.get(None, {}).items():
                if self._steps <= 0:
                    break
                for binding in bindings:
                    if not isinstance(binding, ast.ClassDef):
                        continue
                    for method in (None, *sorted(CLASS_METHODS)):
                        loader, plain = self._made(module, binding, method, 0)
                        if loader is None:
                            continue
                        certain = len(bindings) == 1 and self._readable(module, name)
                        self._exported[path, name, method] = loader, plain and certain
                        file = PurePosixPath(path)
                        self.export_names.update(
                            (file.parent.name if file.name == "__init__.py" else file.stem, name)
                        )
        self._finish_module(module)

    def index_reexports(self, path: str, text: str) -> None:
        """Keep project wildcard edges and export visibility before reading callers."""
        self._cut = self._shallow = False
        module = self._load(path, text)
        if module is None:
            return
        self._steps = self._allowance(module)
        if module.star_paths:
            self._reexports[path] = module.star_paths
            if "__all__" in module.bindings.get(None, {}) or module.loud:
                self._star_names[path] = self._starred_names(module)
            else:
                # Public bindings include names brought in by the wildcard itself.
                self._star_names[path] = None
                self._public_exports.add(path)
            file = PurePosixPath(path)
            self.export_names.add(file.parent.name if file.name == "__init__.py" else file.stem)
        self._finish_module(module)

    def _star_loader(self, paths: set[str], name: str, method: str | None) -> str | None:
        if len(paths) >= self._steps:
            self._cut = True
            return None
        self._steps -= len(paths)
        pending = list(paths)
        seen: set[str] = set()
        while pending:
            self._steps -= 1
            if self._steps <= 0:
                return None
            path = pending.pop()
            if path in seen:
                continue
            seen.add(path)
            visible = self._star_names.get(path)
            if (visible is not None and name not in visible) or (
                path in self._public_exports and name.startswith("_")
            ):
                continue
            exported = self._exported.get((path, name, method))
            if exported is not None:
                return exported[0]
            parents = self._reexports.get(path)
            if parents:
                if len(parents) >= self._steps:
                    self._cut = True
                    return None
                self._steps -= len(parents)
                pending.extend(parents)
        return None

    def _project_symbol(self, module: Module, target: ast.expr) -> tuple[str, str] | None:
        if not isinstance(target, (ast.Name, ast.Attribute)):
            return None
        origin = self.origin(module, target)
        if origin is None or not origin.startswith(LOCAL + "."):
            return None
        package, _, name = origin[len(LOCAL) + 1 :].rpartition(".")
        path = self._project_file(package, module.path.rpartition("/")[0]) if package else None
        return (path, name) if path is not None else None

    def _workflow_symbol(
        self, module: Module, node: ast.expr, factory: bool
    ) -> tuple[str, str] | None:
        """Accept a unique local module from the project roots already used for SDK lookup."""
        if not self._plain(module, node):
            return None
        symbol = self._project_symbol(module, node)
        if symbol is None or symbol[0] == module.path:
            return None
        path, name = symbol
        origin = self.origin(module, node)
        if not origin or origin.count(".") > MAX_PACKAGES:
            return None
        relative = origin[len(LOCAL) + 1 :].rpartition(".")[0].replace(".", "/")
        bases = {"", "src/", "lib/", "app/"}
        parent = PurePosixPath(module.path).parent
        if len(parent.parts) > MAX_ANCESTORS:
            return None
        while parent.parts:
            if str(parent / "__init__.py") not in self._files:
                bases.add(f"{parent}/")
            parent = parent.parent
        matches = {
            location
            for base in bases
            for location in (f"{base}{relative}.py", f"{base}{relative}/__init__.py")
            if location in self._files
        }
        if matches != {path} or name in module.stored:
            return None
        source = PurePosixPath(path)
        if factory and any(
            self._project_file(sdk, path.rpartition("/")[0]) is not None
            for sdk in ("langchain", "langchain.chat_models")
        ):
            return None
        if isinstance(node, ast.Attribute):
            init = str(source.parent / "__init__.py")
            if init in self._files and not self._workflow_catalog.exposes_module(init, source.stem):
                return None
        return path, name

    def _imported_loader(
        self, module: Module, target: ast.expr, method: str | None = None
    ) -> tuple[str, bool] | None:
        """A directly imported project class, or a possible binding from a star import."""
        if not self._exported:
            return None
        symbol = self._project_symbol(module, target)
        if (
            symbol is not None
            and (direct := self._exported.get((*symbol, method))) is not None
            and self._plain(module, target)
        ):
            return direct
        if (
            not module.star_paths
            or not isinstance(target, ast.Name)
            or target.id not in self.export_names
        ):
            return None
        bound = self._resolve(module, target.id, target)
        if bound is not None and bound[0][0] != id(module.tree):
            return None
        key = (target.id, method)
        if key not in module.star_loaders:
            module.star_loaders[key] = self._star_loader(module.star_paths, target.id, method)
        loader = module.star_loaders[key]
        return (loader, False) if loader is not None else None

    def _imported_call(self, module: Module, function: ast.expr) -> tuple[str, bool] | None:
        """The SDK entry point a cross-module call may reach, and whether it is inherited."""
        method = None
        if isinstance(function, ast.Attribute) and function.attr in CLASS_METHODS:
            method, function = function.attr, function.value
        imported = self._imported_loader(module, function, method)
        if imported is None:
            return None
        loader, plain = imported
        entry = loader if method is None else f"{loader}.{method}"
        return entry, plain and not module.loud and not module.starred

    def add(self, path: str, text: str) -> None:
        """Analyse one file that may import a known SDK; files come one at a time, in order."""
        self._cut = self._shallow = False
        module = self._load(path, text)
        if module is None:
            return
        self._steps = self._allowance(module)
        if self._imports_sdk(module):
            workflow = any(
                name.partition(".")[0] == "langgraph" for name in (*module.modules, *module.members)
            )
            self._workflow_models = {} if workflow else None
            self._analyse(module)
            if self._workflow_models is not None:
                from nexus_symbiote.scanners.workflow import Binding, WorkflowReader

                def binding(name: ast.Name) -> Binding | None:
                    resolved = self._resolve(module, name.id, name)
                    if resolved is None:
                        return None
                    imported = resolved[0][0] == id(module.tree) and name.id in module.imports
                    return resolved[0], [value.node for value in resolved[1]], not imported

                WorkflowReader(
                    module.path,
                    lambda n: (
                        self.origin(module, n)
                        if isinstance(n, ast.expr) and self._plain(module, n)
                        else None
                    ),
                    lambda n: self.origin(module, n),
                    binding,
                    self._workflow_models,
                    self._found.result,
                    self._workflow_catalog,
                    lambda n, factory: self._workflow_symbol(module, n, factory),
                ).read(module.tree, module.nodes, starred=module.starred)
            self._workflow_models = None
        elif self._steps > 0 and any(
            self._shadowed(name, module) for name in (*module.modules, *module.members)
        ):
            self._found.gap(path, 1, _SHADOWED)
        elif self._exported:
            # Only inspect the imported class in a module with no SDK imports. Other
            # functions in that file can use ordinary strings named "model".
            for node in module.nodes:
                if isinstance(node, ast.Call):
                    imported = self._imported_call(module, node.func)
                    if imported is not None:
                        self._models(module, node)
                elif isinstance(node, ast.Attribute) and isinstance(node.ctx, (ast.Store, ast.Del)):
                    self._replaced(module, node)
            self._summarise(module, self._given, _GIVEN)
            self._summarise(module, self._unread, _UNREAD)
            self._summarise(module, self._through, _THROUGH)
        self._finish_module(module)

    def _finish_module(self, module: Module) -> None:
        if self._cut or self._steps <= 0:
            self._found.gap(module.path, 1, _CUT)
        tables = (self._origins, self._named, self._scoped, self._lookups, self._reads)
        for table in (*tables, self._lineages, self._owned, self._spelled, self._sdk_options):
            table.clear()

    @staticmethod
    def _allowance(module: Module) -> int:
        """The steps one pass over a file may take: linear in the file's size."""
        return min(MAX_STEPS, 10_000 + 50 * len(module.nodes))

    def _load(self, path: str, text: str) -> Module | None:
        if len(self._resolved) + len(self._local) > MAX_CACHED:
            self._resolved.clear()
            self._local.clear()
        names = (run[0] for found in IMPORTED.finditer(text) for run in DOTTED.finditer(found[1]))
        if sum(len(name) * (name.count(".") + 1) for name in names) > 4 * len(text) + 65_536:
            self._found.gap(path, 1, _PREFIXES)
            return None
        try:
            tree = parse_python(text)
        except (SyntaxError, ValueError):
            self._found.gap(path, 1, "Python source could not be parsed; not read")
            return None
        module = Module(path, tree)
        if not self._index(module):
            self._found.gap(path, 1, _NODES)
            return None
        return module

    def _index(self, module: Module) -> bool:
        bound = limits.current().python_nodes
        stack: list[tuple[ast.AST, ast.AST | None]] = [(module.tree, None)]
        own = PurePosixPath(module.path).stem
        # Defaults, annotations, decorators, bases and a comprehension's first iterable
        # are evaluated in the scope around what they belong to.
        around: dict[int, ast.AST | None] = {}
        while stack:
            node, scope = stack.pop()
            scope = around.pop(id(node), scope)
            module.nodes.append(node)
            if len(module.nodes) > bound:
                return False
            module.loud = module.loud or _dynamic(node, own)
            if (stored := _stored(node)) is not None:
                module.stored.add(stored)
            module.scopes[node] = scope
            if isinstance(node, (ast.Global, ast.Nonlocal)):
                kind = "global" if isinstance(node, ast.Global) else "nonlocal"
                module.declared.setdefault(scope, {}).update(dict.fromkeys(node.names, kind))
            elif isinstance(node, ast.Call):
                for keyword in node.keywords:
                    if keyword.arg in _OPTIONS_KEYWORDS:
                        module.spread.add(id(keyword.value))
                    if keyword.arg in _KWARGS and isinstance(keyword.value, ast.Name):
                        module.options.setdefault(keyword.value.id, []).append(node)
            elif isinstance(node, ast.Assign) and len(node.targets) > 1:
                # ``a = b = {...}`` binds one dict to two names, so one may change the other's,
                # and so does ``(a,) = (b,) = ({...},)`` at any depth of unpacking.
                module.touched.update(
                    name.id
                    for target in node.targets
                    for name in ast.walk(target)
                    if isinstance(name, ast.Name)
                )
            elif isinstance(node, ast.NamedExpr):
                # ``b := {...}`` is also a value, which what holds it may keep or change.
                module.touched.add(node.target.id)
            elif isinstance(node, ast.AugAssign) and isinstance(node.target, ast.Name):
                # In a class body ``opts |= {...}`` updates the dict the module binds in place,
                # though only the class binds the name again.
                module.touched.add(node.target.id)
            elif isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
                if id(node) not in module.spread:
                    module.touched.add(node.id)
                if _private(node.id) and (holder := self._class_of(module, scope)) is not None:
                    module.mangled.add(_mangled(holder, node.id))
            if isinstance(node, _SCOPES):
                around.update((id(part), scope) for part in _outside(node))
            inner = node if isinstance(node, _SCOPES) else scope
            stack.extend((child, inner) for child in reversed(list(ast.iter_child_nodes(node))))
        package = PurePosixPath(module.path).parent.parts
        for node in module.nodes:
            self._bind(module, node, package)
        # An enclosing binding can occur below the nested function in source order.
        for (inner, name), values in module.nonlocal_writes.items():
            owner = module.scopes.get(inner)
            while owner is not None:
                if isinstance(owner, _FUNCTIONS) and (
                    name in module.bindings.get(owner, {})
                    or name in module.parameters.get(owner, {})
                ):
                    module.bindings.setdefault(owner, {}).setdefault(name, []).extend(values)
                    break
                owner = module.scopes.get(owner)
        return True

    def _bind(self, module: Module, node: ast.AST, package: tuple[str, ...]) -> None:
        if isinstance(node, ast.Import):
            for alias in node.names:
                bound = alias.asname or alias.name.split(".", 1)[0]
                module.modules.add(alias.name if len(alias.name) <= MAX_ORIGIN else bound)
                self._bind_import(module, alias, bound, alias.name if alias.asname else bound)
        elif isinstance(node, ast.ImportFrom):
            base = node.module or ""
            if node.level > len(package) + 1:
                # Past the top package the import fails, and binds nothing.
                return
            if node.level:
                kept = package[: len(package) - (node.level - 1)]
                base = ".".join([*kept, base] if base else kept)
                module.relative_names.update(alias.asname or alias.name for alias in node.names)
            for alias in node.names:
                if alias.name == "*":
                    module.modules.add(base if len(base) <= MAX_ORIGIN else base.split(".")[0])
                    module.starred = True
                    if self._star_names and len(base) <= MAX_ORIGIN:
                        path = self._project_file(base, module.path.rpartition("/")[0])
                        if path is not None:
                            module.star_paths.add(path)
                elif len(base) > MAX_ORIGIN:
                    self._bind_import(module, alias, alias.asname or alias.name, base)
                else:
                    name = f"{base}.{alias.name}" if base else alias.name
                    module.members.add(name)
                    self._bind_import(module, alias, alias.asname or alias.name, name)
        elif isinstance(node, ast.Assign):
            for target in node.targets:
                self._bind_target(module, target, node.value, node)
        elif isinstance(node, (ast.AnnAssign, ast.NamedExpr)):
            if node.value is not None:
                self._bind_target(module, node.target, node.value, node)
        elif isinstance(node, (ast.AugAssign, ast.For, ast.AsyncFor, ast.comprehension)):
            self._bind_target(module, node.target, node, node)
        elif isinstance(node, (ast.With, ast.AsyncWith)):
            for item in node.items:
                if isinstance(item.optional_vars, ast.Name):
                    self._bind_target(module, item.optional_vars, item.context_expr, node)
                elif item.optional_vars is not None:
                    self._bind_target(module, item.optional_vars, node, node)
        elif isinstance(node, (ast.ExceptHandler, ast.MatchAs, ast.MatchStar)) and node.name:
            self._bind_name(module, node.name, node, module.scopes.get(node))
        elif isinstance(node, ast.MatchMapping) and node.rest:
            self._bind_name(module, node.rest, node, module.scopes.get(node))
        elif isinstance(node, _DEFINITIONS):
            self._bind_name(module, node.name, node, module.scopes.get(node))
        elif isinstance(node, _TYPE_ALIASES):
            aliased = getattr(node, "name", None)
            if isinstance(aliased, ast.Name):
                self._bind_name(module, aliased.id, node, module.scopes.get(node))
        for parameter in getattr(node, "type_params", ()):
            # ``def run[M]()`` binds ``M`` for its body to a type, whatever the module binds.
            self._bind_name(module, parameter.name, parameter, node)
        if isinstance(node, _FUNCTIONS):
            arguments = node.args
            positional = [*arguments.posonlyargs, *arguments.args]
            if (
                positional
                and isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
                and node.decorator_list
                and isinstance(module.scopes.get(node), ast.ClassDef)
            ):
                module.receiver_names.add(positional[0].arg)
            named = module.parameters.setdefault(node, {})
            starred = filter(None, (arguments.vararg, arguments.kwarg))
            for argument in (*positional, *arguments.kwonlyargs, *starred):
                named[argument.arg] = argument
            for argument, default in zip(
                positional[len(positional) - len(arguments.defaults) :],
                arguments.defaults,
                strict=True,
            ):
                module.defaults[argument] = default
                self._bind_name(module, argument.arg, default, node)
            for argument, optional in zip(arguments.kwonlyargs, arguments.kw_defaults, strict=True):
                if optional is not None:
                    module.defaults[argument] = optional
                    self._bind_name(module, argument.arg, optional, node)

    def _bind_import(self, module: Module, alias: ast.alias, bound: str, dotted: str) -> None:
        if len(dotted) > MAX_ORIGIN:
            # Bound to nothing the reader follows, and not left as a name of the file.
            dotted, self._cut = "", True
            module.unfollowed.add(bound)
        scope = module.scopes.get(alias)
        if scope is not None:
            module.imported[alias] = dotted
            self._bind_name(module, bound, alias, scope)
        elif not dotted:
            module.imports.pop(bound, None)
        else:
            if module.imports.get(bound, dotted) != dotted:
                module.reimported.add(bound)
            if (
                bound not in module.imports
                or _ai_import(dotted)
                or self._in_project(dotted, module)
            ):
                # Of a module's imports of one name, the project's or an SDK's may be the one run.
                module.imports[bound] = dotted

    def _bind_name(self, module: Module, name: str, value: ast.AST, scope: ast.AST | None) -> None:
        if _private(name) and (owner := self._class_of(module, scope)) is not None:
            module.mangled.add(_mangled(owner, name))
        kind = module.declared.get(scope, {}).get(name)
        if kind == "global":
            scope = None
        elif kind == "nonlocal" and scope is not None:
            module.nonlocal_writes.setdefault((scope, name), []).append(value)
            return
        module.bindings.setdefault(scope, {}).setdefault(name, []).append(value)
        if isinstance(value, (ast.ClassDef, ast.Name, ast.Call)):
            module.classy.add(name)

    def _bind_target(
        self, module: Module, target: ast.expr, value: ast.AST, statement: ast.AST
    ) -> None:
        """Bind the names of ``target``; one the reader cannot pair with a value is opaque."""
        if isinstance(target, ast.Name):
            scope = module.scopes.get(statement)
            if isinstance(statement, ast.NamedExpr):
                # An assignment expression in a comprehension binds in the scope around it.
                while isinstance(scope, _COMPREHENSIONS):
                    scope = module.scopes.get(scope)
            self._bind_name(module, target.id, value, scope)
        elif isinstance(target, ast.Starred):
            self._bind_target(module, target.value, statement, statement)
        elif isinstance(target, (ast.Tuple, ast.List)):
            parts = value.elts if isinstance(value, (ast.Tuple, ast.List)) else None
            if (
                parts is None
                or len(parts) != len(target.elts)
                or any(isinstance(part, ast.Starred) for part in (*target.elts, *parts))
            ):
                parts = None
            for index, element in enumerate(target.elts):
                self._bind_target(
                    module, element, statement if parts is None else parts[index], statement
                )

    def _imports_sdk(self, module: Module) -> bool:
        return any(
            _ai_import(dotted) and not self._in_project(dotted, module)
            for dotted in (*module.modules, *module.members)
        )

    def _shadowed(self, dotted: str, module: Module) -> bool:
        """Whether an SDK's name imported may load a project module at an import root instead."""
        directory = module.path.rpartition("/")[0]
        parts = dotted.split(".", MAX_PACKAGES)[:MAX_PACKAGES]
        return (
            _ai_import(dotted)
            and self._project_file(parts[0], directory) is not None
            and not any(
                self._project_file(".".join(parts[:count]), directory)
                for count in range(2, len(parts) + 1)
            )
        )

    def _in_project(self, dotted: str, importer: Module) -> bool:
        """Whether a dotted name, or a package it lies in, is a module of the project."""
        directory = importer.path.rpartition("/")[0]
        key = (dotted, directory)
        if key not in self._local:
            outer, self._cut = self._cut, False
            parts = dotted.split(".", MAX_PACKAGES)
            known = any(
                self._project_file(".".join(parts[:count]), directory) is not None
                for count in range(min(len(parts), MAX_PACKAGES), 0, -1)
            )
            # Kept with every bound reached on the way, so each file that asks hears of it.
            self._local[key] = (known, self._cut or len(parts) > MAX_PACKAGES)
            self._cut = outer
        known, cut = self._local[key]
        self._cut = self._cut or cut
        return known

    def _project_file(self, dotted: str, directory: str) -> str | None:
        """The project file a dotted name resolves to from ``directory``: beside it, above it
        nearest first, at the root and in ``src``, ``lib`` and ``app``, never inside a package."""
        key = (dotted, directory)
        if key in self._resolved:
            found, cut = self._resolved[key]
            self._cut = self._cut or cut
            return found
        relative = dotted.replace(".", "/")
        bases: list[str] = []
        searched = 0
        while directory and searched < MAX_ANCESTORS:
            searched += 1
            if f"{directory}/__init__.py" not in self._files:
                bases.append(directory + "/")
            directory = directory.rpartition("/")[0]
        cut = bool(directory)
        self._cut = self._cut or cut
        bases.append("")
        bases.extend(
            root for root in ("src/", "lib/", "app/") if f"{root}__init__.py" not in self._files
        )
        self._steps -= len(bases)
        found = None
        for base in bases:
            for candidate in (f"{base}{relative}.py", f"{base}{relative}/__init__.py"):
                if found is None and candidate in self._files:
                    found = candidate
        self._resolved[key] = (found, cut)
        return found

    def _once(self, table: dict[_K, _T], key: _K, pending: _T, work: Callable[[], _T]) -> _T:
        """``work()``, kept in ``table`` unless a depth bound cut it short; ``pending`` stands for
        it while it is worked out, so work that comes back to the key ends there."""
        if key in table:
            return table[key]
        table[key] = pending
        outer, self._shallow = self._shallow, False
        found = work()
        if self._shallow:
            del table[key]
        else:
            table[key] = found
        self._shallow = self._shallow or outer
        return found

    def _in_scope(self, module: Module, scope: ast.AST | None, name: str) -> list[_Value] | None:
        key = _scope_key(module, scope, name)
        if key not in self._scoped:
            found = [
                _Value(module, value) for value in module.bindings.get(scope, {}).get(name, ())
            ]
            parameter = None if scope is None else module.parameters.get(scope, {}).get(name)
            if parameter is not None:
                # A caller may pass any value, whatever the default and the body bind.
                found.append(_Value(module, parameter))
            self._steps -= 1 + len(found)
            self._scoped[key] = found or None
        return self._scoped[key]

    def _resolve(
        self, module: Module, name: str, at: ast.AST
    ) -> tuple[_Scoped, list[_Value]] | None:
        """The scope that binds ``name`` where ``at`` reads it, and what it binds there."""
        scope = module.scopes.get(at)
        key = _scope_key(module, scope, name)
        if key not in self._lookups:
            found = None
            nearest = True
            # Python binds ``__doc__`` and the like itself, and in a class reads and binds
            # ``_Class__name`` for ``__name``: no binding of the file shows what they hold.
            implicit = (
                (name.startswith("__") and name.endswith("__"))
                or name in module.mangled
                or (_private(name) and self._class_of(module, scope) is not None)
            )
            while not implicit:
                self._steps -= 1
                if scope is None or nearest or not isinstance(scope, ast.ClassDef):
                    if module.declared.get(scope, {}).get(name) == "global":
                        scope = None
                    values = self._in_scope(module, scope, name)
                    if values is not None:
                        if nearest and isinstance(scope, ast.ClassDef):
                            # Until its own binding runs, a class body reads a name it binds
                            # from the module, an import or a builtin, never from a function.
                            if name in module.imports or module.starred:
                                break
                            values = values + (self._in_scope(module, None, name) or [])
                        found = (_scope_key(module, scope, name), values)
                        break
                if scope is None:
                    break
                nearest, scope = False, module.scopes.get(scope)
            self._lookups[key] = found
        return self._lookups[key]

    @staticmethod
    def _class_of(module: Module, scope: ast.AST | None) -> ast.ClassDef | None:
        """The innermost class whose body holds ``scope``, itself included: each scope is
        worked out once, so a file's lookups cost its size, not its depth times its size."""
        walked: list[ast.AST] = []
        found: ast.ClassDef | None = None
        while scope is not None:
            if scope in module.classes:
                found = module.classes[scope]
                break
            walked.append(scope)
            if isinstance(scope, ast.ClassDef):
                found = scope
                break
            scope = module.scopes.get(scope)
        for each in walked:
            module.classes[each] = found
        return found

    def _plain(self, module: Module, function: ast.expr) -> bool:
        """Whether a callee is a builtin or an imported function as it is named: not a name
        the file binds, which may hold a ``partial`` with arguments of its own, nor one the
        module imports from two places."""
        root = function
        while isinstance(root, ast.Attribute):
            root = root.value
        if (
            not isinstance(root, ast.Name)
            or root.id in module.reimported
            or self._prepared(module, root)
        ):
            return False
        resolved = self._resolve(module, root.id, root)
        return resolved is None or all(isinstance(value.node, ast.alias) for value in resolved[1])

    def _prepared(self, module: Module, at: ast.AST) -> bool:
        """Whether ``at`` is in the body of a class with a base or a keyword: its metaclass's
        ``__prepare__`` may give the body a name before any binding the file shows."""
        scope = module.scopes.get(at)
        return isinstance(scope, ast.ClassDef) and bool(scope.bases or scope.keywords)

    def _owner(self, module: Module, node: ast.AST) -> ast.AST | None:
        """The class whose method, or a function within one, reads or binds ``node``."""
        scope = module.scopes.get(node)
        method = False
        while scope is not None:
            self._steps -= 1
            if isinstance(scope, ast.ClassDef) and method:
                return scope
            method = method or isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef))
            scope = module.scopes.get(scope)
        return None

    def origin(self, module: Module, node: ast.AST, depth: int = 0) -> str | None:
        """The dotted name of what ``node`` calls or names: ``openai.OpenAI().chat``."""
        key = id(node)
        self._steps -= 1
        if key in self._origins:
            return self._origins[key]
        if depth > MAX_ORIGIN_DEPTH or self._steps <= 0:
            self._shallow = self._cut = True
            return None

        def work() -> str | None:
            found = self._origin(module, node, depth)
            if found is not None and len(found) > MAX_ORIGIN:
                self._cut = True
                return None
            return found

        return self._once(self._origins, key, None, work)

    def _origin(self, module: Module, node: ast.AST, depth: int) -> str | None:
        if isinstance(node, ast.Name):
            return self._name_origin(module, node, depth)
        if isinstance(node, ast.Attribute):
            base = self.origin(module, node.value, depth + 1)
            return None if base is None else f"{base}.{node.attr}"
        if isinstance(node, ast.Call):
            function = node.func
            if isinstance(function, ast.Name) and function.id == "super":
                owner = self._owner(module, node)
                if self._resolve(module, "super", function) is None and owner is not None:
                    # ``super()`` is an object of an SDK base, or else of the first.
                    bases = [
                        self.origin(module, base, depth + 1) for base in getattr(owner, "bases", ())
                    ]
                    base = next((made for made in bases if _sdk(made)), bases[0] if bases else None)
                    return None if base is None else f"{base}()"
            base = self.origin(module, function, depth + 1)
            if (
                base == "functools.partial"
                and node.args
                and not isinstance(node.args[0], ast.Starred)
            ):
                return self.origin(module, node.args[0], depth + 1)
            if base is None or base in _ACCESSORS or _python(base) and base.endswith(_TAKES):
                return None
            return f"{base}()"
        if isinstance(node, ast.Await):
            return self.origin(module, node.value, depth + 1)
        if isinstance(node, ast.Constant):
            return None if node.value is None else f"builtins.{type(node.value).__name__}()"
        kind = _DISPLAYS.get(type(node))
        return None if kind is None else f"builtins.{kind}()"

    def _name_origin(self, module: Module, node: ast.Name, depth: int) -> str | None:
        resolved = self._resolve(module, node.id, node)
        if resolved is None:
            found = self._import_origin(module, node.id)
            if found is None and node.id in _BUILTINS and not module.starred:
                # An import with ``*`` may bind ``str`` or ``dict`` to a function of the project.
                return f"builtins.{node.id}"
            return found
        key, values = resolved
        # A module binding an imported name too, as an import's fallback does, may hold the import.
        also = (
            self._import_origin(module, node.id)
            if key == _scope_key(module, None, node.id)
            else None
        )
        return self._once(self._named, key, None, lambda: self._single_origin(values, depth, also))

    def _single_origin(self, values: list[_Value], depth: int, also: str | None) -> str | None:
        # A binding to None says nothing about what the name calls.
        self._steps -= len(values)
        origins = {
            self._value_origin(value, depth + 1)
            for value in values
            if not (isinstance(value.node, ast.Constant) and value.node.value is None)
        }
        if also is not None:
            origins.add(also)
        return origins.pop() if len(origins) == 1 else None

    def _import_origin(self, module: Module, name: str) -> str | None:
        """The dotted name an imported name stands for; a module of the project is marked."""
        dotted = module.imports.get(name)
        return None if dotted is None else self._dotted_origin(module, dotted)

    def _dotted_origin(self, module: Module, dotted: str) -> str:
        return f"{LOCAL}.{dotted}" if self._in_project(dotted, module) else dotted

    def _value_origin(self, value: _Value, depth: int) -> str | None:
        node = value.node
        if isinstance(node, _DEFINITIONS):
            return f"{LOCAL}.{node.name}"
        if isinstance(node, ast.alias):
            dotted = value.module.imported.get(node)
            return self._dotted_origin(value.module, dotted) if dotted else None
        if isinstance(node, ast.arg):
            members = _members(node.annotation)
            if members is None:
                self._cut = True
                return None
            bases = [self.origin(value.module, part, depth + 1) for part in members]
            # ``Any``, ``object`` and a type stub's class say nothing of what an SDK makes, and
            # of several classes only SDK classes do.
            if not bases or any(b is None or b in _ANYTHING or b.startswith(_STUBS) for b in bases):
                return None
            if len(set(bases)) > 1 and not all(_sdk(base) for base in bases):
                return None
            return f"{bases[0]}()"
        if isinstance(node, ast.expr):
            return self.origin(value.module, node, depth + 1)
        return None

    def _follow(self, module: Module, node: ast.AST, depth: int = 0) -> list[_Value]:
        """The expressions ``node`` can stand for, each one the reader follows no further."""
        found: list[_Value] = []
        self._follow_into(_Value(module, node), found, set(), depth)
        return found

    def _follow_into(
        self, value: _Value, out: list[_Value], seen: set[tuple[int, frozenset[str]]], depth: int
    ) -> None:
        module, node = value.module, value.node
        # Reached under other variables, as a fallback two of them share, it is new.
        if (id(node), value.variables) in seen:
            return
        seen.add((id(node), value.variables))
        self._steps -= 1
        if depth > MAX_DEPTH or self._steps <= 0:
            self._shallow = self._cut = True
            out.append(value)
            return
        same = value.variables
        inner: Iterable[tuple[ast.AST, frozenset[str]]] | None = None
        if isinstance(node, ast.Name):
            resolved = (
                None if self._prepared(module, node) else self._resolve(module, node.id, node)
            )
            inner = None if resolved is None else ((bound.node, same) for bound in resolved[1])
            if resolved is not None and resolved[0] == _scope_key(module, None, node.id):
                if node.id in module.imports or module.starred:
                    # An import of the name, or one with ``*``, may bind it instead.
                    out.append(value)
        elif isinstance(node, (ast.Await, ast.NamedExpr)):
            inner = [(node.value, same)]
        elif isinstance(node, ast.IfExp):
            inner = [(node.body, same), (node.orelse, same)]
        elif isinstance(node, ast.BoolOp):
            inner = self._operands(module, node, same)
        if inner is None:
            out.append(value)
            return
        for index, (part, variables) in enumerate(inner):
            if len(out) >= MAX_CANDIDATES or index > MAX_CANDIDATES:
                # What is left is not walked: a wide expression or a name bound many
                # times, read at many places, would otherwise cost its width at each.
                self._cut = True
                return
            self._follow_into(_Value(module, part, variables), out, seen, depth + 1)

    def _operands(
        self, module: Module, node: ast.BoolOp, variables: frozenset[str]
    ) -> Iterable[tuple[ast.AST, frozenset[str]]]:
        """The operands of ``a or b`` and ``a and b``, made as they are walked. In ``or``,
        a variable read with no default falls through to the operands after it when it is
        unset, so they are its default and the variable may override them."""
        last = len(node.values) - 1
        for index, operand in enumerate(node.values):
            name = None
            if isinstance(node.op, ast.Or) and index < last:
                name = self._unset_variable(module, operand)
            if name is None:
                yield operand, variables
            else:
                variables = self._merge(variables, frozenset({name}))

    def _unset_variable(self, module: Module, node: ast.AST) -> str | None:
        """The variable an operand reads, when the environment alone gives its value: a
        call with no default, made there or bound to a name the operand is."""
        reads: list[ast.AST] = [node]
        if isinstance(node, ast.Name) and self._steps > 0:
            resolved = (
                None if self._prepared(module, node) else self._resolve(module, node.id, node)
            )
            if resolved is None or (
                resolved[0] == _scope_key(module, None, node.id)
                and (node.id in module.imports or module.starred)
            ):
                return None
            if len(resolved[1]) > MAX_CANDIDATES:
                self._cut = True
                return None
            reads = [bound.node for bound in resolved[1]]
        self._steps -= len(reads)
        if len(reads) > MAX_CANDIDATES or self._steps <= 0:
            # Past the bound an operand is followed as any other, so nothing is dropped.
            self._cut = True
            return None
        names = set()
        for read in reads:
            found = self._environment_read(module, read)
            if not isinstance(read, ast.Call) or found is None or not _falsy(found[1]):
                return None
            names.add(found[0])
        name = names.pop() if len(names) == 1 else None
        return name if environment_name(name) else None

    def _environment_read(
        self, module: Module, node: ast.AST
    ) -> tuple[str, ast.expr | None] | None:
        """The variable an expression reads from the environment, and its default."""
        key = id(node)
        if key not in self._reads:
            self._reads[key] = self._environment_read_of(module, node)
        return self._reads[key]

    def _environment_read_of(
        self, module: Module, node: ast.AST
    ) -> tuple[str, ast.expr | None] | None:
        if isinstance(node, ast.Subscript):
            name = _constant(node.slice)
            if (
                isinstance(name, str)
                and self.origin(module, node.value) == "os.environ"
                and self._plain(module, node.value)
            ):
                return name, None
            return None
        if not isinstance(node, ast.Call):
            return None
        origin = self.origin(module, node.func)
        if origin not in ENVIRONMENT_READS or not self._plain(module, node.func):
            return None
        fields = (
            ("option", "default", "cast") if origin == "decouple.config" else ("key", "default")
        )
        if len(node.args) > len(fields) or any(isinstance(arg, ast.Starred) for arg in node.args):
            return None
        options = dict(zip(fields, node.args, strict=False))
        for keyword in node.keywords:
            more = (
                self._spread(module, keyword.value)
                if keyword.arg is None
                else {keyword.arg: keyword.value}
            )
            if more is None or options.keys() & more.keys() or not more.keys() <= set(fields):
                return None
            options.update(more)
        cast = options.get("cast")
        if cast is not None and (
            self.origin(module, cast) != "builtins.str" or not self._plain(module, cast)
        ):
            return None
        name = _constant(options.get(fields[0]))
        return (name, options.get("default")) if isinstance(name, str) else None

    def _strings(
        self, module: Module, node: ast.AST, depth: int, converted: bool = False
    ) -> _Spelling:
        """The texts ``node`` can stand for through names and conditionals, and whether
        that is all it can hold; ``converted`` when ``str()`` or an f-string makes it text."""
        unique: dict[_Text, None] = {}
        whole = True
        for value in self._follow(module, node, depth):
            if (
                converted
                and _constant(value.node) is not None
                and not isinstance(_constant(value.node), str)
            ):
                # ``str(4)`` and ``f"{4}"`` are text, but none the reader read.
                whole = False
                continue
            texts, complete = self._spell(value, depth)
            whole = whole and complete
            for item in texts:
                unique[item] = None
                if len(unique) > MAX_STRINGS:
                    self._cut = True
                    return tuple(unique)[:MAX_STRINGS], False
        return tuple(unique), whole

    def _spell(self, value: _Value, depth: int = 0) -> _Spelling:
        """What one expression spells, read once however many names stand for it. An
        expression read again while it is being read, as text built from itself is,
        spells nothing more there, and what was read meanwhile is not kept: the answer
        then does not depend on which name reading began at."""
        key = id(value.node)
        if key in self._pending:
            self._shallow = True
            return (), False
        known = self._spelled.get(key)
        if known is None:
            self._pending.add(key)
            outer, self._shallow = self._shallow, False
            known = self._spell_node(value.module, value.node, depth)
            self._pending.discard(key)
            if not self._shallow:
                self._spelled[key] = known
            self._shallow = self._shallow or outer
        texts, complete = known
        if value.variables:
            texts = tuple(
                (text, self._merge(variables, value.variables)) for text, variables in texts
            )
        return texts, complete

    def _spell_node(self, module: Module, node: ast.AST, depth: int) -> _Spelling:
        self._steps -= 1
        if depth > MAX_DEPTH or self._steps <= 0:
            self._shallow = self._cut = True
            return (), False
        if isinstance(node, ast.Constant):
            if not isinstance(node.value, str):
                # None or a number: no model, and nothing the reader missed.
                return (), True
            return (
                (((node.value, frozenset()),), True) if len(node.value) <= MAX_TEXT else ((), False)
            )
        read = self._environment_read(module, node)
        if read is not None:
            name, default = read
            if default is None or _falsy(default):
                # No default, or one that names no model: the environment alone sets it.
                return (), False
            texts, complete = self._strings(module, default, depth + 1)
            if not texts and complete:
                # A default that names no model, such as a name bound to None.
                return (), False
            if environment_name(name) is None:
                # The variable that may override the default cannot be named.
                return texts, False
            named = frozenset({name})
            return tuple(
                (text, self._merge(variables, named)) for text, variables in texts
            ), complete
        if isinstance(node, ast.JoinedStr):
            parts: list[ast.AST] = []
            for part in node.values:
                if isinstance(part, ast.FormattedValue):
                    if part.conversion != -1 or part.format_spec is not None:
                        return (), False
                    part = part.value
                parts.append(part)
            return self._join(module, parts, depth, converted=True)
        if isinstance(node, (ast.BinOp, ast.AugAssign)) and isinstance(node.op, ast.Add):
            if isinstance(node, ast.BinOp):
                return self._join(module, [node.left, node.right], depth)
            return self._join(module, [node.target, node.value], depth)
        if isinstance(node, ast.Call):
            return self._call_text(module, node, depth)
        return (), False

    def _join(
        self, module: Module, parts: list[ast.AST], depth: int, converted: bool = False
    ) -> _Spelling:
        """The texts ``parts`` join to. They are bounded, and each joining is charged: a
        name joined to itself would otherwise double at every binding it passes."""
        built: list[_Text] = [("", frozenset())]
        whole = True
        for part in parts:
            options, complete = self._strings(module, part, depth + 1, converted)
            whole = whole and complete
            self._steps -= len(built) * len(options)
            joined = [
                (text + more, self._merge(variables, others))
                for text, variables in built
                for more, others in options
                if len(text) + len(more) <= MAX_TEXT
            ]
            whole = whole and len(joined) == len(built) * len(options)
            if not joined:
                return (), False
            if len(joined) > MAX_STRINGS:
                self._cut = True
            built = joined[:MAX_STRINGS]
        return tuple(built), whole

    def _call_text(self, module: Module, node: ast.Call, depth: int) -> _Spelling:
        """The text a string method or ``str()`` gives back."""
        function = node.func
        if isinstance(function, ast.Attribute) and function.attr in _TRANSFORMS:
            if node.args or node.keywords:
                return (), False
            change = _TRANSFORMS[function.attr]
            texts, complete = self._strings(module, function.value, depth + 1)
            # A token stays one whatever its case, so only text that could be recorded
            # as it is written is changed.
            kept = tuple(
                (change(text), variables)
                for text, variables in texts
                if model_identifier(text) is not None
            )
            return kept, complete and len(kept) == len(texts)
        if (
            self.origin(module, function) == "builtins.str"
            and len(node.args) == 1
            and not node.keywords
            and self._plain(module, function)
        ):
            texts, complete = self._strings(module, node.args[0], depth + 1, converted=True)
            # ``str(4)`` and ``str(None)`` are text, but no text the reader read.
            return (texts, complete) if texts else ((), False)
        return (), False

    def _spread(self, module: Module, node: ast.expr) -> dict[str, ast.expr] | None:
        """The keywords ``**node`` gives, when it is a dict written out with text keys,
        there or bound once to a name the file reads only by spreading it: a dict read in
        any other way may be changed or handed on, so what it holds is not known."""
        held: ast.AST = node
        if isinstance(node, ast.Name):
            if self._steps <= 0:
                self._cut = True
                return None
            if node.id in module.touched or not self._only_sdk_options(module, node.id):
                # Given as options to a call that is not an SDK's, the dict may be changed
                # there before it is spread, as it may when read in any other way.
                return None
            resolved = (
                None if self._prepared(module, node) else self._resolve(module, node.id, node)
            )
            if resolved is None or len(resolved[1]) != 1:
                return None
            if resolved[0] == _scope_key(module, None, node.id) and (
                node.id in module.imports or module.starred
            ):
                # An import of the name, or one with ``*``, may bind it in place of the dict.
                return None
            held = resolved[1][0].node
        given: dict[str, ast.expr] = {}
        self._steps -= len(held.keys) if isinstance(held, ast.Dict) else 1
        if isinstance(held, ast.Dict):
            for key, item in zip(held.keys, held.values, strict=True):
                if not isinstance(key, ast.Constant) or not isinstance(key.value, str):
                    return None
                given[key.value] = item
        elif (
            isinstance(held, ast.Call)
            and self.origin(module, held.func) == "builtins.dict"
            and self._plain(module, held.func)
        ):
            if held.args or any(keyword.arg is None for keyword in held.keywords):
                return None
            self._steps -= len(held.keywords)
            given = _keywords(held)
        else:
            return None
        return given

    def _analyse(self, module: Module) -> None:
        module.imports_weights = any(
            _loads_weights(name) and not self._in_project(name, module)
            for name in (*module.modules, *module.members)
        )
        for node in module.nodes:
            if isinstance(node, ast.Call):
                self._reflected(module, node)
                self._passed(module, node)
                self._models(module, node)
            elif isinstance(node, ast.Subscript):
                self._dictionary_lookup(module, node.value, node.slice, node.lineno)
                if isinstance(node.ctx, (ast.Store, ast.Del)):
                    self._changed_defaults(module, node.value, node.lineno)
            elif isinstance(node, ast.Attribute) and isinstance(node.ctx, (ast.Store, ast.Del)):
                self._replaced(module, node)
        self._summarise(module, self._unread, _UNREAD)
        self._summarise(module, self._given, _GIVEN)
        self._summarise(module, self._through, _THROUGH)

    def _summarise(self, module: Module, points: set[tuple[int, int]], what: str) -> None:
        if points:
            many = len(points)
            subject = "a model argument is" if many == 1 else f"{many} model arguments are"
            self._found.gap(module.path, min(points)[0], f"{subject} {what}; not inventoried")
            points.clear()

    def _project_callee(self, module: Module, function: ast.expr, origin: str | None) -> bool:
        """Whether a callee is a project's function or class, or a method of one of its classes."""
        if origin is None or not origin.startswith(LOCAL):
            return False
        made = origin[len(LOCAL) + 1 :].split("()", 1)
        if len(made) > 1:
            return made[0].rsplit(".", 1)[-1][:1].isupper()
        parts = made[0].split(".")
        if isinstance(function, ast.Name) or parts[0][:1].isupper() or _class_member(made[0]):
            return True
        base = function.value if isinstance(function, ast.Attribute) else None
        dotted = module.imports.get(base.id) if isinstance(base, ast.Name) else None
        directory = module.path.rpartition("/")[0]
        return dotted is not None and self._project_file(dotted, directory) is not None

    def _sdk_origin(self, module: Module, node: ast.expr) -> str | None:
        """The dotted name of an SDK's class or module that an expression is, or None."""
        target = self.origin(module, node)
        if target is None or "(" in target or target.startswith(LOCAL) or not _sdk(target):
            return None
        return target

    @staticmethod
    def _loader_member(target: str, name: ast.expr | None, *, path: bool = False) -> bool:
        if not isinstance(name, ast.Constant):
            return True
        value = name.value
        if path and isinstance(value, str):
            value = value.partition(".")[0]
        return isinstance(value, str) and (
            value in _LOADING
            or target == "transformers"
            and value == "pipelines"
            or value[:1].isupper()
            or _row(f"{target}.{value}", POSITIONAL_MODELS) is not None
        )

    def _single_binding(self, module: Module, value: ast.expr) -> ast.expr:
        """Follow a stable local alias to the expression that supplied its value."""
        seen: set[ast.Name] = set()
        while isinstance(value, ast.Name) and value not in seen and self._steps > 0:
            seen.add(value)
            self._steps -= 1
            binding = self._resolve(module, value.id, value)
            if (
                binding is None
                or len(binding[1]) != 1
                or not isinstance(binding[1][0].node, ast.expr)
            ):
                break
            value = binding[1][0].node
        return value

    @staticmethod
    def _loader_function(origin: str) -> bool:
        entry = origin.removesuffix(".__func__").removesuffix(".__init__")
        return _loads_weights(entry) and (
            _row(entry, POSITIONAL_MODELS) is not None or entry.rsplit(".", 1)[-1] in CLASS_METHODS
        )

    def _changed_defaults(self, module: Module, value: ast.expr, line: int) -> None:
        """A write to a known loader function's defaults or closure changes future calls."""
        while isinstance(value, (ast.Attribute, ast.Subscript, ast.Name)) and self._steps > 0:
            self._steps -= 1
            if isinstance(value, ast.Name):
                bound = self._single_binding(module, value)
                if bound is value:
                    break
                value = bound
                continue
            if isinstance(value, ast.Attribute) and value.attr in {
                "__defaults__",
                "__kwdefaults__",
                "__closure__",
            }:
                origin = self._sdk_origin(module, value.value)
                if origin and self._loader_function(origin):
                    self._found.gap(module.path, line, _REPLACED)
                    return
            value = value.value

    def _dictionary_lookup(
        self, module: Module, table: ast.expr, name: ast.expr | None, line: int
    ) -> None:
        if not module.imports_weights and isinstance(table, ast.Name):
            return
        table = self._single_binding(module, table)
        if isinstance(table, ast.Attribute) and table.attr == "__dict__":
            owner = table.value
        elif (
            isinstance(table, ast.Call)
            and table.args
            and self.origin(module, table.func) == "builtins.vars"
        ):
            owner = table.args[0]
        else:
            return
        target = self._sdk_origin(module, owner)
        if target is None and isinstance(owner, ast.Name) and self._names_a_class(module, owner):
            target = self._lineage(module, owner, None, 0)[0]
        if target is not None and self._loader_member(target, name):
            self._found.gap(module.path, line, _REFLECTED)

    def _plain_reflection_class(self, module: Module, receiver: ast.expr) -> bool:
        if not isinstance(receiver, ast.Name):
            return False
        resolved = self._resolve(module, receiver.id, receiver)
        if resolved is None or not self._readable(module, receiver.id):
            return False
        self._steps -= len(resolved[1])
        if all(
            isinstance(v.node, ast.ClassDef)
            and not (v.node.bases or v.node.keywords or v.node.decorator_list)
            for v in resolved[1]
        ):
            return True
        loader, plain = self._lineage(module, receiver, None, 0)
        return loader is None and plain

    def _reflected(self, module: Module, call: ast.Call) -> None:
        """A gap where an SDK class or module is reached by name, or changed, as ``getattr``,
        ``setattr``, ``type.__setattr__``, ``operator.attrgetter`` and ``vars(Class)[name]`` do:
        the call that follows is not one the reader sees."""
        if isinstance(call.func, ast.Attribute):
            if call.func.attr in {"get", "__getitem__"} and call.args:
                self._dictionary_lookup(module, call.func.value, call.args[0], call.lineno)
            if module.imports_weights and call.func.attr in {
                "clear",
                "pop",
                "popitem",
                "setdefault",
                "update",
                "__setitem__",
                "__delitem__",
            }:
                self._changed_defaults(module, call.func.value, call.lineno)
        callee = self.origin(module, call.func)
        args = call.args
        if callee == "functools.partial" and args:
            callee = self.origin(module, args[0])
            args = args[1:]
        if not args or (callee not in _REFLECTORS and callee not in _GETTERS):
            return
        if isinstance(args[0], ast.Starred):
            pack = args[0].value
            # A literal positional pack names the same receiver and attribute as a direct
            # call. Keep an exclusion when the first receiver cannot be identified.
            if (
                not isinstance(pack, (ast.List, ast.Tuple))
                or not pack.elts
                or isinstance(pack.elts[0], ast.Starred)
            ):
                self._found.gap(module.path, call.lineno, _REFLECTED)
                return
            args = [*pack.elts, *args[1:]]
        receiver = args[0]
        target = self._sdk_origin(module, receiver)
        if target is None:
            if isinstance(receiver, ast.Name) and self._names_a_class(module, receiver):
                target = self._lineage(module, receiver, None, 0)[0]
            if target is None:
                if isinstance(call.args[0], ast.Starred):
                    # A project import or a factory can supply a loader. Clear the
                    # exclusion only for a literal, a known builtin value or a class
                    # whose bindings prove it has no loader or dynamic base.
                    known_value = isinstance(receiver, ast.Constant) or self.origin(
                        module, receiver
                    ) in {
                        "builtins.object()",
                        "builtins.str()",
                        "builtins.bytes()",
                        "builtins.int()",
                        "builtins.float()",
                        "builtins.bool()",
                        "builtins.list()",
                        "builtins.tuple()",
                        "builtins.dict()",
                        "builtins.set()",
                    }
                    if not known_value and not self._plain_reflection_class(module, receiver):
                        self._found.gap(module.path, call.lineno, _REFLECTED)
                return
        named = args[1] if len(args) > 1 else None
        if callee in _GETTERS:
            factory = self._single_binding(module, call.func)
            if isinstance(factory, ast.Call) and factory.args:
                if callee == "operator.methodcaller()":
                    method_field: ast.expr | None = factory.args[0]
                    if isinstance(method_field, ast.Constant) and method_field.value in {
                        "__getattribute__",
                        "__getattr__",
                    }:
                        method_field = factory.args[1] if len(factory.args) > 1 else None
                    if not self._loader_member(target, method_field):
                        return
                elif not any(
                    self._loader_member(target, field, path=True) for field in factory.args
                ):
                    return
        elif not self._loader_member(target, named):
            metadata = isinstance(named, ast.Constant) and named.value in {
                "__defaults__",
                "__kwdefaults__",
                "__closure__",
            }
            if not (
                callee != "builtins.getattr"
                and _loads_weights(target)
                and (_class_member(target) or metadata and self._loader_function(target))
            ):
                return
        self._found.gap(module.path, call.lineno, _REFLECTED)

    def _passed(self, module: Module, call: ast.Call) -> None:
        """A gap where a model loader of an SDK is given to a call that runs it later, as
        ``Thread(target=AutoModel.from_pretrained, args=...)`` and ``pool.map`` do: the call
        of it is not one the reader sees. ``functools.partial`` is read as a call."""
        callee = self.origin(module, call.func)
        if callee in _INSPECTORS:
            return
        running = (
            callee in _RUNNERS
            or (callee in FORWARDERS and bool(call.args) and isinstance(call.args[0], ast.Starred))
            or (
                callee not in FORWARDERS
                and isinstance(call.func, ast.Attribute)
                and call.func.attr in _RUNNING
            )
        )
        # The first explicit argument of a forwarder is already read by _models.
        args = (
            call.args[1:]
            if callee in FORWARDERS and call.args and not isinstance(call.args[0], ast.Starred)
            else call.args
        )
        forwarded: list[ast.expr] = []
        for arg in args:
            if isinstance(arg, ast.Starred) and isinstance(arg.value, (ast.List, ast.Tuple)):
                forwarded.extend(arg.value.elts)
            else:
                forwarded.append(arg)
        for kw in call.keywords:
            if kw.arg is None and isinstance(kw.value, ast.Dict):
                forwarded.extend(kw.value.values)
            else:
                forwarded.append(kw.value)
        self._steps -= len(forwarded)
        for argument in forwarded:
            origin = self.origin(module, argument)
            receiver = (
                argument.value
                if isinstance(argument, ast.Attribute) and argument.attr in CLASS_METHODS
                else argument
            )
            if isinstance(receiver, ast.Name) and (running or receiver is not argument):
                parameter = self._class_parameter(module, receiver)
                if parameter is not None and self._receiver_lineage(module, parameter, None)[0]:
                    self._found.gap(module.path, call.lineno, _PASSED)
                    return
            if origin is None:
                continue
            if origin.startswith(LOCAL) or origin.startswith(_TYPED):
                # A class of the project that extends a weights loader, or its loader method.
                loads = self._extends_loader(module, argument)
                method = isinstance(argument, ast.Attribute)
            else:
                loads = _sdk(origin) and _loads_weights(origin)
                method = origin.rsplit(".", 1)[-1] in CLASS_METHODS
            if loads and (method or running):
                self._found.gap(module.path, call.lineno, _PASSED)
                return

    def _extends_loader(self, module: Module, node: ast.expr) -> bool:
        """Whether a project class, or a loader method of one, given as ``node``, extends a
        weights loader, whatever it adds."""
        if isinstance(node, ast.Attribute):
            if node.attr not in CLASS_METHODS:
                return False
            node = node.value
        if self._typed(node, module):
            return self._type_made(module, node, None, 0)[0] is not None
        return self._lineage(module, node, None, 0)[0] is not None

    def _unresolved(self, module: Module, call: ast.Call) -> None:
        """A gap where a loader method is called on an object the reader cannot resolve, a helper's
        result or an item of a container, with a model name or the flag (``loaders["m"]
        .from_pretrained("org/model")``), or where such an object is itself called with the flag
        (``loaders["m"]("org/model", trust_remote_code=True)``): it loads a model whatever class
        the container holds."""
        function = call.func
        keywords = _keywords(call)
        for kw in call.keywords:
            if kw.arg is None:
                spread = self._spread(module, kw.value)
                if spread is not None:
                    keywords.update(spread)
        flag = keywords.get("trust_remote_code")
        # A flag written as ``True`` or a model written out; a flag a variable holds, or a model
        # a name holds, is a pass-through of what the caller gave, which no reading could know.
        wanted = isinstance(flag, ast.Constant) and bool(flag.value)
        if isinstance(function, ast.Attribute) and function.attr in CLASS_METHODS:
            receiver = self.origin(module, function.value)
            if receiver is not None and "(" not in receiver:
                return
            slots = (
                2
                if function.attr == "from_pretrained"
                and (
                    "peft" in module.modules
                    or any(name.startswith("peft.") for name in module.members)
                )
                else 1
            )
            text = call.args[:slots] + [
                value for name, value in keywords.items() if name in MODEL_KEYWORDS
            ]
            wanted = wanted or any(
                isinstance(value, ast.Constant) and isinstance(value.value, str) and value.value
                for value in text
            )
        elif not (
            isinstance(function, (ast.Subscript, ast.Call))
            # A class that ``getattr`` or ``attrgetter`` gives is a gap of its own.
            and not (
                isinstance(function, ast.Call)
                and self.origin(module, function.func) in (_REFLECTORS | _GETTERS)
            )
        ):
            return
        if wanted and module.imports_weights:
            self._found.gap(module.path, call.lineno, _UNRESOLVED)

    def _replaced(self, module: Module, node: ast.Attribute) -> None:
        """A gap where an attribute of a weights loader, or of one of its methods, is stored or
        deleted, as ``AutoModel.from_pretrained = partial(...)``, ``for AutoModel.from_pretrained
        in ...`` and ``SentenceTransformer.__init__.__defaults__ = ...`` do: its later calls take
        what was given."""
        if module.imports_weights:
            self._changed_defaults(module, node, node.lineno)
        target: ast.expr = node
        while isinstance(target, ast.Attribute):
            if target.attr in _LOADING:
                owner = self.origin(module, target.value)
                if self._imported_loader(module, target.value) is not None:
                    self._found.gap(module.path, node.lineno, _REPLACED)
                    return
                if owner is not None and not owner.startswith(LOCAL) and _sdk(owner):
                    if _loads_weights(owner):
                        self._found.gap(module.path, node.lineno, _REPLACED)
                        return
            target = target.value

    def _lineage(
        self, module: Module, node: ast.expr, method: str | None, depth: int
    ) -> tuple[str | None, bool]:
        """The weights loader a class extends, and whether every class on the way,
        ``MAX_INHERITANCE`` at most, adds nothing: no metaclass, decorator, constructor or
        ``method`` of its own. A class the reader cannot see into may add one: it is not plain."""
        if not isinstance(node, ast.Name):
            return None, False
        resolved = self._resolve(module, node.id, node)
        if resolved is None or depth >= MAX_INHERITANCE:
            return None, False
        self._steps -= len(resolved[1])
        if self._steps <= 0:
            return None, False
        made = [self._made(module, value.node, method, depth) for value in resolved[1]]
        # A name the file also imports may be the import when it runs, as a fallback or a branch
        # for type checking makes it, and a star import may bind any name. A file that changes a
        # class by a hook, a store or a namespace is read no further: the loader its bases name
        # is known, and the class is not plain.
        read = self._readable(module, node.id)
        if len(made) == 1:
            return made[0][0], made[0][1] and read
        # A name bound more than once is the class only if each binding makes the same loader
        # and adds nothing: the class of one branch may differ from the other's.
        loaders = [loader for loader, _ in made if loader is not None]
        same = len(loaders) == len(made) and len(set(loaders)) == 1
        return (loaders[0] if loaders else None), same and read and all(plain for _, plain in made)

    @staticmethod
    def _readable(module: Module, name: str) -> bool:
        """Whether the bases a class of the file names are the ones it has when it runs: not in a
        file that changes a class by a hook, a store or a namespace, nor for a name the file also
        imports, stores or binds by a star import."""
        return not (
            module.loud
            or name in module.stored
            or name in module.imports
            or name in module.unfollowed
            or module.starred
        )

    def _made(
        self, module: Module, bound: ast.AST, method: str | None, depth: int
    ) -> tuple[str | None, bool]:
        """What one binding of a name makes: a class, an alias of another name, or a class made by
        ``type(name, bases, namespace)``. Each is worked out once for each depth it is reached at,
        so a wide hierarchy costs no more than its size, and one that extends itself ends at the
        bound on its depth: a binding is worked out at a deeper depth than the one it comes from."""
        key = (id(bound), method, depth)
        if key not in self._lineages:
            if isinstance(bound, ast.ClassDef):
                result = self._extends(module, bound, method, depth)
            elif isinstance(bound, ast.Name):
                # A simple alias does not add a class to the inheritance hierarchy.
                target: ast.AST = bound
                seen: set[ast.AST] = set()
                readable = True
                while isinstance(target, ast.Name) and self._steps > 0:
                    if target in seen:
                        break
                    seen.add(target)
                    self._steps -= 1
                    readable &= self._readable(module, target.id)
                    resolved = self._resolve(module, target.id, target)
                    if resolved is None or len(resolved[1]) != 1:
                        break
                    target = resolved[1][0].node
                if isinstance(target, ast.Name):
                    result = self._lineage(module, target, method, depth + 1)
                else:
                    loader, plain = self._made(module, target, method, depth)
                    result = loader, plain and readable
            elif (
                isinstance(bound, ast.Call)
                and self.origin(module, bound.func) == "builtins.type"
                and len(bound.args) == 3
            ):
                result = self._type_made(module, bound, method, depth)
            else:
                result = (None, False)
            self._lineages[key] = result
        return self._lineages[key]

    def _type_made(
        self, module: Module, call: ast.Call, method: str | None, depth: int
    ) -> tuple[str | None, bool]:
        """The loader a ``type(name, (bases), {namespace})`` class extends: it adds nothing when
        the namespace is a dict of text keys that name no constructor, method or hook, and it is
        given no keyword, which reaches the ``__init_subclass__`` of a base."""
        _, bases, namespace = call.args
        entries: list[ast.expr] = []
        pending = [bases]
        seen: set[ast.AST] = set()
        direct = isinstance(bases, (ast.Tuple, ast.List))
        while pending and self._steps > 0:
            pack = pending.pop()
            self._steps -= 1
            if pack in seen:
                continue
            seen.add(pack)
            if isinstance(pack, (ast.Tuple, ast.List)):
                for entry in pack.elts:
                    self._steps -= 1
                    if isinstance(entry, ast.Starred):
                        direct = False
                        pending.append(entry.value)
                    else:
                        entries.append(entry)
            elif isinstance(pack, ast.Name):
                binding = self._resolve(module, pack.id, pack)
                if binding is not None:
                    self._steps -= len(binding[1])
                    pending.extend(v.node for v in binding[1] if isinstance(v.node, ast.expr))
        found, plain = self._bases(module, entries, method, depth)
        plain = plain and direct
        if (
            call.keywords
            or not isinstance(namespace, ast.Dict)
            or any(
                not (isinstance(key, ast.Constant) and isinstance(key.value, str))
                or key.value in _CHANGES
                for key in namespace.keys
            )
        ):
            plain = False
        return found, plain

    def _adds(self, owner: ast.ClassDef, method: str | None) -> bool:
        """Whether a class defines its own constructor, or the method called on it."""
        if id(owner) not in self._owned:
            self._owned[id(owner)] = _bound(owner)
        return not self._owned[id(owner)].isdisjoint(
            {"__init__", "__new__"} if method is None else {method}
        )

    def _installs_descriptor(self, module: Module, owner: ast.ClassDef) -> bool:
        if not self._descriptors:
            return False
        if owner not in module.descriptor_owners:
            installed = False
            for node in _own(owner):
                self._steps -= 1
                if self._steps <= 0:
                    installed = True
                    break
                if isinstance(node, (ast.Assign, ast.AnnAssign)) and isinstance(
                    node.value, ast.Call
                ):
                    if self._project_symbol(module, node.value.func) in self._descriptors:
                        installed = True
                        break
            module.descriptor_owners[owner] = installed
        return module.descriptor_owners[owner]

    def _extends(
        self, module: Module, owner: ast.ClassDef, method: str | None, depth: int
    ) -> tuple[str | None, bool]:
        found, plain = self._bases(module, owner.bases, method, depth)
        return found, plain and not (
            owner.keywords
            or owner.decorator_list
            or self._adds(owner, method)
            or self._installs_descriptor(module, owner)
        )

    def _bases(
        self, module: Module, bases: Sequence[ast.expr], method: str | None, depth: int
    ) -> tuple[str | None, bool]:
        """The weights loader the bases of a class extend, and whether none of them adds anything."""
        found = None
        plain = True
        for base in bases:
            while isinstance(base, ast.Subscript):
                base = base.value
            origin = self.origin(module, base)
            if _inert(origin):
                continue
            if origin is not None and not origin.startswith(LOCAL) and _sdk(origin):
                if found is None:
                    if _loads_weights(origin):
                        found = origin
                    else:
                        # An earlier SDK mixin can supply the constructor or loading method.
                        plain = False
                continue
            inherited, inherited_plain = self._lineage(module, base, method, depth + 1)
            found = found or inherited
            plain = plain and inherited_plain
        return found, plain

    def _selected_loader(self, module: Module, node: ast.expr, method: str | None) -> bool:
        """A call selected from a local class namespace or a container can run a loader.
        Such a selection may be overwritten; report a gap without trusting its arguments."""
        if not isinstance(node, (ast.Attribute, ast.Subscript)) or not module.imports_weights:
            return False
        if isinstance(node, ast.Attribute) and node.attr not in module.classy:
            return False
        values: list[ast.AST] = [node.value]
        seen: set[ast.AST] = set()
        while values and self._steps > 0:
            value = values.pop()
            self._steps -= 1
            if value in seen:
                continue
            seen.add(value)
            if isinstance(value, ast.Name):
                binding = self._resolve(module, value.id, value)
                if binding is not None:
                    self._steps -= len(binding[1])
                    values.extend(v.node for v in binding[1])
            elif isinstance(node, ast.Attribute) and isinstance(value, ast.ClassDef):
                nested = module.bindings.get(value, {}).get(node.attr, ())
                for member in nested:
                    self._steps -= 1
                    if (
                        isinstance(member, ast.ClassDef)
                        and self._made(module, member, method, 0)[0]
                    ):
                        return True
            elif isinstance(node, ast.Subscript) and isinstance(
                value, (ast.Tuple, ast.List, ast.Dict)
            ):
                items = value.values if isinstance(value, ast.Dict) else value.elts
                if isinstance(node.slice, ast.Constant):
                    key = node.slice.value
                    self._steps -= len(items)
                    if self._steps <= 0:
                        return False
                    if isinstance(value, ast.Dict):
                        items = [
                            item
                            for k, item in zip(value.keys, items, strict=True)
                            if not isinstance(k, ast.Constant) or k.value == key
                        ]
                    elif type(key) is int:
                        if not any(isinstance(item, ast.Starred) for item in items):
                            items = [items[key]] if -len(items) <= key < len(items) else []
                for item in items:
                    self._steps -= 1
                    if not isinstance(item, ast.Name):
                        continue
                    receiver = self._class_parameter(module, item)
                    if receiver is not None and self._receiver_lineage(module, receiver, method)[0]:
                        return True
                    if (
                        self._names_a_class(module, item)
                        and self._lineage(module, item, method, 0)[0]
                    ):
                        return True
        return False

    def _loader_of(
        self,
        module: Module,
        call: ast.Call,
        function: ast.expr,
        origin: str | None,
        arguments: list[ast.expr],
    ) -> tuple[str | None, list[ast.expr], bool, bool]:
        """What a call constructs or loads through, when it is a project class that extends a weights
        loader, ``cls(...)`` in one of its class methods, or ``super().__init__(...)`` and
        ``Loader.__init__(self, ...)`` in it: the origin to read it by, the arguments it gives the
        loader, whether the class is read through its bases, and whether it extends a loader and
        changes how it is made, so that what it passes on is not read."""
        imported = self._imported_call(module, function)
        if imported is not None:
            entry, inherited = imported
            if inherited:
                return entry, arguments, True, False
            # The defining file establishes a project class even if its alias is lowercase.
            return f"{LOCAL}.Class", arguments, False, True
        selection = function
        selected_method = None
        if isinstance(function, ast.Attribute) and function.attr in CLASS_METHODS:
            selection, selected_method = function.value, function.attr
        if self._selected_loader(module, selection, selected_method):
            return f"{LOCAL}.SelectedClass", arguments, False, True
        method: str | None = None
        project = origin is not None and origin.startswith(LOCAL) and "(" not in origin
        if isinstance(function, ast.Attribute) and function.attr in CLASS_METHODS:
            # ``Mine.from_pretrained``, of a class that extends an SDK's loader, or ``cls``.
            name = function.value
            made = origin == f"{_TYPED}.{function.attr}"
            if self._typed(name, module):
                # ``type("M", (AutoModel,), {}).from_pretrained(...)``.
                method = function.attr
                found, plain = self._type_made(module, name, method, 0)
                label = f"{LOCAL}.Type.{function.attr}"
            else:
                if not isinstance(name, ast.Name):
                    return self._super_of(module, call, function, origin, arguments)
                receiver_class = self._class_parameter(module, name)
                if not (project or made or receiver_class is not None):
                    return self._super_of(module, call, function, origin, arguments)
                method = function.attr
                found, plain = (
                    self._lineage(module, name, method, 0)
                    if receiver_class is None
                    else self._receiver_lineage(module, receiver_class, method)
                )
                label = f"{LOCAL}.{name.id if receiver_class is None else receiver_class[0].name}.{function.attr}"
        elif isinstance(function, ast.Name):
            # A class of the file, an alias of one, a class made by ``type()``, ``cls``, or a name
            # the file also imports or binds anew, which may be the class it defines when it runs.
            receiver_class = self._class_parameter(module, function)
            if receiver_class is None and not self._names_a_class(module, function):
                return origin, arguments, False, False
            found, plain = (
                self._lineage(module, function, None, 0)
                if receiver_class is None
                else self._receiver_lineage(module, receiver_class, None)
            )
            label = f"{LOCAL}.{function.id if receiver_class is None else receiver_class[0].name}"
        elif self._typed(function, module):
            # ``type("M", (SentenceTransformer,), {})("org/model", ...)``.
            found, plain = self._type_made(module, function, None, 0)
            label = f"{LOCAL}.Type"
        elif isinstance(function, ast.Attribute) and function.attr == "__init__":
            return self._super_of(module, call, function, origin, arguments)
        else:
            return origin, arguments, False, False
        if found is None:
            return origin, arguments, False, False
        if not plain:
            return label, arguments, False, True
        return (found if method is None else f"{found}.{method}"), arguments, True, False

    def _typed(self, node: ast.AST, module: Module) -> TypeGuard[ast.Call]:
        """Whether a node is a call of ``type(name, bases, namespace)``."""
        return (
            isinstance(node, ast.Call)
            and len(node.args) == 3
            and self.origin(module, node.func) == "builtins.type"
        )

    def _names_a_class(self, module: Module, name: ast.Name) -> bool:
        """Whether a name may be a class the file makes: it is bound to a class, an alias of a
        name, or the result of ``type(...)``, though it may also be an import."""
        if name.id not in module.classy or self._steps <= 0:
            return False
        resolved = self._resolve(module, name.id, name)
        if resolved is None:
            return False
        key, bindings = resolved
        if key not in module.class_bindings:
            self._steps -= len(bindings)
            module.class_bindings[key] = any(
                isinstance(value.node, (ast.ClassDef, ast.Name))
                or (
                    isinstance(value.node, ast.Call)
                    and self.origin(module, value.node.func) == "builtins.type"
                )
                for value in bindings
            )
        return module.class_bindings[key]

    def _super_of(
        self,
        module: Module,
        call: ast.Call,
        function: ast.Attribute,
        origin: str | None,
        arguments: list[ast.expr],
    ) -> tuple[str | None, list[ast.expr], bool, bool]:
        """``super().__init__(...)`` and ``super().from_pretrained(...)`` in a class that extends
        a weights loader, and ``Loader.__init__(self, ...)``, are the loader's call."""
        target = function.value
        if (
            isinstance(target, ast.Call)
            and self.origin(module, target.func) == "builtins.super"
            and (owner := self._enclosing_class(module, call, not target.args)) is not None
        ):
            method = None if function.attr == "__init__" else function.attr
            key = (owner, method)
            if key not in module.super_bases:
                module.super_bases[key] = self._bases(module, owner.bases, method, 0)
            found, plain = module.super_bases[key]
            if target.args or target.keywords:
                first = target.args[0] if len(target.args) == 2 and not target.keywords else None
                defined = (
                    self._resolve(module, first.id, first) if isinstance(first, ast.Name) else None
                )
                plain = (
                    plain
                    and defined is not None
                    and len(defined[1]) == 1
                    and defined[1][0].node is owner
                )
            if found is None:
                return origin, arguments, False, False
            if not (plain and self._readable(module, owner.name)):
                if (
                    method is not None
                    or _split(found)[1] in WEIGHT_CLASSES
                    or _row(found, POSITIONAL_MODELS) is not None
                ):
                    # ``super().__init__(**kw)``: what is spread may hold the model, as when the
                    # class was not read at all.
                    self._unread.update(
                        (value.lineno, value.col_offset)
                        for value in (
                            *(a.value for a in call.args if isinstance(a, ast.Starred)),
                            *(k.value for k in call.keywords if k.arg is None),
                        )
                    )
                return f"{LOCAL}.{owner.name}", arguments, False, True
            # The class is read in this file only, as for a call of it: another module may rebase it.
            return (found if method is None else f"{found}.{method}"), arguments, True, False
        if function.attr == "__init__" and arguments:
            # ``Base.__init__(self, ...)`` of a class of the project, ``cls.__init__(obj, ...)``.
            receiver = function.value
            if self._typed(receiver, module):
                found, plain = self._type_made(module, receiver, None, 0)
                label = f"{LOCAL}.Type"
            elif isinstance(receiver, ast.Name):
                receiver_class = self._class_parameter(module, receiver)
                if receiver_class is None and not self._names_a_class(module, receiver):
                    found, plain, label = None, False, ""
                else:
                    found, plain = (
                        self._lineage(module, receiver, None, 0)
                        if receiver_class is None
                        else self._receiver_lineage(module, receiver_class, None)
                    )
                    label = f"{LOCAL}.Class"
            else:
                found, plain, label = None, False, ""
            if found is not None:
                rest = arguments if isinstance(arguments[0], ast.Starred) else arguments[1:]
                if not plain:
                    return label, rest, False, True
                return found, rest, True, False
        if (
            function.attr == "__init__"
            and _sdk(origin)
            and origin is not None
            and _loads_weights(origin[: -len(".__init__")])
            and arguments
        ):
            # ``self`` is the first argument, unless a starred one stands for it and more.
            rest = arguments if isinstance(arguments[0], ast.Starred) else arguments[1:]
            return origin[: -len(".__init__")], rest, False, False
        return origin, arguments, False, False

    def _enclosing_class(self, module: Module, node: ast.AST, bare: bool) -> ast.ClassDef | None:
        """The class whose method holds ``node``; ``bare`` for ``super()`` without arguments,
        which raises in a static method, where there is no instance."""
        scope = self._outside(module, module.scopes.get(node))
        if not isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef)):
            return None
        owner = module.scopes.get(scope)
        if bare and any(
            isinstance(d, ast.Name) and d.id == "staticmethod" for d in scope.decorator_list
        ):
            return None
        return owner if isinstance(owner, ast.ClassDef) else None

    @staticmethod
    def _outside(module: Module, scope: ast.AST | None) -> ast.AST | None:
        """The scope around a comprehension that is no comprehension: each one is worked out
        once, so a file of nested comprehensions costs its size, not its depth times its size."""
        walked: list[ast.AST] = []
        while scope is not None and isinstance(scope, _COMPREHENSIONS):
            if scope in module.around:
                scope = module.around[scope]
                break
            walked.append(scope)
            scope = module.scopes.get(scope)
        for each in walked:
            module.around[each] = scope
        return scope

    def _class_parameter(self, module: Module, name: ast.Name) -> tuple[ast.ClassDef, bool] | None:
        """The class bound to a classmethod's first parameter, including in its closures."""
        if name.id not in module.receiver_names:
            return None
        resolved = self._resolve(module, name.id, name)
        if resolved is None or len(resolved[1]) != 1:
            return None
        parameter = resolved[1][0].node
        if not isinstance(parameter, ast.arg):
            return None
        if parameter not in module.receivers:
            receiver = None
            scope = module.scopes.get(parameter)
            if isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef)):
                owner = module.scopes.get(scope)
                positional = scope.args.posonlyargs or scope.args.args
                if (
                    isinstance(owner, ast.ClassDef)
                    and positional
                    and positional[0] is parameter
                    and any(
                        self.origin(module, d) == "builtins.classmethod"
                        for d in scope.decorator_list
                    )
                ):
                    receiver = (
                        owner,
                        len(scope.decorator_list) == 1 and self._readable(module, owner.name),
                    )
            module.receivers[parameter] = receiver
        return module.receivers[parameter]

    def _receiver_lineage(
        self, module: Module, receiver: tuple[ast.ClassDef, bool], method: str | None
    ) -> tuple[str | None, bool]:
        owner, readable = receiver
        found, plain = self._made(module, owner, method, 0)
        return found, plain and readable

    def _models(self, module: Module, call: ast.Call) -> None:
        """Record model arguments and direct calls to an imported dataset loader."""
        function, arguments = call.func, list(call.args)
        origin = self.origin(module, function)
        if origin in DATASET_LOADERS:
            # Only a direct import can identify the loader. A partial may have
            # supplied the path already, and a relative import is project code.
            root = function
            while isinstance(root, ast.Attribute):
                root = root.value
            direct = (
                isinstance(root, ast.Name)
                and root.id not in module.relative_names
                and not module.starred
                and not module.loud
                and not module.stored.intersection({"load", "load_dataset"})
                and self._plain(module, function)
            )
            self._datasets.add(module.path, call, direct=direct)
            return
        deferred = False
        if origin in FORWARDERS and arguments:
            # ``partial(create, model=...)`` gives ``create`` what it is given.
            deferred = origin == "functools.partial"
            function, arguments = arguments[0], arguments[1:]
            origin = self.origin(module, function)
        origin, arguments, through, unfollowed = self._loader_of(
            module, call, function, origin, arguments
        )
        local = unfollowed or self._project_callee(module, function, origin)
        if (
            local
            and not unfollowed
            and not through
            and isinstance(function, ast.Attribute)
            and function.attr in CLASS_METHODS
            and isinstance(function.value, ast.Call)
        ):
            self._unresolved(module, call)
        if (_library(origin) or _python(origin)) and (
            _hops(function) <= 1 or _class_member((origin or "").split("()", 1)[0])
        ):
            # Another library's or Python's function, or a method of its class or of what it gives.
            return
        if not local and not _sdk(origin) and not _model_call(function):
            self._unresolved(module, call)
            # Of an unknown object, a metrics label or a query's field is no model.
            return
        base = "" if origin is None else origin.split("()", 1)[0]
        _, symbol, _ = _split(base)
        keywords = _keywords(call)
        spread: list[ast.expr] = []
        # A dict a name holds may be changed by code the reader does not see, through
        # ``globals()``, a frame or another module: it may give a model, but only options
        # written at the call say the model runs no code of its own.
        held: list[ast.expr] = []
        for keyword in call.keywords:
            spelled = None if keyword.arg is not None else self._spread(module, keyword.value)
            if spelled is not None:
                by_name = isinstance(keyword.value, ast.Name)
                if keywords.keys() & spelled.keys():
                    if not by_name:
                        # Python refuses a call given one keyword twice, so it gives no model.
                        return
                    # A dict a name holds may no longer repeat the key when the call runs.
                    spread.append(keyword.value)
                    continue
                keywords.update(spelled)
                if by_name:
                    held.append(keyword.value)
            elif keyword.arg is None:
                spread.append(keyword.value)
        embedding = "embed" in (origin or "").lower()
        found: list[tuple[ast.expr, bool]] = []
        for key in MODEL_KEYWORDS:
            if key in keywords and (key != "repo_id" or symbol in REPO_ID_CLASSES):
                found.append((keywords[key], embedding or key in EMBEDDING_KEYWORDS))
        position = (
            _row(base, POSITIONAL_MODELS) if origin is not None and "(" not in origin else None
        )
        unread: list[ast.expr] = []
        if position is not None and "model" not in keywords:
            if any(isinstance(argument, ast.Starred) for argument in arguments[: position + 1]):
                unread.append(arguments[0])
            elif len(arguments) > position:
                found.append((arguments[position], embedding))
        if through:
            # The bases a file names are read in that file only, and another module of the
            # project, or the data of a program, may change the class: the model is recorded as
            # read, and a gap says so, whether the model is given by keyword or by position.
            if self._imported_call(module, function) is None:
                self._through.update((value.lineno, value.col_offset) for value, _ in found)
            elif found:
                self._found.gap(
                    module.path,
                    call.lineno,
                    "imported loader class is read through the bases in its defining file; "
                    "runtime changes are not followed",
                )
        if "id" in keywords and any(_under(base, root) for root in ("agno.models", "phi.model")):
            found.append((keywords["id"], False))
        named = None
        if isinstance(function, ast.Name) and self._steps > 0:
            named = self._resolve(module, function.id, function)
        handed = named is not None and all(isinstance(value.node, ast.arg) for value in named[1])
        if not (found or unread or keywords.keys() & MODEL_KEYWORDS) and (origin or not handed):
            # ``**options`` may hold the model, unless a wrapper hands it to what it was given;
            # so may a dict a name holds, which code the reader does not see may add it to.
            unread.extend([*spread, *held])
        if local:
            if unfollowed and not (
                isinstance(function, ast.Attribute) and function.attr == "__init__"
            ):
                # An overridden loader may receive its model in opaque keyword options.
                self._unread.update((v.lineno, v.col_offset) for v in unread)
            self._given.update((value.lineno, value.col_offset) for value, _ in found)
            if (
                unfollowed
                and not found
                and arguments
                and (
                    _written(arguments[0])
                    or isinstance(arguments[0], ast.Name)
                    and any(text for text, _ in self._strings(module, arguments[0], 0)[0])
                )
            ):
                # A model written out, given by position to a class that extends a loader and
                # changes how it is made: what the class passes on is not read.
                self._given.add((arguments[0].lineno, arguments[0].col_offset))
            return
        self._unread.update((value.lineno, value.col_offset) for value in unread)
        chosen = keywords.get("custom_llm_provider", ast.Constant(None))
        only = _constant(chosen) or None
        # A call that names its provider by keyword reads no route off the identifier, but
        # LiteLLM reads the one its ``custom_llm_provider`` names, and any router reads the
        # route when the keyword is unset: None or empty, as the routers read it.
        provided = any(
            not _unset(keywords[key]) for key in ("model_provider", "provider") if key in keywords
        ) or not (isinstance(chosen, ast.Constant) and isinstance(only, str | None))
        routes = "" if origin is None or provided else _row(base, ROUTERS) or ""
        flags, opaque = [keywords.get("trust_remote_code")], [*spread, *held]
        slots = _row(base, POSITIONAL_FLAGS) if origin is not None and "(" not in origin else None
        if slots is not None and "trust_remote_code" not in keywords:
            if any(isinstance(argument, ast.Starred) for argument in arguments[: max(slots) + 1]):
                opaque.append(arguments[0])
            else:
                for slot in slots:
                    if slot >= len(arguments) or _not_a_flag(arguments[slot]):
                        continue
                    # A text, a number or a container that is true may be the flag in the release
                    # whose signature has it there: the options are not known.
                    (opaque if _another_parameter(arguments[slot]) else flags).append(
                        arguments[slot]
                    )
        given = [(value, key in _KWARGS) for key, value in keywords.items()]
        places = (
            _row(base, POSITIONAL_OPTIONS) if origin is not None and "(" not in origin else None
        )
        if places is not None:
            if any(isinstance(argument, ast.Starred) for argument in arguments[: max(places) + 1]):
                opaque.append(arguments[0])
            else:
                # A dict given by position where a release has its options is read as they are.
                given += [
                    (arguments[place], True)
                    for place in places
                    if place < len(arguments) and not isinstance(arguments[place], _NOT_OPTIONS)
                ]
        for options, named_options in given:
            if not (named_options or isinstance(options, _DICTS)):
                continue
            if self._steps <= 0:
                # Options not walked may let the model run its own code: a gap, not safe.
                self._cut = True
                opaque.append(options)
                break
            if isinstance(options, ast.Name):
                opaque.append(options)
            pairs = self._pairs(module, options)
            self._steps -= len(pairs)
            flags += [value for key, value in pairs if key == "trust_remote_code"]
            opaque += [value for key, value in pairs if named_options and not isinstance(key, str)]
            nested = [(v, k in _KWARGS) for k, v in pairs if k in _KWARGS or isinstance(v, _DICTS)]
            given += [item for item in nested if item[0] is not options]  # Its parts, not itself.
        remote = any(
            flag is not None and not (isinstance(flag, ast.Constant) and not flag.value)
            for flag in flags
        )
        weights = origin is not None and _loads_weights(origin)
        loads = not remote and weights
        if opaque and found and loads:
            self._found.gap(module.path, call.lineno, _OPTIONS)
        elif deferred and weights and (loads or not found):
            # A partial that sets the flag but gives no model leaves the model to its later call.
            self._found.gap(module.path, call.lineno, _DEFERRED)
        for value, embeds in found:
            self._model_references(
                module,
                value,
                embedding=embeds,
                routes=routes,
                remote=remote,
                only=only,
                weights=loads,
            )

    def _pairs(self, module: Module, options: ast.expr | None) -> Sequence[tuple[object, ast.expr]]:
        """The keys and values of options given as a dict; what it cannot read has no key."""
        if isinstance(options, ast.Name):
            given = self._spread(module, options)
            if given is not None:
                return list(given.items())
        if isinstance(options, ast.Dict):
            return [(_constant(k), v) for k, v in zip(options.keys, options.values, strict=True)]
        if (
            isinstance(options, ast.Call)
            and self.origin(module, options.func) == "builtins.dict"
            and self._plain(module, options.func)
        ):
            return [(k.arg, k.value) for k in options.keywords] + [(None, a) for a in options.args]
        return [] if options is None or isinstance(options, ast.Constant) else [(None, options)]

    def _only_sdk_options(self, module: Module, name: str) -> bool:
        """Whether each call ``name`` is given to as options is an SDK's: once for each file."""
        if name not in self._sdk_options:
            calls = module.options.get(name, ())
            self._sdk_options[name] = all(_sdk(self.origin(module, call.func)) for call in calls)
        return self._sdk_options[name]

    def _model_references(
        self,
        module: Module,
        expression: ast.expr,
        *,
        embedding: bool,
        routes: str,
        remote: bool,
        only: object,
        weights: bool,
    ) -> None:
        """Record each identifier a model argument can hold, and account for what else
        it can hold; a route other than ``only``, when it is given, is not read."""
        point = (expression.lineno, expression.col_offset)
        values = self._follow(module, expression)
        if not values:
            # A name bound only to itself stands for nothing the reader can give.
            self._unread.add(point)
        kept = 0
        for value in values:
            texts, complete = self._spell(value)
            held = _constant(value.node)
            if len(values) > 1 and held is not None and not isinstance(held, str):
                # A number or bytes beside the texts the argument can hold is no model the
                # reader read, though an SDK may make one of it: ``"m1" if c else 4``.
                self._unread.add(point)
                continue
            if not texts and complete:
                # A fallback that names no model, such as None, leaves it to the variables.
                self._set_by_environment(module, value.variables, point)
            for text, variables in texts:
                kept += 1
                self._steps -= 1
                if kept > MAX_CANDIDATES:
                    self._cut = True
                    return
                if weights and text.rstrip("/") in self._found.local:
                    continue  # A weight loader reads a directory of weights.
                ref = self._found.model(
                    text,
                    module.path,
                    point[0],
                    method=METHOD,
                    embedding=embedding,
                    routes=routes if only is None or text.strip().partition("/")[0] == only else "",
                    remote_code=remote,
                    environment=variables,
                )
                if ref is not None and self._workflow_models is not None:
                    self._workflow_models.setdefault(expression, set()).add(ref)
                if ref is None and (remote or not placeholder(text)):
                    self._unread.add(point)
                if ref is None:
                    self._set_by_environment(module, variables, point)
            if not complete:
                self._unread_value(value, point)

    def _unread_value(self, value: _Value, point: tuple[int, int]) -> None:
        """Account for what a value of a model argument holds besides the text read."""
        module, node = value.module, value.node
        read = self._environment_read(module, node)
        names_none = read is not None and self._names_no_model(module, read[1])
        if read is not None and names_none and environment_name(read[0]):
            # A model that only the environment sets has no value here to record, and the
            # variables an ``or`` reads before this one may each give it in its place.
            self._set_by_environment(module, value.variables | {read[0]}, point)
        elif self._imported_leaf(module, node):
            self._found.gap(module.path, point[0], _ELSEWHERE)
        elif self._built(module, node):
            # An object an SDK makes names no model, so a variable that may give one in its
            # place alone sets it.
            self._set_by_environment(module, value.variables, point)
        else:
            self._unread.add(point)

    def _names_no_model(self, module: Module, default: ast.expr | None) -> bool:
        """Whether a default is absent, falsy, or bound to what names no model."""
        return (
            _falsy(default)
            or default is not None
            and self._strings(module, default, 0) == ((), True)
        )

    def _set_by_environment(
        self, module: Module, variables: frozenset[str], point: tuple[int, int]
    ) -> None:
        """File each variable that alone may set a model argument, at its first place."""
        unset = self._found.unresolved_environment
        for name in variables:
            unset[(module.path, name)] = min(point[0], unset.get((module.path, name), point[0]))

    def _merge(self, variables: frozenset[str], others: frozenset[str]) -> frozenset[str]:
        """The variables that may override a text: charged, and cut past their bound."""
        merged = variables | others
        self._steps -= len(merged)
        if len(merged) > MAX_VARIABLES:
            self._cut = True
            merged = frozenset(sorted(merged)[:MAX_VARIABLES])
        return merged

    def _built(self, module: Module, node: ast.AST) -> bool:
        """Whether a value is an object an SDK makes, not text, a path or what may hold one."""
        # A parameter is judged by its annotation, as when it is called.
        if not _makes(self._value_origin(_Value(module, node), 0)):
            return False
        if isinstance(node, ast.arg):
            # Each class a union names must be one: another may be the text of a model's name,
            # as ``openai.types.ChatModel`` is.
            for member in _members(node.annotation) or []:
                made = self.origin(module, member)
                if made is None or not _makes(f"{made}()"):
                    return False
            # A default such as ``"gpt-4o"`` says the parameter is given text, whatever its class.
            default = module.defaults.get(node)
            if _constant(default) is not None or (
                default is not None
                and not isinstance(default, ast.Constant)
                and not _makes(self._value_origin(_Value(module, default), 0))
            ):
                return False
        return True

    def _imported_leaf(self, module: Module, node: ast.AST) -> bool:
        """Whether a value is a name, or an attribute of one, imported from a project module."""
        root = node
        while isinstance(root, ast.Attribute):
            root = root.value
        return (
            isinstance(node, (ast.Name, ast.Attribute))
            and isinstance(root, ast.Name)
            and root.id in module.imports
            and (self.origin(module, node) or "").startswith(f"{LOCAL}.")
        )
