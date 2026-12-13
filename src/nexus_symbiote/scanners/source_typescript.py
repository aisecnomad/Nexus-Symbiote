"""Model arguments in statically imported JS and TS SDK calls.

Use the same bounded syntax tree and lexical scopes as MCP tool registration.
A syntactic declaration says nothing about whether the call is reached.
"""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass
from typing import TYPE_CHECKING

from nexus_symbiote import limits
from nexus_symbiote.scanners import ts_tools as ts
from nexus_symbiote.scanners.source_references import Declarations

if TYPE_CHECKING:
    from tree_sitter import Node


_FACTORIES = {
    "@ai-sdk/openai": "openai",
    "@ai-sdk/anthropic": "anthropic",
    "@ai-sdk/google": "google",
    "@ai-sdk/mistral": "mistral",
    "@ai-sdk/amazon-bedrock": "bedrock",
    "@ai-sdk/cohere": "cohere",
    "@ai-sdk/google-vertex": "vertex",
    "@ai-sdk/groq": "groq",
}
_CLASSES = {
    "@openai/agents": {"Agent"},
    "openai": {"default", "OpenAI"},
    "@anthropic-ai/sdk": {"default", "Anthropic"},
    "@mistralai/mistralai": {"MistralClient", "Mistral"},
}
_MODULES = _FACTORIES.keys() | _CLASSES.keys()
_METHODS = {
    "openai": {
        "chat.completions.create",
        "responses.create",
        "embeddings.create",
        "completions.create",
    },
    "@anthropic-ai/sdk": {"messages.create", "completions.create"},
    "@mistralai/mistralai": {"chat", "chat.complete", "chat.stream", "embeddings.create"},
}
_EMBED = {"embedding", "textEmbedding", "embeddingModel", "textEmbeddingModel"}
_FACTORY_METHODS = {
    "",
    "chat",
    "completion",
    "languageModel",
    "responses",
    "image",
    "imageModel",
    *_EMBED,
}


@dataclass(frozen=True)
class _SDK:
    module: str


def _imports(
    index: ts._Index, root: Node, lookup: ts._Resolver, found: Declarations, path: str
) -> None:
    for statement in root.named_children:
        if statement.type != "import_statement" or statement.id in index.erased:
            continue
        require_clause = next(
            (c for c in statement.named_children if c.type == "import_require_clause"),
            None,
        )
        if require_clause is not None:
            required = ts._string_value(require_clause.child_by_field_name("source"))
            if required in _MODULES:
                found.gap(
                    path, require_clause.start_point.row + 1, "dynamic SDK import not followed"
                )
            continue
        module = ts._string_value(statement.child_by_field_name("source"))
        if module is None or module not in _MODULES:
            continue
        for clause in statement.named_children:
            if clause.type != "import_clause":
                continue
            for part in ts._parts(clause):
                if part.type == "namespace_import":
                    found.gap(path, part.start_point.row + 1, "SDK namespace import not followed")
                    continue
                for spec in ts._parts(part) if part.type == "named_imports" else [part]:
                    if spec.id in index.erased:
                        continue
                    name = spec.child_by_field_name("name")
                    exported = "default" if spec.type == "identifier" else ts._imported_name(name)
                    if exported is None or (
                        exported != _FACTORIES.get(module)
                        and exported not in _CLASSES.get(module, set())
                    ):
                        continue
                    local = ts._name(spec.child_by_field_name("alias") or name or spec)
                    if lookup.bindings.get((root.id, local)) == "other":
                        lookup.bind(root, local, _SDK(module))
                    else:
                        found.gap(path, spec.start_point.row + 1, "ambiguous SDK import")


def _constructor(node: Node | None, lookup: ts._Resolver) -> str | None:
    if node is not None and node.type == "new_expression":
        sdk = lookup.lookup(ts._operand(node.child_by_field_name("constructor")))
        if isinstance(sdk, _SDK) and sdk.module in _CLASSES:
            return sdk.module
    return None


def _write_target(node: Node) -> Node | None:
    if node.type in {"assignment_expression", "augmented_assignment_expression"} or (
        node.type == "for_in_statement" and node.child_by_field_name("kind") is None
    ):
        return node.child_by_field_name("left")
    if node.type == "update_expression" or (
        node.type == "unary_expression"
        and ts._name(node.child_by_field_name("operator")) == "delete"
    ):
        return node.child_by_field_name("argument")
    return None


def _written_receivers(target: Node) -> Iterator[tuple[Node, bool]]:
    """Follow the written side of patterns and member assignments, noting member mutations."""
    pending: list[tuple[Node | None, bool]] = [(target, False)]
    while pending:
        raw, via_member = pending.pop()
        part = ts._operand(raw)
        if part is None:
            continue
        if part.type in {"array_pattern", "object_pattern", "rest_pattern"}:
            pending.extend((child, via_member) for child in part.named_children)
        elif part.type in {"assignment_pattern", "object_assignment_pattern"}:
            pending.append((part.child_by_field_name("left"), via_member))
        elif part.type == "pair_pattern":
            pending.append((part.child_by_field_name("value"), via_member))
        elif part.type in {"member_expression", "subscript_expression"}:
            pending.append((part.child_by_field_name("object"), True))
        elif part.type in {"identifier", "shorthand_property_identifier_pattern"}:
            yield part, via_member


def _alias_source(value: Node | None, lookup: ts._Resolver) -> int | _SDK | None:
    current = ts._operand(value)
    while current is not None and current.type in {"member_expression", "subscript_expression"}:
        current = ts._operand(current.child_by_field_name("object"))
    source = lookup.lookup(current)
    return source if isinstance(source, (int, _SDK)) else None


def _modified(
    index: ts._Index, lookup: ts._Resolver, path: str, found: Declarations
) -> dict[int, int]:
    """An explicit write can replace a receiver or one of its SDK methods."""
    writes: dict[int, int] = {}
    member_writes: dict[int, int] = {}
    modified_imports: set[_SDK] = set()
    aliases: dict[int, set[int | _SDK]] = {}
    for node in index.nodes:
        if node.id in index.erased:
            continue
        # Destructured bindings share their declarator ID in the lexical index.
        if node.type == "variable_declarator":
            source = _alias_source(node.child_by_field_name("value"), lookup)
            if source is not None:
                aliases.setdefault(node.id, set()).add(source)
        target = _write_target(node)
        if target is None:
            continue
        assigned_source = (
            _alias_source(node.child_by_field_name("right"), lookup)
            if node.type == "assignment_expression"
            else None
        )
        for receiver, via_member in _written_receivers(target):
            binding = lookup.lookup(receiver)
            line = receiver.start_point.row + 1
            if isinstance(binding, _SDK):
                modified_imports.add(binding)
                found.gap(path, line, "SDK binding or member modified")
            elif isinstance(binding, int):
                writes.setdefault(binding, line)
                if via_member:
                    member_writes.setdefault(binding, line)
                elif assigned_source is not None:
                    aliases.setdefault(binding, set()).add(assigned_source)
    # Propagate member mutations across chained and reassigned aliases without false positives
    # on a simple local reassignment (e.g. `alias = client.responses` with no member write).
    pending = list(member_writes)
    visited = set(pending)
    while pending:
        local = pending.pop()
        line = member_writes[local]
        for source in aliases.get(local, ()):
            if isinstance(source, _SDK):
                modified_imports.add(source)
                found.gap(path, line, "SDK binding or member modified")
            elif isinstance(source, int):
                writes.setdefault(source, line)
                if source not in visited:
                    visited.add(source)
                    member_writes.setdefault(source, line)
                    pending.append(source)
    # Two local names imported for the same factory share its methods.
    for key, imported in lookup.bindings.items():
        if isinstance(imported, _SDK) and imported in modified_imports:
            lookup.bindings[key] = "other"
    return writes


def _method(call: Node, lookup: ts._Resolver, clients: dict[int, str]) -> tuple[bool, bool] | None:
    """Whether the SDK reads a positional model or options, and whether it embeds."""
    if call.type == "new_expression":
        return (False, False) if _constructor(call, lookup) == "@openai/agents" else None
    receiver = ts._operand(call.child_by_field_name("function"))
    methods: list[str] = []
    while receiver is not None and receiver.type in {"member_expression", "subscript_expression"}:
        if len(methods) >= 3 or not (name := ts._property(receiver)) or "." in name:
            return None
        methods.append(name)
        receiver = ts._operand(receiver.child_by_field_name("object"))
    method = ".".join(reversed(methods))
    binding = lookup.lookup(receiver)
    if isinstance(binding, _SDK) and binding.module in _FACTORIES:
        return (True, method in _EMBED) if method in _FACTORY_METHODS else None
    module = clients.get(binding) if isinstance(binding, int) else _constructor(receiver, lookup)
    if module in _METHODS and method in _METHODS[module]:
        return False, method == "embeddings.create"
    return None


def _model_argument(call: Node, positional: bool) -> Node | None:
    arguments = call.child_by_field_name("arguments")
    if arguments is None or arguments.type != "arguments":
        return None
    args = ts._parts(arguments)
    first = ts._operand(args[0]) if args else None
    if positional:
        return first
    if first is None or first.type != "object":
        return None
    # An unknown key or spread after the last model can replace its value.
    value: Node | None = None
    for entry in ts._parts(first):
        if entry.type == "pair":
            key = ts._literal_key(entry.child_by_field_name("key"))
            if key == "model":
                value = ts._operand(entry.child_by_field_name("value"))
            elif key is None:
                value = None
        elif entry.type != "shorthand_property_identifier" or ts._name(entry) == "model":
            value = None
    return value


def read_typescript(path: str, suffix: str, raw: bytes, found: Declarations) -> None:
    text = ts.source_text(raw)
    if not any(module in text for module in _MODULES):
        return
    source = text.encode("utf-8")
    if len(source) > limits.current().syntax_bytes:
        raise ValueError("syntax limit")
    root = ts._source_tree(source, suffix).root_node
    if root.has_error:
        raise ValueError("invalid syntax")
    javascript = suffix in ts._JAVASCRIPT
    index = ts._index(root, limits.bound("ts-nodes"), source=source, javascript=javascript)
    if javascript and any(node.type == "type_arguments" for node in index.nodes):
        raise ValueError("ambiguous JS syntax")
    lookup = ts._Resolver(root, ts._bindings(index, root).bindings)
    _imports(index, root, lookup, found, path)
    modified = _modified(index, lookup, path, found)
    clients: dict[int, str] = {}
    for node in index.nodes:
        if node.id in index.erased or node.type != "variable_declarator":
            continue
        module = _constructor(ts._operand(node.child_by_field_name("value")), lookup)
        parent = index.parent(node)
        if module in _METHODS and parent is not None:
            kind = parent.child_by_field_name("kind")
            if node.id in modified:
                found.gap(path, modified[node.id], "SDK binding or member modified")
            elif (
                kind is not None
                and kind.type == "const"
                and ts._identifier(node.child_by_field_name("name"))
            ):
                clients[node.id] = module
            else:
                found.gap(path, node.start_point.row + 1, "SDK receiver is not a direct constant")
    for node in index.nodes:
        if node.id in index.erased or node.type not in {"new_expression", "call_expression"}:
            continue
        if node.type == "call_expression":
            function = node.child_by_field_name("function")
            args = node.child_by_field_name("arguments")
            if (
                function is not None
                and function.type in {"import", "identifier"}
                and ts._name(function) in {"import", "require"}
                and args is not None
            ):
                parts = ts._parts(args)
                if parts and ts._string_value(parts[0]) in _MODULES:
                    found.gap(path, node.start_point.row + 1, "dynamic SDK import not followed")
        method = _method(node, lookup, clients)
        if method is None:
            continue
        positional, embedding = method
        value = _model_argument(node, positional)
        line = (value or node).start_point.row + 1
        if (
            found.model(
                ts._string_value(value), path, line, method="typescript-ast", embedding=embedding
            )
            is None
        ):
            found.gap(path, line, "SDK model argument unresolved")
