"""Collect named Go MCP tool declarations without claiming registration or ownership."""

from __future__ import annotations

import re
from pathlib import Path
from urllib.parse import quote

from nexus_symbiote.core.hashing import hash_bytes
from nexus_symbiote.core.models import MAX_REFERENCE_CHARS, ClaimEvidence, ToolComponent
from nexus_symbiote.scanners.base import KnownValues, ScanResult
from nexus_symbiote.scanners.go_tokens import Token, imports, literal, matching_ends, tokens
from nexus_symbiote.scanners.source_references import unchanged_by_redaction

_SDK = "github.com/modelcontextprotocol/go-sdk/mcp"
_MARK3 = "github.com/mark3labs/mcp-go/"
_MAX_DECLARATIONS = 1_000


def _bindings(items: list[Token]) -> dict[str, str]:
    modules: dict[str, str] = {}
    locations = set()
    used: set[str] = set()
    for module, alias, position in imports(items):
        local = alias or module.rsplit("/", 1)[-1]
        if module == _SDK or module.startswith(_MARK3):
            if local in {"_", "."} or local in used:
                raise ValueError("ambiguous import")
            modules[local] = module
            locations.add(position)
        elif local in modules:
            raise ValueError("ambiguous import")
        used.add(local)
    for i, tok in enumerate(items):
        # The package clause names the package, not a file-local declaration.
        if i == 1 and items[0].value == "package":
            continue
        if tok.value not in modules or i in locations:
            continue
        if i + 1 == len(items) or items[i + 1].value != "." or (i and items[i - 1].value == "."):
            raise ValueError("ambiguous SDK binding")
    return modules


def _name(items: list[Token], ends: dict[int, int], start: int) -> str | None:
    """Only the top-level Name field counts, never a name on a nested record."""
    end = ends[start]
    field = start + 1
    name = None
    while field < end:
        if field + 2 >= end or items[field + 1].value != ":":
            return None
        value = field + 2
        if items[field].value == "Name":
            if name is not None or items[value + 1].value not in {",", "}"}:
                return None
            name = literal(items[value])
            if name is None:
                return None
        field = value
        while field < end and items[field].value != ",":
            field = ends.get(field, field) + 1
        field += 1
    return name


def _declarations(items: list[Token], modules: dict[str, str]) -> list[tuple[int, str]]:
    ends = matching_ends(items)
    declared: list[tuple[int, str]] = []
    for index, tok in enumerate(items):
        module = modules.get(tok.value)
        if (
            module not in {_SDK, _MARK3 + "mcp"}
            or index + 3 >= len(items)
            or items[index + 1].value != "."
        ):
            continue
        args = items[index + 3].value
        kind = items[index + 2].value
        if kind == "Tool" and args == "{":
            name = _name(items, ends, index + 3)
        elif (
            module == _MARK3 + "mcp"
            and kind == "NewTool"
            and args == "("
            and index + 5 < len(items)
            and items[index + 5].value in {",", ")"}
        ):
            name = literal(items[index + 4])
        else:
            continue
        if (
            name is not None
            and re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", name)
            and unchanged_by_redaction(name)
        ):
            declared.append((tok.line, name))
            if len(declared) > _MAX_DECLARATIONS:
                raise ValueError("too many declarations")
    return declared


def collect_go_source(
    path: Path, source: bytes, result: ScanResult, known: KnownValues | None = None
) -> None:
    location = path.as_posix()
    try:
        items = tokens(source.decode("utf-8"))
        modules = _bindings(items)
        if not modules:
            return
        declarations = _declarations(items, modules)
    except ValueError:
        result.scan_failures.append(f"{location}: Go MCP source malformed, ambiguous or too large")
        return
    # Even a complete list of literal struct names cannot bind the runtime server,
    # rule out additional constructed names or establish effective descriptors.
    result.surfaces_excluded.append(f"{location}: Go MCP server registrations unresolved")
    digest = hash_bytes(source)
    prefix = "tool:go:" + quote(location, safe="") + "/"
    seen: set[str] = set()
    for line, name in declarations:
        if known is not None and known.held_by(name):
            result.surfaces_excluded.append(f"{location}:{line} (unresolved MCP tool name)")
            continue
        if name in seen or len(prefix) + len(name) > MAX_REFERENCE_CHARS:
            result.scan_failures.append(
                f"{location}:{line}: duplicate or oversized Go MCP declaration"
            )
            continue
        seen.add(name)
        result.components.append(
            ToolComponent(
                bom_ref=prefix + name,
                name=name,
                source_path=location,
                properties={
                    "method": "go-sdk-literal",
                    "collection_mode": "static-source-declaration",
                    "declaration_line": line,
                    "source_sha256": digest,
                },
                claims={
                    "tool_definition": ClaimEvidence(
                        method="not-collected",
                        scope="source-declaration",
                        unknown_reason="Effective descriptor requires runtime evidence",
                    )
                },
            )
        )
