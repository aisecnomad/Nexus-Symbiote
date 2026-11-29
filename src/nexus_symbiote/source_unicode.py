"""Homoglyphs and hidden characters in source a collector already opened.

Instruction files are already rated by the prompt collector. This pass reads
code and Dockerfiles those collectors named. Findings locate hidden characters
and mixed-script or compatibility-ASCII Python, JavaScript and TypeScript
identifiers by file and line. Hidden characters are grouped by category per
file, while more than ``MAX_FINDINGS`` per-line identifier hits cause an
explicit collection failure.
"""

from __future__ import annotations

import ast
import io
import tokenize
import unicodedata
from collections.abc import Iterable, Iterator
from pathlib import Path, PurePosixPath

from nexus_symbiote import limits
from nexus_symbiote.core.aibom import AIBOM
from nexus_symbiote.core.collection import is_imported
from nexus_symbiote.core.enums import RiskSeverity
from nexus_symbiote.core.identifiers import mixed_scripts, neutral_text
from nexus_symbiote.core.models import (
    AnyComponent,
    PromptComponent,
    RiskAssessment,
    SkillPackageComponent,
)
from nexus_symbiote.scanners.credential_files import credential_gap
from nexus_symbiote.scanners.prompt import (
    _UNASSIGNED_PLANE_14,
    BIDI_OVERRIDES,
    DIRECTIONAL_MARKS,
    _hidden_character_risks,
    _hidden_counts,
    _line_separator_counts,
    _line_separator_risks,
)
from nexus_symbiote.scanners.ts_tools import (
    SCRIPT_SUFFIXES,
    UTF16_BYTE_ORDER_MARKS,
    typescript_identifiers,
)
from nexus_symbiote.utils.confined import CollectionError, ConfinedCollection
from nexus_symbiote.utils.terminal import neutralize

MAX_FINDINGS = 32
_MAX_TOKENIZE_LINE = 4096
_JOINERS = "\u200c\u200d"
_PYTHON_SUFFIXES = frozenset({".py", ".pyi"})
_CODE_SUFFIXES = SCRIPT_SUFFIXES | _PYTHON_SUFFIXES | {".sh", ".bash"}
_DOCKER_NAMES = frozenset({"dockerfile", "containerfile"})
_HIDDEN_CATEGORIES = frozenset(
    {"invisible_characters", "bidi_override", "directional_marks", "tag_characters"}
)


def _eligible(path: str) -> bool:
    if "://" in path:
        return False
    name = PurePosixPath(path).name.lower()
    if name in _DOCKER_NAMES or name.startswith(("dockerfile", "containerfile")):
        return True
    return PurePosixPath(path).suffix.lower() in _CODE_SUFFIXES


def _is_safe_relative(path: str) -> bool:
    posix = PurePosixPath(path)
    return bool(path) and not posix.is_absolute() and ".." not in posix.parts


def _without_ordinary_joiners(text: str) -> str:
    """Drop ZWNJ/ZWJ joiners that ``neutral_text`` keeps as ordinary spelling."""
    if "\u200c" not in text and "\u200d" not in text:
        return text
    kept = neutral_text(text)
    return "".join(
        char
        for char, neutral in zip(text, kept, strict=True)
        if char not in _JOINERS or neutral != char
    )


def _decode_source(raw: bytes, suffix: str) -> tuple[str, bytes] | None:
    """Decode ``raw`` cleanly, respecting Python PEP 263 cookies and UTF-16 BOMs."""
    try:
        if suffix in _PYTHON_SUFFIXES:
            encoding, _ = tokenize.detect_encoding(io.BytesIO(raw).readline)
            return raw.decode(encoding), raw
        if suffix in SCRIPT_SUFFIXES:
            bom_encoding = UTF16_BYTE_ORDER_MARKS.get(raw[:2])
            if bom_encoding is not None:
                text = raw[2:].decode(bom_encoding)
                return text, text.encode("utf-8")
            return raw.decode("utf-8"), raw
        return raw.decode("utf-8"), raw
    except (SyntaxError, UnicodeDecodeError, LookupError):
        return None


_NAMED_AST_TYPES = tuple(
    cls
    for name in (
        "FunctionDef",
        "AsyncFunctionDef",
        "ClassDef",
        "ExceptHandler",
        "MatchAs",
        "MatchStar",
        "TypeAlias",
        "TypeVar",
        "ParamSpec",
        "TypeVarTuple",
    )
    if (cls := getattr(ast, name, None)) is not None
)


def _ast_python_identifiers(raw: bytes) -> Iterator[tuple[int, str]]:
    """Bounded linear-time fallback using CPython's C AST parser on huge lines."""
    tree = ast.parse(raw)
    encoding, _ = tokenize.detect_encoding(io.BytesIO(raw).readline)
    utf8_lines = raw.decode(encoding).replace("\r\n", "\n").replace("\r", "\n").split("\n")
    for node in ast.walk(tree):
        line = getattr(node, "lineno", None)
        if not isinstance(line, int):
            continue
        if isinstance(node, ast.Name):
            yield line, node.id
            end_line = getattr(node, "end_lineno", None)
            col = getattr(node, "col_offset", None)
            end_col = getattr(node, "end_col_offset", None)
            if (
                end_line == line
                and isinstance(col, int)
                and isinstance(end_col, int)
                and 0 <= line - 1 < len(utf8_lines)
            ):
                raw_slice = (
                    utf8_lines[line - 1]
                    .encode("utf-8")[col:end_col]
                    .decode("utf-8", errors="ignore")
                )
                if raw_slice and raw_slice != node.id:
                    yield line, raw_slice
        elif _NAMED_AST_TYPES and isinstance(node, _NAMED_AST_TYPES):
            node_name = getattr(node, "name", None)
            if isinstance(node_name, str):
                yield line, node_name
        elif isinstance(node, ast.arg):
            yield line, node.arg
        elif isinstance(node, ast.Attribute):
            yield line, node.attr
        elif isinstance(node, ast.keyword) and node.arg is not None:
            yield line, node.arg
        elif isinstance(node, ast.alias):
            yield line, node.name
            if node.asname is not None:
                yield line, node.asname
        elif isinstance(node, (ast.Global, ast.Nonlocal)):
            for ident in node.names:
                yield line, ident
        elif isinstance(node, ast.MatchMapping) and node.rest is not None:
            yield line, node.rest


def _identifiers(text: str, raw: bytes, suffix: str) -> Iterator[tuple[int, str]]:
    if suffix in _PYTHON_SUFFIXES:
        if any(len(line) > _MAX_TOKENIZE_LINE for line in text.split("\n")):
            yield from _ast_python_identifiers(raw)
        else:
            for token in tokenize.generate_tokens(io.StringIO(text).readline):
                if token.type == tokenize.NAME:
                    yield token.start[0], token.string
    elif suffix in SCRIPT_SUFFIXES:
        yield from typescript_identifiers(raw, suffix)


def _identifier_findings(
    text: str, raw: bytes, path: str, byte_size: int, failures: list[str]
) -> tuple[dict[int, set[str]], set[int]]:
    suffix = PurePosixPath(path).suffix.lower()
    if suffix not in _PYTHON_SUFFIXES and suffix not in SCRIPT_SUFFIXES:
        return {}, set()
    syntax = limits.bound("syntax-bytes")
    if byte_size > syntax.value:
        failures.append(f"{neutralize(path)}: {syntax.exceeded()}")
        return {}, set()
    by_line: dict[int, set[str]] = {}
    compat_lines: set[int] = set()
    try:
        for line, name in _identifiers(text, raw, suffix):
            if name.isascii():
                continue
            if scripts := mixed_scripts(name):
                by_line.setdefault(line, set()).update(scripts)
            elif suffix in _PYTHON_SUFFIXES and unicodedata.normalize("NFKC", name).isascii():
                compat_lines.add(line)
    except (ImportError, SyntaxError, tokenize.TokenError, ValueError, RecursionError):
        # Parser diagnostics can contain source text. Keep the independent format-
        # character check active and report the incomplete identifier check.
        failures.append(f"{neutralize(path)}: source identifiers could not be read")
        return {}, set()
    return by_line, compat_lines


def _char_category(char: str) -> str:
    if char in BIDI_OVERRIDES:
        return "bidi_override"
    if char in DIRECTIONAL_MARKS:
        return "directional_marks"
    if _UNASSIGNED_PLANE_14.match(char):
        return "tag_characters"
    return "invisible_characters"


def _grouped_hidden_risks(
    hidden_counts: dict[str, int],
    hidden_tags: int,
    line_separators: dict[str, int],
    first_loc: dict[str, str],
    already_scanned_categories: set[str],
) -> list[RiskAssessment]:
    """Emit one aggregated finding per hidden category attributed to its first line."""
    risks: list[RiskAssessment] = []
    buckets: dict[str, tuple[dict[str, int], int]] = {}
    for char, count in hidden_counts.items():
        cat = _char_category(char)
        bucket_counts, bucket_tags = buckets.setdefault(cat, ({}, 0))
        bucket_counts[char] = count
        buckets[cat] = (bucket_counts, bucket_tags)
    if hidden_tags:
        bucket_counts, bucket_tags = buckets.setdefault("tag_characters", ({}, 0))
        buckets["tag_characters"] = (bucket_counts, hidden_tags)
    for cat, (bucket_counts, bucket_tags) in buckets.items():
        if cat in already_scanned_categories:
            continue
        loc = first_loc.get(cat)
        if loc is None:
            continue
        risks.extend(_hidden_character_risks(bucket_counts, bucket_tags, loc))
    if line_separators and "line_separators" not in already_scanned_categories:
        sep_loc = first_loc.get("line_separators")
        if sep_loc is not None:
            risks.extend(_line_separator_risks(line_separators, sep_loc))
    return risks


def _component_source_paths(component: AnyComponent) -> list[str]:
    paths: list[str] = []
    if component.source_path:
        paths.append(component.source_path)
    extra = component.properties.get("source_paths")
    if isinstance(extra, list):
        for entry in extra:
            if isinstance(entry, str) and entry and entry not in paths:
                paths.append(entry)
    return paths


def apply_source_unicode_findings(
    aibom: AIBOM,
    root: Path | None = None,
    *,
    exclude_paths: Iterable[str | Path] = (),
    failures: list[str] | None = None,
    exclusions: list[str] | None = None,
) -> int:
    """Append hidden-character and mixed-script findings for collected source files."""
    if root is None or not root.is_dir():
        return 0
    owners: dict[str, list[AnyComponent]] = {}
    skipped_unsafe: set[str] = set()
    for component in aibom.components:
        if is_imported(component):
            continue
        for path in _component_source_paths(component):
            if not _eligible(path):
                continue
            if not _is_safe_relative(path):
                skipped_unsafe.add(path)
                continue
            group = owners.setdefault(path, [])
            if component not in group:
                group.append(component)
    own_failures: list[str] = []
    own_exclusions: list[str] = [
        f"{neutralize(path)}: unsafe source path outside project; not read"
        for path in sorted(skipped_unsafe)
    ]
    added = 0
    if owners:
        with ConfinedCollection(
            root, own_failures, own_exclusions, exclude_paths=exclude_paths
        ) as files:
            for rel_path in sorted(owners):
                try:
                    if files.excluded(rel_path) or files.is_directory(rel_path):
                        continue
                    raw = files.read_bytes(rel_path, missing_ok=True, target_gap=credential_gap)
                except CollectionError as exc:
                    own_exclusions.append(f"{neutralize(rel_path)}: {exc}; not read")
                    continue
                if raw is None:
                    continue
                suffix = PurePosixPath(rel_path).suffix.lower()
                decoded = _decode_source(raw, suffix)
                if decoded is None:
                    own_exclusions.append(
                        f"{neutralize(rel_path)}: source characters were not read "
                        "(unsupported or invalid encoding); not checked"
                    )
                    continue
                text, ts_or_py_raw = decoded
                if text.isascii() and not (suffix in SCRIPT_SUFFIXES and "\\u" in text):
                    continue
                text = text.replace("\r\n", "\n").replace("\r", "\n")
                identifier_lines, compat_lines = _identifier_findings(
                    text,
                    ts_or_py_raw if suffix in SCRIPT_SUFFIXES else raw,
                    rel_path,
                    len(raw),
                    own_failures,
                )
                group = owners[rel_path]
                named = {
                    component.name
                    for component in group
                    if any(risk.category == "identifier_characters" for risk in component.risks)
                }
                whole_file_prefix = f"'{neutralize(rel_path)}' "
                already_scanned = {
                    risk.category
                    for component in group
                    for risk in component.risks
                    if risk.category in (_HIDDEN_CATEGORIES | {"line_separators"})
                    and (
                        isinstance(component, (PromptComponent, SkillPackageComponent))
                        or risk.detail.startswith(whole_file_prefix)
                    )
                }
                found: list[RiskAssessment] = []
                hidden_counts: dict[str, int] = {}
                hidden_tags = 0
                line_separators: dict[str, int] = {}
                first_loc: dict[str, str] = {}
                refused = False
                for line_no, line in enumerate(text.split("\n"), start=1):
                    if (
                        line.isascii()
                        and line_no not in identifier_lines
                        and line_no not in compat_lines
                    ):
                        continue
                    where = f"{neutralize(rel_path)}:{line_no}"
                    scripts = identifier_lines.get(line_no)
                    is_compat = line_no in compat_lines
                    if (scripts or is_compat) and line.strip() not in named:
                        detail = (
                            f"{where} mixes the {', '.join(sorted(scripts))} scripts."
                            if scripts
                            else (
                                f"{where} uses compatibility Unicode characters that "
                                "normalize to an ASCII identifier."
                            )
                        )
                        found.append(
                            RiskAssessment(
                                severity=RiskSeverity.HIGH,
                                category="identifier_characters",
                                detail=detail,
                                recommendation=(
                                    "Rewrite the identifier in one plain script so it "
                                    "cannot be mistaken for another name."
                                    if scripts
                                    else (
                                        "Replace compatibility Unicode characters with "
                                        "plain ASCII identifier characters."
                                    )
                                ),
                            )
                        )
                    if not line.isascii():
                        filtered = _without_ordinary_joiners(line)
                        counts, tags = _hidden_counts(filtered, at_start=line_no == 1)
                        for char, count in counts.items():
                            hidden_counts[char] = hidden_counts.get(char, 0) + count
                            first_loc.setdefault(_char_category(char), where)
                        if tags:
                            hidden_tags += tags
                            first_loc.setdefault("tag_characters", where)
                        for sep_char, sep_count in _line_separator_counts(line).items():
                            line_separators[sep_char] = line_separators.get(sep_char, 0) + sep_count
                            first_loc.setdefault("line_separators", where)
                    if len(found) > MAX_FINDINGS:
                        own_failures.append(
                            f"{neutralize(rel_path)}: more than {MAX_FINDINGS} source "
                            "Unicode findings; not collected"
                        )
                        refused = True
                        break
                if refused:
                    continue
                found.extend(
                    _grouped_hidden_risks(
                        hidden_counts,
                        hidden_tags,
                        line_separators,
                        first_loc,
                        already_scanned,
                    )
                )
                if not found:
                    continue
                owner = min(group, key=lambda item: item.bom_ref)
                owner.risks.extend(found)
                added += len(found)
    # A file a collector already read can carry the same case-variant failure. List it once.
    for target_list, own in ((failures, own_failures), (exclusions, own_exclusions)):
        if target_list is None:
            continue
        known = set(target_list)
        for msg in own:
            if msg not in known:
                target_list.append(msg)
                known.add(msg)
    return added
