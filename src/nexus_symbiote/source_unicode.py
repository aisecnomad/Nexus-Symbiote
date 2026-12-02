"""Homoglyphs and hidden characters in source a collector already opened.

Instruction files are already rated by the prompt collector. This pass reads
code and Dockerfiles those collectors named. Findings locate hidden characters
and mixed-script or compatibility-ASCII Python, JavaScript and TypeScript
identifiers by file and line. Hidden characters are grouped by category per
file, as are the names that pair Latin letters only with the Greek letters of
scientific notation, while more than ``MAX_FINDINGS`` per-line identifier hits
cause an explicit collection failure.
"""

from __future__ import annotations

import ast
import io
import re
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
from nexus_symbiote.scanners.base import parse_python
from nexus_symbiote.scanners.credential_files import credential_gap
from nexus_symbiote.scanners.mcp_sources import _INVALID_UTF8, _source_encoding, _UnreadableError
from nexus_symbiote.scanners.prompt import (
    _UNASSIGNED_PLANE_14,
    BIDI_OVERRIDES,
    DIRECTIONAL_MARKS,
    _hidden_character_risks,
    _hidden_counts,
    _line_separator_counts,
    _line_separator_risks,
    _shown_separators,
)
from nexus_symbiote.scanners.ts_tools import (
    SCRIPT_SUFFIXES,
    UTF16_BYTE_ORDER_MARKS,
    _RefusedError,
    typescript_identifiers,
    typescript_literal_separators,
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
# Greek letters that formula code pairs with Latin letters, as in ``Δt`` or ``μs``, and
# whose UTS #39 confusable prototypes hold no ASCII letter. Alpha, gamma, iota, nu, omicron,
# rho, sigma, upsilon, theta (a barred ``O``) and the capitals that read as Latin ones are
# not here: a name holding one is a lookalike, whatever else it holds.
_SCIENTIFIC_GREEK = frozenset("ΓΔΛΞΠΣΦΨΩβδεζλμξπφψϕϖ")
_SEPARATORS = re.compile("[\u2028\u2029]")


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


def _script_word(char: str) -> str:
    name = unicodedata.name(char, "")
    return name.split()[0] if name else ""


def _without_ordinary_joiners(text: str) -> str:
    """Drop ZWNJ/ZWJ joiners kept in RFC 5892 letter/mark spelling contexts.

    Leaves symbol-adjacent ZWJ (box drawing, Braille, pictographs) so
    ``_hidden_counts._emoji_context`` validates real emoji ZWJ sequences while
    flagging covert non-emoji symbol joiner channels, and rejects virama+ZWJ
    followed by a different-script letter (e.g. virama + ZWJ + Latin).
    """
    if "\u200c" not in text and "\u200d" not in text:
        return text
    kept = neutral_text(text)
    out: list[str] = []
    for index, (char, neutral) in enumerate(zip(text, kept, strict=True)):
        if char in _JOINERS and neutral == char and index > 0:
            prev = text[index - 1]
            if unicodedata.category(prev)[0] in "LM":
                if unicodedata.combining(prev) == 9 and index + 1 < len(text):
                    nxt = text[index + 1]
                    if unicodedata.category(nxt)[0] == "L" and _script_word(nxt) != _script_word(
                        prev
                    ):
                        out.append(char)
                        continue
                continue
        out.append(char)
    return "".join(out)


def _decode_source(raw: bytes, suffix: str) -> str | None:
    """``raw`` as its interpreter reads it: by a PEP 263 cookie, a UTF-16 mark or as UTF-8.

    A byte no encoding reads becomes U+FFFD, as the prompt collector reads a skill's
    scripts: the hidden characters the valid bytes spell are still found, and a source
    the parser then cannot read is reported as unread identifiers. A declaration the
    source collector does not follow (a codec that does not read ASCII as ASCII, such as
    ``utf-7``, ``punycode`` or ``rot_13``, or one CPython refuses) leaves the file unread
    (None), as does a text holding a lone surrogate.
    """
    encoding = "utf-8"
    if suffix in _PYTHON_SUFFIXES:
        try:
            encoding, _ = _source_encoding(raw, complete=True, skipped=None)
        except _UnreadableError as exc:
            if str(exc) != _INVALID_UTF8:
                return None
            encoding = "utf-8"
    elif suffix in SCRIPT_SUFFIXES and raw[:2] in UTF16_BYTE_ORDER_MARKS:
        encoding = UTF16_BYTE_ORDER_MARKS[raw[:2]]
        raw = raw[2:]
    try:
        text = raw.decode(encoding)
    except (UnicodeError, LookupError):
        try:
            text = raw.decode(encoding, errors="replace")
        except (UnicodeError, LookupError):
            text = raw.decode("utf-8", errors="replace")
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:
        return None
    return text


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


_IDENT_WORD_RE = re.compile(r"[^\s()\[\]{}.,:;=@#'\"\\`!~%^&*+/|<>?-]+")
_DEF_CLASS_HEADER_RE = re.compile(r"^\s*(?:async\s+)?(?:def|class)\s+([^\s(\[:#]+)")
_FSTRING_TOKEN_RE = re.compile(r"""^(?:[rR]?[fF]|[fF][rR]?)(?:'''|\"\"\"|['"])""")


def _decode_bounded(line_bytes: bytes, start: int, end: int) -> str:
    lo = max(0, start)
    hi = min(len(line_bytes), max(lo, end))
    return line_bytes[lo:hi].decode("utf-8", errors="ignore")


def _yield_matching_raw_tokens(
    line: int, snippet: str, expected: set[str]
) -> Iterator[tuple[int, str]]:
    for tok in _IDENT_WORD_RE.findall(snippet):
        if not tok.isascii() and unicodedata.normalize("NFKC", tok) in expected:
            yield line, tok


def _ast_identifiers_from_tree(tree: ast.AST, utf8_lines: list[str]) -> Iterator[tuple[int, str]]:
    """Yield ``(line, identifier)`` pairs across AST nodes and raw NFKC spellings."""
    non_ascii_lines = {idx + 1 for idx, ln in enumerate(utf8_lines) if not ln.isascii()}
    line_bytes_cache: dict[int, bytes] = {}

    def line_bytes(lineno: int) -> bytes:
        cached = line_bytes_cache.get(lineno)
        if cached is None:
            cached = (
                utf8_lines[lineno - 1].encode("utf-8") if 0 <= lineno - 1 < len(utf8_lines) else b""
            )
            line_bytes_cache[lineno] = cached
        return cached

    for node in ast.walk(tree):
        line = getattr(node, "lineno", None)
        if not isinstance(line, int):
            continue
        col = getattr(node, "col_offset", None)
        end_line = getattr(node, "end_lineno", None)
        end_col = getattr(node, "end_col_offset", None)

        if isinstance(node, ast.Name):
            yield line, node.id
            if (
                line in non_ascii_lines
                and end_line == line
                and isinstance(col, int)
                and isinstance(end_col, int)
                and not (node.id.isascii() and end_col - col == len(node.id))
            ):
                raw_slice = _decode_bounded(line_bytes(line), col, end_col)
                if raw_slice and raw_slice != node.id:
                    yield line, raw_slice
        elif isinstance(node, ast.Attribute):
            attr_line = end_line if isinstance(end_line, int) else line
            yield attr_line, node.attr
            if (
                attr_line in non_ascii_lines
                and isinstance(end_col, int)
                and not (
                    node.attr.isascii()
                    and attr_line == line
                    and isinstance(col, int)
                    and end_col - col < len(node.attr) + 1
                )
            ):
                lb = line_bytes(attr_line)
                bound = max(64, len(node.attr.encode("utf-8")) * 4 + 16)
                raw_tail = _decode_bounded(lb, end_col - bound, end_col)
                if not raw_tail.isascii() and (words := _IDENT_WORD_RE.findall(raw_tail)):
                    raw_attr = words[-1]
                    if (
                        not raw_attr.isascii()
                        and raw_attr != node.attr
                        and unicodedata.normalize("NFKC", raw_attr) == node.attr
                    ):
                        yield attr_line, raw_attr
        elif isinstance(node, ast.arg):
            yield line, node.arg
            if line in non_ascii_lines and isinstance(col, int):
                bound = max(64, len(node.arg.encode("utf-8")) * 4 + 16)
                raw_head = _decode_bounded(line_bytes(line), col, col + bound)
                yield from _yield_matching_raw_tokens(
                    line, raw_head.split(":", 1)[0].split("=", 1)[0], {node.arg}
                )
        elif isinstance(node, ast.keyword) and node.arg is not None:
            yield line, node.arg
            if line in non_ascii_lines and isinstance(col, int):
                bound = max(64, len(node.arg.encode("utf-8")) * 4 + 16)
                raw_head = _decode_bounded(line_bytes(line), col, col + bound)
                yield from _yield_matching_raw_tokens(line, raw_head.split("=", 1)[0], {node.arg})
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            yield line, node.name
            if line in non_ascii_lines and isinstance(col, int):
                bound = max(96, len(node.name.encode("utf-8")) * 4 + 48)
                raw_hdr = _decode_bounded(line_bytes(line), col, col + bound)
                if (m := _DEF_CLASS_HEADER_RE.match(raw_hdr)) and not m.group(1).isascii():
                    raw_name = m.group(1)
                    if unicodedata.normalize("NFKC", raw_name) == node.name:
                        yield line, raw_name
        elif isinstance(node, ast.ImportFrom):
            if node.module:
                parts = node.module.split(".")
                for part in parts:
                    yield line, part
                if line in non_ascii_lines and isinstance(col, int):
                    lb = line_bytes(line)
                    hdr = _decode_bounded(lb, col, col + 2048)
                    before_import = re.split(r"\bimport\b", hdr, maxsplit=1)[0].split("#", 1)[0]
                    yield from _yield_matching_raw_tokens(line, before_import, set(parts))
        elif isinstance(node, ast.alias):
            parts = node.name.split(".")
            for part in parts:
                yield line, part
            if node.asname is not None:
                yield line, node.asname
            if line in non_ascii_lines and isinstance(col, int):
                hi = end_col if end_line == line and isinstance(end_col, int) else col + 1024
                snippet = _decode_bounded(line_bytes(line), col, min(hi, col + 1024)).split("#", 1)[
                    0
                ]
                expected = set(parts)
                if node.asname is not None:
                    expected.add(node.asname)
                yield from _yield_matching_raw_tokens(line, snippet, expected)
        elif isinstance(node, ast.MatchClass):
            kwd_attrs = getattr(node, "kwd_attrs", None)
            if isinstance(kwd_attrs, (list, tuple)) and kwd_attrs:
                attrs = [attr for attr in kwd_attrs if isinstance(attr, str)]
                for attr in attrs:
                    yield line, attr
                if line in non_ascii_lines and isinstance(col, int):
                    hi = end_col if end_line == line and isinstance(end_col, int) else col + 2048
                    snippet = _decode_bounded(line_bytes(line), col, min(hi, col + 2048))
                    expected_kw = set(attrs)
                    for kw_tok in re.findall(r"([^\s(\[,=*#'\"]+)\s*=", snippet):
                        if (
                            not kw_tok.isascii()
                            and unicodedata.normalize("NFKC", kw_tok) in expected_kw
                        ):
                            yield line, kw_tok
        elif _NAMED_AST_TYPES and isinstance(node, _NAMED_AST_TYPES):
            node_name = getattr(node, "name", None)
            if isinstance(node_name, str):
                yield line, node_name
                if line in non_ascii_lines and isinstance(col, int):
                    hi = end_col if end_line == line and isinstance(end_col, int) else col + 512
                    snippet = _decode_bounded(line_bytes(line), col, min(hi, col + 512))
                    hdr = snippet.split("\n", 1)[0].split("#", 1)[0]
                    if type(node).__name__ == "ExceptHandler":
                        hdr = hdr.split(":", 1)[0]
                    yield from _yield_matching_raw_tokens(line, hdr, {node_name})
        elif isinstance(node, (ast.Global, ast.Nonlocal)):
            for ident in node.names:
                yield line, ident
            if line in non_ascii_lines and isinstance(col, int):
                hi = end_col if end_line == line and isinstance(end_col, int) else col + 1024
                snippet = _decode_bounded(line_bytes(line), col, min(hi, col + 1024)).split("#", 1)[
                    0
                ]
                yield from _yield_matching_raw_tokens(line, snippet, set(node.names))
        elif isinstance(node, ast.MatchMapping) and node.rest is not None:
            yield line, node.rest
            if line in non_ascii_lines and isinstance(col, int):
                hi = end_col if end_line == line and isinstance(end_col, int) else col + 1024
                snippet = _decode_bounded(line_bytes(line), col, min(hi, col + 1024)).split("#", 1)[
                    0
                ]
                yield from _yield_matching_raw_tokens(line, snippet, {node.rest})


def _ast_python_identifiers(raw: bytes, text: str | None = None) -> Iterator[tuple[int, str]]:
    """Bounded linear-time fallback using CPython's C AST parser on huge lines."""
    if text is None:
        encoding, _ = tokenize.detect_encoding(io.BytesIO(raw).readline)
        text = raw.decode(encoding).replace("\r\n", "\n").replace("\r", "\n")
    # The text, not the bytes, is parsed: it already follows the file's cookie, and a byte
    # no encoding read is a U+FFFD the parser can place rather than a refusal.
    tree = parse_python(text)
    yield from _ast_identifiers_from_tree(tree, text.split("\n"))


def _identifiers(text: str, raw: bytes, suffix: str) -> Iterator[tuple[int, str]]:
    if suffix in _PYTHON_SUFFIXES:
        lines = text.split("\n")
        if any(len(line) > _MAX_TOKENIZE_LINE for line in lines):
            yield from _ast_python_identifiers(raw, text)
        else:
            for token in tokenize.generate_tokens(io.StringIO(text).readline):
                if token.type == tokenize.NAME:
                    yield token.start[0], token.string
                elif (
                    token.type == tokenize.STRING
                    and not token.string.isascii()
                    and _FSTRING_TOKEN_RE.match(token.string)
                ):
                    try:
                        f_tree = parse_python(token.string)
                    except SyntaxError:
                        continue
                    base_line = token.start[0] - 1
                    f_lines = token.string.split("\n")
                    for f_line, f_ident in _ast_identifiers_from_tree(f_tree, f_lines):
                        yield base_line + f_line, f_ident
    elif suffix in SCRIPT_SUFFIXES:
        yield from typescript_identifiers(raw, suffix)


def _symlink_credential_gap(requested: str, opened: str) -> str | None:
    """Refuse only symlinked credential targets; collectors already read regular source."""
    return credential_gap(requested, opened) if requested != opened else None


def _is_scientific_mix(name: str, folded: str, scripts: tuple[str, ...]) -> bool:
    """Whether ``name`` mixes Latin letters with allowlisted scientific Greek letters only.

    The letters as written and as folded both count: a lunate sigma folds to the
    allowlisted capital sigma but reads as ``C``, and a mathematical alpha reads as ``a``
    only once folded.
    """
    if set(scripts) != {"Greek", "Latin"}:
        return False
    return all(
        char in _SCIENTIFIC_GREEK
        for char in name + folded
        if unicodedata.category(char)[0] == "L" and _script_word(char) == "GREEK"
    )


def _identifier_findings(
    text: str, raw: bytes, path: str, byte_size: int, failures: list[str]
) -> tuple[dict[int, set[str]], set[int], set[int]]:
    """Lines of mixed-script names by script, of scientific Greek names, of compatibility names.

    A mathematical or other compatibility letter belongs to no script, so a name holding
    one is read again as the interpreter folds it: ``p𝛂ssword`` is ``pαssword``.
    """
    suffix = PurePosixPath(path).suffix.lower()
    if suffix not in _PYTHON_SUFFIXES and suffix not in SCRIPT_SUFFIXES:
        return {}, set(), set()
    syntax = limits.bound("syntax-bytes")
    if byte_size > syntax.value:
        failures.append(f"{neutralize(path)}: {syntax.exceeded()}")
        return {}, set(), set()
    by_line: dict[int, set[str]] = {}
    scientific_lines: set[int] = set()
    compat_lines: set[int] = set()
    try:
        for line, name in _identifiers(text, raw, suffix):
            if name.isascii():
                continue
            folded = unicodedata.normalize("NFKC", name)
            scripts = mixed_scripts(name)
            if not scripts and folded != name:
                scripts = mixed_scripts(folded)
            if scripts:
                if _is_scientific_mix(name, folded, scripts):
                    scientific_lines.add(line)
                else:
                    by_line.setdefault(line, set()).update(scripts)
            elif folded.isascii():
                compat_lines.add(line)
    except (ImportError, SyntaxError, tokenize.TokenError, ValueError, RecursionError) as exc:
        # Parser diagnostics can contain source text, so only a bound's refusal, which
        # names the bound to raise, is kept. The format-character check stays active.
        refusal = str(exc) if isinstance(exc, _RefusedError) else ""
        reason = refusal if " limit of " in refusal else "source identifiers could not be read"
        failures.append(f"{neutralize(path)}: {reason}")
        return {}, set(), set()
    return by_line, scientific_lines, compat_lines


def _char_category(char: str) -> str:
    if char in BIDI_OVERRIDES:
        return "bidi_override"
    if char in DIRECTIONAL_MARKS:
        return "directional_marks"
    if _UNASSIGNED_PLANE_14.match(char):
        return "tag_characters"
    return "invisible_characters"


def _code_separator_risks(counts: dict[str, int], source_name: str) -> list[RiskAssessment]:
    """Rate separators ECMAScript reads as line breaks outside string and template literals.

    One ends a ``//`` comment or a statement that an editor shows as a single line, so
    the text after it runs as code the reader did not see.
    """
    if not counts:
        return []
    return [
        RiskAssessment(
            severity=RiskSeverity.CRITICAL,
            category="line_separators",
            detail=(
                f"'{neutralize(source_name)}' contains line or paragraph separators outside "
                f"string literals: {_shown_separators(counts)}. JavaScript reads them as line "
                "breaks, so a comment or statement shown on one line runs as separate code."
            ),
            recommendation=(
                "Replace them with ordinary newline characters and review the code after each."
            ),
        )
    ]


def _grouped_hidden_risks(
    hidden_counts: dict[str, int],
    hidden_tags: int,
    line_separators: dict[str, int],
    first_loc: dict[str, str],
    already_scanned_categories: set[str],
    code_separators: dict[str, int] | None = None,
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
    # A separator that runs code is rated whatever the prompt collector counted: its
    # finding counts every separator of a skill script, this one those outside literals.
    if code_separators:
        code_loc = first_loc.get("code_separators")
        if code_loc is not None:
            risks.extend(_code_separator_risks(code_separators, code_loc))
    return risks


def _literal_separator_offsets(parsed: bytes, suffix: str) -> frozenset[int]:
    """Byte offsets of the separators ECMAScript keeps as text; none when the parse fails."""
    try:
        return typescript_literal_separators(parsed, suffix)
    except (ImportError, ValueError, RecursionError):
        # The identifier pass has already reported the refusal; every separator is then
        # rated as one that runs code.
        return frozenset()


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
            if not group or group[-1] is not component:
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
                    raw = files.read_bytes(
                        rel_path, missing_ok=True, target_gap=_symlink_credential_gap
                    )
                except CollectionError as exc:
                    own_exclusions.append(f"{neutralize(rel_path)}: {exc}; not read")
                    continue
                if raw is None:
                    continue
                suffix = PurePosixPath(rel_path).suffix.lower()
                text = _decode_source(raw, suffix)
                if text is None:
                    own_exclusions.append(
                        f"{neutralize(rel_path)}: unsupported source encoding declaration; not read"
                    )
                    continue
                if text.isascii() and not (suffix in SCRIPT_SUFFIXES and "\\u" in text):
                    continue
                text = text.replace("\r\n", "\n").replace("\r", "\n")
                # The script parser reads the text as decoded and normalized, so its rows
                # and byte offsets are those of the lines counted below.
                parsed = text.encode("utf-8") if suffix in SCRIPT_SUFFIXES else raw
                identifier_lines, scientific_lines, compat_lines = _identifier_findings(
                    text, parsed, rel_path, len(raw), own_failures
                )
                literal_separators: frozenset[int] | None = None
                if suffix in SCRIPT_SUFFIXES and _SEPARATORS.search(text):
                    if len(raw) > limits.bound("syntax-bytes").value:
                        literal_separators = frozenset()
                    else:
                        literal_separators = _literal_separator_offsets(parsed, suffix)
                group = owners[rel_path]
                named = {
                    component.name
                    for component in group
                    if any(risk.category == "identifier_characters" for risk in component.risks)
                }
                safe_path = neutralize(rel_path)
                whole_file_prefixes = (f"'{safe_path}' ", f"'{safe_path}:")
                already_scanned = {
                    risk.category
                    for component in group
                    for risk in component.risks
                    if risk.category in (_HIDDEN_CATEGORIES | {"line_separators"})
                    and (
                        isinstance(component, (PromptComponent, SkillPackageComponent))
                        or risk.detail.startswith(whole_file_prefixes)
                    )
                }
                found: list[RiskAssessment] = []
                scientific_first: str | None = None
                scientific_count = 0
                hidden_counts: dict[str, int] = {}
                hidden_tags = 0
                line_separators: dict[str, int] = {}
                code_separators: dict[str, int] = {}
                first_loc: dict[str, str] = {}
                refused = False
                line_offset = 0
                for line_no, line in enumerate(text.split("\n"), start=1):
                    line_start = line_offset
                    line_offset += (len(line) if line.isascii() else len(line.encode("utf-8"))) + 1
                    if (
                        line.isascii()
                        and line_no not in identifier_lines
                        and line_no not in scientific_lines
                        and line_no not in compat_lines
                    ):
                        continue
                    where = f"{safe_path}:{line_no}"
                    scripts = identifier_lines.get(line_no)
                    is_compat = line_no in compat_lines
                    if (scripts or is_compat) and line.strip() not in named:
                        detail = (
                            f"'{where}' mixes the {', '.join(sorted(scripts))} scripts."
                            if scripts
                            else (
                                f"'{where}' uses compatibility Unicode characters that "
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
                    elif line_no in scientific_lines and line.strip() not in named:
                        scientific_count += 1
                        if scientific_first is None:
                            scientific_first = where
                    if not line.isascii():
                        filtered = _without_ordinary_joiners(line)
                        counts, tags = _hidden_counts(filtered, at_start=line_no == 1)
                        for char, count in counts.items():
                            hidden_counts[char] = hidden_counts.get(char, 0) + count
                            first_loc.setdefault(_char_category(char), where)
                        if tags:
                            hidden_tags += tags
                            first_loc.setdefault("tag_characters", where)
                        if literal_separators is None:
                            for sep_char, sep_count in _line_separator_counts(line).items():
                                line_separators[sep_char] = (
                                    line_separators.get(sep_char, 0) + sep_count
                                )
                                first_loc.setdefault("line_separators", where)
                        else:
                            if "\u0085" in line:
                                line_separators["\u0085"] = line_separators.get(
                                    "\u0085", 0
                                ) + line.count("\u0085")
                                first_loc.setdefault("line_separators", where)
                            offset = line_start
                            consumed = 0
                            for match in _SEPARATORS.finditer(line):
                                offset += len(line[consumed : match.start()].encode("utf-8"))
                                consumed = match.start()
                                sep_char = match.group()
                                if offset in literal_separators:
                                    line_separators[sep_char] = line_separators.get(sep_char, 0) + 1
                                    first_loc.setdefault("line_separators", where)
                                else:
                                    code_separators[sep_char] = code_separators.get(sep_char, 0) + 1
                                    first_loc.setdefault("code_separators", where)
                    if len(found) > MAX_FINDINGS:
                        own_failures.append(
                            f"{safe_path}: more than {MAX_FINDINGS} source "
                            "Unicode findings; not collected"
                        )
                        refused = True
                        break
                if refused:
                    continue
                if scientific_first is not None:
                    # Formula names are grouped and rated low; a name holding any other
                    # Greek letter was reported above, per line and against the cap.
                    times = f" (x{scientific_count})" if scientific_count > 1 else ""
                    found.append(
                        RiskAssessment(
                            severity=RiskSeverity.LOW,
                            category="identifier_characters",
                            detail=(
                                f"'{scientific_first}' mixes the Greek, Latin scripts with "
                                f"scientific Greek letters only.{times}"
                            ),
                            recommendation=(
                                "Keep Greek letters to formula symbols, or rewrite the "
                                "identifier in one plain script."
                            ),
                        )
                    )
                found.extend(
                    _grouped_hidden_risks(
                        hidden_counts,
                        hidden_tags,
                        line_separators,
                        first_loc,
                        already_scanned,
                        code_separators,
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
