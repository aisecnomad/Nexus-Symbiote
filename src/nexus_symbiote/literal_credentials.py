"""Vendor-shaped literals in files a collector already named as a source.

MCP launch positions stay with the MCP collector. Credential-shaped stores
(``.env``, key files, ``secrets/``) are not read. A match is recorded by its
path and line. With ``NEXUS_SYMBIOTE_SOURCE_BINDING_KEY`` set, the finding also
carries a keyed HMAC of the normalized spelling. Without that key it says the
value is unbound. An unkeyed digest is not recorded. The literal is not stored,
logged, or placed in a finding. More than ``MAX_LITERALS`` matches in one file is a
collection failure and produces no finding from that file.
"""

from __future__ import annotations

import io
import re
import tokenize
import unicodedata
from bisect import bisect_left, bisect_right
from collections.abc import Iterable, Iterator
from pathlib import Path, PurePosixPath
from typing import Any

from nexus_symbiote.core.aibom import AIBOM
from nexus_symbiote.core.collection import is_imported
from nexus_symbiote.core.enums import RiskSeverity
from nexus_symbiote.core.models import RiskAssessment
from nexus_symbiote.scanners.credential_files import credential_gap, credential_shaped
from nexus_symbiote.scanners.mcp_credentials import (
    credential_name,
    normalize_credential,
    placeholder,
)
from nexus_symbiote.scanners.source_binding import BindingError, value_binding
from nexus_symbiote.utils.confined import ConfinedCollection
from nexus_symbiote.utils.secrets import TOKEN_SHAPE, holds_token_shape
from nexus_symbiote.utils.terminal import neutralize

MAX_LITERALS = 32
# A continued span (explicit joins, implicitly joined literals, an open quote) is read
# whole, so a token split across its lines is matched as one. Only the per-file read
# limit bounds a span: every step over it is linear.
_CANDIDATE_CHARS = 256
# A token split into more whitespace-separated pieces than this is not recovered. Real
# groupings are far shorter (an access key in fours is five pieces); without the cap a
# prefix followed by one-character words rechecks a 256-character candidate at each word.
_MAX_PIECES = 32
_PLACEHOLDER_MEMO = 4096
# NFKC composes a combining mark at the start of a line with the characters before it.
_NFKC_CONTEXT = 32
_JS_SUFFIXES = frozenset({".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts"})
_BACKSLASH_JOIN = re.compile(r"\\\n")
_PLUS_JOIN = re.compile(r"""(?s)(['"])\s*\+\s*\1""")


def _python_adjacent(quote: str) -> str:
    """Python's implicit join of two literals across blanks on one line, for one quote
    character: the closing delimiter, the blanks and the opening delimiter, each either a
    triple or a single quote. A pair never takes one quote of a triple, and an escaped
    quote is text, so a docstring's inner quote cannot end it; empty literals still join.
    """
    q, triple, blanks = re.escape(quote), re.escape(quote * 3), r"[ \t\f]"
    return "|".join(
        (
            rf"(?<![\\{q}]){triple}{blanks}*{triple}(?!{q})",
            rf"(?<![\\{q}]){triple}{blanks}*{q}(?!{q})",
            rf"(?<![\\{q}]){q}{blanks}*{triple}(?!{q})",
            rf"(?<![\\{q}]){q}{q}(?!{q})",
            rf"(?<!\\)(?<!{q}{q}){q}{blanks}+{q}(?!{q}{q})",
        )
    )


# Adjacent quoted words join as the language joins them: Python across blanks on a line
# (its joins across lines come from tokenize), a shell only where the quotes touch. A
# shell has no triple quote, so a run of quotes there is empty words joined in pairs.
_ADJACENT_QUOTES = re.compile(f"{_python_adjacent(chr(34))}|{_python_adjacent(chr(39))}")
# An empty Python literal standing alone ("", '', """""" or '''''') adds nothing to the
# literals it joins, so it is removed first; the delimiters around it then meet directly.
_EMPTY_LITERALS = re.compile(r"(?<![\\\"'])(?:\"{6}|\"{2}|'{6}|'{2})(?![\"'])")
_TOUCHING_QUOTES = re.compile(r"""(?<!\\)(['"])\1""")
# A string prefix (f, r, b, u, t, rb, ...) or a one-letter option (-H, -d) glued to a quote
# at a word start: the quote still opens a value.
_GLUED_OPENER = re.compile(r"(?:^|[\s=:([{,])(?:[rRbBuUfFtT]{1,2}|-[A-Za-z])\Z")
# An escape that stands for whitespace inside a string (\n, \t, \r): its letter is not part
# of the word after it.
_ESCAPED_SPACE = re.compile(r"\\[ntr]")
_CONFIG_SUFFIXES = frozenset({".json", ".jsonc", ".yaml", ".yml", ".toml"})
_TEXT_SUFFIXES = frozenset(
    {
        ".py",
        ".pyi",
        ".js",
        ".jsx",
        ".mjs",
        ".cjs",
        ".ts",
        ".tsx",
        ".mts",
        ".cts",
        ".md",
        ".mdc",
        ".markdown",
        ".sh",
        ".bash",
    }
)
_TOKEN_WORD = re.compile(r"[\w-]++(?:[.=][\w-]++)*+=*+")
# Read reversed: an optional auth scheme (Authorization: Bearer <value>), then NAME =,
# NAME:, NAME :=, NAME ?=, NAME += or NAME =>, the name quoted or not ("KEY": <value>); or
# a Dockerfile's legacy "ENV NAME <value>", indented or not.
_REVERSED_ASSIGNMENT = re.compile(
    # The value's own opening quote may come first (NAME = "<value>", Authorization:
    # "Bearer <value>"), so a quoted assigned value does not depend on the quote state,
    # which a comment, an apostrophe or a Windows path ending in a backslash can turn off.
    # The schemes are those utils/secrets.py reads after an Authorization header, JWT and
    # OAuth.
    r"(?:[\"'`]|\s+(?i:reraeb|nekot|cisab|tob|yekipa|yek-ipa|swss|knulps|yekeineg|tsegid"
    r"|twj|htuao|yek)[\"'`]?)?\s*(?:=[:?+]?|>=|:)\s*[\"']?([A-Za-z_0-9.-]+)"
    # An indented or ONBUILD instruction is still one.
    r"|[ \t]+([A-Za-z_0-9.-]+)[ \t]+(?i:vne)(?:[ \t]+(?i:dliubno))?[ \t]*(?![^\n])"
)
# The id of an access key (AWS_ACCESS_KEY_ID, AccessKeyId, aws-access-key-id).
_ACCESS_KEY = re.compile(r"access[_-]?key\Z", re.IGNORECASE)
_QUOTE_OR_ESCAPE = re.compile(r"[\"'\\]")
# A prefix a space may interrupt. The match itself still has to satisfy the shape table.
_SPLIT_PREFIX = re.compile(
    r"(?<![\w-])(?:"
    r"sk-(?:proj-|svcacct-|admin-|ant-(?:[a-z]+[0-9]{2}-)?|or-v1-|lf-)?"
    r"|github_pat_|gh[oprsu]_|glpat-|xox[abeoprs]-|hf_|npm_|AIza|AKIA|ASIA"
    r"|[rs]k_(?:live|test)_|ya29\.|pypi-|pcsk_|gsk_|r8_|pplx-|xai-|lsv2_(?:pt|sk)_"
    r"|tvly-|fw_|SG\.|dckr_pat_|shp(?:at|ss|ca|pa)_|SK|dapi|xapp-|PMAK-"
    r"|dp\.(?:pt|ct|sa|scim|audit|st(?:\.[a-z0-9_-]{2,35}+)?)\.|do[opr]_v1_|lin_(?:api|oauth)_"
    r"|ATATT3|AGE-SECRET-KEY-1|eyJ"
    r")"
)
# Split prefixes whose shape has one dot after them: SendGrid's second segment, and the
# config name a Doppler service token may put before its secret (dp.st.<config>.<token>).
_ONE_MORE_DOT = frozenset({"SG.", "dp.st."})
_BINDING_PROFILE = "vendor-token"


def _visible(text: str) -> str:
    """NFKC, then drop format characters and variation selectors. Whitespace stays.

    ``normalize_credential`` also drops spaces, which glues a token to the words
    around it. That form is only for a space or mark inside the token's own body.
    """
    if text.isascii():
        # ASCII is its own NFKC form and holds no format character or variation selector.
        return text
    folded = unicodedata.normalize("NFKC", text)
    kept: list[str] = []
    for char in folded:
        code = ord(char)
        if unicodedata.category(char) == "Cf":
            continue
        if 0xFE00 <= code <= 0xFE0F or 0xE0100 <= code <= 0xE01EF:
            continue
        kept.append(char)
    return "".join(kept)


def _spelling(text: str) -> str:
    """``normalize_credential`` of a match or candidate. For ASCII that only drops the
    characters ``str.isspace`` names, which ``str.split`` splits on, so it skips NFKC."""
    return "".join(text.split()) if text.isascii() else normalize_credential(text)


def _direct_matches(visible: str) -> Iterator[re.Match[str]]:
    return (match for match in TOKEN_SHAPE.finditer(visible) if holds_token_shape(match.group()))


def _assigned_to_credential(
    visible: str, start: int, *, docker: bool = False, quoted: bool = False, closing: bool = False
) -> bool:
    """Whether the text before ``start`` assigns it to a credential name (``KEY =``, ``KEY:``)."""
    # The separator and the name each consume a single run, even when the preceding
    # text is one long unbroken word.
    context = visible[max(0, start - _CANDIDATE_CHARS) : start]
    assignment = _REVERSED_ASSIGNMENT.match(context[::-1])
    if assignment is None:
        return False
    if assignment[2] is not None:
        # ENV NAME <value> is a Dockerfile instruction; elsewhere "env" is a word or a
        # command. (?![^\n]) also holds where the look-back was cut, so ENV must start a line.
        env_at = start - assignment.end()
        if not docker or (env_at > 0 and visible[env_at - 1] != "\n"):
            return False
    elif not quoted and assignment.group()[:1] not in "\"'`" and ">=" in assignment.group():
        # NAME => is a hash entry only before a quoted value; unquoted it is an arrow.
        return False
    name = (assignment[1] or assignment[2])[::-1]
    if name[0].isdigit():
        # A dotted or hyphenated name can start with a digit (1password-token); its last
        # word still names it. A number (10:30, 10.0.0.1:) does not.
        name = name.replace("-", ".").rpartition(".")[2]
        if not name or name[0].isdigit():
            return False
    # A dotted path names a credential by its last word too (pub.github.token): a public
    # word earlier in the dotted path does not make it public, while hyphenated qualifiers
    # (public-key, cache-key, --no-password) stay intact for credential_name().
    if credential_name(name) or ("." in name and credential_name(name.rpartition(".")[2])):
        return True
    if name[-2:].lower() != "id":
        return False
    # The id of a credential (AWS_KEY_ID, KeyId) holds a vendor shape too. Only an access
    # key id closes a quoted value with an alphabetic word: region_key_id = "ASIA 2021
    # 2022 2023 YEAR" is a table row.
    stem = name[:-2].rstrip("_-")
    if closing:
        return _ACCESS_KEY.search(stem) is not None
    return credential_name(stem)


def _ends_assigned_value(visible: str, start: int, end: int, *, docker: bool = False) -> bool:
    """Whether this final word closes a quoted value assigned to a credential name."""
    if not start or end >= len(visible) or visible[end] not in ("'", '"', "`"):
        return False
    if visible[start - 1] != visible[end]:
        return False
    # Step back over a whole opening triple quote to the assignment before it.
    opening = start - 1
    while opening and visible[opening - 1] == visible[end]:
        opening -= 1
    return _assigned_to_credential(visible, opening, docker=docker, quoted=True, closing=True)


def _hash_rocket(text: str, index: int) -> bool:
    """Whether ``=>`` before ``index`` ends a hash key (token=>, "token"=>, x[0]=>): a
    quote after ``=>`` that follows other punctuation, such as inline code `=>"`, is text."""
    if text[max(0, index - 2) : index] != "=>":
        return False
    return index < 3 or text[index - 3].isalnum() or text[index - 3] in "_'\")]} \t"


def _opens_value(text: str, index: int) -> bool:
    """Whether the quote at ``index`` starts a word, or follows a string prefix or a
    one-letter option that does (``f"``, ``-H"``): a quote inside a word (``don't``,
    ``5"``) is text."""
    if index == 0 or text[index - 1].isspace() or text[index - 1] in "=:([{,":
        return True
    # A hash rocket maps a key to the value after it (token=>"...").
    if _hash_rocket(text, index):
        return True
    return _GLUED_OPENER.search(text, max(0, index - 3), index) is not None


class _QuoteState:
    """Whether a position of a span lies inside a quoted string, asked in increasing order.

    Only quotes and backslashes are visited, so a whole span costs one pass. A triple
    quote is one delimiter: a single quote inside it is text.
    """

    __slots__ = ("_at", "_quote", "_text")

    def __init__(self, text: str) -> None:
        self._text = text
        self._at = 0
        self._quote = ""

    def inside(self, index: int) -> bool:
        text = self._text
        while (found := _QUOTE_OR_ESCAPE.search(text, self._at, index)) is not None:
            at = found.start()
            char = text[at]
            if char == "\\":
                self._at = at + 2
                continue
            width = 1
            if not self._quote:
                if _opens_value(text, at):
                    width = 3 if text.startswith(char * 3, at) else 1
                    self._quote = char * width
            elif text.startswith(self._quote, at):
                width = len(self._quote)
                self._quote = ""
            self._at = at + width
        self._at = max(self._at, index)
        return bool(self._quote)


class _JsQuoted:
    """Whether a position of a JS span lies in the text of a string or template literal,
    asked in increasing order. The span is read once, at the first question."""

    __slots__ = ("_at", "_state", "_text", "_texts")

    def __init__(self, text: str, state: _JsState) -> None:
        self._text = text
        self._state = state
        self._texts: list[tuple[int, int]] | None = None
        self._at = 0

    def inside(self, index: int) -> bool:
        texts = self._texts
        if texts is None:
            texts = self._texts = []
            _scan_js(self._text, self._state, texts)
        while self._at < len(texts) and texts[self._at][1] <= index:
            self._at += 1
        return self._at < len(texts) and texts[self._at][0] <= index


def _complete_candidate(candidate: str) -> bool:
    return TOKEN_SHAPE.fullmatch(candidate) is not None and holds_token_shape(candidate)


def _alphabetic_word(word: str) -> bool:
    return word.replace("-", "").isalpha()


def _ordinary_body(word: str) -> bool:
    """A lower-case word of three or more letters: a random body starts that way about
    once in 13 (26/62 cubed), a package or role name after a vendor prefix nearly always."""
    letters = word.replace("-", "")
    return len(letters) >= 3 and letters.isascii() and letters.isalpha() and letters.islower()


# An Authorization scheme right before a value names it a credential (Bearer <value>).
_AFTER_SCHEME = re.compile(
    r"(?<![\w-])(?i:bearer|token|basic|bot|apikey|api-key|ssws|splunk|geniekey|digest|jwt|oauth)"
    r"[ \t]+\Z"
)


def _value_assigned(visible: str, start: int, *, docker: bool = False) -> bool:
    """Whether the value starting at ``start``, or the quoted value it opens, is assigned
    to a credential name or follows an Authorization scheme."""
    if _AFTER_SCHEME.search(visible, max(0, start - 16), start):
        return True
    opening = start
    while opening and visible[opening - 1] in "\"'`":
        opening -= 1
    return _assigned_to_credential(visible, opening, docker=docker, quoted=opening < start)


def _split_candidate(
    visible: str, prefix: re.Match[str], *, docker: bool = False
) -> tuple[str, int]:
    """Read one bounded candidate, keeping ordinary words outside the token."""
    limit = min(len(visible), prefix.start() + _CANDIDATE_CHARS)
    word = _TOKEN_WORD.match(visible, prefix.end(), limit)
    end = prefix.end() if word is None else word.end()
    candidate = visible[prefix.start() : end]
    # A shape holds "=" only after ATATT3, and dots only where its prefix or format has
    # them. A word that adds either can never complete the candidate, and stopping there
    # keeps a prefix hidden after "=" or "." inside each word from rescanning the run.
    head = prefix.group()
    max_dots = head.count(".") + (2 if head == "eyJ" else 1 if head in _ONE_MORE_DOT else 0)
    allows_equals = head == "ATATT3"
    if ("=" in candidate and not allows_equals) or candidate.count(".") > max_dots:
        # The first word already holds what no shape after this prefix can.
        return candidate, end
    # A prefix glued to a lower-case word names a package or a role (sk-video,
    # pypi-attestations, xoxb-bot), not the start of a random body: the words after it in
    # a prompt or an install line are more names. A value assigned to a credential name is
    # still read whole, and so is a split inside the vendor's own prefix (sk-pro j-...).
    named = (
        word is not None
        and _ordinary_body(word.group())
        and not _value_assigned(visible, prefix.start(), docker=docker)
    )
    pieces = 1
    crossed = False
    while (
        end < limit
        and pieces < _MAX_PIECES
        and visible[end].isspace()
        and not _complete_candidate(candidate)
    ):
        next_start = end + 1
        while next_start < limit and visible[next_start].isspace():
            next_start += 1
        breaks = visible.count("\n", end, next_start)
        if breaks and (crossed or breaks > 1):
            # A token wrapped inside a value breaks once, at the end of a line. A second
            # break, or a blank line, separates list items, table rows or paragraphs.
            break
        crossed = crossed or breaks > 0
        word = _TOKEN_WORD.match(visible, next_start, limit)
        if word is None:
            break
        if _SPLIT_PREFIX.match(visible, next_start, word.end()):
            break
        if not word.group().strip("-"):
            # A bare dash is a list bullet or punctuation, not a piece of a token.
            break
        if ("=" in word.group() and not allows_equals) or (
            candidate.count(".") + word.group().count(".") > max_dots
        ):
            break
        if _alphabetic_word(word.group()) and not _ends_assigned_value(
            visible, prefix.start(), word.end(), docker=docker
        ):
            # An ordinary word is insufficient evidence outside a complete assigned value.
            # Explicit backslash and string joins were already resolved by the caller.
            break
        if named:
            longer = _SPLIT_PREFIX.match(candidate + word.group())
            if longer is None or longer.end() <= len(candidate):
                break
            named = False
        candidate += word.group()
        end = word.end()
        pieces += 1
    return candidate, end


def _spans(
    visible: str, *, js_state: _JsState | None = None, docker: bool = False
) -> Iterator[tuple[int, int, str]]:
    """Start, end and normalized text of each direct match, then of each shape recovered
    across whitespace inside a quoted value or one assigned to a credential name."""
    for match in _direct_matches(visible):
        yield match.start(), match.end(), _spelling(match.group())

    # Both iterators advance in source order. Keep just the next covered span.
    covered = _direct_matches(visible)
    current = next(covered, None)
    quoted: _QuoteState | _JsQuoted = (
        _QuoteState(visible) if js_state is None else _JsQuoted(visible, js_state)
    )
    for prefix in _SPLIT_PREFIX.finditer(visible):
        while current is not None and current.end() <= prefix.start():
            current = next(covered, None)
        if current is not None and current.start() <= prefix.start():
            continue
        # Whitespace separates words in prose and table cells ("ASIA 2021 2022 ...",
        # "pip install sk-video h5py"), so a token is recovered across it only inside a
        # quoted value or one assigned to a credential name.
        if not quoted.inside(prefix.start()) and not _assigned_to_credential(
            visible, prefix.start(), docker=docker
        ):
            continue
        candidate, end = _split_candidate(visible, prefix, docker=docker)
        # Words of digits after ASIA or AKIA are a table row (ASIA 2021 2022 2023 2024). A
        # key id is base32 (A-Z, 2-7), so its body is all digits about once in 10**12.
        if candidate[:4] in ("AKIA", "ASIA") and _spelling(candidate[4:]).isdigit():
            continue
        if _complete_candidate(candidate):
            yield prefix.start(), end, _spelling(candidate)


def _commitment(
    rel_path: str, line_no: int, literal: str, failures: list[str], *, where: str = ""
) -> str:
    """A keyed binding when the operator key is set, otherwise location-only.

    An operator key that cannot bind is a collection failure, as in the other collectors.
    The finding is still reported, unbound, so the misconfiguration hides nothing. A
    file name that is not UTF-8 cannot be bound either, so ``where`` names the file.
    """
    try:
        binding = value_binding(
            _BINDING_PROFILE,
            {"path": rel_path, "line": line_no, "token": literal},
        )
    except BindingError as exc:
        # The message names the setting and the problem, never the key.
        failure = f"{where}: {exc}" if where else str(exc)
        if failure not in failures:
            failures.append(failure)
        return "value unbound"
    if not binding:
        return "value unbound"
    return f"{binding['static_value_binding']} key_id={binding['static_value_binding_key_id']}"


_DOCKER_NAMES = frozenset({"dockerfile", "containerfile"})


def _eligible(path: str) -> bool:
    """Source, image, or instruction text. Not a config the MCP collector already read."""
    if credential_shaped(path) or "://" in path:
        return False
    name = PurePosixPath(path).name
    suffix = PurePosixPath(path).suffix.lower()
    if suffix in _CONFIG_SUFFIXES:
        return False
    if name.lower() in _DOCKER_NAMES or name.lower().startswith("dockerfile"):
        return True
    return suffix in _TEXT_SUFFIXES


def _quote_open_after(line: str, open_before: bool) -> bool:
    """Whether a double-quoted value is open at the end of ``line``.

    An odd number of unescaped double quotes closes an open value. It opens one only if
    its last quote, or the first of a run of them, starts a word, as an assigned value or
    an argument does, or follows a string prefix or one-letter option that does
    (``f"``, ``-H"``): a quote inside another word or quote (``5"``, ``'"'``) is text,
    and reading it as a value would join unrelated lines to the end of the file.
    """
    count = 0
    last = -1
    escaped = False
    for index, char in enumerate(line):
        if escaped:
            escaped = False
        elif char == "\\":
            escaped = True
        elif char == '"':
            count += 1
            last = index
    if count % 2 == 0:
        return open_before
    if open_before:
        return False
    while last > 0 and line[last - 1] == '"':
        last -= 1
    if last == 0 or line[last - 1].isspace() or line[last - 1] in "=:([{,":
        return True
    if _hash_rocket(line, last):
        return True
    # After a string prefix only a triple quote, or a raw string (r", R"() that ends the
    # line, spans lines, as in Python, Rust and C++; a one-letter option may.
    glued = _GLUED_OPENER.search(line, max(0, last - 3), last)
    if glued is None:
        return False
    raw_run_on = glued.group()[-1] in "rR" and line[last + 1 :].strip() in ("", "(")
    return "-" in glued.group() or line.startswith('"""', last) or raw_run_on


def _normalized_window(
    parts: list[str],
    adjacent: re.Pattern[str] | None = _TOUCHING_QUOTES,
    *,
    adjacent_from: int = 0,
) -> tuple[str, list[int]]:
    """Keep the start of each continuation line through join removal and normalization.

    ``adjacent_from`` is a 0-based line index into ``parts``: the backslash and plus
    joins always run across the whole window first, but the empty-literal and
    adjacent-quote removals apply only from that line onward. A window straddling the
    tokenized boundary passes the first untokenized line, so its tail is joined
    before its empty literals are stripped; the tokenized head is already joined
    and must not get those removals re-applied.
    """
    text = "\n".join(parts)
    boundaries: list[int] = []
    start = 0
    for part in parts[:-1]:
        start += len(part) + 1
        boundaries.append(start)

    empties = _EMPTY_LITERALS if adjacent is _ADJACENT_QUOTES else None
    if adjacent_from == 0:
        for pattern in (_BACKSLASH_JOIN, _PLUS_JOIN, empties, adjacent):
            if pattern is None:
                continue
            if boundaries:
                boundaries = _shifted(boundaries, pattern.finditer(text))
            text = pattern.sub("", text)
    else:
        for pattern in (_BACKSLASH_JOIN, _PLUS_JOIN):
            if boundaries:
                boundaries = _shifted(boundaries, pattern.finditer(text))
            text = pattern.sub("", text)
        # Start of the first tail line; the tail is empty when the split is past
        # the last line. The empty/adjacent patterns never match across a line
        # break, so applying them to the tail substring alone cannot miss a
        # match straddling the head/tail boundary.
        tail_start = (
            boundaries[adjacent_from - 1] if adjacent_from <= len(boundaries) else len(text)
        )
        if tail_start < len(text):
            tail = text[tail_start:]
            tail_boundaries = [b - tail_start for b in boundaries[adjacent_from:]]
            for pattern in (empties, adjacent):
                if pattern is None:
                    continue
                if tail_boundaries:
                    tail_boundaries = _shifted(tail_boundaries, pattern.finditer(tail))
                tail = pattern.sub("", tail)
            text = text[:tail_start] + tail
            boundaries = [
                *boundaries[:adjacent_from],
                *(b + tail_start for b in tail_boundaries),
            ]

    if text.isascii():
        # ASCII is its own visible form, so the offsets stand.
        return text, boundaries
    # NFKC and dropped format characters change lengths. Measure line by line, so the
    # work stays linear in the span, each line after a few characters of the one before.
    offsets: list[int] = []
    total = previous = 0
    for boundary in boundaries:
        context = max(0, previous - _NFKC_CONTEXT)
        total += len(_visible(text[context:boundary])) - len(_visible(text[context:previous]))
        offsets.append(total)
        previous = boundary
    return _visible(text), offsets


def _shifted(boundaries: list[int], matches: Iterator[re.Match[str]]) -> list[int]:
    """Each boundary moved left by the text the matches remove before it.

    The matches are in order and do not overlap, so one pass over both is enough. A
    match that straddles a boundary removes only its part before the boundary.
    """
    shifted: list[int] = []
    removed = 0
    current = next(matches, None)
    for boundary in boundaries:
        while current is not None and current.end() <= boundary:
            removed += current.end() - current.start()
            current = next(matches, None)
        straddle = boundary - current.start() if current and current.start() < boundary else 0
        shifted.append(boundary - removed - straddle)
    return shifted


_PYTHON_LITERAL_OPEN = re.compile(r"""(?P<prefix>(?i:[rbuft]{0,2}))(?P<quote>"{3}|'{3}|"|')""")


# Python 3.12 splits an f-string into start, middle and end tokens, and 3.14 a t-string.
# NUL and the control characters other than tab, line feed, form feed and carriage
# return stop Python 3.12+'s tokenizer, NUL anywhere in the file before the first token.
# A space of the same width keeps every column, and no string's extent depends on them.
_TOKENIZE_MASK = dict.fromkeys((*range(0, 9), 11, *range(14, 32), 127), " ")
_STRING_STARTS = frozenset(
    getattr(tokenize, name)
    for name in ("FSTRING_START", "TSTRING_START")
    if hasattr(tokenize, name)
)
_STRING_ENDS = frozenset(
    getattr(tokenize, name) for name in ("FSTRING_END", "TSTRING_END") if hasattr(tokenize, name)
)


class _PyPiece:
    __slots__ = (
        "body_spans",
        "close_quote",
        "end_col",
        "end_line",
        "is_raw",
        "open_quote",
        "prefix_len",
        "start_col",
        "start_line",
    )

    def __init__(
        self,
        start_line: int,
        start_col: int,
        prefix_len: int,
        open_quote: str,
        end_line: int,
        end_col: int,
        close_quote: str,
        is_raw: bool,
        body_spans: list[tuple[int, int, int]],
    ) -> None:
        self.start_line = start_line
        self.start_col = start_col
        self.prefix_len = prefix_len
        self.open_quote = open_quote
        self.end_line = end_line
        self.end_col = end_col
        self.close_quote = close_quote
        self.is_raw = is_raw
        self.body_spans = body_spans


def _body_line_spans(
    lines_zero: list[str],
    start_line: int,
    body_start_col: int,
    end_line: int,
    body_end_col: int,
) -> list[tuple[int, int, int]]:
    if start_line == end_line:
        return [(start_line - 1, body_start_col, body_end_col)]
    out = [(start_line - 1, body_start_col, len(lines_zero[start_line - 1]))]
    for ln in range(start_line, end_line - 1):
        out.append((ln, 0, len(lines_zero[ln])))
    out.append((end_line - 1, 0, body_end_col))
    return out


def _escape_quote_edits(
    lines_zero: list[str],
    piece: _PyPiece,
    target_char: str,
) -> Iterator[tuple[int, int, int, str]]:
    """Escape unescaped ``target_char`` (and any odd trailing raw ``\\``) inside ``piece``."""
    need_quote = piece.open_quote[0] != target_char
    for idx_pos, (line_idx, lo, hi) in enumerate(piece.body_spans):
        segment = lines_zero[line_idx][lo:hi]
        slashes = 0
        for offset, ch in enumerate(segment):
            if ch == "\\":
                slashes += 1
                continue
            if need_quote and ch == target_char and slashes % 2 == 0:
                col = lo + offset
                yield line_idx, col, col + 1, "\\" + target_char
            slashes = 0
        if idx_pos == len(piece.body_spans) - 1 and piece.is_raw and slashes % 2 == 1:
            yield line_idx, hi, hi, "\\"


def _python_literal_joins(
    text: str,
    original: list[str] | None = None,
) -> tuple[
    dict[int, list[tuple[int, int | None]]],
    dict[int, list[tuple[int, int, str]]],
    frozenset[int],
    frozenset[int],
    int,
]:
    """Where Python joins string literals, from its own tokenizer.

    Returns the columns to cut from each line (0-based), any delimiter/escape edits needed
    when joined literals mix quote styles (``"..." + '...'`` or ``\"\"\"...\"\"\" "..."``),
    the lines that a join continues onto the next, the lines after which one literal
    continues, and how many lines the tokenizer read without error.
    """
    cuts: dict[int, list[tuple[int, int | None]]] = {}
    edits: dict[int, list[tuple[int, int, str]]] = {}
    joined: set[int] = set()
    continued: set[int] = set()
    if '"' not in text and "'" not in text:
        return cuts, edits, frozenset(), frozenset(), 0
    lines_zero = (
        original
        if original is not None
        else [ln.removesuffix("\n") for ln in io.StringIO(text, newline=None)]
    )
    chain: list[_PyPiece] = []
    open_stack: list[tuple[int, int, int, str, bool, list[tuple[int, int, int]]]] = []
    read = 0

    def flush_chain() -> None:
        if len(chain) >= 2 and len({p.open_quote for p in chain}) > 1:
            base_char = chain[0].open_quote[0]
            use_triple = any(len(p.open_quote) == 3 for p in chain)
            target_q = base_char * (3 if use_triple else 1)
            first_p = chain[0]
            if first_p.open_quote != target_q:
                q_lo = first_p.start_col + first_p.prefix_len
                edits.setdefault(first_p.start_line - 1, []).append(
                    (q_lo, q_lo + len(first_p.open_quote), target_q)
                )
            last_p = chain[-1]
            if last_p.close_quote != target_q:
                q_hi = last_p.end_col
                edits.setdefault(last_p.end_line - 1, []).append(
                    (q_hi - len(last_p.close_quote), q_hi, target_q)
                )
            for piece in chain:
                for ln_idx, e_lo, e_hi, repl in _escape_quote_edits(lines_zero, piece, base_char):
                    edits.setdefault(ln_idx, []).append((e_lo, e_hi, repl))
        chain.clear()

    try:
        masked = text.translate(_TOKENIZE_MASK)
        for token in tokenize.generate_tokens(io.StringIO(masked, newline=None).readline):
            if token.type == tokenize.ENDMARKER:
                read = len(lines_zero) + 1
                break
            read = token.start[0] - 1
            if token.type == tokenize.ERRORTOKEN:
                break
            if open_stack:
                if token.type in _STRING_STARTS:
                    m_open = _PYTHON_LITERAL_OPEN.match(token.string)
                    q_s = m_open["quote"] if m_open else token.string[-1]
                    p_len = len(m_open["prefix"]) if m_open else len(token.string) - len(q_s)
                    is_r = bool(m_open and "r" in m_open["prefix"].lower())
                    open_stack.append((token.start[0], token.start[1], p_len, q_s, is_r, []))
                    continue
                if token.type in _STRING_ENDS:
                    s_ln, s_col, p_len, q_s, is_r, _middles = open_stack.pop()
                    if s_ln < token.end[0]:
                        continued.update(range(s_ln, token.end[0]))
                    if not open_stack:
                        # The whole literal body, including any {...} expressions and
                        # nested f-strings: only the middle spans were recorded before,
                        # so quotes inside an expression were left unescaped when a
                        # mixed-quote chain was rewritten to one delimiter.
                        body_spans = _body_line_spans(
                            lines_zero,
                            s_ln,
                            s_col + p_len + len(q_s),
                            token.start[0],
                            token.start[1],
                        )
                        piece = _PyPiece(
                            s_ln,
                            s_col,
                            p_len,
                            q_s,
                            token.end[0],
                            token.end[1],
                            token.string,
                            is_r,
                            body_spans,
                        )
                    else:
                        continue
                else:
                    continue
            else:
                if token.type in (tokenize.NL, tokenize.COMMENT) or (
                    token.type == tokenize.OP and token.string == "+"
                ):
                    continue
                if token.type == tokenize.STRING:
                    if token.start[0] < token.end[0]:
                        continued.update(range(token.start[0], token.end[0]))
                    delimiter = _PYTHON_LITERAL_OPEN.match(token.string)
                    if delimiter is None:
                        flush_chain()
                        continue
                    q_s = delimiter["quote"]
                    p_len = len(delimiter["prefix"])
                    is_r = "r" in delimiter["prefix"].lower()
                    b_spans = _body_line_spans(
                        lines_zero,
                        token.start[0],
                        token.start[1] + delimiter.end(),
                        token.end[0],
                        token.end[1] - len(q_s),
                    )
                    piece = _PyPiece(
                        token.start[0],
                        token.start[1],
                        p_len,
                        q_s,
                        token.end[0],
                        token.end[1],
                        q_s,
                        is_r,
                        b_spans,
                    )
                elif token.type in _STRING_STARTS:
                    m_open = _PYTHON_LITERAL_OPEN.match(token.string)
                    q_s = m_open["quote"] if m_open else token.string[-1]
                    p_len = len(m_open["prefix"]) if m_open else len(token.string) - len(q_s)
                    is_r = bool(m_open and "r" in m_open["prefix"].lower())
                    open_stack.append((token.start[0], token.start[1], p_len, q_s, is_r, []))
                    continue
                else:
                    flush_chain()
                    continue

            if chain:
                prev = chain[-1]
                left = prev.end_col - len(prev.close_quote)
                right = piece.start_col + piece.prefix_len + len(piece.open_quote)
                if piece.start_line == prev.end_line:
                    cuts.setdefault(prev.end_line - 1, []).append((left, right))
                else:
                    cuts.setdefault(prev.end_line - 1, []).append((left, None))
                    for between in range(prev.end_line, piece.start_line - 1):
                        cuts.setdefault(between, []).append((0, None))
                        joined.add(between)
                    cuts.setdefault(piece.start_line - 1, []).append((0, right))
                    joined.add(prev.end_line - 1)
            chain.append(piece)
        flush_chain()
    except (tokenize.TokenError, SyntaxError):
        flush_chain()
    return cuts, edits, frozenset(joined), frozenset(continued), read


# A JS line starts in code (""), in a template literal's text ("`"), in a block comment
# ("*") or in a string a backslash continued ("'" or '"'). _Braces holds, innermost first,
# each ${...} expression still open and the depth of braces open within it. It is a linked
# list, so a line's state is kept without copying the expressions around it.
_Braces = tuple[int, "_Braces"] | None
_JsState = tuple[str, _Braces]
_JS_START: _JsState = ("", None)
# A "/" starts a regular expression, not a division, where an expression starts: after an
# operator other than ++ or --, an arrow, or a keyword that is not a property name
# (obj.in / 2). After "}" it divides, as in JSX ({a} / {b}). "</" and "/>" are JSX.
_JS_REGEX_START = (
    r"(?:\A|(?<=[\n(,=:\[!&|?{;~^%*])|(?<==>)|(?<=(?<!\+)\+)|(?<=(?<!-)-)"
    + "".join(
        rf"|(?<=(?<![\w$.]){keyword})"
        for keyword in (
            "return",
            "typeof",
            "instanceof",
            "in",
            "of",
            "new",
            "delete",
            "void",
            "throw",
            "case",
            "yield",
            "await",
        )
    )
    + r")[ \t]*/(?![/*>])"
)
# A token of code: the start of a comment, a backtick, a whole string or a whole regular
# expression. A string ends at a line break no backslash escapes, closed or not, and its
# closing quote is captured; a regular expression ends at its line's end at the latest.
_JS_CODE = re.compile(
    r"""//|(?<![\w*])/\*|`"""
    r"""|'(?:[^'\\\n]|\\[\s\S]?)*+(?P<single>')?|"(?:[^"\\\n]|\\[\s\S]?)*+(?P<double>")?"""
    r"|" + _JS_REGEX_START + r"(?:[^/\\\[\n]|\\.?|\[(?:[^\]\\\n]|\\.?)*+\]?)*+/?"
)
# Inside a ${...} expression its braces are tokens too.
_JS_EXPRESSION = re.compile(r"[{}]|" + _JS_CODE.pattern)
# The rest of a string a backslash continued onto this line.
_JS_STRING_REST = {
    "'": re.compile(r"(?:[^'\\\n]|\\[\s\S]?)*+(')?"),
    '"': re.compile(r'(?:[^"\\\n]|\\[\s\S]?)*+(")?'),
}
# Template text runs to its closing backtick or to a "${" that opens an expression.
_TEMPLATE_END = re.compile(r"(?:[^`\\$]|\\[\s\S]?|\$(?!\{))*+(?:`|\$\{)")


def _scan_js(text: str, state: _JsState, texts: list[tuple[int, int]] | None = None) -> _JsState:
    """The state at the end of ``text``, read from ``state``. ``texts`` collects where the
    text of each string and template literal lies, the only places a JS value is quoted.

    A backtick in a comment, string or regular expression opens nothing, and a template
    nested in a ``${...}`` expression returns to its outer one.
    """
    mode, braces = state
    pos, end = 0, len(text)
    while pos < end:
        if mode == "`":
            found = _TEMPLATE_END.match(text, pos)
            if found is None:
                if texts is not None:
                    texts.append((pos, end))
                break
            stop = found.end()
            opens = text[stop - 1] == "{"
            if texts is not None:
                texts.append((pos, stop - 1 - opens))
            if opens:
                braces = (0, braces)
            mode, pos = "", stop
        elif mode == "*":
            close = text.find("*/", pos)
            if close < 0:
                break
            mode, pos = "", close + 2
        elif mode:
            rest = _JS_STRING_REST[mode].match(text, pos)
            assert rest is not None  # Every pattern part is optional.
            stop = rest.end()
            closed = rest.group(1) is not None
            if texts is not None:
                texts.append((pos, stop - closed))
            if not closed and stop == end:
                break
            mode, pos = "", stop
        else:
            token = (_JS_CODE if braces is None else _JS_EXPRESSION).search(text, pos)
            if token is None:
                break
            start, stop = token.span()
            char = text[start]
            if char in "'\"":
                closed = token.group("single" if char == "'" else "double") is not None
                if texts is not None:
                    texts.append((start + 1, stop - closed))
                if not closed and stop == end:
                    # A backslash before the line break continues the string.
                    mode = char
                    break
            elif char == "`":
                mode = "`"
            elif char == "{" and braces is not None:
                braces = (braces[0] + 1, braces[1])
            elif char == "}" and braces is not None:
                if braces[0]:
                    braces = (braces[0] - 1, braces[1])
                else:
                    braces, mode = braces[1], "`"
            elif text.startswith("//", start):
                close = text.find("\n", stop)
                if close < 0:
                    break
                stop = close
            elif text.startswith("/*", start):
                mode = "*"
            pos = stop
    return mode, braces


def _js_line_states(original: list[str]) -> list[_JsState]:
    """The state each line starts in (see ``_scan_js``)."""
    states: list[_JsState] = []
    state = _JS_START
    for line in original:
        states.append(state)
        state = _scan_js(line + "\n", state)
    return states


def _cut_line(line: str, spans: list[tuple[int, int | None]]) -> str:
    """``line`` without the columns of each span, to the end of the line where a span
    has no end. The kept text is joined once: a line holding one literal after another
    has a span per join, and cutting them one at a time would copy the line each time."""
    kept: list[str] = []
    position = 0
    for left, right in sorted(spans, key=lambda span: span[0]):
        kept.append(line[position:left])
        position = len(line) if right is None else max(position, right)
    kept.append(line[position:])
    return "".join(kept)


def _rewrite_line(
    line: str,
    spans: list[tuple[int, int | None]],
    line_edits: list[tuple[int, int, str]],
) -> str:
    if not line_edits:
        return _cut_line(line, spans)
    ops: list[tuple[int, int | None, str]] = [
        *((left, right, "") for left, right in spans),
        *line_edits,
    ]
    ops.sort(key=lambda item: (item[0], item[1] if item[1] is not None else len(line) + 1))
    kept: list[str] = []
    position = 0
    for left, right, repl in ops:
        if left < position:
            continue
        kept.append(line[position:left])
        if repl:
            kept.append(repl)
        position = len(line) if right is None else max(position, right)
    kept.append(line[position:])
    return "".join(kept)


def _literal_windows(
    text: str,
    *,
    python_source: bool = False,
    javascript: bool = False,
    adjacent: re.Pattern[str] | None = _TOUCHING_QUOTES,
) -> Iterator[tuple[int, str, list[int], _JsState | None]]:
    """First line, normalized text and continuation offsets of each continued span, and
    in JavaScript the state its first line starts in (see ``_scan_js``).

    Hidden characters are removed and whitespace is kept, so a token in prose stays a
    separate word. A space or mark inside the token body is joined afterwards.
    In JavaScript a span also continues at a line that starts with ``+``, as a
    concatenation is broken before its operator.
    """
    original = [line.removesuffix("\n") for line in io.StringIO(text, newline=None)]
    cuts, edits, joined, continued, tokenized = (
        _python_literal_joins(text, original)
        if python_source
        else ({}, {}, frozenset(), frozenset(), 0)
    )
    lines = original.copy() if (cuts or edits) else original
    # Cut each line in one pass so every column refers to the source; a line a join
    # continues ends in a backslash, which the window then joins like any other.
    for at in sorted(set(cuts) | set(edits)):
        line = _rewrite_line(lines[at], cuts.get(at, []), edits.get(at, []))
        lines[at] = line + "\\" if at in joined else line
    # A "+" at the start of a line that starts inside a template literal is text, such as
    # a diff hunk, not a concatenation broken before its operator. Commented-out code
    # still joins: a token in it is as exposed as one in code.
    states = _js_line_states(original) if javascript else None

    def quote_open_after(at: int, open_before: bool) -> bool:
        # The tokenizer's string extents replace the count of quotes where it read the file.
        return False if at < tokenized else _quote_open_after(original[at], open_before)

    index = 0
    while index < len(lines):
        first = index
        quote_open = quote_open_after(index, False)
        while index + 1 < len(lines) and (
            index in joined
            or index + 1 in continued
            or original[index].rstrip().endswith(("\\", "+"))
            or quote_open
            or (
                states is not None
                and states[index + 1][0] != "`"
                and original[index + 1].lstrip().startswith("+")
            )
        ):
            index += 1
            quote_open = quote_open_after(index, quote_open)
        # Where the tokenizer read the file it already joined Python's literals; a window
        # straddling ``tokenized`` still joins adjacent quotes on its untokenized tail.
        window_parts = lines[first : index + 1]
        if first < tokenized <= index and adjacent is not None:
            split_at = tokenized - first
            window_joins: re.Pattern[str] | None = adjacent
            normalized, boundaries = _normalized_window(
                window_parts, window_joins, adjacent_from=split_at
            )
        else:
            window_joins = None if index < tokenized else adjacent
            normalized, boundaries = _normalized_window(window_parts, window_joins)
        yield first + 1, normalized, boundaries, None if states is None else states[first]
        index += 1


def _read_from_line(crossing: list[tuple[str, int, int]], reached: list[int], literal: str) -> bool:
    """Whether ``literal`` is in ``other[lo:hi]`` for a span match through this line, the
    part of it read from the line, give or take its own length, and after ``reached``.
    Searching only that part keeps the per-line pass linear when one match runs through
    every line of a long span, and ``reached`` when it runs through one long line."""
    for index, (other, lo, hi) in enumerate(crossing):
        found = other.find(literal, max(0, lo - len(literal), reached[index]), hi + len(literal))
        if found >= 0:
            reached[index] = found + 1
            return True
    return False


def _locations(text: str, suffix: str, *, docker: bool = False) -> Iterator[tuple[int, str]]:
    """Each vendor shape in ``text`` and its line: in every continued span, then on each
    line as written, for a whole token that a join or a whitespace escape (``\\n``) glued
    to the word before it.

    A stray quote or an adjacent quoted word joins separate words, and the glued token
    then has no boundary. A match on its own line is a second token only if the spans did
    not read it as part of a token: one that starts with it at that line, one that starts
    at that line and lies inside it, or one from an earlier line that runs on into it.
    """
    starts: dict[int, list[str]] = {}
    through: dict[int, list[tuple[str, int, int]]] = {}
    # placeholder() is a function of the spelling alone, and one hidden prefix repeated
    # through a line yields the same spelling at every repeat. The memo is bounded.
    placeholders: dict[str, bool] = {}

    def is_placeholder(literal: str) -> bool:
        known = placeholders.get(literal)
        if known is None:
            if len(placeholders) >= _PLACEHOLDER_MEMO:
                placeholders.clear()
            known = placeholders[literal] = placeholder(literal)
        return known

    python_source = suffix in {".py", ".pyi"}
    # Adjacent literals are a syntax error in JavaScript, so it never joins them.
    adjacent = (
        _ADJACENT_QUOTES if python_source else None if suffix in _JS_SUFFIXES else _TOUCHING_QUOTES
    )
    for first_line, normalized, boundaries, js_state in _literal_windows(
        text,
        python_source=python_source,
        javascript=suffix in _JS_SUFFIXES,
        adjacent=adjacent,
    ):
        quoted = _spans(normalized, js_state=js_state, docker=docker)
        for start, end, literal in quoted:
            if is_placeholder(literal):
                continue
            line_no = first_line + bisect_right(boundaries, start)
            starts.setdefault(line_no, []).append(literal)
            for later in range(line_no + 1, first_line + bisect_right(boundaries, end - 1) + 1):
                # The part of the match read from line ``later``, in the match's own
                # offsets; a split candidate drops whitespace, so it is searched whole.
                part = later - first_line - 1
                lo = boundaries[part] - start
                hi = (boundaries[part + 1] if part + 1 < len(boundaries) else end) - start
                if len(literal) != end - start:
                    lo, hi = 0, len(literal)
                through.setdefault(later, []).append((literal, lo, hi))
            yield line_no, literal
    for line_no, spelled in starts.items():
        starts[line_no] = sorted(set(spelled))
    for line_no, line in enumerate(io.StringIO(text, newline=None), 1):
        spelled = starts.get(line_no, [])
        crossing = through.get(line_no, [])
        # A line's tokens come in order, so in each match through the line the search for
        # the next one starts after the last one found: a long line is read once per match.
        reached = [0] * len(crossing)
        # The caller keeps one finding per line and spelling and does not count a repeat, so
        # a repeat is not searched again: a miss leaves ``reached`` where it was, and each
        # repeat after a long match would read the match's whole part of the line once more.
        reported: set[str] = set()
        # Only a whole token: a space-split candidate the spans did not form is not one.
        # A whitespace escape is read as the space it stands for, two characters for two.
        own = _visible(_ESCAPED_SPACE.sub("  ", line.removesuffix("\n")))
        for match in _direct_matches(own):
            literal = _spelling(match.group())
            index = bisect_left(spelled, literal)
            if index < len(spelled) and spelled[index].startswith(literal):
                continue
            # The caller drops a placeholder without counting it, so it is dropped here,
            # before a search that the MAX_LITERALS refusal would not otherwise bound.
            if literal in reported or is_placeholder(literal):
                continue
            # A span that ran into this token from the line before (two literals missing a
            # separator) read its tail as a token at this line; that one stands for it. At
            # most MAX_LITERALS spellings get here, as the caller refuses a file past that.
            if crossing and any(literal.endswith(other) for other in spelled):
                continue
            if _read_from_line(crossing, reached, literal):
                continue
            reported.add(literal)
            yield line_no, literal


def _owner(components: list[Any]) -> Any:
    return min(components, key=lambda component: str(getattr(component, "bom_ref", "")))


def apply_literal_credential_findings(
    aibom: AIBOM,
    root: Path | None = None,
    *,
    exclude_paths: Iterable[str | Path] = (),
    failures: list[str] | None = None,
    exclusions: list[str] | None = None,
) -> int:
    """Append one ``credential_exposure`` per non-placeholder vendor token shape.

    ``root`` is the scan root. Without a directory, nothing is read. Findings are
    added to one component that already names the file, the lowest ``bom_ref``, so
    two components of one file do not double-count it.
    """
    if root is None or not root.is_dir():
        return 0
    owners: dict[str, list[Any]] = {}
    for component in aibom.components:
        path = component.source_path
        if path and not is_imported(component) and _eligible(path):
            owners.setdefault(path, []).append(component)
    if not owners:
        return 0
    added = 0
    own_failures: list[str] = []
    own_exclusions: list[str] = []
    with ConfinedCollection(
        root, own_failures, own_exclusions, exclude_paths=exclude_paths
    ) as files:
        for rel_path in sorted(owners):
            if files.excluded(rel_path) or files.is_directory(rel_path):
                continue
            raw = files.read_bytes(rel_path, missing_ok=True, target_gap=credential_gap)
            if raw is None:
                continue
            try:
                text = raw.decode("utf-8")
            except UnicodeDecodeError:
                own_failures.append(
                    f"{neutralize(rel_path)}: literal credentials were not read (not UTF-8)"
                )
                continue
            found: list[tuple[int, str]] = []
            seen: set[tuple[int, str]] = set()
            refused = False
            name = PurePosixPath(rel_path).name.lower()
            docker = name in _DOCKER_NAMES or name.startswith("dockerfile")
            suffix = PurePosixPath(rel_path).suffix.lower()
            for location in _locations(text, suffix, docker=docker):
                if location in seen or placeholder(location[1]):
                    continue
                seen.add(location)
                found.append(location)
                if len(found) > MAX_LITERALS:
                    own_failures.append(
                        f"{neutralize(rel_path)}: more than {MAX_LITERALS} vendor token "
                        "shapes in one file; not collected"
                    )
                    refused = True
                    break
            if refused or not found:
                continue
            component = _owner(owners[rel_path])
            risks = getattr(component, "risks", None)
            if not isinstance(risks, list):
                own_failures.append(
                    f"{neutralize(rel_path)}: literal credential has no component to record it"
                )
                continue
            for line_no, literal in found:
                risks.append(
                    RiskAssessment(
                        severity=RiskSeverity.HIGH,
                        category="credential_exposure",
                        detail=(
                            f"{neutralize(rel_path)}:{line_no}: a vendor token shape is "
                            f"committed ({_commitment(rel_path, line_no, literal, own_failures, where=neutralize(rel_path))})."
                        ),
                        recommendation=(
                            "Remove the literal, rotate the credential, and pass it by an "
                            "environment reference."
                        ),
                    )
                )
                added += 1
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
