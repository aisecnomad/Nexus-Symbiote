"""Parse the shared, unambiguous subset of Yarn Classic and Berry lockfiles."""

from __future__ import annotations

import json
import re
from typing import NamedTuple

_YARN_LINES = 100_000
_YARN_DEPTH = 8
_YARN_LINE_BREAK = re.compile(r"\r?\n")
# What Yarn 1's tokenizer and a YAML reader both read as one plain word.
_YARN_WORD = re.compile(r"""[^\x00-\x20\x7f-\U0010ffff:,"'\\#\[\]{}]+""")
_YARN_V1_WORD_START = re.compile(r"[A-Za-z/.-]")
_YARN_BERRY_WORD_START = re.compile(r"[A-Za-z0-9/._~^<=-]")
# Yarn 1 refuses a version comment above 1 and then re-reads the whole file as YAML.
_YARN_VERSION_COMMENT = re.compile(r"yarn lockfile v([0-9]+)")
# The plain scalars Berry's stringifier writes unquoted, which a YAML reader reads as
# the same string: inner single or repeated spaces, no indicator at the start.
_BERRY_PLAIN = re.compile(
    r"""(?![-?:,\[\]{}#&*!|>%@`])[^\x00-\x20\x7f-\U0010ffff,\[\]{}:#'"\\]"""
    r"""(?: *[^\x00-\x20\x7f-\U0010ffff,\[\]{}:#'"\\])*"""
)
# Fields the collector reads, from a record or from Berry's `__metadata`: each must be
# a string Yarn reads as one.
_YARN_SCALAR_FIELDS = frozenset(
    {
        "version",
        "resolved",
        "integrity",
        "resolution",
        "checksum",
        "linkType",
        "conditions",
        "cacheKey",
    }
)
_YARN_BERRY_ONLY_FIELDS = frozenset({"resolution", "languageName", "linkType"})
# The nested maps Yarn 1 writes in a stanza (its implodeEntry).
_YARN_V1_MAP_FIELDS = frozenset(
    {"dependencies", "optionalDependencies", "permissions", "prebuiltVariants"}
)
_BERRY_LOCATOR_PROTOCOLS = ("@npm:", "@workspace:", "@patch:", "@portal:", "@link:", "@file:")


class _YarnToken(NamedTuple):
    kind: str
    value: str
    spaced: bool


def _yarn_string_end(line: str, start: int) -> int:
    # Yarn's end rule: a quote ends the string unless one backslash precedes it.
    end = start + 1
    while True:
        end = line.find('"', end)
        if end < 0:
            raise ValueError("unterminated yarn.lock string")
        if not (line[end - 1] == "\\" and line[end - 2] != "\\"):
            return end
        end += 1


def _berry_field(content: str) -> tuple[str, _YarnToken | None]:
    """The key and value of a Berry field line: a YAML mapping entry whose value is
    a JSON string, a plain scalar as Berry writes one, or empty for a nested map."""
    key_end = _yarn_string_end(content, 0) + 1 if content.startswith('"') else content.find(":")
    if key_end <= 0:
        raise ValueError("yarn.lock field without a colon")
    key_tokens = _yarn_tokens(content[:key_end], True)
    if len(key_tokens) != 1 or key_tokens[0].kind != "str" or key_tokens[0].spaced:
        raise ValueError("invalid yarn.lock key")
    rest = content[key_end:]
    if rest == ":":
        return key_tokens[0].value, None
    if not rest.startswith(": "):
        raise ValueError("yarn.lock field without a colon")
    value = rest[2:]
    if value.startswith('"'):
        value_tokens = _yarn_tokens(value, True)
        if len(value_tokens) != 1 or value_tokens[0].kind != "str":
            raise ValueError("invalid yarn.lock field")
        return key_tokens[0].value, _YarnToken("str", value_tokens[0].value, True)
    if not _BERRY_PLAIN.fullmatch(value):
        raise ValueError("invalid yarn.lock field")
    return key_tokens[0].value, _YarnToken("str", value, True)


def _yarn_tokens(line: str, berry: bool) -> list[_YarnToken]:
    """Tokenize one line as Yarn 1 does, refusing what it or a YAML reader reads
    otherwise: quoted strings are JSON strings, and comments, tabs, single quotes and
    words that Yarn splits into a number or boolean and a string are refused."""
    tokens: list[_YarnToken] = []
    i, spaced = 0, False
    while i < len(line):
        ch = line[i]
        if ch == " ":
            i, spaced = i + 1, True
            continue
        if ch == '"':
            end = _yarn_string_end(line, i)
            value = json.loads(line[i : end + 1])
            if not isinstance(value, str):
                raise ValueError("invalid yarn.lock string")
            value.encode("utf-8")
            tokens.append(_YarnToken("str", value, spaced))
            i = end + 1
        elif ch in ":,":
            tokens.append(_YarnToken(ch, ch, spaced))
            i, spaced = i + 1, False
            continue
        else:
            match = _YARN_WORD.match(line, i)
            if match is None:
                raise ValueError("unsupported yarn.lock character")
            word = match.group()
            if berry:
                if not _YARN_BERRY_WORD_START.match(word):
                    raise ValueError("unsupported yarn.lock word")
                kind = "str"
            elif word.isdigit():
                kind = "number"
            elif word in ("true", "false"):
                kind = "boolean"
            elif not _YARN_V1_WORD_START.match(word) or word.startswith(("true", "false")):
                raise ValueError("unsupported yarn.lock word")
            else:
                kind = "str"
            tokens.append(_YarnToken(kind, word, spaced))
            i = match.end()
        if i < len(line) and line[i] not in " :,":
            raise ValueError("adjacent yarn.lock tokens")
        spaced = False
    return tokens


def _yarn_selectors(
    tokens: list[_YarnToken], berry: bool, *, v1_comment: bool = False
) -> list[str]:
    if len(tokens) < 2 or tokens[-1].kind != ":" or tokens[-1].spaced:
        raise ValueError("invalid yarn.lock header")
    keys = tokens[:-1]
    if any(t.kind != "str" for t in keys[::2]) or any(t.kind != "," for t in keys[1::2]):
        raise ValueError("invalid yarn.lock header")
    if len(keys) % 2 == 0:
        raise ValueError("invalid yarn.lock header")
    selectors = [t.value for t in keys[::2]]
    if berry:
        # Berry reads one YAML key and splits it at / *, */, keeping other whitespace in
        # a descriptor. A regular expression backtracks over a long run of spaces that
        # no comma follows, so the split is done by hand.
        if len(selectors) != 1:
            raise ValueError("invalid yarn.lock header")
        parts = selectors[0].split(",")
        selectors = []
        for index, part in enumerate(parts):
            if index:
                part = part.lstrip(" ")
            if index < len(parts) - 1:
                part = part.rstrip(" ")
            selectors.append(part)
    else:
        for sel in selectors:
            if "," not in sel:
                continue
            parts = [part.strip() for part in sel.split(",")]
            if (
                not v1_comment
                or any(not p or p.find("@", 1) <= 0 for p in parts)
                or any(proto in sel for proto in _BERRY_LOCATOR_PROTOCOLS)
                or len({p[: p.find("@", 1)] for p in parts}) > 1
            ):
                raise ValueError("ambiguous comma-joined yarn.lock selector")
    if any(not s or s != s.strip() for s in selectors):
        raise ValueError("empty yarn.lock selector")
    return selectors


def _yarn_v1_field(content: str) -> tuple[str, _YarnToken | None]:
    tokens = _yarn_tokens(content, False)
    if not tokens or tokens[0].kind != "str":
        raise ValueError("invalid yarn.lock key")
    rest = tokens[1:]
    colon = bool(rest) and rest[0].kind == ":"
    if colon:
        rest = rest[1:]
    if not rest and colon:
        return tokens[0].value, None
    if len(rest) != 1 or not rest[0].spaced or rest[0].kind in (":", ","):
        raise ValueError("invalid yarn.lock field")
    return tokens[0].value, rest[0]


def _yarn_lockfile_stanzas(
    text: str,
) -> tuple[dict[str, str] | None, list[tuple[list[str], dict[str, str]]]]:
    """The string fields of a Berry lockfile's ``__metadata``, None for a Yarn 1
    lockfile, and the stanzas, each with its selectors and the string fields at its
    first level. Raises ValueError on any line that Yarn 1's parser, or the YAML reader
    Berry uses, would read differently or not at all, and on some that Yarn never
    writes."""
    lines = _YARN_LINE_BREAK.split(text)
    # Yarn 1 ends a line at a lone CR but reads the spaces after it as no indentation.
    if any("\r" in line for line in lines):
        raise ValueError("lone carriage return in yarn.lock")
    if len(lines) > _YARN_LINES:
        raise ValueError("yarn.lock line limit exceeded")
    berry = False
    v1_comment = False
    metadata: dict[str, str] = {}
    stanzas: list[tuple[list[str], dict[str, str]]] = []
    fields: dict[str, str] = {}
    # The keys of each open object; a line may be indented one level past the last.
    open_keys: list[set[str]] = []
    first_header = True
    for line in lines:
        if not line or line.startswith("#"):
            for match in _YARN_VERSION_COMMENT.finditer(line):
                if int(match.group(1)) > 1:
                    raise ValueError("unsupported yarn.lock version")
                if berry:
                    raise ValueError("conflicting yarn.lock format headers")
                v1_comment = True
            if any(not keys for keys in open_keys):
                raise ValueError("empty yarn.lock mapping")
            # Yarn 1 reads an indented line after one empty line as part of the stanza and
            # stops reading the lockfile at one after more; refusing it covers both.
            open_keys = []
            continue
        content = line.lstrip(" ")
        spaces = len(line) - len(content)
        if not content or spaces % 2 or spaces // 2 > len(open_keys):
            raise ValueError("invalid yarn.lock indentation")
        level = spaces // 2
        if any(not keys for keys in open_keys[level:]):
            raise ValueError("empty yarn.lock mapping")
        if first_header:
            probe = _yarn_tokens(content, True)
            berry = (
                level == 0
                and len(probe) == 2
                and probe[0].kind == "str"
                and not probe[0].spaced
                and probe[0].value == "__metadata"
                and probe[1].kind == ":"
                and not probe[1].spaced
            )
            if berry and v1_comment:
                raise ValueError("conflicting yarn.lock format headers")
        if level == 0:
            selectors = _yarn_selectors(_yarn_tokens(content, berry), berry, v1_comment=v1_comment)
            fields = {}
            if selectors == ["__metadata"]:
                if not berry or not first_header:
                    raise ValueError("misplaced yarn.lock metadata")
                metadata = fields
            else:
                # A key without a package name is no package's record, only an alias target.
                if any(s.find("@", 1) <= 0 for s in selectors):
                    raise ValueError("yarn.lock selector without a package name")
                stanzas.append((selectors, fields))
            first_header = False
            open_keys = [set()]
            continue
        del open_keys[level:]
        if berry:
            key, value = _berry_field(content)
        else:
            key, value = _yarn_v1_field(content)
            # Inside a map a key is a name, such as a dependency named `resolution`.
            if level == 1 and key in _YARN_BERRY_ONLY_FIELDS:
                raise ValueError("berry field in yarn v1 lockfile")
        if not key:
            raise ValueError("invalid yarn.lock key")
        if key in open_keys[-1]:
            raise ValueError("duplicate key in yarn.lock stanza")
        open_keys[-1].add(key)
        if value is None:
            if not berry and (level != 1 or key not in _YARN_V1_MAP_FIELDS):
                raise ValueError("unsupported nested mapping in yarn.lock")
            if level == 1 and key in _YARN_SCALAR_FIELDS:
                raise ValueError("yarn.lock field is not a string")
            if len(open_keys) >= _YARN_DEPTH:
                raise ValueError("yarn.lock nesting limit exceeded")
            open_keys.append(set())
            continue
        if level == 1 and key in _YARN_SCALAR_FIELDS:
            if value.kind != "str":
                raise ValueError("yarn.lock field is not a string")
            fields[key] = value.value
    if any(not keys for keys in open_keys) or not stanzas:
        raise ValueError("empty yarn.lock")
    return (metadata if berry else None), stanzas
