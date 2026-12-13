"""Small, bounded lexer for static declarations in Go source.

Keep punctuation separate (except :=) and string delimiters intact. Never
interpret escape sequences as code or search comments for declarations.
"""

from __future__ import annotations

from dataclasses import dataclass

MAX_TOKENS = 100_000


@dataclass(frozen=True, slots=True)
class Token:
    value: str
    line: int


def _literal_end(text: str, start: int) -> int:
    quote = text[start]
    if quote == "`":
        end = text.find(quote, start + 1)
        if end < 0:
            raise ValueError("unterminated raw string")
        return end + 1
    index = start + 1
    while index < len(text):
        if text[index] == quote:
            return index + 1
        if text[index] == "\\":
            index += 1
        if index >= len(text) or text[index] == "\n":
            break
        index += 1
    raise ValueError("unterminated Go literal")


def tokens(text: str) -> list[Token]:
    index = int(text.startswith("\ufeff"))
    if "\x00" in text or text.find("\ufeff", index) >= 0:
        raise ValueError("invalid Go source character")
    line = 1
    result: list[Token] = []
    while index < len(text):
        start = index
        char = text[start]
        emit = False
        if char in " \t\r\n":
            index += 1
        elif text.startswith("//", start):
            index = text.find("\n", start + 2)
            if index < 0:
                break
        elif text.startswith("/*", start):
            end = text.find("*/", start + 2)
            if end < 0:
                raise ValueError("unterminated block comment")
            index = end + 2
        else:
            emit = True
            if char in "\"'`":
                index = _literal_end(text, start)
            elif char.isalnum() or char == "_":
                index += 1
                while index < len(text) and (text[index].isalnum() or text[index] == "_"):
                    index += 1
            else:
                index += 2 if text.startswith(":=", start) else 1
        if emit:
            if len(result) >= MAX_TOKENS:
                raise ValueError("Go token limit exceeded")
            result.append(Token(text[start:index], line))
        line += text.count("\n", start, index)
    return result


def literal(token: Token) -> str | None:
    """Accept raw strings and simple interpreted strings only."""
    value = token.value
    if value.startswith('"') and "\\" not in value:
        return value[1:-1]
    return value[1:-1].replace("\r", "") if value.startswith("`") else None


def imports(items: list[Token]) -> list[tuple[str, str | None, int]]:
    """Return import path, local alias and its token index (-1 if implicit)."""
    paths: list[tuple[str, str | None, int]] = []
    index = 0
    while index < len(items):
        if items[index].value != "import":
            index += 1
            continue
        index += 1
        group = index < len(items) and items[index].value == "("
        index += group
        while True:
            if index >= len(items):
                raise ValueError("unfinished import")
            if group and items[index].value in {")", ";"}:
                index += 1
                if items[index - 1].value == ")":
                    break
                continue
            alias, position = None, -1
            if literal(items[index]) is None:
                alias, position = items[index].value, index
                if alias != "." and not alias.isidentifier():
                    raise ValueError("unsupported import name")
                index += 1
            if index >= len(items) or (path := literal(items[index])) is None:
                raise ValueError("unsupported import path")
            paths.append((path, alias, position))
            index += 1
            if not group:
                break
    return paths


def matching_ends(items: list[Token]) -> dict[int, int]:
    close = {"(": ")", "{": "}", "[": "]"}
    stack: list[int] = []
    ends: dict[int, int] = {}
    for index, item in enumerate(items):
        if item.value in close:
            stack.append(index)
        elif item.value in close.values():
            if not stack or item.value != close[items[stack[-1]].value]:
                raise ValueError("unbalanced Go source")
            ends[stack.pop()] = index
    if stack:
        raise ValueError("unbalanced Go source")
    return ends
