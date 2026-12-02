"""Comment stripping for the JavaScript and JSONC text that MCP configurations and sources hold."""

from __future__ import annotations

import re

_SPACE = re.compile(r"\s*")
_JS_INTERESTING = re.compile(r"""["'`\n]|/[/*]""")


def _without_js_comments_quoted(text: str) -> str:
    kept: list[str] = []
    size = len(text)
    emitted = pos = 0
    ws_start: int | None = 0
    no_more_blocks = False
    while pos < size:
        if ws_start is not None:
            indent = _SPACE.match(text, pos)
            if indent:
                pos = indent.end()
                if pos >= size:
                    break
        ch = text[pos]
        if ch in "\"'`":
            ws_start = None
            end = pos + 1
            terminators = ("`",) if ch == "`" else (ch, "\n", "\r")
            while end < size and text[end] not in terminators:
                end += 2 if text[end] == "\\" else 1
            if end < size and text[end] == ch:
                end += 1
            pos = end
            continue
        if ch == "/":
            if text.startswith("//", pos):
                newline = text.find("\n", pos + 2)
                stop = size if newline < 0 else newline
                if ws_start is not None:
                    kept.append(text[emitted:ws_start])
                    emitted = stop
                pos = stop
                ws_start = None
                continue
            if not no_more_blocks and text.startswith("/*", pos):
                close = text.find("*/", pos + 2)
                if close < 0:
                    no_more_blocks = True
                else:
                    kept.append(text[emitted:pos])
                    emitted = pos = close + 2
                    ws_start = None
                    continue
        if ch == "\n":
            pos += 1
            ws_start = pos
            continue
        ws_start = None
        nxt = _JS_INTERESTING.search(text, pos + 1)
        pos = size if nxt is None else nxt.start()
    kept.append(text[emitted:])
    return "".join(kept)


def without_js_comments(text: str) -> str:
    """Drop block comments and whole-line ``//`` comments in one linear pass.

    The pattern this replaces rescanned every run of blank lines from each of its
    lines, so a file of newlines within the size limit took minutes.
    """
    if "/*" not in text and "//" not in text:
        return text
    if any(q in text for q in ('"', "'", "`")):
        return _without_js_comments_quoted(text)
    kept: list[str] = []
    size = len(text)
    emitted = position = line_from = 0
    block = text.find("/*")
    close = -1
    line: tuple[int, int] | None = None
    while position < size:
        if 0 <= block < position:
            block = text.find("/*", position)
        # The first "*/" after an earlier opener is also the first after a later one
        # that precedes it, so each stretch of text is searched for a close only once.
        if block >= 0 and close < block + 2:
            close = text.find("*/", block + 2)
            if close < 0:
                block = -1
        if line is None or line[0] < position:
            line = None
            start = max(position, line_from)
            if start and text[start - 1] != "\n":
                newline = text.find("\n", start)
                start = size if newline < 0 else newline + 1
            while start < size:
                indent = _SPACE.match(text, start)
                content = indent.end() if indent else start
                newline = text.find("\n", content)
                if text.startswith("//", content):
                    line = (start, size if newline < 0 else newline)
                    break
                start = size if newline < 0 else newline + 1
            line_from = start
        if block >= 0 and (line is None or block <= line[0]):
            begin, end = block, close + 2
        elif line is not None:
            begin, end = line
        else:
            break
        kept.append(text[emitted:begin])
        emitted = position = end
        if end == begin:
            position += 1
    kept.append(text[emitted:])
    return "".join(kept)
