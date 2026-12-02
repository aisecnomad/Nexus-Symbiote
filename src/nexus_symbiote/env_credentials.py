"""Credential findings for ``.env`` files. Values are not stored or hashed.

A ``.env`` store is often a low-entropy password. Publishing its unsalted SHA-256
would let a reader attack the value. The finding names the path, line, key and
vendor type. Templates use the same keyed or unbound commitment as source findings.
"""

from __future__ import annotations

import io
import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, replace
from itertools import chain
from pathlib import Path, PurePosixPath
from typing import Any, NamedTuple

from nexus_symbiote.core.aibom import AIBOM
from nexus_symbiote.core.collection import is_imported
from nexus_symbiote.core.enums import RiskSeverity
from nexus_symbiote.core.models import RiskAssessment
from nexus_symbiote.credential_allowlist import (
    credential_path_suppressed,
    credential_suppressed,
    staged_credential_usage,
)
from nexus_symbiote.literal_credentials import MAX_LITERALS, _commitment, _spans, _visible
from nexus_symbiote.scanners.base import KnownValues, declared_server_name
from nexus_symbiote.scanners.mcp_credentials import CredentialScrubber
from nexus_symbiote.utils.confined import ConfinedCollection, LimitExceededError
from nexus_symbiote.utils.secrets import TOKEN_SHAPE, normalize_credential, redact_text
from nexus_symbiote.utils.terminal import UNSAFE_TEXT, neutralize

MAX_ENV_BYTES = 1_048_576
MAX_ENV_LINES = 10_000
MAX_ENV_LINE_CHARS = 8_192
# A value with more ``${`` than this is read as a whole only: the patterns that split it read
# the rest of the value again from each one, which takes quadratic time.
MAX_EXPANSIONS = 64
_TEMPLATE_SUFFIXES = frozenset({".example", ".sample", ".template"})
_NOT_UTF8 = "env credentials were not read (not UTF-8)"
_TOO_LARGE = f"env file exceeds {MAX_ENV_BYTES} bytes; not collected"
_TOO_LONG = "env file exceeds the line bound; not collected"
_TOO_MANY = f"more than {MAX_LITERALS} env credentials; not collected"
# A value written across lines without quotes puts its own text before "=". Encoded text
# mixes case or runs long without a break, so only a name in one case, made of words of
# at most 15 characters, is exported; any other is reported as "a key name".
_KEY = re.compile(r"[A-Z_][A-Z0-9_]{0,63}|[a-z_][a-z0-9_]{0,63}")
_KEY_WORD_CHARS = 15
_WITHHELD_KEY = "a key name"
# In an unquoted value a shell reads on across lines from a command substitution, a
# here-document, bash arithmetic or process substitution, or a quote left without its pair.
_SHELL_SPANS = ("$(", "<<", "$[", "<(", ">(")
_QUOTES = ('"', "'", "`")
# The keys python-dotenv binds. On a line whose key it refuses it opens no quote, while a
# shell may still read a quote on that line across lines.
_DOTENV_KEY = re.compile(r"'[^']+'|[^'=#\s][^=#\s]*")
# A key a shell assigns to. Any other key python-dotenv accepts is a word to a shell, which
# can open a quote, a here-document or a subshell there.
_POSIX_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
# A shell separates "export" from its argument only by a space or tab.
_EXPORT = re.compile(r"export[ \t]+")
# python-dotenv decodes these in a double-quoted value, so the letter after the backslash
# is not part of a token that follows it.
_DOTENV_ESCAPE = re.compile(r"\\[abfnrtv]")
_INTERPOLATION = re.compile(r"\$\{[^}]*\}")
# python-dotenv ends an unquoted value at a "#" after any whitespace. A run of blanks is
# matched from its start only: from each position inside it the pattern would read the rest
# of the run again, which takes quadratic time on a long line of spaces.
_DOTENV_COMMENT = re.compile(r"(?<!\s)\s++#.*")
# A carriage return that more text follows before the line feed: loaders end the line
# there and a shell does not. One before a line feed or at the end changes no key.
_LONE_RETURN = re.compile(r"\r(?![ \t\r]*(?:\n|\Z))")
_INTERPOLATION_DEFAULT = re.compile(r"\$\{[^}:]*:-([^}]*)\}")
# A comment starts at "#" after a space or tab for a shell, outside quotes, and after any
# whitespace for python-dotenv. Where only the loader sees one, the shell reads the rest as
# value text.
_LOADER_ONLY_COMMENT = re.compile(r"[^\S \t]#")
# A quote after "=": a loader or a shell reads the value that it opens to the next quote.
_OPENER = re.compile(r"=[ \t]*([\"'])")
# The source reader joins a word that only closes a quoted value to a token wrapped before
# it when a credential name is assigned that value. A value written across lines in a
# ``.env`` file is read the same way, whatever its key, as #449 read it.
_CREDENTIAL_CONTEXT = "token="
_PREFIXES = (
    ("github_pat_", "github"),
    ("ghp_", "github"),
    ("gho_", "github"),
    ("ghu_", "github"),
    ("ghs_", "github"),
    ("ghr_", "github"),
    ("glpat-", "gitlab"),
    ("xoxb-", "slack"),
    ("xoxa-", "slack"),
    ("xoxp-", "slack"),
    ("xox", "slack"),
    ("sk-ant-", "anthropic"),
    ("sk-proj-", "openai"),
    ("sk-", "openai"),
    ("hf_", "huggingface"),
    ("AIza", "google"),
    ("AKIA", "aws"),
    ("ASIA", "aws"),
    ("npm_", "npm"),
    ("pypi-", "pypi"),
)


def _kind(name: str) -> str | None:
    """``store`` for a ``.env*`` value file, ``template`` for the three sample names."""
    lowered = name.lower()
    if not lowered.startswith(".env"):
        return None
    suffix = PurePosixPath(lowered).suffix
    if suffix in _TEMPLATE_SUFFIXES:
        return "template"
    if suffix in {".py", ".js", ".ts", ".sh", ".md"}:
        return None
    return "store"


def _literals(text: str) -> Iterator[str]:
    """Each vendor token shape in ``text``, spelled as source findings spell it."""
    for _, _, literal in _spans(text):
        yield literal


def _tokens(value: str) -> Iterator[str]:
    """Vendor token shapes in ``value``, matched as in collected source.

    Whitespace separates words, so ``Bearer sk-...`` keeps its token; a space or mark is
    joined only inside a token body. Each shape is normalized for fingerprints.
    """
    yield from _literals(_visible(value))


def _candidates(text: str) -> Iterator[str]:
    """Token shapes a loader can hand over from ``text``: folded as in source, as written,
    and with python-dotenv's escapes decoded."""
    yield from _tokens(text)
    # Folding drops a format character, which then glues a token to the letter before it.
    # ASCII text has nothing to fold, so that reading is the one above.
    if not text.isascii():
        yield from _literals(text)
    decoded = _DOTENV_ESCAPE.sub(" ", text)
    if decoded != text:
        yield from _tokens(decoded)


def _wrapped_context(quote: str, text: str) -> str:
    """A quoted value written across lines, with a credential name before it."""
    return f"{_CREDENTIAL_CONTEXT}{quote}{text}{quote}"


def _flattened(text: str) -> str:
    """``text`` with each line break, and the blanks around it, made one space.

    The source reader joins a token across one line break at most, because more lines would
    be separate list items there. Read across spaces it joins any number of pieces inside a
    quoted value, as it does for one written on a single line, and still stops at a piece
    that starts another token.
    """
    return " ".join(line.strip(" \t") for line in text.split("\n"))


def _vendor(value: str) -> str:
    spelling = next(_candidates(value), None)
    if spelling is None:
        return "unspecified"
    for prefix, label in _PREFIXES:
        if spelling.startswith(prefix):
            return label
    return "vendor-token"


def _name_like(key: str) -> bool:
    return _KEY.fullmatch(key) is not None and all(
        len(word) <= _KEY_WORD_CHARS for word in key.split("_")
    )


def _renders_blank(char: str) -> bool:
    """Whether a character shows as nothing: a control, a format or other default-ignorable
    code point (the Hangul fillers too), or the blank Braille pattern."""
    return char == "\u2800" or UNSAFE_TEXT.fullmatch(char) is not None


def _padding_before_comment(value: str) -> bool:
    # Loaders disagree about whitespace before "#", and a value that holds only "=", white
    # space and characters that show as nothing looks empty to a person while a loader reads
    # it as text. Either reading can make a wrapped credential fragment look like a key name,
    # so withhold that label, whether a "#" follows or not.
    if value[:1].isspace() and value.lstrip().startswith("#"):
        return True
    blank = False
    for char in value:
        if char == "#":
            break
        if char == "=" or char.isspace():
            continue
        if not _renders_blank(char):
            return False
        blank = True
    return blank


def _assignment(line: str) -> tuple[str, str, str | None, bool, str | None] | None:
    """Key, value, the quote a value opens without closing on this line, whether loaders
    can disagree on where this value ends, and python-dotenv's reading when it differs."""
    body = line.strip()
    if not body or body.startswith("#"):
        return None
    if "=" in body and (export := _EXPORT.match(body)):
        body = body[export.end() :]
    if "=" not in body:
        return None
    key, _, value = body.partition("=")
    key = key.strip()
    commented = _padding_before_comment(value)
    value = value.strip()
    opened = None
    loader = None
    quoted = value.startswith(_QUOTES)
    unclear = _DOTENV_KEY.fullmatch(key) is None or _POSIX_NAME.fullmatch(key) is None
    if value.startswith(_QUOTES):
        quote = value[0]
        end = _quote_end(value, quote, 1)
        if end is None:
            opened = quote
        else:
            # A backslash before the closing quote: loaders and shells differ on whether
            # it escapes the quote, so one of them reads on. So they do after text that
            # follows the quote, and where a shell is still inside an expansion.
            clean = _ends_cleanly(value[end + 1 :])
            unclear = (
                unclear
                or value[end - 1] == "\\"
                or not clean
                or (quote != "'" and _open_expansion(value[1:end]))
            )
            if clean:
                value = value[1:end]
            elif not value[end + 1 :].strip() or value[end + 1 :].lstrip().startswith("#"):
                # python-dotenv takes the text after the quote for a comment.
                loader = value[1:end]
    else:
        loader = _DOTENV_COMMENT.sub("", value).rstrip()
        comment = _shell_comment(value)
        if comment is not None:
            value = value[:comment]
        unclear = (
            unclear
            or _LOADER_ONLY_COMMENT.search(value) is not None
            # bash reads K=( as an array that can span lines.
            or value.startswith("(")
            or any(mark in value for mark in _SHELL_SPANS)
            or _reads_on(value)
        )
        value = value.rstrip()
    # "=" alone after the name is the padding that ends an encoded value, and so is a bare
    # "name=" line, a comment aside: a wrapped value's last line is a key with nothing after it.
    padding = commented or (not value.strip("=") and (bool(value) or not quoted))
    if not _name_like(key) or TOKEN_SHAPE.search(key) or padding:
        key = _WITHHELD_KEY
    return key, value, opened, unclear, loader


def _expansion_end(value: str, start: int) -> int | None:
    """The index after the ``)`` or ``}`` that closes the ``$(`` or ``${`` at ``start``, or
    None when it is left open."""
    opening = value[start + 1]
    closing = ")" if opening == "(" else "}"
    depth = 1
    index = start + 2
    while index < len(value):
        char = value[index]
        if char == "\\":
            index += 2
            continue
        if char == opening:
            depth += 1
        elif char == closing:
            depth -= 1
            if depth == 0:
                return index + 1
        index += 1
    return None


def _shell_comment(value: str) -> int | None:
    """Where a shell's comment starts in an unquoted value: a space or tab, then "#", outside
    quotes and expansions. Inside them that text is value, as in ``K=prefix" # token"`` and
    ``K=${NAME:-default # token}``."""
    quote: str | None = None
    index = 0
    while index < len(value):
        char = value[index]
        if quote == "'":
            quote = None if char == "'" else quote
        elif char == "\\":
            index += 2
            continue
        elif quote is not None:
            quote = None if char == quote else quote
        elif char in _QUOTES:
            quote = char
        elif char == "$" and value.startswith(("${", "$("), index):
            end = _expansion_end(value, index)
            if end is None:
                return None
            index = end
            continue
        elif char in " \t" and value.startswith("#", index + 1):
            return index
        index += 1
    return None


def _ends_cleanly(tail: str) -> bool:
    """Whether only blanks, or a comment after a space or tab, follow a closing quote.

    A "#" right after the quote starts a comment for python-dotenv and is value text for
    a shell, which then joins what follows to the value.
    """
    rest = tail.strip(" \t")
    return not rest or (tail[:1] in (" ", "\t") and rest.startswith("#"))


def _open_expansion(text: str) -> bool:
    """Whether a shell may still be inside ``$(``, ``${`` or a backtick at the end of ``text``.

    Inside double quotes these nest their own quoting, so the quote a loader takes for
    the end of the value does not end it for the shell. A quote, comment, here-document,
    ``case`` or backtick inside one is nesting this reader does not follow, so it counts
    as open.
    """
    closers: list[str] = []
    backtick = False
    index = 0
    while index < len(text):
        if text[index] == "\\":
            index += 2
            continue
        if text.startswith(("$(", "${"), index):
            closers.append(")" if text[index + 1] == "(" else "}")
            index += 2
            continue
        char = text[index]
        if char == "`":
            if closers:
                return True
            backtick = not backtick
        elif closers or backtick:
            # A case pattern ends with ")" without closing the substitution.
            if char in "'\"#" or text.startswith(("<<", "case"), index):
                return True
            if closers and char == "(":
                closers.append(")")
            elif closers and char == closers[-1]:
                closers.pop()
        index += 1
    return backtick or bool(closers)


def _reads_on(value: str) -> bool:
    """Whether a shell reading this unquoted value goes on past the end of its line.

    Quotes are followed as a shell reads them: a backslash escapes outside single quotes,
    and an expansion left open continues too. ``$'`` is read differently by bash, which
    escapes inside it, and by dash, which sees ``$`` and a single quote, so it is in doubt.
    """
    quote: str | None = None
    index = 0
    while index < len(value):
        char = value[index]
        if quote == "'":
            quote = None if char == "'" else quote
        elif char == "\\":
            index += 2
            continue
        elif quote is not None:
            quote = None if char == quote else quote
        elif value.startswith("$'", index):
            return True
        elif char in _QUOTES:
            quote = char
        index += 1
    # Past the end: a backslash escaped the line break.
    return quote is not None or index > len(value) or _open_expansion(value)


def _not_dotenv(line: str) -> bool:
    """A line that is neither blank, a comment nor an assignment."""
    body = line.strip()
    return bool(body) and not body.startswith("#")


def _quote_end(text: str, quote: str, start: int = 0) -> int | None:
    """The index of the first ``quote`` at or after ``start`` that no backslash escapes."""
    if quote == "'":
        end = text.find(quote, start)
        return end if end >= 0 else None
    escaped = False
    for index in range(start, len(text)):
        char = text[index]
        if escaped:
            escaped = False
        elif char == "\\":
            escaped = True
        elif char == quote:
            return index
    return None


def _owner(components: list[Any], path: str) -> Any | None:
    # An imported component restates a discovery report; a local finding on it would make
    # that evidence disagree with its report.
    local = [
        component
        for component in components
        if isinstance(getattr(component, "risks", None), list) and not is_imported(component)
    ]
    named = [component for component in local if getattr(component, "source_path", None) == path]
    pool = named or local
    if not pool:
        return None
    return min(pool, key=lambda component: str(getattr(component, "bom_ref", "")))


class _EnvValues:
    """Bound the comparison index and withhold labels if it cannot hold every value."""

    def __init__(self) -> None:
        self.names = KnownValues()
        self.values: set[str] = set()
        self.byte_count = 0
        self.incomplete = False

    def add(self, value: str) -> None:
        # python-dotenv substitutes ${...}, so a name may hold the text around it or a
        # ${NAME:-default} default without holding the value as written.
        if "${" in value:
            if value.count("${") > MAX_EXPANSIONS:
                # Its pieces cannot all be indexed, so no label may be trusted to be clear of them.
                self.refuse()
                return
            for piece in [*_INTERPOLATION.split(value), *_INTERPOLATION_DEFAULT.findall(value)]:
                if piece != value:
                    self.add(piece)
        if self.incomplete or not value or value in self.values:
            return
        size = len(value.encode("utf-8"))
        if len(self.values) >= MAX_ENV_LINES or self.byte_count + size > MAX_ENV_BYTES:
            self.refuse()
            return
        self.values.add(value)
        self.byte_count += size
        self.names.add((value, normalize_credential(value)))

    def refuse(self) -> None:
        self.incomplete = True
        self.values.clear()
        self.names.refuse()


def _display_text(text: str, scrubber: CredentialScrubber | None, fallback: str) -> str:
    if scrubber is not None and redact_text(text, scrubber) == text:
        display = neutralize(text)
        if not scrubber.contains(display):
            return display
    return fallback


def _read_env(files: ConfinedCollection, path: str, failures: list[str]) -> bytes | None:
    entry = files.regular_file(path)
    if entry is None:
        failures.append("env file unavailable during collection")
        return None
    target, size = entry
    if _kind(target.name) != _kind(PurePosixPath(path).name):
        failures.append("env symlink crosses the file's credential policy")
        return None
    if size > MAX_ENV_BYTES:
        failures.append(_TOO_LARGE)
        return None
    try:
        with files.open_regular(
            path,
            max_bytes=min(files.max_file_bytes, MAX_ENV_BYTES),
            expected_link_target=target if target.as_posix() != path else None,
        ) as stream:
            return b"".join(iter(lambda: stream.read(65536), b""))
    except (OSError, LimitExceededError):
        # The confined reader records the reason and checks the target through the read.
        return None


def _env_lines(raw: bytes | None, unread: list[str]) -> tuple[str, list[str]] | None:
    """The file's text and its lines as dotenv reads them, or None, with the reason in
    ``unread``."""
    if raw is None:
        return None
    try:
        # A byte order mark is not part of the first line: read as key text it turned a
        # comment into an assignment and hid the first key's name.
        text = raw.decode("utf-8").removeprefix("\ufeff")
    except UnicodeDecodeError:
        unread.append(_NOT_UTF8)
        return None
    # dotenv ends a line only at a newline. str.splitlines also splits at U+2028, NEL and
    # form feed, which moved value text after "=" into the key position.
    lines = [line.removesuffix("\n") for line in io.StringIO(text, newline=None)]
    if len(lines) > MAX_ENV_LINES or any(len(line) > MAX_ENV_LINE_CHARS for line in lines):
        unread.append(_TOO_LONG)
        return None
    return text, lines


def apply_env_credential_findings(
    aibom: AIBOM,
    root: Path | None = None,
    *,
    exclude_paths: Iterable[str | Path] = (),
    failures: list[str] | None = None,
    exclusions: list[str] | None = None,
    prior_failures: Iterable[str] = (),
) -> int:
    """Record ``.env`` assignments and vendor shapes in ``.env`` templates."""
    if root is None or not root.is_dir():
        return 0
    known = _EnvValues()
    unknown_values = False
    pending: list[tuple[Any, str, list[_EnvFinding]]] = []
    read_failures: list[str] = []
    own_failures: list[str] = []
    own_exclusions: list[str] = []
    with ConfinedCollection(
        root, own_failures, own_exclusions, exclude_paths=exclude_paths
    ) as files:
        paths = sorted(
            (path.as_posix() for path in files.iter_files() if _kind(path.name) is not None),
        )
        for rel_path in paths:
            kind = _kind(PurePosixPath(rel_path).name)
            unread: list[str] = []
            read = _env_lines(_read_env(files, rel_path, unread), unread)
            if unread:
                if kind == "store" and set(unread) <= {_NOT_UTF8, _TOO_LARGE, _TOO_LONG}:
                    # A store is allowlisted by path only and none of its text is shown, so
                    # one a path entry names is no failure when its text cannot be read, as
                    # an encrypted store cannot. Its values are still unknown to the labels.
                    if credential_path_suppressed(rel_path):
                        unknown_values = True
                        continue
                read_failures.extend(unread)
                continue
            if read is None:
                continue
            text, lines = read
            # A shell keeps a lone carriage return inside the line; loaders end it there.
            # dash and bash delete NUL bytes before parsing, so one can hide "${" or "\".
            unclear = _LONE_RETURN.search(text) is not None or "\x00" in text
            # A file _line_findings refuses adds no finding, so the list suppressed nothing.
            with staged_credential_usage() as collected:
                findings = _line_findings(
                    rel_path, lines, kind == "template", read_failures, known, unclear=unclear
                )
                # A file with nothing to record needs no component to hold it. One whose
                # findings have nowhere to go suppressed nothing either.
                component = _owner(list(aibom.components), rel_path) if findings else None
                if findings is not None and (not findings or component is not None):
                    collected()
            if findings and component is None:
                read_failures.append("env credential has no component to record it")
            elif findings:
                pending.append((component, rel_path, findings))
    # A location or key can contain an assignment from a later file, including an
    # allowlisted assignment. Only project-controlled fields use the scrubber.
    if own_failures or read_failures or unknown_values:
        known.refuse()
    scrubber = None if known.incomplete else CredentialScrubber(known.values)
    for component, rel_path, findings in pending:
        display = _display_text(rel_path, scrubber, "an env file")
        component.risks.extend(finding.assessment(display, known.names) for finding in findings)

    # Confined collection summaries may include several paths, even in the reason.
    # Their contents cannot be displayed when the set of values is incomplete.
    diagnostics = [f"an env file: {reason}" for reason in read_failures]
    # Scan shares the failure sink across collectors. Replay has a separate sink
    # and supplies the failures its local collectors actually observed. Compare
    # before masking so two different paths cannot silently hide each other.
    if set(own_failures).difference(prior_failures, failures or ()):
        diagnostics.append("env collection could not safely read every path")
    gaps = [
        _display_text(message, scrubber, "env path excluded during collection")
        for message in own_exclusions
    ]
    for target_list, own in ((failures, diagnostics), (exclusions, gaps)):
        if target_list is None:
            continue
        recorded = set(target_list)
        for msg in own:
            if msg not in recorded:
                target_list.append(msg)
                recorded.add(msg)
    return sum(len(findings) for _, _, findings in pending)


@dataclass(frozen=True)
class _EnvFinding:
    line: int
    key: str | None
    description: str

    def assessment(self, path: str, known: KnownValues) -> RiskAssessment:
        subject = "a vendor token shape"
        if self.key is not None:
            subject = declared_server_name(self.key, known) or _WITHHELD_KEY
        return RiskAssessment(
            severity=RiskSeverity.HIGH,
            category="credential_exposure",
            detail=f"{path}:{self.line}: {subject} {self.description}",
            recommendation="Remove the value from the repository and pass it by an environment reference.",
        )


def _line_findings(
    rel_path: str,
    lines: list[str],
    template: bool,
    failures: list[str],
    known: _EnvValues,
    *,
    unclear: bool = False,
) -> list[_EnvFinding] | None:
    found: list[_EnvFinding] = []
    # Set when loaders can disagree on where a value ends. A line this reader takes for
    # an assignment may then be value text, so no key name from the file is exported,
    # and a line it would take for value text may be an assignment, so from then on
    # every line is read on its own. That also keeps the reading linear.
    spans_lines = unclear
    index = 0
    while index < len(lines):
        line_no = index + 1
        parsed = _assignment(lines[index])
        index += 1
        if parsed is None:
            spans_lines = spans_lines or _not_dotenv(lines[index - 1])
            # A comment or other line of a store is still committed text: a vendor shape on
            # it is reported, with no key to name.
            vendor = "unspecified" if template else _vendor(lines[index - 1])
            if vendor == "unspecified" or credential_path_suppressed(rel_path):
                continue
            article = "an" if vendor[:1] in "aeiou" else "a"
            found.append(
                _EnvFinding(line_no, _WITHHELD_KEY, f"holds {article} {vendor} credential.")
            )
            if len(found) > MAX_LITERALS:
                failures.append(_TOO_MANY)
                return None
            continue
        key, value, quote, unclear, loader = parsed
        # Some loaders read a backtick value to its closing backtick and some do not
        # treat a backtick as a quote.
        spans_lines = spans_lines or unclear or quote == "`"
        labelled = None
        if quote is not None and not spans_lines:
            # dotenv reads a quoted value to its closing quote. The lines it spans are
            # value text: read as assignments, their text before "=" became the key.
            first = index
            parts = [value[1:]]
            end = None
            while index < len(lines):
                end = _quote_end(lines[index], quote)
                if end is not None:
                    break
                parts.append(lines[index])
                index += 1
            if end is None:
                failures.append("env file has an unterminated quoted value; not collected")
                return None
            closing = lines[index]
            if (
                closing[end - 1 : end] == "\\"
                or not _ends_cleanly(closing[end + 1 :])
                or (quote != "'" and _open_expansion("\n".join([*parts, closing[:end]])))
            ):
                # A quote that closes mid-line, or after a backslash: some loaders end
                # the value on its first line. Read the spanned lines as assignments
                # too, so that a credential after the quote is still reported.
                spans_lines = True
                # A loader that reads on hands over the whole span, one that stops hands
                # over the first line: both are value text a label must not show.
                known.add("\n".join([*parts, closing[:end]]))
                value = value[1:]
                index = first
            else:
                parts.append(lines[index][:end])
                index += 1
                value = "\n".join(parts)
                # A token wrapped over these lines is one the vendor label should name.
                labelled = _wrapped_context(quote, _flattened(value))
        known.add(value)
        if loader is not None and loader != value:
            known.add(loader)
        if template:
            continue
        # A store is allowlisted by path only, so none of its values is hashed. It is
        # asked only for an assignment it would report, so the record counts real use.
        if credential_path_suppressed(rel_path):
            continue
        vendor = _vendor(value if labelled is None else labelled)
        article = "an" if vendor[:1] in "aeiou" else "a"
        found.append(_EnvFinding(line_no, key, f"holds {article} {vendor} credential."))
        if len(found) > MAX_LITERALS:
            failures.append(_TOO_MANY)
            return None
    if template:
        return _template_findings(rel_path, lines, failures)
    if spans_lines:
        return [
            finding if finding.key is None else replace(finding, key=_WITHHELD_KEY)
            for finding in found
        ]
    return found


class _Span(NamedTuple):
    """A quoted value that a loader may read across lines."""

    first: int  # The line of the opening quote, counted from 1.
    last: int  # The line of the closing quote, or of the end of the file.
    quote: str
    text: str  # The lines between the quotes, joined by "\n".
    opening: int  # The column of the opening quote on ``first``.
    closing: int | None  # The column of the closing quote on ``last``, or None if left open.


def _template_findings(
    rel_path: str, lines: list[str], failures: list[str]
) -> list[_EnvFinding] | None:
    """Every vendor shape in a template, whatever a loader or a shell makes of its lines.

    A template's findings name no key, so they need no parse: each line is checked as it
    is written, comments included, and each value a loader may read across lines is also
    checked whole, for a token wrapped over them.
    """
    candidates = {number: list(_candidates(line)) for number, line in enumerate(lines, 1)}
    # Spans can overlap, as a quote that never closes covers the values after it. The latest
    # opener is read first, so a token is named at the value that holds it; an earlier span
    # that reads it again covers that line, finds it among the shapes there, and skips it.
    for span in reversed(list(_dotenv_spans(lines))):
        covered = range(span.first, span.last + 1)
        seen = {token for number in covered for token in candidates[number]}
        flat = _flattened(span.text)
        joined = chain(
            _candidates(_wrapped_context(span.quote, span.text)),
            _candidates(_wrapped_context(span.quote, flat)),
        )
        wrapped = [token for token in dict.fromkeys(joined) if token not in seen]
        if not wrapped:
            continue
        # The de-duplication below tests every shape on the covered lines against every
        # wrapped token, which is quadratic in a span that holds many of both. A span past
        # the bound fails the file whatever the de-duplication drops, so it does not run on
        # one. A line is in at most four spans, two for each kind of quote (one that ends on
        # it and one that starts on it), so each shape is compared with at most four times
        # the bound's worth of tokens.
        if len(wrapped) > MAX_LITERALS:
            failures.append(_TOO_MANY)
            return None
        # A shape inside the quotes that is part of a wrapped token is that token. One
        # outside them, such as a comment after the closing quote, is another token, even
        # when its spelling is also a part of the wrapped one.
        for number in covered:
            elsewhere = set(_candidates(_outside(lines[number - 1], number, span)))
            candidates[number] = [
                token
                for token in candidates[number]
                if token in elsewhere or not any(token in w for w in wrapped)
            ]
        candidates[span.first].extend(wrapped)
    found: list[_EnvFinding] = []
    shapes = 0
    for number, tokens in candidates.items():
        # Each distinct shape on the line counts toward the bound, suppressed or not, as in
        # source files; each is asked of the allowlist, so its record counts every use; and
        # each one it does not suppress is bound on its own, so a second token on the line
        # does not go unbound.
        for token in dict.fromkeys(tokens):
            shapes += 1
            if shapes > MAX_LITERALS:
                failures.append(_TOO_MANY)
                return None
            if credential_suppressed(token, rel_path=rel_path):
                continue
            committed = _commitment(rel_path, number, token, failures)
            found.append(_EnvFinding(number, None, f"is committed ({committed})."))
    return found


def _outside(line: str, number: int, span: _Span) -> str:
    """The text of line ``number`` that the span's quotes do not enclose."""
    parts = []
    if number == span.first:
        parts.append(line[: span.opening])
    if number == span.last and span.closing is not None:
        parts.append(line[span.closing + 1 :])
    return "\n".join(parts)


def _dotenv_spans(lines: list[str]) -> Iterator[_Span]:
    """Each quoted value that a loader may read across lines: a quote after ``=`` that its
    own line does not close, up to the next quote like it, or to the end of the file when
    none follows.

    Every such quote opens one, whatever the key before it. A line a loader refuses, a
    backtick or an earlier value then cannot hide a later value from this reading, and a
    line that closes one value and opens the next gives each its own span. Each span ends
    at the next quote of its kind, so the spans do not overlap and the reading stays linear.
    """
    for number, line in enumerate(lines, 1):
        for opener in _OPENER.finditer(line):
            quote, start = opener[1], opener.end()
            if _quote_end(line, quote, start) is not None:
                continue
            parts = [line[start:]]
            index = number
            closing = None
            while index < len(lines):
                end = _quote_end(lines[index], quote)
                if end is not None:
                    parts.append(lines[index][:end])
                    closing = end
                    index += 1
                    break
                parts.append(lines[index])
                index += 1
            yield _Span(number, index, quote, "\n".join(parts), start - 1, closing)
