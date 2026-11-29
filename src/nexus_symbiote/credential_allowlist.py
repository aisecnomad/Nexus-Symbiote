"""Explicit allowlist for vendor-shaped credential findings.

``.nexus-symbiote.yaml`` refuses unknown keys, so this list is its own file at the
scan root: ``.nexus-symbiote-credential-allowlist.yaml``. Absence suppresses
nothing. A broken file suppresses nothing and is a collection failure. Each entry
is one SHA-256 fingerprint or one path glob, and a reason. ``--no-project-policy``
does not load it.

An operator can name a list of their own with ``--credential-allowlist``. That file
sits outside the scanned checkout, replaces the checkout's list, and applies with
``--no-project-policy``; a defect in it is an error, never an empty list.
"""

from __future__ import annotations

import hashlib
import json
import re
import unicodedata
from collections.abc import Callable, Iterable, Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from fnmatch import fnmatchcase
from pathlib import Path, PurePosixPath
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, model_validator

from nexus_symbiote import limits
from nexus_symbiote.policy import PolicyError, parse_yaml_mapping
from nexus_symbiote.utils.confined import ConfinedCollection
from nexus_symbiote.utils.secrets import normalize_credential

ALLOWLIST_NAMES = (
    ".nexus-symbiote-credential-allowlist.yaml",
    ".nexus-symbiote-credential-allowlist.yml",
)
_MAX_ENTRIES = 256
_MAX_BYTES = 64 * 1024
_MAX_REASON = 200
_MAX_PATTERN = 200
_MAX_PATTERN_PARTS = 32
_MAX_PATH_PARTS = 64
_FINGERPRINT = re.compile(r"[0-9a-f]{64}")

_ALLOW: ContextVar[CredentialAllowlist | None] = ContextVar("ns_credential_allowlist", default=None)
_PATH: ContextVar[str] = ContextVar("ns_credential_allowlist_path", default="")
# What each entry of the bound list suppressed in this run: entry index to the files, and
# with each file the token digest or "" for a whole store, that it matched.
_USED: ContextVar[dict[int, set[tuple[str, str]]] | None] = ContextVar(
    "ns_credential_allowlist_used", default=None
)
# Matches in a file the collector may still refuse: they count only once it is collected.
_STAGED: ContextVar[dict[int, set[tuple[str, str]]] | None] = ContextVar(
    "ns_credential_allowlist_staged", default=None
)
# The record's own lines, each written by credential_allowlist_usage.
_RECORD_PREFIXES = ("operator credential allowlist", "project credential allowlist")


class AllowlistError(ValueError):
    """The allowlist exists and cannot be applied without hiding findings."""


class AllowEntry(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    fingerprint: str | None = None
    path: str | None = None
    reason: str = Field(min_length=1, max_length=_MAX_REASON)

    @model_validator(mode="after")
    def one_target(self) -> AllowEntry:
        if (self.fingerprint is None) == (self.path is None):
            raise ValueError("an entry needs a fingerprint or a path, and not both")
        if "\n" in self.reason or "\r" in self.reason:
            raise ValueError("reason must be one line")
        if any(unicodedata.category(char) in ("Cc", "Cf") for char in self.reason):
            # A reviewer reads the reason; text they cannot see is not a reason.
            raise ValueError("reason must not hold control or format characters")
        if not self.reason.strip():
            raise ValueError("reason must say why the entry is allowed")
        if self.fingerprint is not None and _FINGERPRINT.fullmatch(self.fingerprint) is None:
            raise ValueError("fingerprint must be 64 lowercase hex digits")
        if self.path is not None:
            _check_glob(self.path)
        return self


class CredentialAllowlist(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    allow: list[AllowEntry] = Field(default_factory=list, max_length=_MAX_ENTRIES)

    def matching(self, rel_path: str, digest: str | None) -> int | None:
        """The first entry that names this token, or the file that holds it."""
        for index, entry in enumerate(self.allow):
            if entry.fingerprint is not None and digest is not None and entry.fingerprint == digest:
                return index
            if entry.path is not None and path_glob_matches(entry.path, rel_path):
                return index
        return None

    def suppresses(self, rel_path: str, digest: str) -> bool:
        return self.matching(rel_path, digest) is not None


def _check_glob(pattern: str) -> None:
    if (
        not pattern
        or len(pattern) > _MAX_PATTERN
        or "\\" in pattern
        or pattern.startswith("/")
        # The glob is repeated in the run's record of what it suppressed.
        or not pattern.isprintable()
    ):
        raise ValueError("path glob must be a relative pattern")
    parts = pattern.split("/")
    if len(parts) > _MAX_PATTERN_PARTS or any(part == ".." or part == "" for part in parts):
        raise ValueError("path glob must be a relative pattern")
    if all("*" in part or "?" in part for part in parts):
        # No segment is a plain name: "**/*.*" or "**/.*" would silence the detector for
        # nearly every file. One literal file or directory name keeps an entry reviewable.
        raise ValueError("path glob must name a file or directory")


def path_glob_matches(pattern: str, path: str) -> bool:
    """Whether a bounded ``*`` / ``**`` glob matches a relative POSIX path."""
    pat = pattern.split("/")
    segs = PurePosixPath(path).as_posix().split("/")
    if len(pat) > _MAX_PATTERN_PARTS or len(segs) > _MAX_PATH_PARTS:
        return False
    width = len(segs) + 1
    matched = [False] * width
    matched[0] = True
    for part in pat:
        nxt = [False] * width
        if part == "**":
            seen = False
            for index, flag in enumerate(matched):
                seen = seen or flag
                nxt[index] = seen
        else:
            # fnmatch bounds wildcard backtracking. Only * and ? are special here.
            pattern = part.replace("[", "[[]")
            for index, flag in enumerate(matched[:-1]):
                if flag and fnmatchcase(segs[index], pattern):
                    nxt[index + 1] = True
        matched = nxt
    return matched[-1]


def load_credential_allowlist(
    root: Path,
    *,
    exclude_paths: Iterable[str | Path] = (),
) -> tuple[CredentialAllowlist, str | None]:
    """Read the allowlist. A missing file suppresses nothing and is not a failure."""
    failures: list[str] = []
    raw = None
    try:
        with ConfinedCollection(
            root,
            failures,
            [],
            exclude_paths=exclude_paths,
            max_file_bytes=min(_MAX_BYTES, limits.current().file_bytes),
        ) as files:
            if any(files.case_variants(name) for name in ALLOWLIST_NAMES):
                return CredentialAllowlist(), (
                    "credential allowlist: unexpected filename case; nothing is suppressed"
                )
            present = [name for name in ALLOWLIST_NAMES if files.entry_exists(name)]
            if len(present) > 1:
                return CredentialAllowlist(), (
                    "credential allowlist: both .yaml and .yml are present; nothing is suppressed"
                )
            if present:
                raw = files.read_bytes(
                    present[0], missing_ok=True, report_coexisting_variants=False
                )
            elif not failures:
                return CredentialAllowlist(), None
    except (OSError, ValueError):
        # A failed close also invalidates bytes returned by a successful read.
        raw = None
    if failures:
        return CredentialAllowlist(), f"credential allowlist: {failures[0]}"
    if raw is None:
        return (
            CredentialAllowlist(),
            "credential allowlist: file could not be read; nothing is suppressed",
        )
    try:
        text = raw.decode("utf-8")
        parsed: Any = parse_yaml_mapping(text, max_nodes=4096)
        loaded = CredentialAllowlist.model_validate(parsed)
    except (PolicyError, UnicodeDecodeError, ValueError):
        return CredentialAllowlist(), (
            "credential allowlist: file is not a valid allowlist; nothing is suppressed"
        )
    return loaded, None


def parse_operator_credential_allowlist(raw: bytes) -> CredentialAllowlist:
    """The list an operator supplies, read by the caller outside the scanned checkout."""
    if len(raw) > _MAX_BYTES:
        raise AllowlistError(f"Credential allowlist exceeds {_MAX_BYTES} bytes")
    try:
        parsed: Any = parse_yaml_mapping(raw.decode("utf-8"), max_nodes=4096)
        return CredentialAllowlist.model_validate(parsed)
    except (PolicyError, UnicodeDecodeError, ValueError):
        raise AllowlistError("Credential allowlist is not a valid allowlist") from None


@contextmanager
def bind_credential_allowlist(allowlist: CredentialAllowlist | None) -> Iterator[None]:
    token = _ALLOW.set(allowlist)
    used = _USED.set({})
    try:
        yield
    finally:
        _USED.reset(used)
        _ALLOW.reset(token)


def _note(index: int, rel_path: str, digest: str) -> None:
    staged = _STAGED.get()
    used = _USED.get() if staged is None else staged
    if used is not None:
        used.setdefault(index, set()).add((rel_path, digest))


@contextmanager
def staged_credential_usage() -> Iterator[Callable[[], None]]:
    """Hold this file's matches until the collector calls the commit it is given.

    A file the collector then refuses, which adds no finding either way, suppressed
    nothing, so its matches leave no record.
    """
    staged: dict[int, set[tuple[str, str]]] = {}
    committed = False

    def commit() -> None:
        nonlocal committed
        committed = True

    token = _STAGED.set(staged)
    try:
        yield commit
    finally:
        _STAGED.reset(token)
        used = _USED.get()
        if committed and used is not None:
            for index, matched in staged.items():
                used.setdefault(index, set()).update(matched)


def credential_allowlist_record(entries: object) -> list[str]:
    """The record's lines among ``entries``, a ``policy_weakened`` list, and no other text."""
    if not isinstance(entries, list):
        return []
    return [
        entry for entry in entries if isinstance(entry, str) and entry.startswith(_RECORD_PREFIXES)
    ]


def credential_allowlist_usage(
    source: str, *, evaluated: bool = True, partial: bool = False
) -> list[str]:
    """One line per entry of the bound list: what it suppressed in this run, or that it did not.

    A suppressed finding leaves the inventory, so this is its record. An entry is named by
    its position and kind, and a glob is quoted so that it cannot read as another line; a
    fingerprint is not repeated, and no token or digest appears. ``evaluated`` is false when
    the command collected nothing, so no entry could be used; ``partial`` says that some
    collectors did not run or failed, so an unused entry may match files they would read.
    """
    allow, used = _ALLOW.get(), _USED.get() or {}
    if allow is None:
        return []
    if not evaluated:
        return [f"{source} credential allowlist: not evaluated, nothing was collected"]
    lines = []
    for index, entry in enumerate(allow.allow):
        kind = "fingerprint" if entry.fingerprint is not None else f"path {json.dumps(entry.path)}"
        matched = used.get(index, set())
        files = len({rel_path for rel_path, digest in matched if digest})
        tokens = len({digest for _, digest in matched if digest})
        stores = len({rel_path for rel_path, digest in matched if not digest})
        parts = []
        if tokens:
            parts.append(f"{tokens} distinct vendor token(s) in {files} file(s)")
        if stores:
            parts.append(f"{stores} env file(s)")
        if parts:
            outcome = f"suppressed {' and '.join(parts)}"
        else:
            outcome = "unused in a partial collection" if partial else "unused"
        lines.append(f"{source} credential allowlist entry {index + 1} ({kind}): {outcome}")
    return lines


@contextmanager
def bind_credential_path(path: str) -> Iterator[None]:
    token = _PATH.set(path)
    try:
        yield
    finally:
        _PATH.reset(token)


def credential_suppressed(literal: str, *, rel_path: str | None = None) -> bool:
    """Whether the active allowlist names this token or the file that holds it."""
    allow = _ALLOW.get()
    if allow is None or not allow.allow:
        return False
    digest = hashlib.sha256(normalize_credential(literal).encode("utf-8")).hexdigest()
    path = _PATH.get() if rel_path is None else rel_path
    index = allow.matching(path, digest)
    if index is None:
        return False
    _note(index, path, digest)
    return True


def credential_path_suppressed(rel_path: str) -> bool:
    """Store assignments can only be suppressed by path, without hashing their values."""
    allow = _ALLOW.get()
    index = None if allow is None else allow.matching(rel_path, None)
    if index is None:
        return False
    _note(index, rel_path, "")
    return True
