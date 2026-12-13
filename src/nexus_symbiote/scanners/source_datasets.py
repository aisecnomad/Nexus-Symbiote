"""Literal paths declared to Hugging Face Datasets, without loading any data."""

from __future__ import annotations

import ast
import re

from nexus_symbiote.core.collection import SOURCE_REFERENCE_MODE
from nexus_symbiote.core.identifiers import reference_text
from nexus_symbiote.core.models import MAX_REFERENCE_CHARS, ClaimEvidence, DataSourceComponent
from nexus_symbiote.scanners.source_references import (
    COLLECTOR,
    MAX_RECORDS,
    REFERENCE_CLAIM,
    Declarations,
    unchanged_by_redaction,
)
from nexus_symbiote.utils.secrets import glued_token, has_bare_secret_segment, redact_text

DATASET_LOADERS = frozenset({"datasets.load_dataset", "datasets.load.load_dataset"})
# Accept a name or owner/name. The same spelling may resolve to a local directory,
# so a declaration establishes neither a Hub URL nor the presence of any data.
_PART = r"[A-Za-z0-9_](?:[A-Za-z0-9_.-]{0,94}[A-Za-z0-9_])?"
_IDENTIFIER = re.compile(rf"(?:{_PART}/)?{_PART}")
_OPAQUE = re.compile(r"[0-9a-fA-F]{32}|[A-Za-z0-9]{40,}")
# Packaged builders identify the format. The dataset itself comes from elsewhere.
_BUILDERS = frozenset(
    {
        "arrow", "audiofolder", "cache", "csv", "folder", "imagefolder", "json", "pandas",
        "parquet", "pdffolder", "text", "videofolder", "webdataset", "xml",
    }
)  # fmt: skip
_FILES = (
    ".arrow", ".avro", ".bz2", ".csv", ".feather", ".git", ".gz", ".json", ".jsonl",
    ".ndjson", ".orc", ".parquet", ".py", ".tar", ".tsv", ".txt", ".xml", ".zip", ".zst",
)  # fmt: skip


def _publishable(text: str) -> bool:
    return (
        not _OPAQUE.search(text)
        and not has_bare_secret_segment(text)
        and not glued_token(text)
        and unchanged_by_redaction(text)
        and redact_text(text, identifier=True) == text
    )


def _identifier(call: ast.Call) -> str | None:
    # The only positional argument after path that we recognise is the config name.
    # A spread may provide another path or change the data source.
    if len(call.args) > 2 or any(isinstance(arg, ast.Starred) for arg in call.args):
        return None
    arguments = dict(zip(("path", "name"), call.args, strict=False))
    for keyword in call.keywords:
        if (
            keyword.arg is None
            or keyword.arg in {"data_files", "data_dir"}
            or keyword.arg in arguments
        ):
            return None
        arguments[keyword.arg] = keyword.value
    path = arguments.get("path")
    if not isinstance(path, ast.Constant) or not isinstance(path.value, str):
        return None
    text = path.value
    if (
        not _IDENTIFIER.fullmatch(text)
        or ".." in text
        or "--" in text
        or text.lower() in _BUILDERS
        or text.lower().endswith(_FILES)
        or not _publishable(text)
    ):
        return None
    return text


class DatasetDeclarations:
    """Record one declaration per call, including repeated calls on the same line."""

    def __init__(self, found: Declarations) -> None:
        self._found = found
        self._count = 0
        self._path = ""
        self._reference: str | None = None

    def add(self, source: str, call: ast.Call, *, direct: bool) -> None:
        self._count += 1
        if self._count > MAX_RECORDS:
            if self._count == MAX_RECORDS + 1:
                self._found.result.surfaces_excluded.append(
                    f"source: more than {MAX_RECORDS} dataset calls, remaining calls omitted"
                )
            return
        if source != self._path:
            self._path = source
            self._reference = reference_text(source) if _publishable(source) else None
            # Reserve space for the scheme, loader name and AST coordinates.
            if self._reference is None or len(self._reference) > MAX_REFERENCE_CHARS - 64:
                self._reference = None
                self._found.result.surfaces_excluded.append(
                    "source: dataset declaration source name withheld"
                )
        if self._reference is None:
            return
        name = _identifier(call) if direct else None
        if name is None:
            self._found.gap(
                source, call.lineno, "load_dataset has no unambiguous literal dataset ID"
            )
            return
        location = f"{call.lineno}:{call.col_offset}"
        self._found.result.components.append(
            DataSourceComponent(
                bom_ref=f"dataset:{self._reference}#load_dataset:{location}",
                name=name,
                source_path=source,
                properties={
                    "collection_mode": SOURCE_REFERENCE_MODE,
                    "declaration": "datasets.load_dataset",
                    "declaration_line": call.lineno,
                },
                claims={
                    REFERENCE_CLAIM: ClaimEvidence(
                        method="python-ast",
                        scope="repository",
                        collector=COLLECTOR,
                        locator=f"{source}:{call.lineno}",
                    )
                },
            )
        )
