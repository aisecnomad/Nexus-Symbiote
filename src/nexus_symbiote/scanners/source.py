"""Collect model declarations from application code and deployment manifests.

Nothing is imported, executed or contacted, and each record is a declaration with the
file and line it was read from. What the reader knows is there and cannot read is a
coverage gap; ``docs/collectors.md`` says which files are read and what is a gap.
"""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Iterator
from pathlib import Path, PurePosixPath

from nexus_symbiote import limits
from nexus_symbiote.scanners.base import (
    Scanner,
    ScanResult,
    SourceBudget,
    source_collection_bytes,
)
from nexus_symbiote.scanners.credential_files import credential_gap, link_gap
from nexus_symbiote.scanners.mcp_sources import (
    _INVALID_DECLARED,
    _INVALID_UTF8,
    _python_text,
    _UnreadableError,
)
from nexus_symbiote.scanners.model import model_format
from nexus_symbiote.scanners.source_declarations import OtherSources, additional_source
from nexus_symbiote.scanners.source_python import PythonReader
from nexus_symbiote.scanners.source_python_tables import IMPORTED, SDK_IMPORT, SDK_WORD
from nexus_symbiote.scanners.source_references import Declarations
from nexus_symbiote.scanners.ts_tools import NOT_SOURCE_NAMES
from nexus_symbiote.utils.confined import ConfinedCollection

_STAR_IMPORT = re.compile(r"\bimport(?:\s|\\\r?\n)*\*")

SKIPPED_DIRECTORIES = frozenset(
    {"tests", "test", "__tests__", "dist", "build", "docs", "benchmarks", "examples"}
)
SURFACE = "source: declarations in application source (static)"
SKIPPED_SURFACE = "source: tests, documentation, examples, benchmarks and build output are not read"


def _skipped(path: PurePosixPath) -> bool:
    """Whether a path is a test, documentation, an example, a benchmark or build output."""
    if SKIPPED_DIRECTORIES.intersection(path.parts[:-1]) or path.name == "conftest.py":
        return True
    return path.name.startswith("test_") or path.name.lower().endswith(
        ("_test.py", "_test.go", *NOT_SOURCE_NAMES)
    )


def eligible(path: PurePosixPath) -> bool:
    """Whether the collector reads a file at this path, by its name and directories."""
    return not _skipped(path) and (path.suffix.lower() == ".py" or additional_source(path))


def _names_sdk(text: str) -> bool:
    """Whether an import statement may name an SDK once Python folds identifiers to NFKC,
    a slice at a time to bound each character's expansion, where its name alone counts."""
    if SDK_IMPORT.search(text):
        return True
    if text.isascii() or unicodedata.is_normalized("NFKC", text):
        return False
    slices = range(0, len(text), 4096)
    return any(
        SDK_WORD.search(unicodedata.normalize("NFKC", text[at : at + 4160])) for at in slices
    )


def _import_names(text: str) -> Iterator[str]:
    """Candidate import names; the parser resolves the module and binding before use."""
    for statement in IMPORTED.finditer(text):
        for word in re.finditer(r"(?:\w|[^\x00-\x7f])+", statement[1]):
            yield unicodedata.normalize("NFKC", word[0])


class SourceScanner(Scanner):
    """Declarations in application source: the model identifiers code gives an SDK."""

    name = "source"

    def scan(self, project_root: Path) -> ScanResult:
        result = ScanResult(scanner_name=self.name)
        found = Declarations(result)
        selected: list[Path] = []
        modules: set[str] = set()
        with self._collection(project_root, result) as files:
            for path in files.iter_files():
                if path.suffix.lower() == ".py":
                    modules.add(path.as_posix())
                elif model_format(path) is not None:
                    found.local.update(parent.as_posix() for parent in path.parents[:-1])
                if eligible(PurePosixPath(path.as_posix())):
                    selected.append(path)
            python = PythonReader(found, frozenset(modules))
            extra = OtherSources(found)
            self._read(files.root, sorted(selected), result, python, extra)
            extra.close()
        found.close()
        result.components.extend(found.components())
        result.surfaces_scanned.append(SURFACE)
        result.surfaces_scanned.append(SKIPPED_SURFACE)
        return result

    def _read(
        self,
        root: Path,
        selected: list[Path],
        result: ScanResult,
        python: PythonReader,
        extra: OtherSources,
    ) -> None:
        """Hand each selected file that names an SDK to the reader, within the source budget,
        read apart from the collection, whose failures are not kept; ``docs`` name the gaps."""
        budget = SourceBudget("source declarations", result)
        syntax = limits.current().syntax_bytes
        # Keep only the decoded snapshots admitted by the shared source budget. Resolving
        # imports against the same bytes avoids reopening a checkout that may have changed.
        candidates: list[tuple[str, str, bool, bool]] = []
        with ConfinedCollection(
            root, [], exclude_paths=self._exclude_paths, max_total_bytes=source_collection_bytes()
        ) as heuristic:
            for path in selected:
                if budget.exhausted:
                    break
                location = path.as_posix()
                found = heuristic.regular_file(path)
                if found is None:
                    if heuristic.entry_exists(path):
                        result.surfaces_excluded.append(
                            f"{location}: source file could not be read; not read"
                        )
                    continue
                target = PurePosixPath(found[0].as_posix())
                additional = path.suffix.lower() != ".py"
                if additional and credential_gap(location, target.as_posix()):
                    result.surfaces_excluded.append(f"{location}: credential-named source not read")
                    continue
                large = found[1] > heuristic.max_file_bytes
                raw = None if large or _skipped(target) else heuristic.read_bytes(path)
                followed = heuristic.link_target(path)
                if additional and link_gap(followed):
                    result.surfaces_excluded.append(f"{location}: credential-named target omitted")
                    continue
                if _skipped(target) or (followed is not None and _skipped(PurePosixPath(followed))):
                    # What the application runs may hide in a test or build output.
                    result.surfaces_excluded.append(
                        f"{location}: source file links to a file the collector does not "
                        "read; not read"
                    )
                    continue
                if raw is None:
                    # Whether it imports an SDK is unknown, so it is a gap, not silence.
                    reason = "is larger than the file-bytes limit" if large else "could not be read"
                    result.surfaces_excluded.append(f"{location}: source file {reason}; not read")
                    continue
                if not budget.admit(len(raw), path):
                    continue
                if additional:
                    extra.add(path, raw)
                    continue
                try:
                    text = _python_text(raw, _names_sdk)
                except _UnreadableError as error:
                    invalid = (_INVALID_UTF8, _INVALID_DECLARED)
                    if error.args[0] in invalid and not _names_sdk(raw.decode("latin-1")):
                        # The skipped first line may be the only reason ordinary decoding failed.
                        try:
                            other = _python_text(b"#\n" + raw.partition(b"\n")[2], _names_sdk)
                        except _UnreadableError as alternate:
                            if alternate.args[0] in invalid:
                                continue
                        else:
                            if not _names_sdk(other):
                                continue
                    result.surfaces_excluded.append(
                        f"{location}: source file cannot be decoded as its encoding "
                        "declares; declarations in it were not read"
                    )
                    continue
                sdk = _names_sdk(text)
                if (
                    not sdk
                    and "import" not in text
                    and "__set_name__" not in text
                    and "def " not in text
                    and path.name != "__init__.py"
                ):
                    continue
                fits = len(raw) <= syntax
                candidates.append((location, text, sdk, fits))

        python.index_workflow_tools(candidates)

        # Most inventories contain no imported loader subclasses. Index only modules
        # another admitted source might import. A name can occur in many packages;
        # the actual lookup always uses the importer directory and the full module path.
        providers = {
            location: (
                PurePosixPath(location).parent.name
                if location.endswith("/__init__.py")
                else PurePosixPath(location).stem
            )
            for location, text, sdk, fits in candidates
            if (sdk or "__set_name__" in text) and "class" in text
        }
        stems = set(providers.values())
        imported_by: dict[str, str] = {}
        if stems and len(candidates) > 1:
            for location, text, _, _ in candidates:
                for name in _import_names(text):
                    if name in stems:
                        first = imported_by.setdefault(name, location)
                        if first != location:
                            imported_by[name] = ""
                # Relative imports can name a package's exports without spelling its name.
                if "from" in text:
                    for parent in PurePosixPath(location).parents:
                        if parent.name in stems and location != str(parent / "__init__.py"):
                            imported_by[parent.name] = ""
            imported = [
                (location, text, sdk, fits)
                for location, text, sdk, fits in candidates
                if (stem := providers.get(location)) is not None
                and imported_by.get(stem, location) != location
            ]
            if any(sdk for _, _, sdk, _ in candidates):
                for location, text, _, fits in imported:
                    if "__set_name__" in text:
                        if fits:
                            python.index_descriptors(location, text)
                        else:
                            result.surfaces_excluded.append(
                                f"{location}: possible descriptor hook exceeds the syntax-bytes limit; not read"
                            )
            for location, text, sdk, fits in imported:
                if sdk and fits:
                    python.index_classes(location, text)

        if python.export_names:
            for location, text, _, fits in candidates:
                if "*" in text and _STAR_IMPORT.search(text):
                    if fits:
                        python.index_reexports(location, text)
                    else:
                        result.surfaces_excluded.append(
                            f"{location}: possible wildcard re-export exceeds the syntax-bytes limit; not read"
                        )

        for location, text, sdk, fits in candidates:
            if not sdk and (
                not python.export_names or python.export_names.isdisjoint(_import_names(text))
            ):
                continue
            if not fits:
                result.surfaces_excluded.append(
                    f"{location}: source file is larger than the syntax-bytes limit; "
                    "declarations in it were not read"
                )
                continue
            python.add(location, text)
