"""Measure static MCP tool recall against labels taken from pinned upstream sources."""

from __future__ import annotations

import argparse
import hashlib
import json
import platform
import re
import shutil
import subprocess
import tempfile
from collections import Counter
from pathlib import Path, PurePosixPath
from threading import Timer
from typing import Any

from evidence import materials
from run_inventory import DIRECTORY, label_bounds, score_tools

import nexus_symbiote
from nexus_symbiote.core.hashing import parse_json_strict
from nexus_symbiote.core.models import ToolComponent
from nexus_symbiote.modes import Mode, enforce
from nexus_symbiote.scanners.base import ScanResult
from nexus_symbiote.scanners.mcp import MCPScanner

MANIFEST = DIRECTORY / "upstream-manifest.json"
COUNT_KEYS = ("tp", "fp", "tn", "fn", "unknown_positive_labels", "unknown_negative_labels")
_HEX_REVISION = re.compile(r"^[0-9a-f]{40}$")
_SAFE_CASE_ID = re.compile(r"^[A-Za-z0-9._-]+$")
MAX_SNAPSHOT_FILES = 4096
MAX_SNAPSHOT_BYTES = 64 * 1024 * 1024
MAX_GIT_OUTPUT_BYTES = 4 * 1024 * 1024
HARNESS = ("run_upstream_inventory.py", "run_inventory.py")
_TREE_ENTRY = re.compile(
    rb"(?P<mode>100644|100755) blob (?P<oid>[0-9a-f]{40}) +(?P<size>[0-9]+)\t(?P<path>.+)",
    re.DOTALL,
)


def _validate_case(case: dict[str, Any]) -> tuple[str, str, list[str]]:
    case_id = case.get("id")
    revision = case.get("revision")
    paths = case.get("paths")
    if (
        not isinstance(case_id, str)
        or not _SAFE_CASE_ID.fullmatch(case_id)
        or case_id in {".", ".."}
    ):
        raise ValueError(f"Invalid manifest case id: {case_id!r}")
    if not isinstance(revision, str) or not _HEX_REVISION.fullmatch(revision):
        raise ValueError(f"Manifest revision must be a 40-char lowercase hex SHA: {revision!r}")
    if not isinstance(paths, list) or not paths or not all(isinstance(p, str) for p in paths):
        raise ValueError(f"Invalid manifest paths for case {case_id!r}")
    for rel in paths:
        parsed = PurePosixPath(rel)
        if not rel or parsed.is_absolute() or ".." in parsed.parts or rel.startswith("-"):
            raise ValueError(f"Unsafe manifest path {rel!r} in case {case_id!r}")
    for field in ("tools", "decoys"):
        labels = case.get(field)
        if not isinstance(labels, list) or not all(
            isinstance(name, str) and name.strip() for name in labels
        ):
            raise ValueError(f"Invalid {field} labels for case {case_id!r}")
    return case_id, revision, list(paths)


def _git(snapshot: Path, *args: str, feed: bytes = b"", limit: int) -> bytes:
    """Run Git on a bare snapshot without replace refs; read at most ``limit`` bytes."""
    git = shutil.which("git")
    if git is None:
        raise RuntimeError("Git is required to read the pinned snapshots")
    command = [git, "--no-replace-objects", "--literal-pathspecs", "--git-dir", str(snapshot)]
    command.extend(args)
    with tempfile.TemporaryFile() as stdin:
        stdin.write(feed)
        stdin.seek(0)
        with subprocess.Popen(command, stdin=stdin, stdout=subprocess.PIPE) as process:  # noqa: S603
            assert process.stdout is not None
            deadline = Timer(60, process.kill)
            deadline.start()
            try:
                raw = process.stdout.read(limit + 1)
                if len(raw) > limit:
                    raise ValueError(f"Git output exceeds {limit} byte staging limit")
                if status := process.wait():
                    raise subprocess.CalledProcessError(status, command)
            finally:
                process.kill()
                deadline.cancel()
                deadline.join()
    return raw


def _listing(snapshot: Path, revision: str, paths: list[str]) -> list[tuple[str, str, int]]:
    """List the regular files under the manifest paths as (path, blob id, size)."""
    raw = _git(
        snapshot,
        "ls-tree",
        "-r",
        "-l",
        "-z",
        "--full-tree",
        revision,
        "--",
        *paths,
        limit=MAX_GIT_OUTPUT_BYTES,
    )
    entries: list[tuple[str, str, int]] = []
    for record in raw.split(b"\0")[:-1]:
        match = _TREE_ENTRY.fullmatch(record)
        if match is None:
            raise ValueError(f"Unsupported tree entry in snapshot: {record[:200]!r}")
        path = match["path"].decode("utf-8")
        if any(part in {"", ".", ".."} for part in path.split("/")):
            raise ValueError(f"Unsafe tree path in snapshot: {path!r}")
        entries.append((path, match["oid"].decode("ascii"), int(match["size"])))
        if len(entries) > MAX_SNAPSHOT_FILES:
            raise ValueError(f"Snapshot exceeds {MAX_SNAPSHOT_FILES} file limit")
    for rel in paths:
        if not any(path == rel or path.startswith(rel + "/") for path, _, _ in entries):
            raise ValueError(f"Manifest path {rel!r} has no files at {revision}")
    if sum(size for _, _, size in entries) > MAX_SNAPSHOT_BYTES:
        raise ValueError(f"Snapshot exceeds {MAX_SNAPSHOT_BYTES} byte extraction limit")
    return entries


def materialize(snapshot: Path, revision: str, paths: list[str], root: Path) -> dict[str, Any]:
    """Write the blobs under ``paths`` at ``revision`` to ``root`` and bind them.

    Blobs are read with ``cat-file``, so no attributes, filters or replace refs apply,
    and each blob must hash to its tree entry's object id.
    """
    if not _HEX_REVISION.fullmatch(revision):
        raise ValueError(f"Revision must be a 40-char lowercase hex SHA: {revision!r}")
    resolved = _git(
        snapshot, "rev-parse", f"{revision}^{{commit}}", f"{revision}^{{tree}}", limit=128
    ).split()
    if len(resolved) != 2 or resolved[0].decode("ascii") != revision:
        raise ValueError(f"Snapshot does not hold commit {revision}")
    entries = _listing(snapshot, revision, paths)
    feed = b"".join(oid.encode("ascii") + b"\n" for _, oid, _ in entries)
    raw = _git(
        snapshot,
        "cat-file",
        "--batch",
        feed=feed,
        limit=sum(size for _, _, size in entries) + 128 * len(entries),
    )
    digests: dict[str, str] = {}
    offset = 0
    for path, oid, size in entries:
        header_end = raw.index(b"\n", offset)
        if raw[offset:header_end] != f"{oid} blob {size}".encode("ascii"):
            raise ValueError(f"Snapshot object for {path!r} does not match its tree entry")
        data = raw[header_end + 1 : header_end + 1 + size]
        offset = header_end + 2 + size
        framed = b"blob %d\0" % len(data) + data
        if len(data) != size or hashlib.sha1(framed, usedforsecurity=False).hexdigest() != oid:
            raise ValueError(f"Snapshot blob for {path!r} does not hash to {oid}")
        target = root.joinpath(*path.split("/"))
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
        digests[path] = hashlib.sha256(data).hexdigest()
    if offset != len(raw):
        raise ValueError("Unexpected trailing Git output while reading the snapshot")
    listing = json.dumps(digests, sort_keys=True, separators=(",", ":")).encode()
    return {
        "tree": resolved[1].decode("ascii"),
        "files": len(digests),
        "bytes": sum(size for _, _, size in entries),
        "sha256": hashlib.sha256(listing).hexdigest(),
    }


def scan_snapshot(
    snapshot: Path, revision: str, paths: list[str]
) -> tuple[ScanResult, dict[str, Any]]:
    """Scan the tracked source bytes at the pinned revision without checking out or running it."""
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory) / "source"
        root.mkdir()
        binding = materialize(snapshot, revision, paths, root)
        with enforce(Mode.OFFLINE):
            return MCPScanner().scan(root), binding


def run(snapshots: Path, *, manifest_path: Path = MANIFEST) -> dict[str, Any]:
    manifest_bytes = manifest_path.read_bytes()
    manifest = parse_json_strict(manifest_bytes)
    if not isinstance(manifest, dict) or not isinstance(manifest.get("cases"), list):
        raise ValueError("Upstream manifest must be a JSON object with a cases list")
    totals: Counter[str] = Counter()
    rows: list[dict[str, Any]] = []
    case_ids: set[str] = set()
    for case in manifest["cases"]:
        if not isinstance(case, dict):
            raise ValueError("Each upstream manifest case must be a JSON object")
        case_id, revision, paths = _validate_case(case)
        if case_id in case_ids:
            raise ValueError(f"Duplicate manifest case id: {case_id!r}")
        case_ids.add(case_id)
        result, snapshot = scan_snapshot(snapshots / case_id, revision, paths)
        predicted = {item.name for item in result.components if isinstance(item, ToolComponent)}
        failures = sorted(result.scan_failures)
        exclusions = sorted(result.surfaces_excluded)
        counts = score_tools(
            predicted,
            case["tools"],
            case["decoys"],
            collection_incomplete=bool(failures or exclusions),
        )
        totals.update({key: counts[key] for key in COUNT_KEYS})
        rows.append(
            {
                "case": case_id,
                "revision": revision,
                "snapshot": snapshot,
                "expected_not_found": sorted(set(case["tools"]) - predicted),
                "explicit_decoys_reported": sorted(set(case["decoys"]) & predicted),
                "counts": counts,
                "label_bounds": label_bounds(counts),
                "coverage_gaps": exclusions,
                "collection_failures": failures,
            }
        )
    package_materials = {
        key: value for key, value in materials().items() if key.startswith("package/")
    }
    return {
        "scope": "labelled tool names in four pinned MCP tool surfaces",
        "manifest_sha256": hashlib.sha256(manifest_bytes).hexdigest(),
        "harness_sha256": {
            name: hashlib.sha256((DIRECTORY / name).read_bytes()).hexdigest() for name in HARNESS
        },
        "scanner_version": nexus_symbiote.__version__,
        "scanner_materials_sha256": hashlib.sha256(
            json.dumps(package_materials, sort_keys=True).encode()
        ).hexdigest(),
        "python": platform.python_version(),
        "counts": {key: totals[key] for key in COUNT_KEYS},
        "label_bounds": label_bounds(totals),
        "unlabeled_predictions": sum(len(row["counts"]["unexpected_unlabeled"]) for row in rows),
        "cases": rows,
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "snapshots", type=Path, help="Directory containing the pre-fetched Git repositories"
    )
    args = parser.parse_args()
    print(json.dumps(run(args.snapshots), indent=2))
