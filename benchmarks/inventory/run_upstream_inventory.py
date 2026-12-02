"""Measure static MCP tool recall against labels published by upstream maintainers."""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import platform
import re
import shutil
import subprocess
import tarfile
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
MAX_ARCHIVE_MEMBERS = 4096
MAX_ARCHIVE_BYTES = 64 * 1024 * 1024
# Includes tar headers and padding, in addition to the extracted source bytes.
MAX_TAR_BYTES = 80 * 1024 * 1024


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


def _extract_bounded_tar(raw: bytes, root: Path) -> None:
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as archive:
        members = []
        total_bytes = 0
        for member in archive:
            if len(members) == MAX_ARCHIVE_MEMBERS:
                raise ValueError(f"Archive exceeds {MAX_ARCHIVE_MEMBERS} member limit")
            members.append(member)
            if member.size < 0:
                raise ValueError(f"Negative tar member size: {member.name!r}")
            total_bytes += member.size
            if total_bytes > MAX_ARCHIVE_BYTES:
                raise ValueError(f"Archive exceeds {MAX_ARCHIVE_BYTES} byte extraction limit")
        archive.extractall(root, members=members, filter="data")


def scan_snapshot(snapshot: Path, revision: str, paths: list[str]) -> ScanResult:
    """Read tracked source bytes at the pinned revision without checking out or running it."""
    if not _HEX_REVISION.fullmatch(revision):
        raise ValueError(f"Revision must be a 40-char lowercase hex SHA: {revision!r}")
    git = shutil.which("git")
    if git is None:
        raise RuntimeError("Git is required to read the pinned snapshots")
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory) / "source"
        root.mkdir()
        args = [git, "--git-dir", str(snapshot), "archive", "--format=tar", revision, "--", *paths]
        with subprocess.Popen(args, stdout=subprocess.PIPE) as process:  # noqa: S603
            assert process.stdout is not None
            deadline = Timer(60, process.kill)
            deadline.start()
            try:
                raw = process.stdout.read(MAX_TAR_BYTES + 1)
                if len(raw) > MAX_TAR_BYTES:
                    raise ValueError(f"Archive exceeds {MAX_TAR_BYTES} byte staging limit")
                if status := process.wait():
                    raise subprocess.CalledProcessError(status, args)
            finally:
                process.kill()
                deadline.cancel()
                deadline.join()
        _extract_bounded_tar(raw, root)
        with enforce(Mode.OFFLINE):
            return MCPScanner().scan(root)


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
        result = scan_snapshot(snapshots / case_id, revision, paths)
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
        "scope": "documented names in four pinned MCP tool surfaces",
        "manifest_sha256": hashlib.sha256(manifest_bytes).hexdigest(),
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
