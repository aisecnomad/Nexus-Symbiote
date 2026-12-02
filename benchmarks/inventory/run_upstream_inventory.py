"""Measure static MCP tool recall against labels published by upstream maintainers."""

from __future__ import annotations

import argparse
import hashlib
import json
import platform
import shutil
import subprocess
import tarfile
import tempfile
from collections import Counter
from pathlib import Path

from evidence import materials
from run_inventory import DIRECTORY, label_bounds, score_tools

import nexus_symbiote
from nexus_symbiote.core.models import ToolComponent
from nexus_symbiote.modes import Mode, enforce
from nexus_symbiote.scanners.mcp import MCPScanner

MANIFEST = DIRECTORY / "upstream-manifest.json"
COUNT_KEYS = ("tp", "fp", "tn", "fn", "unknown_positive_labels", "unknown_negative_labels")


def scan_snapshot(snapshot: Path, revision: str, paths: list[str]):
    """Read tracked source bytes at the pinned revision without checking out or running it."""
    git = shutil.which("git")
    if git is None:
        raise RuntimeError("Git is required to read the pinned snapshots")
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory) / "source"
        root.mkdir()
        archive_path = root.parent / "source.tar"
        with archive_path.open("wb") as output:
            # Revisions and paths come from the checked-in manifest. The built-in tar
            # format reads Git objects and does not invoke any programs from the repo.
            subprocess.run(  # noqa: S603
                [git, "-C", str(snapshot), "archive", "--format=tar", revision, "--", *paths],
                stdout=output,
                check=True,
                timeout=60,
            )
        with tarfile.open(archive_path) as archive:
            archive.extractall(root, filter="data")
        with enforce(Mode.OFFLINE):
            return MCPScanner().scan(root)


def run(snapshots: Path) -> dict:
    manifest_bytes = MANIFEST.read_bytes()
    manifest = json.loads(manifest_bytes)
    totals: Counter[str] = Counter()
    rows = []
    for case in manifest["cases"]:
        result = scan_snapshot(snapshots / case["id"], case["revision"], case["paths"])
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
                "case": case["id"],
                "revision": case["revision"],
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
