"""Gate the four pinned upstream MCP cases, separate from the synthetic corpus."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
from importlib.metadata import PackageNotFoundError, distribution
from pathlib import Path
from typing import Any

if __name__ == "__main__" and sys.flags.isolated:
    # -I omits the harness directory. Import sibling runners, never checkout src.
    sys.path.insert(0, str(Path(__file__).resolve().parent))

from run_upstream_inventory import MANIFEST, run

import nexus_symbiote
from nexus_symbiote.utils.files import write_output_file

# Bind the allowlist, labels and revisions *before* a repository is contacted.
MANIFEST_DIGEST = "0e5412c559a886afb31d8d77367bf1c084b5bc9a7f9de690da382137f7381fde"
SNAPSHOTS = {
    "mcp-time": "e41b2aa972d5e21f0c58713299bf660e10928af9f6dbbe80239ee79c5bc46c9d",
    "aws-documentation": "7444d62cf3b046d1c5f3dc5e3d050e3782e05a730f2008aeec4469023e02b095",
    "gcp-cloud-run": "193f9f1a3d9e7fbc3866f985c0cdb296e370f2a77ec86712d904ff4c159fa0eb",
    "github-context": "823dde07d2a12ee65022849459c3608fcb044f1f37697598481b15e366933656",
}


def cases() -> list[dict[str, Any]]:
    data = MANIFEST.read_bytes()
    if hashlib.sha256(data).hexdigest() != MANIFEST_DIGEST:
        raise ValueError("Review the changed inventory manifest before fetching or scoring")
    return json.loads(data)["cases"]


def fetch(directory: Path) -> None:
    """Stage public commits with no working tree, persisted credentials or submodules."""
    git = shutil.which("git")
    if not git:
        raise RuntimeError("git unavailable")
    env = {
        "PATH": os.defpath,
        "HOME": str(directory),
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_ALLOW_PROTOCOL": "https",
    }
    for case in cases():
        root = directory / case["id"]
        for args in (
            ["init", "--quiet", "--bare", str(root)],
            [
                "--git-dir",
                str(root),
                "-c",
                "http.followRedirects=false",
                "-c",
                "fetch.fsckObjects=true",
                "fetch",
                "--quiet",
                "--no-tags",
                "--depth=1",
                "--no-recurse-submodules",
                f"https://github.com/{case['repository']}.git",
                case["revision"],
            ],
        ):
            subprocess.run(  # noqa: S603 - reviewed manifest digest, explicit HTTPS only
                [git, *args],
                cwd=directory,
                env=env,
                check=True,
                timeout=120,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )


def _exact_counts(actual: object, expected: dict[str, int]) -> bool:
    # JSON booleans and fractional counts must not compare equal to integers.
    return (
        isinstance(actual, dict)
        and actual == expected
        and all(type(value) is int for value in actual.values())
    )


def verify(result: dict[str, Any]) -> list[str]:
    """Every labelled observation must be accounted for on the exact reviewed bytes."""
    expected = cases()
    rows = result["cases"]
    if result["manifest_sha256"] != MANIFEST_DIGEST or len(rows) != len(expected):
        raise ValueError("upstream case set changed")
    failures = []
    totals = dict.fromkeys(
        ("tp", "tn", "fp", "fn", "unknown_positive_labels", "unknown_negative_labels"), 0
    )
    for case, row in zip(expected, rows, strict=True):
        key = case["id"]
        if (
            row["case"] != key
            or row["revision"] != case["revision"]
            or row["snapshot"]["sha256"] != SNAPSHOTS[key]
        ):
            raise ValueError(f"{key}: source identity changed")
        wanted = {
            "tp": len(case["tools"]),
            "tn": len(case["decoys"]),
            "fp": 0,
            "fn": 0,
            "unknown_positive_labels": 0,
            "unknown_negative_labels": 0,
        }
        for name, count in wanted.items():
            totals[name] += count
        counts = dict(row["counts"])
        if (
            counts.pop("unexpected_unlabeled", None) != []
            or not _exact_counts(counts, wanted)
            or row["collection_failures"] != []
            or row["expected_not_found"] != []
            or row["explicit_decoys_reported"] != []
        ):
            failures.append(key)
    if (
        not _exact_counts(result["counts"], totals)
        or type(result["unlabeled_predictions"]) is not int
        or result["unlabeled_predictions"] != 0
    ):
        failures.append("aggregate")
    return failures


def installed() -> bool:
    if not sys.flags.isolated or not nexus_symbiote.__file__:
        return False
    try:
        package = distribution("nexus-symbiote")
    except PackageNotFoundError:
        return False
    module = Path(nexus_symbiote.__file__).resolve()
    return (
        not module.is_relative_to(Path(__file__).resolve().parents[2] / "src")
        and module == Path(str(package.locate_file("nexus_symbiote/__init__.py"))).resolve()
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument(
        "--fetch", action="store_true", help="Fetch the pinned public GitHub revisions"
    )
    group.add_argument("--snapshots", type=Path, help="Use pre-fetched bare repositories offline")
    parser.add_argument("--installed", action="store_true")
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args(argv)
    if args.installed and not installed():
        parser.error(
            "--installed requires isolated Python and a package installed in this environment"
        )
    stage = "manifest"
    try:
        cases()
        with tempfile.TemporaryDirectory() as temp:
            if args.fetch:
                stage = "fetch"
                snapshots = Path(temp).resolve()
                fetch(snapshots)
            else:
                snapshots = args.snapshots
            stage = "collection"
            result = run(snapshots)
        stage = "verification"
        failures = verify(result)
        report = {"passed": not failures, "failed_cases": failures, "result": result}
        if failures:
            print("Upstream inventory failed on " + ", ".join(failures), file=sys.stderr)
    except (
        KeyError,
        TypeError,
        OSError,
        ValueError,
        RuntimeError,
        subprocess.SubprocessError,
    ) as exc:
        # Preserve a failed run for the evidence upload, without copying source or paths.
        report = {"passed": False, "failed_stage": stage, "error_type": type(exc).__name__}
        print(f"Upstream inventory failed during {stage} ({type(exc).__name__})", file=sys.stderr)
    write_output_file(
        args.out, json.dumps(report, indent=2, sort_keys=True, allow_nan=False) + "\n"
    )
    return int(not report["passed"])


if __name__ == "__main__":
    raise SystemExit(main())
