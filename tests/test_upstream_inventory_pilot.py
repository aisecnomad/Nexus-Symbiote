"""Offline regression tests for the upstream-labelled MCP inventory pilot."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
INVENTORY_DIR = ROOT / "benchmarks" / "inventory"


def _load_runner(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.syspath_prepend(str(INVENTORY_DIR))
    spec = importlib.util.spec_from_file_location(
        "run_upstream_inventory_test", INVENTORY_DIR / "run_upstream_inventory.py"
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def test_committed_upstream_manifest_and_results_are_consistent() -> None:
    manifest_bytes = (INVENTORY_DIR / "upstream-manifest.json").read_bytes()
    manifest = json.loads(manifest_bytes)
    results = json.loads((INVENTORY_DIR / "upstream-results-v1.json").read_text(encoding="utf-8"))

    assert results["manifest_sha256"] == hashlib.sha256(manifest_bytes).hexdigest()
    assert len(manifest["cases"]) == len(results["cases"]) == 4
    for case in manifest["cases"]:
        assert set(case["tools"]).isdisjoint(case["decoys"])
        assert len(case["revision"]) == 40
    assert results["counts"]["tp"] == sum(row["counts"]["tp"] for row in results["cases"])
    assert results["counts"]["fn"] == sum(row["counts"]["fn"] for row in results["cases"])


def test_scan_snapshot_works_under_explicit_bare_repository_and_validates_manifest(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    git = shutil.which("git")
    assert git is not None
    runner = _load_runner(monkeypatch)

    work = tmp_path / "work"
    work.mkdir()
    (work / "server.py").write_text(
        'from mcp.server.fastmcp import FastMCP\nmcp = FastMCP("demo")\n'
        '@mcp.tool()\ndef ping() -> str:\n    return "ok"\n',
        encoding="utf-8",
    )
    env = {
        **os.environ,
        "GIT_AUTHOR_NAME": "Test",
        "GIT_AUTHOR_EMAIL": "test@example.com",
        "GIT_COMMITTER_NAME": "Test",
        "GIT_COMMITTER_EMAIL": "test@example.com",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": str(tmp_path / "empty.gitconfig"),
    }
    (tmp_path / "empty.gitconfig").write_text(
        "[safe]\n\tbareRepository = explicit\n", encoding="utf-8"
    )

    subprocess.run([git, "init", str(work)], check=True, env=env, timeout=30)  # noqa: S603
    subprocess.run([git, "-C", str(work), "add", "server.py"], check=True, env=env, timeout=30)  # noqa: S603
    subprocess.run([git, "-C", str(work), "commit", "-m", "init"], check=True, env=env, timeout=30)  # noqa: S603
    rev = subprocess.run(  # noqa: S603
        [git, "-C", str(work), "rev-parse", "HEAD"],
        check=True,
        capture_output=True,
        text=True,
        env=env,
        timeout=30,
    ).stdout.strip()

    snapshots = tmp_path / "snapshots"
    bare = snapshots / "demo-case"
    subprocess.run([git, "clone", "--bare", str(work), str(bare)], check=True, env=env, timeout=30)  # noqa: S603

    monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", str(tmp_path / "empty.gitconfig"))
    manifest_file = tmp_path / "manifest.json"
    manifest_file.write_text(
        json.dumps(
            {
                "cases": [
                    {
                        "id": "demo-case",
                        "revision": rev,
                        "paths": ["server.py"],
                        "tools": ["ping"],
                        "decoys": ["not_a_tool"],
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    report = runner.run(snapshots, manifest_path=manifest_file)
    assert report["counts"]["tp"] == 1
    assert report["counts"]["tn"] == 1
    assert report["counts"]["fp"] == 0
    assert report["counts"]["fn"] == 0

    case = json.loads(manifest_file.read_text())["cases"][0]
    for field, value in (("tools", "ping"), ("decoys", [42]), ("tools", [""])):
        with pytest.raises(ValueError, match="labels"):
            runner._validate_case({**case, field: value})
    manifest_file.write_text(json.dumps({"cases": [case, case]}), encoding="utf-8")
    with pytest.raises(ValueError, match="Duplicate manifest case"):
        runner.run(snapshots, manifest_path=manifest_file)

    for limit, message in (
        ("MAX_TAR_BYTES", "staging limit"),
        ("MAX_ARCHIVE_MEMBERS", "member limit"),
        ("MAX_ARCHIVE_BYTES", "extraction limit"),
    ):
        with monkeypatch.context() as patch:
            patch.setattr(runner, limit, 0)
            with pytest.raises(ValueError, match=message):
                runner.scan_snapshot(bare, rev, ["server.py"])

    for bad_case in (
        {"id": "../escape", "revision": rev, "paths": ["server.py"]},
        {"id": "demo", "revision": "--exec=evil", "paths": ["server.py"]},
        {"id": "demo", "revision": rev, "paths": ["../escape.py"]},
    ):
        with pytest.raises(ValueError):
            runner._validate_case(bad_case)
