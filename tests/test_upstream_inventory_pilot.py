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

from nexus_symbiote import modes
from nexus_symbiote.core.models import ToolComponent
from nexus_symbiote.scanners.base import ScanResult

ROOT = Path(__file__).resolve().parents[1]
INVENTORY_DIR = ROOT / "benchmarks" / "inventory"
SERVER = (
    'from mcp.server.fastmcp import FastMCP\nmcp = FastMCP("demo")\n'
    '@mcp.tool()\ndef ping() -> str:\n    return "ok"\n'
)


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


def _git(env: dict[str, str], *args: str, feed: str | None = None) -> str:
    git = shutil.which("git")
    assert git is not None
    return subprocess.run(  # noqa: S603
        [git, *args], check=True, capture_output=True, text=True, env=env, input=feed, timeout=30
    ).stdout.strip()


def _snapshot(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, files: dict[str, str]
) -> tuple[Path, str, dict[str, str]]:
    """Commit ``files`` and clone them into ``snapshots/demo-case`` as a bare repository."""
    config = tmp_path / "empty.gitconfig"
    config.write_text("[safe]\n\tbareRepository = explicit\n", encoding="utf-8")
    env = {
        **os.environ,
        "GIT_AUTHOR_NAME": "Test",
        "GIT_AUTHOR_EMAIL": "test@example.com",
        "GIT_COMMITTER_NAME": "Test",
        "GIT_COMMITTER_EMAIL": "test@example.com",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": str(config),
    }
    monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", str(config))
    work = tmp_path / "work"
    for name, text in files.items():
        (work / name).parent.mkdir(parents=True, exist_ok=True)
        (work / name).write_text(text, encoding="utf-8")
    _git(env, "init", "-q", str(work))
    _git(env, "-C", str(work), "add", "-A")
    _git(env, "-C", str(work), "commit", "-q", "-m", "init")
    rev = _git(env, "-C", str(work), "rev-parse", "HEAD")
    bare = tmp_path / "snapshots" / "demo-case"
    _git(env, "clone", "-q", "--bare", str(work), str(bare))
    return bare, rev, env


def _manifest(tmp_path: Path, rev: str, **overrides: object) -> Path:
    case = {
        "id": "demo-case",
        "revision": rev,
        "paths": ["server.py"],
        "tools": ["ping"],
        "decoys": ["not_a_tool"],
        **overrides,
    }
    path = tmp_path / "manifest.json"
    path.write_text(json.dumps({"cases": [case]}), encoding="utf-8")
    return path


def test_committed_upstream_manifest_and_results_are_consistent(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    runner = _load_runner(monkeypatch)
    manifest_bytes = (INVENTORY_DIR / "upstream-manifest.json").read_bytes()
    manifest = json.loads(manifest_bytes)
    results = json.loads((INVENTORY_DIR / "upstream-results-v1.json").read_text(encoding="utf-8"))

    assert results["manifest_sha256"] == hashlib.sha256(manifest_bytes).hexdigest()
    assert [case["id"] for case in manifest["cases"]] == [row["case"] for row in results["cases"]]
    for case, row in zip(manifest["cases"], results["cases"], strict=True):
        runner._validate_case(case)
        assert set(case["tools"]).isdisjoint(case["decoys"])
        assert row["revision"] == case["revision"]
        assert set(row["expected_not_found"]) <= set(case["tools"])
        counts = row["counts"]
        assert counts["tp"] + counts["fn"] + counts["unknown_positive_labels"] == len(case["tools"])
        assert counts["tn"] + counts["fp"] + counts["unknown_negative_labels"] == len(
            case["decoys"]
        )
        assert counts["tp"] == len(case["tools"]) - len(row["expected_not_found"])
        assert row["label_bounds"] == runner.label_bounds(counts)
        assert len(row["snapshot"]["tree"]) == 40 and len(row["snapshot"]["sha256"]) == 64
    for key in runner.COUNT_KEYS:
        assert results["counts"][key] == sum(row["counts"][key] for row in results["cases"])
    assert results["label_bounds"] == runner.label_bounds(results["counts"])


def test_cloud_run_labels_are_the_registered_tool_names() -> None:
    manifest = json.loads((INVENTORY_DIR / "upstream-manifest.json").read_text(encoding="utf-8"))
    case = next(case for case in manifest["cases"] if case["id"] == "gcp-cloud-run")
    assert sorted(case["tools"]) == [
        "create_project",
        "deploy_container_image",
        "deploy_file_contents",
        "deploy_local_folder",
        "get_service",
        "get_service_log",
        "list_projects",
        "list_services",
    ]
    assert "deploy-file-contents" in case["label_note"]


def test_scan_snapshot_works_under_explicit_bare_repository_and_validates_manifest(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    runner = _load_runner(monkeypatch)
    bare, rev, _ = _snapshot(tmp_path, monkeypatch, {"server.py": SERVER})
    manifest_file = _manifest(tmp_path, rev)
    report = runner.run(bare.parent, manifest_path=manifest_file)
    assert report["manifest_sha256"] == hashlib.sha256(manifest_file.read_bytes()).hexdigest()
    assert report["harness_sha256"] == {
        name: hashlib.sha256((INVENTORY_DIR / name).read_bytes()).hexdigest()
        for name in ("run_upstream_inventory.py", "run_inventory.py")
    }
    assert report["counts"] == {
        "tp": 1,
        "fp": 0,
        "tn": 1,
        "fn": 0,
        "unknown_positive_labels": 0,
        "unknown_negative_labels": 0,
    }
    listing = json.dumps(
        {"server.py": hashlib.sha256(SERVER.encode()).hexdigest()},
        sort_keys=True,
        separators=(",", ":"),
    )
    assert report["cases"][0]["snapshot"] == {
        "tree": _git(dict(os.environ), "--git-dir", str(bare), "rev-parse", f"{rev}^{{tree}}"),
        "files": 1,
        "bytes": len(SERVER),
        "sha256": hashlib.sha256(listing.encode()).hexdigest(),
    }

    case = json.loads(manifest_file.read_text())["cases"][0]
    for field, value in (("tools", "ping"), ("decoys", [42]), ("tools", [""])):
        with pytest.raises(ValueError, match="labels"):
            runner._validate_case({**case, field: value})
    manifest_file.write_text(json.dumps({"cases": [case, case]}), encoding="utf-8")
    with pytest.raises(ValueError, match="Duplicate manifest case"):
        runner.run(bare.parent, manifest_path=manifest_file)

    for limit, message in (
        ("MAX_GIT_OUTPUT_BYTES", "staging limit"),
        ("MAX_SNAPSHOT_FILES", "file limit"),
        ("MAX_SNAPSHOT_BYTES", "extraction limit"),
    ):
        with monkeypatch.context() as patch:
            patch.setattr(runner, limit, 0)
            with pytest.raises(ValueError, match=message):
                runner.scan_snapshot(bare, rev, ["server.py"])


@pytest.mark.parametrize(
    "bad_case",
    [
        {"id": "../escape"},
        {"id": "a/b"},
        {"id": ".."},
        {"id": ""},
        {"id": 7},
        {"revision": "--exec=evil"},
        {"revision": "HEAD"},
        {"revision": "A" * 40},
        {"revision": "a" * 39},
        {"paths": ["../escape.py"]},
        {"paths": ["/etc/passwd"]},
        {"paths": ["-n"]},
        {"paths": [""]},
        {"paths": []},
        {"paths": "server.py"},
    ],
)
def test_validate_case_rejects_unsafe_ids_revisions_and_paths(
    monkeypatch: pytest.MonkeyPatch, bad_case: dict[str, object]
) -> None:
    runner = _load_runner(monkeypatch)
    case = {
        "id": "demo",
        "revision": "a" * 40,
        "paths": ["server.py"],
        "tools": ["ping"],
        "decoys": [],
    }
    runner._validate_case(case)
    with pytest.raises(ValueError):
        runner._validate_case({**case, **bad_case})


def test_snapshot_reads_the_pinned_blobs_despite_replace_refs_and_attributes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    runner = _load_runner(monkeypatch)
    bare, rev, env = _snapshot(
        tmp_path,
        monkeypatch,
        {"server.py": SERVER, ".gitattributes": "*.py export-ignore export-subst\n"},
    )
    blob = _git(env, "--git-dir", str(bare), "rev-parse", f"{rev}:server.py")
    swapped = _git(
        env,
        "--git-dir",
        str(bare),
        "hash-object",
        "-w",
        "--stdin",
        feed=SERVER.replace("ping", "pong"),
    )
    _git(env, "--git-dir", str(bare), "replace", blob, swapped)
    assert "pong" in _git(env, "--git-dir", str(bare), "cat-file", "-p", blob)

    report = runner.run(bare.parent, manifest_path=_manifest(tmp_path, rev))
    assert report["counts"]["tp"] == 1
    assert report["cases"][0]["counts"]["unexpected_unlabeled"] == []


def test_snapshot_rejects_missing_objects_paths_and_non_commit_revisions(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    runner = _load_runner(monkeypatch)
    bare, rev, env = _snapshot(tmp_path, monkeypatch, {"server.py": SERVER, "docs/a.md": "a\n"})
    with pytest.raises(subprocess.CalledProcessError):
        runner._git(bare, "cat-file", "-e", "0" * 40, limit=100)
    with pytest.raises(subprocess.CalledProcessError):
        runner.scan_snapshot(bare, "0" * 40, ["server.py"])
    with pytest.raises(ValueError, match="40-char"):
        runner.scan_snapshot(bare, "HEAD", ["server.py"])
    with pytest.raises(ValueError, match="no files"):
        runner.scan_snapshot(bare, rev, ["server.py", "missing.py"])
    with pytest.raises(ValueError, match="no files"):
        runner.scan_snapshot(bare, rev, ["docs/a"])

    _git(env, "--git-dir", str(bare), "tag", "-a", "-m", "tag", "pinned", rev)
    tag = _git(env, "--git-dir", str(bare), "rev-parse", "pinned")
    assert tag != rev
    with pytest.raises(ValueError, match="does not hold commit"):
        runner.scan_snapshot(bare, tag, ["server.py"])
    tree = _git(env, "--git-dir", str(bare), "rev-parse", f"{rev}^{{tree}}")
    with pytest.raises(subprocess.CalledProcessError):
        runner.scan_snapshot(bare, tree, ["server.py"])


@pytest.mark.parametrize(
    ("command", "old", "new", "message"),
    [
        ("cat-file", b"ping", b"pong", "does not hash"),
        ("cat-file", b" blob ", b" tree ", "does not match its tree entry"),
        ("cat-file", b'ok"\n\n', b'ok"\n\njunk', "trailing"),
        ("ls-tree", b"\tserver.py", b"\t../server.py", "Unsafe tree path"),
    ],
)
def test_snapshot_rejects_git_output_that_does_not_match_the_tree(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    command: str,
    old: bytes,
    new: bytes,
    message: str,
) -> None:
    runner = _load_runner(monkeypatch)
    bare, rev, _ = _snapshot(tmp_path, monkeypatch, {"server.py": SERVER})
    real_git = runner._git

    def tampered(snapshot: Path, *args: str, **kwargs: object) -> bytes:
        raw = real_git(snapshot, *args, **kwargs)
        if args[0] != command:
            return raw
        assert old in raw
        return raw.replace(old, new)

    monkeypatch.setattr(runner, "_git", tampered)
    with pytest.raises(ValueError, match=message):
        runner.scan_snapshot(bare, rev, ["server.py"])


def test_manifest_paths_are_literal_not_pathspec_magic(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    runner = _load_runner(monkeypatch)
    bare, rev, _ = _snapshot(tmp_path, monkeypatch, {":(top)server.py": SERVER})
    result, binding = runner.scan_snapshot(bare, rev, [":(top)server.py"])
    assert binding["files"] == 1
    assert {item.name for item in result.components if isinstance(item, ToolComponent)} == {"ping"}


def test_symlinks_and_submodules_are_not_silently_skipped(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    runner = _load_runner(monkeypatch)
    bare, rev, env = _snapshot(tmp_path, monkeypatch, {"server.py": SERVER})
    (tmp_path / "work" / "link.py").symlink_to("server.py")
    _git(env, "-C", str(tmp_path / "work"), "add", "link.py")
    _git(env, "-C", str(tmp_path / "work"), "commit", "-q", "-m", "link")
    linked = _git(env, "-C", str(tmp_path / "work"), "rev-parse", "HEAD")
    _git(env, "--git-dir", str(bare), "fetch", "-q", str(tmp_path / "work"), linked)
    runner.scan_snapshot(bare, rev, ["server.py"])
    with pytest.raises(ValueError, match="Unsupported tree entry"):
        runner.scan_snapshot(bare, linked, ["link.py"])


@pytest.mark.parametrize("field", ["surfaces_excluded", "scan_failures"])
def test_coverage_gaps_make_unobserved_labels_unknown_inside_the_offline_guard(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, field: str
) -> None:
    runner = _load_runner(monkeypatch)
    bare, rev, _ = _snapshot(tmp_path, monkeypatch, {"server.py": SERVER})
    seen: list[object] = []

    class Scanner:
        def scan(self, root: Path) -> ScanResult:
            seen.append(modes.current())
            assert (root / "server.py").read_text(encoding="utf-8") == SERVER
            ping = ToolComponent(name="ping", version="1", bom_ref="tool:ping")
            return ScanResult(scanner_name="mcp", components=[ping], **{field: ["server.py"]})

    monkeypatch.setattr(runner, "MCPScanner", Scanner)
    manifest = _manifest(tmp_path, rev, tools=["ping", "pong"], decoys=["nope"])
    report = runner.run(bare.parent, manifest_path=manifest)
    assert seen == [modes.Mode.OFFLINE]
    assert report["counts"] == {
        "tp": 1,
        "fp": 0,
        "tn": 0,
        "fn": 0,
        "unknown_positive_labels": 1,
        "unknown_negative_labels": 1,
    }
    row = report["cases"][0]
    assert row["expected_not_found"] == ["pong"]
    assert (row["coverage_gaps"], row["collection_failures"]) == (
        (["server.py"], []) if field == "surfaces_excluded" else ([], ["server.py"])
    )
