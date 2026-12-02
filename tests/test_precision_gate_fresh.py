"""The precision gate over a benchmark scan made now, not over committed numbers.

A gate that reads the committed AIBOM-Bench score file passes whatever the collectors do,
because nothing recomputes that file. ``--fresh`` builds the benchmark corpus, scans it with
this checkout and applies the class recall floors to that run.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

import scripts.check_precision_gate as precision_gate
from nexus_symbiote.scanner_catalog import BUILTIN_SCANNER_NAMES

COMMITTED = precision_gate.BENCH_DIR / "results" / "scores.json"


def test_archived_corpora_do_not_appear_as_tools(tmp_path: Path) -> None:
    results = tmp_path / "results"
    for name in (
        "tool/airgap",
        "alternate/depth64",
        "alt/nested/airgap",
        "corpus-b/nested/network",
    ):
        capture = results / name
        capture.mkdir(parents=True)
        (capture / "exit").write_text("0\n", encoding="utf-8")

    bench = precision_gate.BENCH_DIR
    scored = tmp_path / "scores.json"
    subprocess.run(  # noqa: S603 - the repository scorer reads local fixture files
        [
            sys.executable,
            str(bench / "score.py"),
            "--results",
            str(results),
            "--schemas",
            str(bench / "schemas"),
            "--out",
            str(scored),
        ],
        check=True,
        timeout=30,
    )
    assert set(json.loads(scored.read_text(encoding="utf-8"))) == {"tool", "alternate"}


def test_fresh_scan_uses_the_checkout_with_a_symlinked_temp_root(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    physical = tmp_path / "physical"
    physical.mkdir()
    alias = tmp_path / "alias"
    alias.symlink_to(physical, target_is_directory=True)
    monkeypatch.setenv("PYTHONPATH", "src")
    monkeypatch.setenv("NEXUS_SYMBIOTE_LIMITS", "unknown=1")
    calls = []
    invoke = precision_gate.subprocess.run

    def record(args, **kwargs):
        calls.append((kwargs["cwd"], kwargs["env"]))
        return invoke(args, **kwargs)

    monkeypatch.setattr(precision_gate.subprocess, "run", record)
    scores = precision_gate.fresh_scores(alias)
    assert not precision_gate.evaluate_class_floors(scores)
    assert len(calls) == 3
    for cwd, env in calls:
        assert cwd == physical
        assert Path(env["PYTHONPATH"]) == Path(__file__).resolve().parents[1] / "src"
        assert "NEXUS_SYMBIOTE_LIMITS" not in env


def test_the_fresh_gate_scores_a_scan_made_by_this_checkout(tmp_path: Path) -> None:
    out = tmp_path / "precision-gate.json"
    assert precision_gate.main(["--fresh", "--out", str(out)]) == 0
    summary = json.loads(out.read_text(encoding="utf-8"))
    assert summary["passed"] is True
    assert (summary["aibom_bench_status"], summary["aibom_bench_source"]) == ("passed", "fresh-run")
    measured = summary["aibom_bench_fresh_class_recall"]
    assert set(measured) == set(precision_gate.DEFAULT_CLASS_FLOORS)
    for name, floor in precision_gate.DEFAULT_CLASS_FLOORS.items():
        assert measured[name] >= floor, name


def test_a_collector_that_stops_finding_a_class_fails_the_fresh_gate(tmp_path: Path) -> None:
    """The regression the committed numbers cannot show: a scan without the MCP collector."""
    without_mcp = tuple(
        argument
        for name in sorted(BUILTIN_SCANNER_NAMES - {"mcp"})
        for argument in ("--scanner", name)
    )
    work = tmp_path / "work"
    work.mkdir()
    scores = precision_gate.fresh_scores(work, scan_options=without_mcp)
    failures = precision_gate.evaluate_class_floors(scores)
    assert any(failure.startswith("mcp-server: recall ") for failure in failures), failures
    committed = json.loads(COMMITTED.read_text(encoding="utf-8"))
    assert precision_gate.evaluate_class_floors(committed) == []


def test_a_fresh_run_that_cannot_be_scored_fails_the_gate(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    work = tmp_path / "work"
    work.mkdir()
    # --check writes no inventory, so there is nothing to score.
    with pytest.raises(ValueError, match="wrote no inventory"):
        precision_gate.fresh_scores(work, scan_options=("--check",))

    def unscorable(_work: Path) -> dict[str, object]:
        raise ValueError("the benchmark run could not be scored")

    monkeypatch.setattr(precision_gate, "fresh_scores", unscorable)
    out = tmp_path / "precision-gate.json"
    assert precision_gate.main(["--fresh", "--out", str(out)]) == 1
    summary = json.loads(out.read_text(encoding="utf-8"))
    assert summary["aibom_bench_status"] == "failed"
    assert summary["failures"] == ["scores: ValueError: the benchmark run could not be scored"]


def test_fresh_and_a_score_file_cannot_be_combined(tmp_path: Path) -> None:
    with pytest.raises(SystemExit) as refused:
        precision_gate.main(["--fresh", "--scores", str(COMMITTED), "--out", str(tmp_path / "o")])
    assert refused.value.code == 2
