"""Regression tests for AgentBOM-Bench v2.0 Tier 2 lab and AIBOM-Bench 1.0 re-run artifacts."""

from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
from pathlib import Path

import scripts.check_precision_gate as precision_gate

ROOT = Path(__file__).resolve().parents[1]
AGENTBOM_DIR = ROOT / "benchmarks" / "agentbom-bench"
AIBOM_RERUN_DIR = ROOT / "benchmarks" / "aibom-bench" / "results" / "rerun-3a73328b"


def _load_tier2_module():
    path = AGENTBOM_DIR / "run_tier2_lab.py"
    spec = importlib.util.spec_from_file_location("agentbom_tier2_lab", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def test_agentbom_bench_tier2_lab_passes_all_cases() -> None:
    lab = _load_tier2_module()
    summary = lab.run_all(quiet=True)
    failed = [row for row in summary["results"] if not row["passed"]]
    assert not failed, f"Tier 2 lab failures: {failed}"
    assert summary["total"] == 46
    assert summary["passed"] == 46
    assert summary["by_track"] == {
        "B1": {"passed": 12, "total": 12},
        "B2": {"passed": 10, "total": 10},
        "B3": {"passed": 8, "total": 8},
        "B4": {"passed": 10, "total": 10},
        "C": {"passed": 6, "total": 6},
    }


def test_committed_aibom_rerun_scores_and_grades_are_reproducible() -> None:
    scores_a = json.loads((AIBOM_RERUN_DIR / "scores_a.json").read_text(encoding="utf-8"))
    scores_b = json.loads((AIBOM_RERUN_DIR / "scores_b.json").read_text(encoding="utf-8"))
    assert precision_gate.evaluate_class_floors(scores_a) == []
    assert scores_a["nexus-symbiote"]["d1"]["weighted_recall"] >= 0.72
    assert scores_a["nexus-symbiote"]["d1"]["decoy_penalty"] == 0.0
    assert scores_b["nexus-symbiote"]["d1"]["weighted_recall"] >= 0.43

    grade_script = ROOT / "benchmarks" / "aibom-bench" / "grade.py"
    for filename, expected_score in (
        ("grades_conservative.json", "78.0"),
        ("grades_verified.json", "79.6"),
    ):
        proc = subprocess.run(  # noqa: S603
            [sys.executable, str(grade_script), str(AIBOM_RERUN_DIR / filename)],
            capture_output=True,
            text=True,
            check=True,
        )
        nexus_lines = [
            line for line in proc.stdout.splitlines() if line.startswith("nexus-symbiote")
        ]
        assert len(nexus_lines) == 1
        assert expected_score in nexus_lines[0], nexus_lines[0]
