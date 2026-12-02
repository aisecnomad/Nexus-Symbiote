"""Replay the dated AIBOM-Bench score and grade records."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import scripts.check_precision_gate as precision_gate

ROOT = Path(__file__).resolve().parents[1]
AIBOM_RERUN_DIR = ROOT / "benchmarks" / "aibom-bench" / "results" / "rerun-3a73328b"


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
            timeout=30,
        )
        nexus_lines = [
            line for line in proc.stdout.splitlines() if line.startswith("nexus-symbiote")
        ]
        assert len(nexus_lines) == 1
        assert nexus_lines[0].split()[1] == expected_score, nexus_lines[0]
