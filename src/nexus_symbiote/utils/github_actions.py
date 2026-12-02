"""Static GitHub Actions workflow structure shared by inventory and control-plane audit."""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any


def workflow_steps(workflow: dict[str, Any]) -> Iterator[tuple[str, int, dict[str, Any]]]:
    """Yield declared steps from jobs; skip reusable workflows and malformed entries."""
    jobs = workflow.get("jobs")
    if not isinstance(jobs, dict):
        return
    for name, job in jobs.items():
        steps = job.get("steps") if isinstance(job, dict) else None
        if isinstance(steps, list):
            for index, step in enumerate(steps):
                if isinstance(step, dict):
                    yield name, index, step
