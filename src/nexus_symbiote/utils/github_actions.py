"""Static GitHub Actions workflow structure shared by inventory and control-plane audit."""

from __future__ import annotations

import re
from collections.abc import Iterator
from typing import Any

_LOCAL_OR_CONTAINER = ("docker://", "./", ".\\", "$/")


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


def action_reference(uses: str) -> tuple[str, str, str] | None:
    """``(owner/repo, path, ref)`` of a step's ``uses`` as GitHub's workflow parser reads it.

    Names before the first ``@`` are split on ``/`` and ``\\`` with empty ones dropped;
    the first two are the repository, lowercased as GitHub matches it, and the rest a
    path in it. ``None`` for a container image, an action in the workflow's own
    repository, or fewer than two names or a repository that is not ASCII.
    """
    if uses.startswith(_LOCAL_OR_CONTAINER):
        return None
    head, _, ref = uses.partition("@")
    names = [name for name in re.split(r"[/\\]", head) if name]
    repository = "/".join(names[:2])
    if len(names) < 2 or not repository.isascii():
        return None
    return repository.lower(), "/".join(names[2:]), ref
