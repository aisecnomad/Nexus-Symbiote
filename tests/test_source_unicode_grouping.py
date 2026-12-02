"""Components that share a source file are grouped by identity, in BOM order.

An inventory holds no two components with one reference, so identity loses nothing.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from nexus_symbiote.core.aibom import AIBOM
from nexus_symbiote.core.models import AgentComponent
from nexus_symbiote.source_unicode import apply_source_unicode_findings

_HOMOGLYPH = "def sеnd_email():\n    return None\n"


def test_components_sharing_a_file_are_grouped_without_comparing_them(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Each compiled workflow of one file is a component with that file as its source; a
    # field-by-field membership test made the grouping cost the square of their number.
    (tmp_path / "agent.py").write_text(_HOMOGLYPH, encoding="utf-8")
    components = [
        AgentComponent(bom_ref=f"agent:langgraph:{index}", name=f"w{index}", source_path="agent.py")
        for index in range(300)
    ]
    compared = 0
    original = AgentComponent.__eq__

    def counted(self: AgentComponent, other: object) -> bool:
        nonlocal compared
        compared += 1
        return original(self, other)

    monkeypatch.setattr(AgentComponent, "__eq__", counted)
    assert apply_source_unicode_findings(AIBOM(components=components), tmp_path) == 1
    assert compared == 0
    assert [len(component.risks) for component in components] == [1] + [0] * 299
