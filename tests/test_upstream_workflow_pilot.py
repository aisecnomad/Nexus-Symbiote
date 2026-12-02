"""Keep upstream benchmark labels independent of scanner implementation details."""

import importlib
from pathlib import Path

import pytest


@pytest.fixture
def pilot(monkeypatch):
    path = Path(__file__).resolve().parents[1] / "benchmarks/aibom-bench/workflow-ownership"
    monkeypatch.syspath_prepend(str(path))
    return importlib.import_module("upstream_pilot")


def document():
    def declaration(kind, name, file, line):
        return {
            "component_type": kind,
            "name": name,
            "bom_ref": f"{kind}:{name}",
            "source_path": f"src/react_agent/{file}.py",
            "properties": {"declaration_line": line},
        }

    return {
        "metadata": {
            "completeness": {
                "scanner_status": {"source": "complete"},
                "scan_failures": [],
                "surfaces_excluded": [],
            }
        },
        "components": [
            declaration("agent", "ReAct Agent", "graph", 116),
            declaration("tool", "search", "tools", 17),
        ],
        "dependencies": [],
    }


def test_upstream_snapshot_integrity(pilot):
    for application in pilot.APPLICATIONS:
        source, inputs = pilot.fixture(application)
        assert len(source["revision"]) == 40
        assert "langgraph.json" in inputs


@pytest.mark.parametrize("representation", ["dependency", "tool_refs"])
def test_observed_components_and_edges_score_separately(pilot, representation):
    doc = document()
    owner, target = doc["components"]
    receipt = pilot.score(pilot.APPLICATIONS[0], doc)
    assert receipt["components"] == {
        "workflow": "tp",
        "registered_tool": "tp",
        "helper_as_tool": "tn",
    }
    assert receipt["workflow_tool_edges"] == {"registered_tool": "fn", "helper_as_tool": "tn"}

    if representation == "dependency":
        doc["dependencies"].append(
            {
                "source_ref": owner["bom_ref"],
                "target_ref": target["bom_ref"],
                "relationship": "invokes",
            }
        )
    else:
        owner["tool_refs"] = [target["bom_ref"]]
    assert pilot.score(pilot.APPLICATIONS[0], doc)["workflow_tool_edges"]["registered_tool"] == "tp"


def test_ignored_and_false_edges_and_incomplete_scan(pilot):
    doc = document()
    owner, target = doc["components"]
    helper = dict(
        target,
        bom_ref="tool:helper",
        name="get_message_text",
        source_path="src/react_agent/utils.py",
        properties={"declaration_line": 8},
    )
    doc["components"].append(helper)
    owner["tool_refs"] = [helper["bom_ref"]]
    doc["dependencies"].append(
        {
            "source_ref": owner["bom_ref"],
            "target_ref": target["bom_ref"],
            "relationship": "configured-with",
            "conditions": "repository association",
        }
    )
    receipt = pilot.score(pilot.APPLICATIONS[0], doc)
    assert receipt["components"]["helper_as_tool"] == "fp"
    assert receipt["workflow_tool_edges"] == {"registered_tool": "fn", "helper_as_tool": "fp"}
    doc["metadata"]["completeness"]["scanner_status"]["source"] = "partial"
    owner["tool_refs"] = []
    doc["components"].pop()
    partial = pilot.score(pilot.APPLICATIONS[0], doc)
    assert partial["workflow_tool_edges"] == {
        "registered_tool": "unknown_positive",
        "helper_as_tool": "unknown_negative",
    }
    assert partial["components"]["workflow"] == "tp"
    assert partial["components"]["helper_as_tool"] == "unknown_negative"
