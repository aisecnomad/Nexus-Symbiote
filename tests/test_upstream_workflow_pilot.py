"""Keep upstream benchmark labels independent of scanner implementation details."""

import hashlib
import importlib
import json
from dataclasses import replace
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


def test_receipt_binds_the_labels_used_to_score_each_manifest(pilot, monkeypatch, capsys):
    monkeypatch.setattr(pilot, "_scan", lambda *_: json.dumps(document()).encode())
    assert pilot.main([]) == 0
    receipt = json.loads(capsys.readouterr().out)
    assert receipt["evaluation_version"] == 2
    original = receipt["cases"][0]
    encoded = json.dumps(original["labels"], separators=(",", ":"), sort_keys=True).encode()
    assert original["labels_sha256"] == hashlib.sha256(encoded).hexdigest()
    changed = replace(pilot.APPLICATIONS[0], tool_line=99)
    monkeypatch.setattr(pilot, "APPLICATIONS", (changed,))
    assert pilot.main([]) == 0
    updated = json.loads(capsys.readouterr().out)["cases"][0]
    assert updated["source"] == original["source"]
    assert updated["labels_sha256"] != original["labels_sha256"]
    assert updated["components"]["registered_tool"] == "fn"


@pytest.mark.parametrize("field", ["scan_failures", "surfaces_excluded"])
def test_partial_evidence_and_unrelated_edge_types_do_not_imply_ownership(pilot, field):
    doc = document()
    owner, target = doc["components"]
    doc["dependencies"] = [
        {
            "source_ref": owner["bom_ref"],
            "target_ref": target["bom_ref"],
            "relationship": "uses-model",
        }
    ]
    doc["metadata"]["completeness"][field] = ["unavailable"]
    assert (
        pilot.score(pilot.APPLICATIONS[0], doc)["workflow_tool_edges"]["registered_tool"]
        == "unknown_positive"
    )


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


@pytest.mark.parametrize(
    "bad_completeness",
    [
        None,
        {"scanner_status": None, "scan_failures": [], "surfaces_excluded": []},
        {"scanner_status": {"source": "complete"}, "scan_failures": False, "surfaces_excluded": []},
        {"scanner_status": {"source": "complete"}, "scan_failures": [], "surfaces_excluded": None},
        {
            "scanner_status": {"source": "complete"},
            "scan_failures": [],
            "surfaces_excluded": [],
            "exclusions": "not-a-list",
        },
    ],
)
def test_malformed_completeness_fails_closed(pilot, bad_completeness):
    doc = document()
    doc["metadata"]["completeness"] = bad_completeness
    with pytest.raises(ValueError):
        pilot.score(pilot.APPLICATIONS[0], doc)


def test_memory_agent_multiline_and_boundary_cases(pilot, monkeypatch, tmp_path):
    doc = document()
    doc["components"] = [
        {
            "component_type": "agent",
            "name": "MemoryAgent",
            "bom_ref": "agent:repository:memory",
            "source_path": "src/memory_agent/graph.py",
            "properties": {"declaration_line": 113},
        },
        {
            "component_type": "agent",
            "name": "MemoryAgent",
            "bom_ref": "agent:memory",
            "source_path": "src/memory_agent/graph.py",
            "properties": {"declaration_line": 114},
            "tool_refs": ["tool:upsert"],
        },
        {
            "component_type": "tool",
            "name": "upsert_memory",
            "bom_ref": "tool:upsert",
            "source_path": "src/memory_agent/tools.py",
            "properties": {"declaration_line": 10},
        },
    ]
    # Repository-association agent is ignored; MemoryAgent on line 114 matches uniquely.
    receipt = pilot.score(pilot.APPLICATIONS[1], doc)
    assert receipt["matching_refs"]["workflow"] == ["agent:memory"]
    assert receipt["workflow_tool_edges"] == {"registered_tool": "tp", "helper_as_tool": "tn"}

    # Duplicate plausible targets mark the edge unknown rather than guessing.
    doc["components"].append(dict(doc["components"][2], bom_ref="tool:upsert-dup"))
    dup = pilot.score(pilot.APPLICATIONS[1], doc)
    assert dup["workflow_tool_edges"]["registered_tool"] == "unknown_positive"

    # Invalid tool_refs fails closed.
    doc["components"][1]["tool_refs"] = ["agent:memory"]
    with pytest.raises(ValueError, match="tool_refs"):
        pilot.score(pilot.APPLICATIONS[1], doc)

    # An incomplete collector prevents claiming complete absence.
    doc["components"][1]["tool_refs"] = []
    doc["components"].pop()
    for status in ("failed", "partial", "unknown"):
        doc["metadata"]["completeness"]["scanner_status"]["mcp"] = status
        incomplete = pilot.score(pilot.APPLICATIONS[1], doc)
        assert incomplete["components"]["helper_as_tool"] == "unknown_negative"

    # main() exits 2 on invalid tool_version or deeply nested JSON (RecursionError).
    monkeypatch.setattr(
        pilot,
        "_scan",
        lambda _nexus, _inputs: (
            b'{"metadata":{"tool_version":42,"completeness":{"scanner_status":{"source":"complete"},"scan_failures":[],"surfaces_excluded":[]}},"components":[],"dependencies":[]}'
        ),
    )
    assert pilot.main(["--nexus", "nexus-symbiote"]) == 2
    monkeypatch.setattr(
        pilot,
        "_scan",
        lambda _nexus, _inputs: (b"[" * 1200) + (b"]" * 1200),
    )
    assert pilot.main(["--nexus", "nexus-symbiote"]) == 2

    # fixture() rejects digest mismatch.
    bad_dir = tmp_path / "react-agent"
    bad_dir.mkdir()
    src_dir = pilot.UPSTREAM / "react-agent"
    for item in src_dir.rglob("*"):
        rel = item.relative_to(src_dir)
        dest = bad_dir / rel
        if item.is_dir():
            dest.mkdir(parents=True, exist_ok=True)
        else:
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(item.read_bytes())
    (bad_dir / "langgraph.json.fixture").write_bytes(b"{}\n")
    monkeypatch.setattr(pilot, "UPSTREAM", tmp_path)
    with pytest.raises(ValueError, match="digest mismatch"):
        pilot.fixture(pilot.APPLICATIONS[0])
