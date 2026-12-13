"""Keep upstream benchmark labels independent of scanner implementation details."""

import hashlib
import importlib
import json
import shutil
from dataclasses import replace
from pathlib import Path

import pytest
from click.testing import CliRunner

from nexus_symbiote.cli import main as cli
from nexus_symbiote.core.content_digest import inventory_content_digest

PILOT = Path(__file__).resolve().parents[1] / "benchmarks/aibom-bench/workflow-ownership"
RECEIPT = PILOT / "receipts" / "3a73328b"
DEFAULT_EXCLUSIONS = [
    "**/.git",
    "**/.venv",
    "**/__pycache__",
    "**/node_modules",
    "**/venv",
    ".git",
    ".venv",
    "__pycache__",
    "node_modules",
]


@pytest.fixture
def pilot(monkeypatch):
    monkeypatch.syspath_prepend(str(PILOT))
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
                "exclusions": list(DEFAULT_EXCLUSIONS),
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
    assert receipt["evaluation_version"] == 3
    original = receipt["cases"][0]
    assert original["labels"] == pilot.label_spec(pilot.APPLICATIONS[0])
    assert original["labels"]["components"]["registered_tool"] == {
        "component_type": "tool",
        "name": "search",
        "path": "src/react_agent/tools.py",
        "lines": [17],
        "positive": True,
    }
    assert original["labels"]["workflow_tool_edges"]["helper_as_tool"]["positive"] is False
    encoded = json.dumps(original["labels"], separators=(",", ":"), sort_keys=True).encode()
    assert original["labels_sha256"] == hashlib.sha256(encoded).hexdigest()
    assert receipt["totals"]["components"] == {
        "tp": 2,
        "fp": 0,
        "tn": 2,
        "fn": 2,
        "unknown_positive": 0,
        "unknown_negative": 0,
    }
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


def test_committed_receipt_rescores_from_its_saved_inventories(pilot, capsys):
    assert pilot.main(["--inventories", str(RECEIPT)]) == 0
    assert capsys.readouterr().out == (RECEIPT / "receipt.json").read_text(encoding="utf-8")
    receipt = json.loads((RECEIPT / "receipt.json").read_text(encoding="utf-8"))
    for app, case in zip(pilot.APPLICATIONS, receipt["cases"], strict=True):
        inventory = json.loads((RECEIPT / f"{app.module}-agent.json").read_bytes())
        assert case["inventory_content_digest"] == inventory_content_digest(inventory)
        assert case["fixture_exclusions"] == []
        assert inventory["metadata"]["completeness"]["exclusions"] == DEFAULT_EXCLUSIONS
    assert receipt["totals"]["components"]["unknown_negative"] == 2
    assert receipt["totals"]["workflow_tool_edges"]["unknown_negative"] == 2


def test_saved_inventories_score_like_the_scan_that_wrote_them(
    pilot, monkeypatch, capsys, tmp_path
):
    monkeypatch.setattr(pilot, "_scan", lambda *_: json.dumps(document()).encode())
    assert pilot.main(["--save-inventories", str(tmp_path / "saved")]) == 0
    scanned = capsys.readouterr().out
    assert sorted(path.name for path in (tmp_path / "saved").iterdir()) == [
        "memory-agent.json",
        "react-agent.json",
    ]
    monkeypatch.setattr(pilot, "_scan", None)
    assert pilot.main(["--inventories", str(tmp_path / "saved")]) == 0
    assert capsys.readouterr().out == scanned
    with pytest.raises(SystemExit):
        pilot.main(["--inventories", str(RECEIPT), "--save-inventories", str(tmp_path)])
    with pytest.raises(SystemExit):
        pilot.main(["--inventories", str(RECEIPT), "--nexus", "nexus-symbiote"])


def _complete(document):
    coverage = document["metadata"]["completeness"]
    coverage["scanner_status"] = dict.fromkeys(coverage["scanner_status"], "complete")
    coverage["surfaces_excluded"] = []
    return document


def test_saved_inventories_with_default_exclusions_can_score_misses(pilot):
    for app in pilot.APPLICATIONS:
        inventory = json.loads((RECEIPT / f"{app.module}-agent.json").read_bytes())
        assert pilot.score(app, inventory)["components"]["workflow"] == "unknown_positive"
        receipt = pilot.score(app, _complete(inventory))
        assert receipt["components"] == {
            "workflow": "fn",
            "registered_tool": "fn",
            "helper_as_tool": "tn",
        }
        assert receipt["workflow_tool_edges"] == {"registered_tool": "fn", "helper_as_tool": "tn"}


@pytest.mark.parametrize("index", [0, 1])
def test_a_real_scan_preserves_declared_ownership_and_reports_uncertainty(pilot, tmp_path, index):
    app = pilot.APPLICATIONS[index]
    _, inputs = pilot.fixture(app)
    for name, data in inputs.items():
        (tmp_path / "fixture" / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / "fixture" / name).write_bytes(data)
    output = tmp_path / "inventory.json"
    run = CliRunner().invoke(
        cli,
        ["scan", str(tmp_path / "fixture"), "--no-project-policy", "--report-only"]
        + ["-o", str(output)],
    )
    assert run.exit_code == 0, run.output
    document = json.loads(output.read_bytes())
    assert "**/node_modules" in document["metadata"]["completeness"]["exclusions"]
    measured = pilot.score(app, document)
    assert measured["components"] == {
        "workflow": "tp",
        "registered_tool": "tp",
        "helper_as_tool": "unknown_negative",
    }
    assert measured["workflow_tool_edges"] == {
        "registered_tool": "tp",
        "helper_as_tool": "unknown_negative",
    }
    # Separately exercise scoring of a complete observation with the default exclusions.
    receipt = pilot.score(app, _complete(document))
    assert receipt["fixture_exclusions"] == []
    outcomes = [*receipt["components"].values(), *receipt["workflow_tool_edges"].values()]
    assert not [outcome for outcome in outcomes if outcome.startswith("unknown")]


@pytest.mark.parametrize(
    ("exclusion", "reaches"),
    [
        ("**/node_modules", False),
        ("venv", False),
        ("src", True),
        ("**/SRC", True),
        ("react_agent", True),
        ("**/*.py", True),
        ("src/react_agent", True),
        ("**/", True),
        ("..", True),
    ],
)
def test_only_exclusions_that_could_reach_a_staged_file_leave_labels_unknown(
    pilot, exclusion, reaches
):
    doc = document()
    doc["metadata"]["completeness"]["exclusions"] = [exclusion]
    receipt = pilot.score(pilot.APPLICATIONS[0], doc)
    assert receipt["fixture_exclusions"] == ([exclusion] if reaches else [])
    assert receipt["components"]["helper_as_tool"] == ("unknown_negative" if reaches else "tn")
    assert receipt["components"]["workflow"] == "tp"


def test_a_missing_source_collector_status_is_not_complete(pilot):
    doc = document()
    doc["metadata"]["completeness"]["scanner_status"] = {"mcp": "complete"}
    assert pilot.score(pilot.APPLICATIONS[0], doc)["components"]["helper_as_tool"] == (
        "unknown_negative"
    )
    doc["metadata"]["completeness"]["exclusions"] = ["node_modules", 7]
    with pytest.raises(ValueError, match="exclusions"):
        pilot.score(pilot.APPLICATIONS[0], doc)


@pytest.mark.parametrize(("line", "outcome"), [(116, "tp"), (115, "fn"), (117, "fn")])
def test_the_workflow_must_be_declared_on_its_compile_line(pilot, line, outcome):
    doc = document()
    doc["components"][0]["properties"]["declaration_line"] = line
    assert pilot.score(pilot.APPLICATIONS[0], doc)["components"]["workflow"] == outcome


@pytest.mark.parametrize(("line", "outcome"), [(8, "fp"), (9, "tn"), (7, "tn")])
def test_the_helper_counts_only_at_its_declaration(pilot, line, outcome):
    doc = document()
    doc["components"].append(
        {
            "component_type": "tool",
            "name": "get_message_text",
            "bom_ref": "tool:helper",
            "source_path": "src/react_agent/utils.py",
            "properties": {"declaration_line": line},
        }
    )
    assert pilot.score(pilot.APPLICATIONS[0], doc)["components"]["helper_as_tool"] == outcome


def test_two_matching_workflows_leave_both_edges_unknown(pilot):
    doc = document()
    owner, target = doc["components"]
    owner["tool_refs"] = [target["bom_ref"]]
    doc["components"].append(dict(owner, bom_ref="agent:ReAct Agent copy"))
    receipt = pilot.score(pilot.APPLICATIONS[0], doc)
    assert receipt["components"]["workflow"] == "tp"
    assert receipt["workflow_tool_edges"] == {
        "registered_tool": "unknown_positive",
        "helper_as_tool": "unknown_negative",
    }


@pytest.mark.parametrize("refs", [["tool:missing"], "tool:search", [7]])
def test_unresolved_tool_refs_fail_closed(pilot, refs):
    doc = document()
    doc["components"][0]["tool_refs"] = refs
    with pytest.raises(ValueError, match="tool_refs"):
        pilot.score(pilot.APPLICATIONS[0], doc)


@pytest.mark.parametrize("change", ["drop", "add"])
def test_a_changed_fixture_file_set_is_rejected(pilot, monkeypatch, tmp_path, change):
    shutil.copytree(pilot.UPSTREAM / "react-agent", tmp_path / "react-agent")
    source_file = tmp_path / "react-agent" / "source.json"
    source = json.loads(source_file.read_text(encoding="utf-8"))
    if change == "drop":
        del source["sha256"]["src/react_agent/utils.py"]
    else:
        source["sha256"]["src/react_agent/extra.py"] = "0" * 64
    source_file.write_text(json.dumps(source), encoding="utf-8")
    monkeypatch.setattr(pilot, "UPSTREAM", tmp_path)
    with pytest.raises(ValueError, match="file set changed"):
        pilot.fixture(pilot.APPLICATIONS[0])
