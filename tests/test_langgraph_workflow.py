"""Compiled workflows own only the evidence connected to their own registered nodes."""

from pathlib import Path

import pytest
from click.testing import CliRunner

from nexus_symbiote.cli import main
from nexus_symbiote.core.aibom import AIBOM
from nexus_symbiote.core.models import AgentComponent
from nexus_symbiote.generators.cyclonedx import CycloneDXGenerator
from nexus_symbiote.validators.completeness import CompletenessValidator

FIXTURE = Path(__file__).parents[1] / "benchmarks/aibom-bench/workflow-ownership/fixture"


def _scan(root: Path, output: Path, *options: str) -> AIBOM:
    run = CliRunner().invoke(
        main, ["scan", str(root), "--report-only", *options, "-o", str(output)]
    )
    assert run.exit_code == 0, run.output
    bom = AIBOM.load(output)
    assert bom.metadata.completeness.scan_failures == []
    return bom


def _owned(bom: AIBOM) -> dict[str, set[tuple[str, str]]]:
    names = {component.bom_ref: component.name for component in bom.components}
    return {
        component.name: {
            (edge.relationship, names[edge.target_ref])
            for edge in bom.dependencies
            if edge.source_ref == component.bom_ref and edge.assurance_level == "declared"
        }
        for component in bom.components
        if isinstance(component, AgentComponent) and component.framework == "LangGraph"
    }


def test_real_replay_has_the_three_registered_targets_and_reconciles(tmp_path: Path) -> None:
    bom = _scan(FIXTURE, tmp_path / "bom.json")
    assert _owned(bom) == {
        "atlas_order_router": {
            ("uses-model", "gpt-4o-mini"),
            ("reads-instructions", "prompts/order_policy.md"),
            ("invokes", "lookup_order"),
        }
    }
    recovered = CycloneDXGenerator.recover(CycloneDXGenerator().generate(bom))
    assert _owned(recovered) == _owned(bom)
    validator = CompletenessValidator()
    assert validator.validate_against_project(bom, FIXTURE).is_complete
    bom.dependencies = [
        edge for edge in bom.dependencies if not edge.source_ref.startswith("agent:langgraph:")
    ]
    assert not validator.validate_against_project(bom, FIXTURE).is_complete


def test_owners_and_scopes_are_kept_separate(tmp_path: Path) -> None:
    project = tmp_path / "agent"
    project.mkdir()
    text = (FIXTURE / "agent.py").read_text()
    # Both factories bind identical Python names. The chat model and callable tool differ.
    other = (
        text[text.index("def build_order_router") :]
        .replace("build_order_router", "build_chat")
        .replace("atlas_order_router", "chat_route")
        .replace("gpt-4o-mini", "gpt-4.1-mini")
        .replace('    workflow.add_node("tools", ToolNode([lookup_order]))\n', "")
    )
    (project / "agent.py").write_text(text + "\n" + other)
    (project / "prompts").mkdir()
    (project / "prompts/order_policy.md").write_text("policy")
    bom = _scan(project, tmp_path / "bom.json")
    owned = _owned(bom)
    assert owned["atlas_order_router"] == {
        ("uses-model", "gpt-4o-mini"),
        ("reads-instructions", "prompts/order_policy.md"),
        ("invokes", "lookup_order"),
    }
    assert owned["chat_route"] == {
        ("uses-model", "gpt-4.1-mini"),
        ("reads-instructions", "prompts/order_policy.md"),
    }


def test_no_graph_from_local_imitation_and_no_join_to_omitted_collectors(tmp_path: Path) -> None:
    bom = _scan(FIXTURE, tmp_path / "scoped.json", "--scanner", "source")
    assert _owned(bom) == {"atlas_order_router": {("uses-model", "gpt-4o-mini")}}
    project = tmp_path / "agent"
    project.mkdir()
    (project / "agent.py").write_text((FIXTURE / "agent.py").read_text())
    (project / "langgraph.py").write_text("class StateGraph: pass")
    assert _owned(_scan(project, tmp_path / "shadow.json")) == {}


def test_unreachable_calls_and_post_return_registrations_create_no_edges(tmp_path: Path) -> None:
    project = tmp_path / "agent"
    project.mkdir()
    (project / "agent.py").write_text("""from langgraph.graph import StateGraph
from langchain_openai import ChatOpenAI

def build():
    model = ChatOpenAI(model="gpt-4o-mini")
    def route(state):
        False and model.invoke(state)
        2 < 1 < model.invoke(state)
        [model.invoke(s) for s in []]
        return state
        model.invoke(state)
    graph = StateGraph(dict)
    graph.add_node("step", route)
    return graph.compile(name="active")
    graph.compile(name="inactive")
""")
    assert _owned(_scan(project, tmp_path / "bom.json")) == {"active": set()}


def test_conditional_registration_is_a_gap(tmp_path: Path) -> None:
    project = tmp_path / "agent"
    project.mkdir()
    (project / "agent.py").write_text(
        (FIXTURE / "agent.py")
        .read_text()
        .replace(
            '    workflow.add_node("route", route)',
            '    if OrderState:\n        workflow.add_node("route", route)',
        )
    )
    bom = _scan(project, tmp_path / "bom.json")
    assert _owned(bom) == {"atlas_order_router": {("invokes", "lookup_order")}}
    assert any(
        "conditional workflow registration" in gap
        for gap in bom.metadata.completeness.surfaces_excluded
    )


@pytest.mark.parametrize(
    ("workflow", "diagnostic"),
    [
        (
            'builder.add_node("first", route).add_node("second", route)\n'
            'graph = builder.compile(name="chain")\n',
            "workflow operation outside direct same-scope registration",
        ),
        (
            'graph = builder.add_node("first", route).compile(name="chain")\n',
            "workflow operation outside direct same-scope registration",
        ),
        (
            'def compile_graph():\n    return builder.compile(name="factory")\n',
            "workflow operation outside direct same-scope registration",
        ),
        (
            'def register(graph):\n    graph.add_node("route", route)\nregister(builder)\n',
            "workflow builder passed to another call",
        ),
    ],
)
def test_unmodelled_builder_operations_report_incomplete_coverage(
    tmp_path: Path, workflow: str, diagnostic: str
) -> None:
    project = tmp_path / "project"
    project.mkdir()
    (project / "agent.py").write_text(
        "from langgraph.graph.state import StateGraph\n"
        "def route(state):\n    return state\n"
        "builder = StateGraph(dict)\n" + workflow,
        encoding="utf-8",
    )
    bom = _scan(project, tmp_path / "bom.json")
    assert any(diagnostic in gap for gap in bom.metadata.completeness.surfaces_excluded)


def test_shadowed_import_and_replaced_registration_method(tmp_path: Path) -> None:
    project = tmp_path / "agent"
    project.mkdir()
    source = (FIXTURE / "agent.py").read_text()
    path = project / "agent.py"
    path.write_text(
        source.replace("class OrderState", "from alternate import StateGraph\n\nclass OrderState")
    )
    assert _owned(_scan(project, tmp_path / "shadowed.json")) == {}
    path.write_text(
        source.replace(
            '    workflow.add_node("route", route)',
            '    workflow.add_node = lambda *args: None\n    workflow.add_node("route", route)',
        )
    )
    bom = _scan(project, tmp_path / "replaced.json")
    assert _owned(bom) == {"atlas_order_router": set()}
    assert any(
        "workflow method reassigned" in gap for gap in bom.metadata.completeness.surfaces_excluded
    )


@pytest.mark.parametrize("name", ["atlas_order_router", "ReAct Agent"])
def test_a_line_shift_preserves_workflow_identity(tmp_path: Path, name: str) -> None:
    root = tmp_path / "project"
    root.mkdir()
    path = root / "agent.py"
    source = (FIXTURE / "agent.py").read_text().replace("atlas_order_router", name)
    path.write_text(source)
    before = _scan(root, tmp_path / "a.json")
    path.write_text("# Update to the module description.\n" + source)
    after = _scan(root, tmp_path / "b.json")

    def identity(bom: AIBOM) -> tuple[str, int]:
        (workflow,) = [c for c in bom.components if c.bom_ref.startswith("agent:langgraph:")]
        assert workflow.name == name
        return workflow.bom_ref, workflow.properties["declaration_line"]

    ref, line = identity(before)
    assert identity(after) == (ref, line + 1)


def test_a_mutable_tool_list_and_changed_messages_are_not_ownership_evidence(
    tmp_path: Path,
) -> None:
    project = tmp_path / "agent"
    project.mkdir()
    source = (FIXTURE / "agent.py").read_text()
    source = source.replace(
        '    workflow.add_node("tools", ToolNode([lookup_order]))',
        '    tools = [lookup_order]\n    tools.clear()\n    workflow.add_node("tools", ToolNode(tools))',
    )
    source = source.replace(
        '        return {"messages":', '        messages.clear()\n        return {"messages":'
    )
    (project / "agent.py").write_text(source)
    (project / "prompts").mkdir()
    (project / "prompts/order_policy.md").write_text("orders")
    bom = _scan(project, tmp_path / "changed.json")
    assert _owned(bom) == {"atlas_order_router": {("uses-model", "gpt-4o-mini")}}
    assert any(
        "tool registration unresolved" in gap for gap in bom.metadata.completeness.surfaces_excluded
    )
