"""Conservative local LangGraph declarations and their limits."""

import json
from pathlib import Path

import pytest
from click.testing import CliRunner

from nexus_symbiote.cli import main
from nexus_symbiote.core.aibom import AIBOM
from nexus_symbiote.core.models import AgentComponent, ToolComponent
from nexus_symbiote.scanners.source import SourceScanner
from nexus_symbiote.validators.completeness import CompletenessValidator


def _write(root: Path, path: str, source: str) -> Path:
    f = root / path
    f.parent.mkdir(parents=True, exist_ok=True)
    f.write_text(source, encoding="utf-8")
    return f


GRAPH = """from langgraph.graph import StateGraph
from langgraph.prebuilt import ToolNode
from support.operations import AVAILABLE as safe_tools
builder = StateGraph(dict)
builder.add_node("tools", ToolNode(safe_tools))
app = builder.compile()
app.name = "Support Agent"
"""
TOOLS = """async def retrieve(text): return text
def nearby(): return None
AVAILABLE: list = [retrieve]
"""

BIND = """from langgraph.graph import StateGraph
from support import operations as actions
from support.factory import create

async def route(state):
    model = create(state["model"])
    return await model.bind_tools([actions.retrieve]).ainvoke(state)

builder = StateGraph(dict)
builder.add_node(route)
app = builder.compile(name="Router")
"""
FACTORY = """from langchain.chat_models import init_chat_model

def create(choice):
    return init_chat_model(choice)
"""


def _project(tmp_path: Path, graph: str = GRAPH, tools: str = TOOLS) -> Path:
    root = tmp_path / "agent"
    _write(root, "src/support/__init__.py", "")
    _write(root, "src/support/graph.py", graph)
    _write(root, "src/support/operations.py", tools)
    return root


def _inventory(root: Path) -> AIBOM:
    output = root.parent / "bom.json"
    run = CliRunner().invoke(
        main, ["scan", str(root), "--no-project-policy", "--report-only", "-o", str(output)]
    )
    assert run.exit_code == 0, run.output
    bom = AIBOM.load(output)
    assert bom.metadata.completeness.scan_failures == []
    return bom


def _linked(bom: AIBOM, owner: str, name: str, path: str, line: int) -> ToolComponent:
    [tool] = [item for item in bom.components if isinstance(item, ToolComponent)]
    assert (tool.name, tool.source_path, tool.properties["declaration_line"]) == (name, path, line)
    assert tool.assurance_level == "declared"
    assert tool.definition_hash is None
    assert tool.claims["tool_definition"].method == "not-collected"
    assert tool.claims["repository_presence"].collector == "source"
    [agent] = [
        item for item in bom.components if isinstance(item, AgentComponent) and item.name == owner
    ]
    assert agent.tool_refs == [tool.bom_ref]
    [edge] = [edge for edge in bom.dependencies if edge.source_ref == agent.bom_ref]
    assert edge.relationship == "configured-with"
    assert edge.assurance_level == "declared"
    assert edge.target_ref == tool.bom_ref
    return tool


@pytest.mark.parametrize("source", [GRAPH, GRAPH.replace("support.operations", ".operations")])
def test_tool_node_resolves_a_literal_group_and_reconciles(tmp_path, source):
    root = _project(tmp_path, source)
    bom = _inventory(root)
    _linked(bom, "Support Agent", "retrieve", "src/support/operations.py", 1)
    assert CompletenessValidator().validate_against_project(bom, root).is_complete
    _write(root, "src/support/operations.py", TOOLS.replace("return text", "return 'edited'"))
    assert not CompletenessValidator().validate_against_project(bom, root).is_complete


def test_a_local_chat_factory_does_not_imply_a_known_model(tmp_path):
    root = _project(tmp_path, BIND)
    _write(root, "src/support/factory.py", FACTORY)
    bom = _inventory(root)
    _linked(bom, "Router", "retrieve", "src/support/operations.py", 1)
    assert bom.metadata.completeness.scanner_status["source"] == "partial"
    assert any("model use unresolved" in s for s in bom.metadata.completeness.surfaces_excluded)


@pytest.mark.parametrize(
    ("project", "owner", "tool", "line"),
    [("react", "ReAct Agent", "search", 17), ("memory", "MemoryAgent", "upsert_memory", 10)],
)
def test_pinned_application_keeps_partial_coverage_and_records_real_ownership(
    tmp_path, project, owner, tool, line
):
    upstream = (
        Path(__file__).resolve().parents[1]
        / "benchmarks/aibom-bench/workflow-ownership/upstream"
        / f"{project}-agent"
    )
    root = tmp_path / "agent"
    for path in json.loads((upstream / "source.json").read_text(encoding="utf-8"))["sha256"]:
        source = upstream / f"{path}.fixture"
        _write(root, path, source.read_text(encoding="utf-8"))
    bom = _inventory(root)
    _linked(bom, owner, tool, f"src/{project}_agent/tools.py", line)
    assert bom.metadata.completeness.scanner_status["source"] == "partial"


@pytest.mark.parametrize(
    "tools",
    [
        TOOLS + "AVAILABLE.clear()\n",
        TOOLS + "other = AVAILABLE\n",
        TOOLS + "retrieve.__name__ = 'replacement'\n",
        TOOLS + "retrieve = nearby\n",
        TOOLS + "def later(): AVAILABLE.pop()\n",
        TOOLS + "if unknown: AVAILABLE = [nearby]\n",
        TOOLS.replace("[retrieve]", "[retrieve, retrieve]"),
        TOOLS.replace("[retrieve]", "[retrieve, *others]"),
        TOOLS.replace("async def retrieve", "@decorate\nasync def retrieve"),
        "from vendor import *\n" + TOOLS,
        "def bad(",
    ],
)
def test_mutable_ambiguous_or_undecodable_exports_are_gaps(tmp_path, tools):
    result = SourceScanner().scan(_project(tmp_path, tools=tools))
    assert not result.workflow_edges
    assert not any(isinstance(item, ToolComponent) for item in result.components)
    assert any("tool registration unresolved" in s for s in result.surfaces_excluded)


@pytest.mark.parametrize(
    "change",
    [
        "safe_tools.clear()",
        "import support\nsupport.operations.AVAILABLE.clear()",
        "import support as lib\nlib.operations.AVAILABLE.clear()",
        "send(safe_tools)",
        "safe_tools = []",
        "def mutate(): safe_tools[0].name = 'changed'",
        "from support.operations import AVAILABLE as second\nsecond.clear()",
        "from support import operations\noperations.AVAILABLE = []",
        "if other: safe_tools = []",
    ],
)
def test_mutation_in_the_graph_withholds_tool_link(tmp_path, change):
    graph = GRAPH.replace("builder = ", change + "\nbuilder = ")
    result = SourceScanner().scan(_project(tmp_path, graph))
    assert not result.workflow_edges
    assert any("tool registration unresolved" in s for s in result.surfaces_excluded)


@pytest.mark.parametrize(
    "change",
    [
        'app.name = "second"',
        "app.nodes.clear()",
        'alias = app\nalias.name = "second"',
        'setattr(app, "invoke", other)',
    ],
)
def test_name_write_exception_never_ignores_a_second_modification(tmp_path, change):
    result = SourceScanner().scan(_project(tmp_path, GRAPH + change + "\n"))
    assert not result.workflow_edges
    assert any("modified after compile" in s for s in result.surfaces_excluded)


@pytest.mark.parametrize(
    "graph",
    [
        GRAPH.replace("app.name", "another.name"),
        GRAPH.replace("app.name", "other = app\napp.name"),
        GRAPH.replace("app.name", "if active: app.name"),
        GRAPH.replace('"Support Agent"', "resolve()"),
        GRAPH.replace("compile()", "compile(name=resolve())"),
    ],
)
def test_indirect_names_do_not_establish_workflow_ownership(tmp_path, graph):
    result = SourceScanner().scan(_project(tmp_path, graph))
    assert not result.workflow_edges
    assert not any(isinstance(item, AgentComponent) for item in result.components)
    assert any("compiled workflow name unresolved" in s for s in result.surfaces_excluded)


@pytest.mark.parametrize(
    ("path", "content"),
    [
        ("src/support/__init__.py", "operations = object()\n"),
        ("src/support/__init__.py", "def __getattr__(name): return object()\n"),
        ("src/support/factory.py", "def create(choice): return object()\n"),
        ("src/support/factory.py", FACTORY + "init_chat_model = other\n"),
        ("src/langchain/chat_models.py", "def init_chat_model(model): return object()\n"),
        ("support/operations.py", TOOLS),
    ],
)
def test_an_ambiguous_project_module_cannot_prove_a_binding(tmp_path, path, content):
    root = _project(tmp_path, BIND)
    _write(root, "src/support/factory.py", FACTORY)
    _write(root, path, content)
    result = SourceScanner().scan(root)
    assert not result.workflow_edges
    assert not any(isinstance(item, ToolComponent) for item in result.components)
    assert result.surfaces_excluded


def test_missing_or_excluded_provider_never_reopened(tmp_path):
    root = _project(tmp_path)
    scanner = SourceScanner()
    scanner.configure(["src/support/operations.py"])
    result = scanner.scan(root)
    assert not result.workflow_edges
    assert any("tool registration unresolved" in s for s in result.surfaces_excluded)


@pytest.mark.parametrize("setting", ["python-nodes=100", "syntax-bytes=512"])
def test_provider_obeys_the_same_syntax_limits(tmp_path, setting):
    from nexus_symbiote import limits

    root = _project(tmp_path, tools=TOOLS + "ignored = 1\n" * 100)
    with limits.applied(limits.resolve([setting], {})):
        result = SourceScanner().scan(root)
    assert not result.workflow_edges
    assert any("tool registration unresolved" in s for s in result.surfaces_excluded)


def test_repeated_import_alias_within_one_clause_is_ambiguous(tmp_path):
    graph = GRAPH.replace("as safe_tools", "as safe_tools, AVAILABLE as other\nother.clear()")
    result = SourceScanner().scan(_project(tmp_path, graph))
    assert not result.workflow_edges
    assert any("tool registration unresolved" in s for s in result.surfaces_excluded)


def test_an_unresolved_tool_does_not_erase_a_known_model(tmp_path):
    graph = BIND.replace(
        "from support.factory import create", "from langchain_openai import ChatOpenAI"
    ).replace('create(state["model"])', 'ChatOpenAI(model="test-model-2025")')
    result = SourceScanner().scan(_project(tmp_path, graph, tools="def different(): pass"))
    assert [edge.relationship for edge in result.workflow_edges] == ["uses-model"]
    assert any("tool binding unresolved" in s for s in result.surfaces_excluded)


def test_a_shared_provider_only_creates_one_tool(tmp_path):
    root = _project(tmp_path)
    _write(root, "src/support/app.py", GRAPH.replace("Support Agent", "Router"))
    result = SourceScanner().scan(root)
    assert len([c for c in result.components if isinstance(c, ToolComponent)]) == 1
    assert len({e.source_ref for e in result.workflow_edges}) == 2
    assert len({e.target_ref for e in result.workflow_edges}) == 1


def test_sibling_import_cannot_rewrite_a_member_of_a_declared_group(tmp_path):
    graph = GRAPH.replace("as safe_tools", "as safe_tools, retrieve\nretrieve.__name__ = 'renamed'")
    result = SourceScanner().scan(_project(tmp_path, graph))
    assert not result.workflow_edges
    assert any("tool registration unresolved" in gap for gap in result.surfaces_excluded)


@pytest.mark.parametrize("expression", ["[*actions.AVAILABLE]", "actions.AVAILABLE + extra"])
def test_computed_imported_tool_lists_keep_a_model_edge_and_report_a_gap(tmp_path, expression):
    graph = BIND.replace(
        "from support.factory import create", "from langchain_openai import ChatOpenAI"
    ).replace('create(state["model"])', 'ChatOpenAI(model="test-model-2025")')
    result = SourceScanner().scan(
        _project(tmp_path, graph.replace("[actions.retrieve]", expression))
    )
    assert [edge.relationship for edge in result.workflow_edges] == ["uses-model"]
    assert any("tool binding unresolved" in gap for gap in result.surfaces_excluded)


@pytest.mark.parametrize("extra", ["", "from suite import support", "from .. import support"])
def test_a_second_package_binding_makes_the_imported_group_uncertain(tmp_path, extra):
    graph = GRAPH.replace("support.operations", "suite.support.operations")
    if extra:
        graph = graph.replace(
            "builder = ", f"{extra}\nsupport.operations.AVAILABLE.clear()\nbuilder = "
        )
    _write(tmp_path, "src/suite/__init__.py", "")
    _write(tmp_path, "src/suite/support/__init__.py", "")
    _write(tmp_path, "src/suite/support/operations.py", TOOLS)
    _write(tmp_path, "src/suite/support/graph.py", graph)
    result = SourceScanner().scan(tmp_path)
    if extra:
        assert not result.workflow_edges
        assert any("tool registration unresolved" in gap for gap in result.surfaces_excluded)
    else:
        assert [edge.relationship for edge in result.workflow_edges] == ["configured-with"]


def test_a_duplicate_import_reports_a_tool_binding_gap(tmp_path):
    graph = BIND.replace(
        "from support.factory import create", "from langchain_openai import ChatOpenAI"
    ).replace('create(state["model"])', 'ChatOpenAI(model="test-model-2025")')
    graph = "from support import operations as actions\n" + graph.replace(
        "[actions.retrieve]", "actions.AVAILABLE"
    )
    result = SourceScanner().scan(_project(tmp_path, graph))
    assert [edge.relationship for edge in result.workflow_edges] == ["uses-model"]
    assert any("tool binding unresolved" in gap for gap in result.surfaces_excluded)


@pytest.mark.parametrize(
    "extra",
    [
        "_ = helper.rewrite()\n",
        "a = b = helper.rewrite()\n",
        "annotated: helper.rewrite() = []\n",
        "def side_effect(x=helper.rewrite()):\n    return x\n",
        "other.attr = 1\n",
    ],
)
def test_module_level_executable_expressions_withhold_exports(tmp_path, extra):
    tools = "from support import helper\n" + TOOLS + extra
    result = SourceScanner().scan(_project(tmp_path, tools=tools))
    assert not result.workflow_edges
    assert not any(isinstance(item, ToolComponent) for item in result.components)
    assert any("tool registration unresolved" in gap for gap in result.surfaces_excluded)


def test_match_binding_in_package_init_withholds_submodule_resolution(tmp_path):
    root = _project(tmp_path, BIND)
    _write(root, "src/support/factory.py", FACTORY)
    _write(root, "src/support/__init__.py", "match 1:\n    case operations:\n        pass\n")
    result = SourceScanner().scan(root)
    assert not result.workflow_edges
    assert not any(isinstance(item, ToolComponent) for item in result.components)
    assert result.surfaces_excluded


@pytest.mark.parametrize("binding", ["*actions.AVAILABLE", "actions.AVAILABLE, **opts"])
def test_unusual_bind_tools_with_imported_symbol_reports_gap(tmp_path, binding):
    graph = BIND.replace(
        "from support.factory import create", "from langchain_openai import ChatOpenAI"
    ).replace('create(state["model"])', 'ChatOpenAI(model="test-model-2025")')
    graph = graph.replace("[actions.retrieve]", binding)
    result = SourceScanner().scan(_project(tmp_path, graph))
    assert not any(edge.relationship == "configured-with" for edge in result.workflow_edges)
    assert any("tool binding unresolved" in gap for gap in result.surfaces_excluded)
