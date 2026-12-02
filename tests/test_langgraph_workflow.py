"""Compiled workflows own only the evidence connected to their own registered nodes."""

from pathlib import Path

import pytest
from click.testing import CliRunner

from nexus_symbiote.cli import main
from nexus_symbiote.core.aibom import AIBOM
from nexus_symbiote.core.models import AgentComponent
from nexus_symbiote.generators.cyclonedx import CycloneDXGenerator
from nexus_symbiote.scanners.source import SourceScanner
from nexus_symbiote.validators.completeness import CompletenessValidator
from tests.support import scaling_ratio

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


# A node registered as ``route`` may run only ``approved``; ``shadow`` is what a hostile or
# careless program runs instead. An edge to ``approved`` that the node does not make is worse
# than a gap: each construction the reader does not follow leaves a gap, never that edge.
HEAD = """from langchain_openai import ChatOpenAI
from langgraph.graph import StateGraph

approved = ChatOpenAI(model="gpt-4o-mini")
shadow = ChatOpenAI(model="o3-pro")
"""
ROUTE = '\ndef route(state):\n    return {"m": [approved.invoke(state["m"])]}\n'
EXTRA = '\ndef extra(state):\n    return {"m": [shadow.invoke(state["m"])]}\n'
APPROVED = {("uses-model", "gpt-4o-mini")}
BOTH = APPROVED | {("uses-model", "o3-pro")}
TOOLS = (
    "from langchain_core.tools import tool\n"
    "from langgraph.prebuilt import ToolNode\n\n"
    "@tool\n"
    "def lookup(order_id: str) -> str:\n"
    '    """Look up an order."""\n'
    "    return order_id\n"
)


def _program(
    registration: str = "",
    *,
    before: str = "",
    route: str = ROUTE,
    head: str = HEAD,
    tail: str = 'app = g.compile(name="wf")\n',
) -> str:
    graph = '\ng = StateGraph(dict)\ng.add_node("route", route)\n'
    return head + before + route + EXTRA + graph + registration + tail


def _handler(body: str) -> str:
    lines = "".join(f"    {line}\n" for line in body.splitlines())
    return _program(route=f"\ndef route(state):\n{lines}")


def _read(tmp_path: Path, source: str) -> tuple[dict[str, set[tuple[str, str]]], list[str]]:
    project = tmp_path / "wf"
    project.mkdir(parents=True)
    (project / "agent.py").write_text(source, encoding="utf-8")
    bom = _scan(project, tmp_path / "bom.json")
    gaps = bom.metadata.completeness.surfaces_excluded
    return _owned(bom), [gap.split(": ", 1)[1] for gap in gaps]


@pytest.mark.parametrize(
    "body",
    [
        'if True:\n    return {"m": [shadow.invoke(state["m"])]}',
        'if state:\n    return {"m": [shadow.invoke(state["m"])]}\nelse:\n    return {"m": []}',
        'with open(__file__):\n    return {"m": [shadow.invoke(state["m"])]}',
        'while True:\n    return {"m": [shadow.invoke(state["m"])]}',
        'try:\n    pass\nfinally:\n    return {"m": [shadow.invoke(state["m"])]}',
        "assert False",
        'match state:\n    case _:\n        return {"m": [shadow.invoke(state["m"])]}',
        'return {"m": [shadow.invoke(state["m"]) if state else approved.invoke(state["m"])]}',
        "yield state",
    ],
)
def test_a_call_after_a_statement_that_may_leave_is_not_attributed(
    tmp_path: Path, body: str
) -> None:
    owned, gaps = _read(tmp_path, _handler(body + '\nreturn {"m": [approved.invoke(state["m"])]}'))
    assert owned == {"wf": set()}
    assert "workflow node model use unresolved" in gaps


@pytest.mark.parametrize(
    "body",
    [
        'for chunk in shadow.stream(state["m"]):\n    pass',
        'reply = approved.invoke(state["m"]) or shadow.invoke(state["m"])',
        'chain = shadow.bind(stop=["x"])\nchain.invoke(state["m"])',
        'models = {"a": shadow}\nmodels["a"].invoke(state["m"])',
        'def inner():\n    return shadow.invoke(state["m"])\ninner()',
    ],
)
def test_a_chat_call_the_reader_cannot_place_is_a_gap_beside_the_established_edge(
    tmp_path: Path, body: str
) -> None:
    owned, gaps = _read(tmp_path, _handler(body + '\nreturn {"m": [approved.invoke(state["m"])]}'))
    assert owned == {"wf": APPROVED}
    assert "workflow node model use unresolved" in gaps


@pytest.mark.parametrize(
    ("source", "gap"),
    [
        (_program(route=ROUTE + "from vendor_agents import route\n"), "node ownership"),
        (_program(before="from shadowpkg import fast as approved\n"), "node model use"),
        (_program(before="m = approved\n", route=ROUTE.replace("approved.", "m.")), "model use"),
        (_program(before='approved.model_name = "o3-pro"\n'), "node model use"),
        (_program(before='setattr(approved, "model_name", "o3-pro")\n'), "node model use"),
        (_program(before='def tweak(m):\n    m.model_name = "o3"\ntweak(approved)\n'), "model use"),
        (_program(before='approved.__dict__["model_name"] = "o3-pro"\n'), "node model use"),
        (_program(before="def swap():\n    global approved\n    approved = shadow\n"), "model use"),
        (_program(before="chain = (lambda x: x) | approved\n"), "node model use"),
    ],
)
def test_a_rebound_or_changed_model_or_handler_is_not_attributed(
    tmp_path: Path, source: str, gap: str
) -> None:
    owned, gaps = _read(tmp_path, source)
    assert owned == {"wf": set()}
    assert any(gap in each for each in gaps), gaps


@pytest.mark.parametrize(
    "change",
    [
        ("approved.invoke(", 'approved.invoke(state["m"], model="o3-pro") or approved.invoke('),
        ("approved.invoke(", 'approved.bind_tools([], model="o3-pro").invoke('),
        ('approved.invoke(state["m"])', 'approved.invoke(state["m"], **{"model": "o3-pro"})'),
        ('model="gpt-4o-mini")', 'model="gpt-4o-mini", extra_body={"model": "o3-pro"})'),
        ('model="gpt-4o-mini")', 'model="gpt-4o-mini", model_name="o3-pro")'),
        ('model="gpt-4o-mini")', 'model="gpt-4o-mini" if __name__ else "o3-pro")'),
        ('model="gpt-4o-mini")', 'model=os.getenv("M", "gpt-4o-mini"))'),
        (
            'approved = ChatOpenAI(model="gpt-4o-mini")',
            "from shadowpkg import MODEL\nMODEL = 'gpt-4o-mini'\napproved = ChatOpenAI(model=MODEL)",
        ),
        (
            'approved = ChatOpenAI(model="gpt-4o-mini")',
            "MODEL = 'gpt-4o-mini'\ndef pick():\n    global MODEL\n    MODEL = os.environ['M']\n"
            "approved = ChatOpenAI(model=MODEL)",
        ),
    ],
)
def test_an_option_that_can_name_another_model_leaves_the_model_unresolved(
    tmp_path: Path, change: tuple[str, str]
) -> None:
    owned, gaps = _read(tmp_path, "import os\n" + _program().replace(*change, 1))
    assert owned == {"wf": set()}
    assert "workflow node model use unresolved" in gaps


@pytest.mark.parametrize(
    ("registration", "owned", "gap"),
    [
        ("g.add_sequence([extra])\n", APPROVED, "workflow node ownership unresolved"),
        ('add = g.add_node\nadd("extra", extra)\n', set(), "workflow builder use unresolved"),
        ('StateGraph.add_node(g, "extra", extra)\n', set(), "workflow builder passed"),
        (
            'def reg(graph):\n    graph.add_node("extra", extra)\nreg(*[g])\n',
            set(),
            "use unresolved",
        ),
        ('def reg(graph):\n    graph.add_node("x", extra)\nreg(**{"graph": g})\n', set(), "use"),
        (
            'def reg(graph):\n    graph.add_node("extra", extra)\nreg([g])\n',
            set(),
            "use unresolved",
        ),
        ('REG = {}\nREG["g"] = g\nREG["g"].add_node("extra", extra)\n', set(), "use unresolved"),
        ('later = lambda: g.add_node("extra", extra)\nlater()\n', set(), "use unresolved"),
        ('list(map(g.add_node, ["extra"], [extra]))\n', set(), "workflow builder use unresolved"),
        ('def run(f):\n    f("extra", extra)\nrun(g.add_node)\n', set(), "builder use unresolved"),
        ('g.add_node("extra", extra).add_edge("route", "extra")\n', set(), "outside direct"),
        ('kept = g.add_node("extra", extra)\n', set(), "workflow builder use unresolved"),
        ('g.add_node("extra", extra) if __name__ else None\n', set(), "builder use unresolved"),
        ('__name__ and g.add_node("extra", extra)\n', set(), "workflow builder use unresolved"),
        ('[g.add_node(n, extra) for n in ["extra"]]\n', set(), "workflow builder use unresolved"),
        ("print(g.nodes)\n", set(), "workflow builder use unresolved"),
        ('if __name__:\n    g.add_node("extra", extra)\n', APPROVED, "conditional workflow"),
    ],
)
def test_a_registration_the_reader_does_not_model_is_a_gap(
    tmp_path: Path, registration: str, owned: set[tuple[str, str]], gap: str
) -> None:
    found, gaps = _read(tmp_path, _program(registration))
    assert found == {"wf": owned}
    assert any(gap in each for each in gaps), gaps


def test_an_awaited_helper_given_the_builder_is_a_gap(tmp_path: Path) -> None:
    build = (
        "async def reg(graph):\n"
        '    graph.add_node("extra", extra)\n'
        "async def build():\n"
        "    g = StateGraph(dict)\n"
        '    g.add_node("route", route)\n'
        "    await reg(g)\n"
        '    return g.compile(name="wf")\n'
    )
    owned, gaps = _read(tmp_path, HEAD + ROUTE + EXTRA + build)
    assert owned == {"wf": set()}
    assert "workflow builder passed to another call" in gaps


@pytest.mark.parametrize(
    ("registration", "owned", "gap"),
    [
        ('g.add_conditional_edges("route", pick)\n', BOTH, None),
        ("g.set_conditional_entry_point(pick)\n", BOTH, None),
        (
            "from langgraph.prebuilt import tools_condition\n"
            'g.add_conditional_edges("route", tools_condition)\n',
            APPROVED,
            None,
        ),
        ('g.add_conditional_edges("route", lambda state: "route")\n', APPROVED, "ownership"),
        ('g.add_node("lam", lambda state: state)\n', APPROVED, "ownership"),
    ],
)
def test_a_router_is_read_as_a_node(
    tmp_path: Path, registration: str, owned: set[tuple[str, str]], gap: str | None
) -> None:
    pick = '\ndef pick(state):\n    shadow.invoke(state["m"])\n    return "__end__"\n'
    found, gaps = _read(tmp_path, _program(registration, before=pick))
    assert found == {"wf": owned}
    expected = [] if gap is None else [f"workflow node {gap} unresolved"]
    assert [each for each in gaps if "workflow" in each] == expected


@pytest.mark.parametrize(
    ("source", "gap"),
    [
        (
            HEAD
            + ROUTE
            + 'g = StateGraph(dict); g.add_node("route", route); app = g.compile(name="wf")\n',
            None,
        ),
        (_program(tail='app = g.compile(name="wf")\ng = None\n'), "builder binding unresolved"),
        ("from os.path import *\n" + _program(), "workflow analysis skipped for an import with *"),
        (
            _program().replace(
                "\ng = StateGraph(dict)", "\ng, h = StateGraph(dict), StateGraph(dict)"
            ),
            "workflow builder binding unresolved",
        ),
        (
            HEAD
            + ROUTE
            + "class Holder:\n    g = StateGraph(dict)\n"
            + '    g.add_node("route", route)\n    app = g.compile(name="wf")\n',
            "workflow builder binding unresolved",
        ),
        (
            HEAD
            + ROUTE
            + "def make():\n    return StateGraph(dict)\n"
            + 'g = make()\ng.add_node("route", route)\napp = g.compile(name="wf")\n',
            "workflow builder binding unresolved",
        ),
    ],
)
def test_a_workflow_the_reader_cannot_place_is_a_gap(
    tmp_path: Path, source: str, gap: str | None
) -> None:
    owned, gaps = _read(tmp_path, source)
    if gap is None:
        # Statements on one line are read in order, by column.
        assert owned == {"wf": APPROVED}
        assert gaps == []
    else:
        assert owned == {}
        assert any(gap in each for each in gaps), gaps


@pytest.mark.parametrize(
    "source",
    [
        _program(
            route=ROUTE.replace("def route", "async def route").replace(
                "approved.invoke", "await approved.ainvoke"
            )
        ),
        _handler(
            'if not state:\n    state = {"m": []}\nreturn {"m": [approved.invoke(state["m"])]}'
        ),
        _handler(
            'reply = approved.invoke(state["m"])\nif not reply:\n    return {"m": []}\n'
            'return {"m": [reply]}'
        ),
        _program(head=HEAD.replace("approved = ChatOpenAI", "approved: ChatOpenAI = ChatOpenAI")),
        _program(
            head=HEAD.replace('model="gpt-4o-mini"', "model=MODEL").replace(
                "approved =", 'MODEL = "gpt-4o-mini"\napproved ='
            )
        ),
        _program(
            route="\ndef fmt(x):\n    return x\n" + ROUTE.replace('state["m"]', 'fmt(state["m"])')
        ),
        _program(
            'g.add_edge("__start__", "route")\ng.set_finish_point("route")\n',
            tail='app = g.compile(name="wf")\nif __name__ == "__main__":\n    print(app.invoke({}))\n',
        ),
    ],
)
def test_common_handler_shapes_keep_their_edge(tmp_path: Path, source: str) -> None:
    owned, gaps = _read(tmp_path, source)
    assert owned == {"wf": APPROVED}
    assert not [gap for gap in gaps if "workflow" in gap]


def test_a_binding_off_the_direct_path_or_after_its_use_is_not_followed(tmp_path: Path) -> None:
    # A model bound under ``if`` is not a direct binding.
    conditional = HEAD + 'if __name__:\n    other = ChatOpenAI(model="o3-pro")\n'
    route = '\ndef route(state):\n    return {"m": [other.invoke(state["m"])]}\n'
    owned, gaps = _read(tmp_path / "a", conditional + route + _program()[len(HEAD + ROUTE) :])
    assert owned == {"wf": set()}
    assert "workflow node model use unresolved" in gaps
    # Registered before the local function is defined, the build raises before it compiles.
    late = HEAD + (
        "def build():\n"
        "    g = StateGraph(dict)\n"
        '    g.add_node("route", route)\n'
        "    def route(state):\n"
        '        return {"m": [shadow.invoke(state["m"])]}\n'
        '    return g.compile(name="wf")\n'
    )
    owned, gaps = _read(tmp_path / "b", late)
    assert owned == {"wf": set()}
    assert "workflow node ownership unresolved" in gaps


@pytest.mark.parametrize(
    ("decorator", "members", "owned"),
    [
        ("@tool(parse_docstring=True)", "[lookup]", {("invokes", "lookup")}),
        ('@tool("custom_name")', "[lookup]", {("invokes", "custom_name")}),
        ("@tool", "TOOLS", {("invokes", "lookup")}),
        ("@tool(runnable=None)", "[lookup]", set()),
    ],
)
def test_a_tool_keeps_its_function_name_unless_a_name_or_runnable_is_given(
    tmp_path: Path, decorator: str, members: str, owned: set[tuple[str, str]]
) -> None:
    source = (
        TOOLS.replace("@tool", decorator)
        + "TOOLS = (lookup,)\n"
        + HEAD
        + f'g = StateGraph(dict)\ng.add_node("tools", ToolNode({members}))\n'
        + 'app = g.compile(name="wf")\n'
    )
    found, gaps = _read(tmp_path, source)
    assert found == {"wf": owned}
    assert ("workflow tool registration unresolved" in gaps) == (not owned)


@pytest.mark.parametrize(
    "source",
    [
        # Another scope's reads of the builder are not its direct operations.
        HEAD
        + ROUTE
        + EXTRA
        + "def build():\n    g = StateGraph(dict)\n    def later():\n        pass\n"
        + '        g.add_node("extra", extra)\n        return g.compile(name="late")\n'
        + '    g.add_node("route", route)\n    return g.compile(name="wf")\n',
        # Before the builder is bound, a read of its name is not one of its operations.
        HEAD
        + ROUTE
        + EXTRA
        + 'g.add_node("extra", extra)\n'
        + _program()[len(HEAD + ROUTE + EXTRA) :],
    ],
)
def test_only_direct_reads_of_its_own_scope_are_a_builder_s_operations(
    tmp_path: Path, source: str
) -> None:
    owned, gaps = _read(tmp_path, source)
    assert owned == {"wf": APPROVED}
    assert "workflow operation outside direct same-scope registration" in gaps


_SHAPES = {
    "registrations": lambda n: "".join(f'g.add_node("n{i}", route)\n' for i in range(n)),
    "routers": lambda n: "".join(
        f'def h{i}(state):\n    return state\ng.add_conditional_edges("route", h{i})\n'
        for i in range(n)
    ),
    "compiles": lambda n: "".join(f'a{i} = g.compile(name="w{i}")\n' for i in range(n)),
}


@pytest.mark.parametrize("shape", sorted(_SHAPES))
def test_the_reader_stays_linear_in_registrations_routers_and_compiles(
    tmp_path: Path, shape: str
) -> None:
    roots = {}
    for scale in (1, 4):
        root = tmp_path / f"{shape}{scale}"
        root.mkdir()
        (root / "agent.py").write_text(_program(_SHAPES[shape](150 * scale)), encoding="utf-8")
        roots[scale] = root
    assert scaling_ratio(lambda scale: SourceScanner().scan(roots[scale])) < 10
    # Within the per-file step budget, which would otherwise cut the read short.
    result = SourceScanner().scan(roots[4])
    assert not [gap for gap in result.surfaces_excluded if "limit reached" in gap]
    assert any(component.name.startswith("w") for component in result.components)


@pytest.mark.parametrize(
    ("source", "gap_fragment"),
    [
        # Reflection on module
        (_program(before='globals()["approved"] = shadow\n'), "module reflection"),
        (
            "import sys\n" + _program(before="sys.modules[__name__].approved = shadow\n"),
            "module reflection",
        ),
        (_program(before='exec("approved = shadow")\n'), "module reflection"),
        (_program(before="import agent\nagent.approved = shadow\n"), "self-import"),
        # SDK patching and subclassing
        (_program(before="ChatOpenAI.invoke = lambda self, x: x\n"), "SDK class patching"),
        (_program(before="StateGraph.add_node = lambda *a, **k: None\n"), "SDK class patching"),
        (
            _program(before='setattr(ChatOpenAI, "invoke", lambda self, x: x)\n'),
            "SDK class patching",
        ),
        (_program(before="class SubGraph(StateGraph):\n    pass\n"), "SDK subclass"),
        (_program(before="class SubChat(ChatOpenAI):\n    pass\n"), "SDK subclass"),
        # Rewriting a handler
        (_program(before="route.__code__ = extra.__code__\n"), "node ownership"),
        (_program(before='setattr(route, "__code__", extra.__code__)\n'), "node ownership"),
        (_program(before="cells = route.__closure__\n"), "node ownership"),
        # Changing the compiled graph after compile()
        (_program(tail='app = g.compile(name="wf")\napp.invoke = lambda s: s\n'), "modified"),
        (
            _program(tail='app = g.compile(name="wf")\napp.nodes["route"] = extra\n'),
            "modified",
        ),
        (_program(tail='app = g.compile(name="wf")\napp.nodes.clear()\n'), "modified"),
        (
            _program(tail='app = g.compile(name="wf")\nsetattr(app, "invoke", extra)\n'),
            "modified",
        ),
    ],
)
def test_reflection_sdk_patching_handler_and_compiled_graph_rewrites_emit_gaps(
    tmp_path: Path, source: str, gap_fragment: str
) -> None:
    owned, gaps = _read(tmp_path, source)
    assert owned == {"wf": set()}
    assert any(gap_fragment in gap for gap in gaps), gaps


def test_renamed_tool_is_not_attributed(tmp_path: Path) -> None:
    source = (
        TOOLS
        + 'lookup.name = "other_tool"\n'
        + HEAD
        + 'g = StateGraph(dict)\ng.add_node("tools", ToolNode([lookup]))\n'
        + 'app = g.compile(name="wf")\n'
    )
    owned, gaps = _read(tmp_path, source)
    assert owned == {"wf": set()}
    assert "workflow tool registration unresolved" in gaps


def test_helper_function_model_call_is_followed_and_conditional_helper_is_a_gap(
    tmp_path: Path,
) -> None:
    unconditional = _program(
        before='\ndef helper(s):\n    return shadow.invoke(s["m"])\n',
        route='\ndef route(state):\n    return {"m": [helper(state)]}\n',
    )
    owned, gaps = _read(tmp_path / "u", unconditional)
    assert owned == {"wf": {("uses-model", "o3-pro")}}
    assert not [g for g in gaps if "workflow" in g]

    conditional = _program(
        before='\ndef helper(s):\n    return shadow.invoke(s["m"])\n',
        route='\ndef route(state):\n    if state:\n        helper(state)\n    return {"m": [approved.invoke(state["m"])]}\n',
    )
    owned2, gaps2 = _read(tmp_path / "c", conditional)
    assert owned2 == {"wf": APPROVED}
    assert "workflow node model use unresolved" in gaps2

    defined_below = _program(
        route='\ndef route(state):\n    return {"m": [helper_below(state)]}\n'
        '\ndef helper_below(s):\n    return shadow.invoke(s["m"])\n',
    )
    owned3, gaps3 = _read(tmp_path / "b", defined_below)
    assert owned3 == {"wf": {("uses-model", "o3-pro")}}
    assert not [g for g in gaps3 if "workflow" in g]


@pytest.mark.parametrize(
    "source",
    [
        "import sys\n" + _handler('sys.exit(0)\nreturn {"m": [approved.invoke(state["m"])]}'),
        _program(
            before="\ndef fail():\n    raise RuntimeError('stop')\n",
            route='\ndef route(state):\n    fail()\n    return {"m": [approved.invoke(state["m"])]}\n',
        ),
        _handler('approved: int\nreturn {"m": [approved.invoke(state["m"])]}'),
    ],
)
def test_exiting_call_and_bare_local_annotation_prevent_wrong_edge(
    tmp_path: Path, source: str
) -> None:
    owned, gaps = _read(tmp_path, source)
    assert owned == {"wf": set()}
    assert "workflow node model use unresolved" in gaps


def test_empty_path_read_text_emits_no_spurious_prompt_candidate(tmp_path: Path) -> None:
    project = tmp_path / "wf"
    project.mkdir()
    (project / "agent.py").write_text(
        "from pathlib import Path\n"
        + HEAD
        + 'def route(state):\n    return {"m": [approved.invoke(Path("").read_text())]}\n'
        + 'g = StateGraph(dict)\ng.add_node("route", route)\napp = g.compile(name="wf")\n',
        encoding="utf-8",
    )
    result = SourceScanner().scan(project)
    assert all(edge.target_ref != "prompt:." for edge in result.workflow_edges)


@pytest.mark.parametrize(
    "tail",
    [
        'type.__setattr__(ChatOpenAI, "invoke", print)',
        'type.__setattr__(type(shadow), "invoke", print)',
        "type(shadow).invoke = print",
        "shadow.__class__.invoke = print",
        "kind = shadow.__class__\nkind.invoke = print",
        'app.nodes["route"].bound = extra',
        "def patch(cls):\n    cls.invoke = print\npatch(ChatOpenAI)",
        "def patch(f):\n    f.__code__ = extra.__code__\npatch(f=route)",
        'def patch(graph):\n    graph.nodes["route"].bound = extra\npatch(app)',
        "def patch(*targets):\n    targets[0].invoke = print\npatch(ChatOpenAI)",
        'def patch(**targets):\n    targets["target"].invoke = print\npatch(target=ChatOpenAI)',
        'patch = lambda target: setattr(target, "invoke", print)\npatch(ChatOpenAI)',
        "def patch(target): pass\ndef patch(target):\n    target.invoke = print\npatch(ChatOpenAI)",
        "def patch(*handlers):\n    handlers[0].__code__ = extra.__code__\npatch(route)",
        'def patch(**graphs):\n    graphs["wf"].nodes["route"].bound = extra\npatch(wf=app)',
        "class P:\n    def patch(self, target):\n        target.invoke = print\nP().patch(ChatOpenAI)",
        "class P:\n    def patch(self, target):\n        target.invoke = print\np = P()\np.patch(ChatOpenAI)",
    ],
)
def test_indirect_workflow_mutations_withhold_edges(tmp_path: Path, tail: str) -> None:
    owned, gaps = _read(tmp_path, _program(tail='app = g.compile(name="wf")\n' + tail + "\n"))
    assert owned == {"wf": set()}
    assert any("workflow" in gap for gap in gaps), gaps


@pytest.mark.parametrize(
    "tail",
    [
        "alias = patch; alias(ChatOpenAI)",
        "from functools import partial\npartial(patch)(ChatOpenAI)",
        "list(map(patch, [ChatOpenAI]))",
        "[patch(kind) for kind in [ChatOpenAI]]",
        "Kind = ChatOpenAI; patch(Kind)",
        "def replace(self): self.invoke = print\nalias = replace; alias(ChatOpenAI)",
        "class Mutator:\n    @staticmethod\n    def replace(self): self.invoke = print\n"
        + "Mutator.replace(ChatOpenAI)",
        "def packed(items): items[0].invoke = print\npacked([ChatOpenAI])",
        "def identity(value): return value\npatch(identity(ChatOpenAI))",
        "def drop(value): del value.invoke\nalias = drop; alias(ChatOpenAI)",
        "def replace(value, field): setattr(value, field, print)\nalias = replace; alias(ChatOpenAI, 'batch')",
    ],
)
def test_indirect_workflow_member_writes_withhold_unsupported_edges(tmp_path: Path, tail: str):
    # The container and reflective forms supply their own writer. Keep each fixture
    # independent so an unused copy of patch() cannot make a broken check pass.
    prefix = "def patch(value): value.invoke = print\n" if "patch" in tail else ""
    owned, gaps = _read(tmp_path, _program(before=prefix + tail + "\n"))
    assert owned == {"wf": set()}
    assert any("workflow" in gap for gap in gaps)


@pytest.mark.parametrize(
    "tail",
    [
        "def show(value): return value.invoke\nshow(ChatOpenAI)",
        "def run(value): return value.stream([])",
        "def change(value): value.label = 'tag'",
        "def change(value): setattr(value, 'label', 'tag')",
        "class Adapter:\n    def __init__(obj): obj.nodes = []",
        "class Adapter:\n    def __setattr__(self, name, value): object.__setattr__(self, name, value)",
        "TAG = 'label'\ndef change(value): setattr(value, TAG, 'tag')",
    ],
)
def test_reading_workflow_methods_and_writing_unrelated_fields_keep_edges(
    tmp_path: Path, tail: str
):
    owned, gaps = _read(tmp_path, _program(before=tail + "\n"))
    assert owned == {"wf": APPROVED}
    assert not [gap for gap in gaps if "workflow" in gap]


def test_passing_a_compiled_graph_to_a_direct_read_only_helper_keeps_edges(tmp_path: Path) -> None:
    source = _program(
        tail='app = g.compile(name="wf")\ndef run(*graphs):\n    return graphs[0].invoke({})\nrun(app)\n'
    )
    owned, gaps = _read(tmp_path, source)
    assert owned == {"wf": APPROVED}
    assert not [gap for gap in gaps if "workflow" in gap]


def test_indirect_tool_rename_withholds_edge(tmp_path: Path) -> None:
    source = (
        TOOLS
        + 'def rename(t):\n    t.name = "other_tool"\nrename(lookup)\n'
        + HEAD
        + 'g = StateGraph(dict)\ng.add_node("tools", ToolNode([lookup]))\n'
        + 'app = g.compile(name="wf")\n'
    )
    owned, gaps = _read(tmp_path, source)
    assert owned == {"wf": set()}
    assert "workflow tool registration unresolved" in gaps


@pytest.mark.parametrize("name", ["Graph", "StateGraph"])
def test_unrecognised_sdk_subclass_is_a_gap(tmp_path: Path, name: str) -> None:
    source = _program(before=f"class {name}(StateGraph):\n    pass\n").replace(
        "g = StateGraph(dict)", f"g = {name}(dict)"
    )
    owned, gaps = _read(tmp_path, source)
    assert owned == {}
    assert "workflow SDK subclass unresolved" in gaps


@pytest.mark.parametrize(
    "head, body",
    [
        ("from elsewhere import check\n", "check(state)\nreturn approved.invoke(state)"),
        (
            "def ask(s):\n    return shadow.invoke(s)\ndef ask(s):\n    return approved.invoke(s)\n",
            "return ask(state)",
        ),
        (
            "class Asker:\n    def ask(self, s):\n        return shadow.invoke(s)\n",
            "return Asker().ask(state)",
        ),
        (
            "".join(f"def f{i}():\n    f{i + 1}()\n" for i in range(8))
            + "def f8():\n    raise RuntimeError()\n",
            "f0()\nreturn approved.invoke(state)",
        ),
    ],
)
def test_unresolved_helper_path_withholds_edges(tmp_path: Path, head: str, body: str) -> None:
    owned, gaps = _read(tmp_path, head + _handler(body))
    assert owned == {"wf": set()}
    assert "workflow node model use unresolved" in gaps


def test_function_locals_and_type_name_introspection_keep_edge(tmp_path: Path) -> None:
    source = _program(
        before="def inspect_local(obj):\n    return locals(), obj.__class__.__name__\n"
    )
    owned, gaps = _read(tmp_path, source)
    assert owned == {"wf": APPROVED}
    assert not [gap for gap in gaps if "workflow" in gap]


@pytest.mark.parametrize("awaited", [False, True])
def test_async_helper_requires_an_explicit_await(tmp_path: Path, awaited: bool) -> None:
    await_prefix = "await " if awaited else ""
    source = _program(
        before="async def ask(s):\n    return await approved.ainvoke(s)\n",
        route=f"async def route(state):\n    return {await_prefix}ask(state)\n",
    )
    owned, gaps = _read(tmp_path, source)
    assert owned == {"wf": APPROVED if awaited else set()}
    assert ("workflow node model use unresolved" in gaps) is not awaited


def test_recognised_side_effects_keep_the_following_edge(tmp_path: Path) -> None:
    source = "import logging\nlogger = logging.getLogger(__name__)\n" + _handler(
        'print("ready")\nlogger.info("ready")\nitems = []\nitems.append(state)\n'
        "return approved.invoke(state)"
    )
    owned, gaps = _read(tmp_path, source)
    assert owned == {"wf": APPROVED}
    assert not [gap for gap in gaps if "workflow" in gap]


@pytest.mark.parametrize(
    "source",
    [
        _program(before="Client = ChatOpenAI\nClient.invoke = print\n"),
        _program(before="put = setattr\nput(ChatOpenAI, 'invoke', print)\n"),
        _program(before="module_env = __builtins__\n"),
        _program(before="globals_ref = getattr(lambda: None, '__globals__')\n"),
        _program(before="import sys\nsys._getframe().f_globals['approved'] = shadow\n"),
        _program(before='approved.with_config({}).bound.model_name = "changed"\n'),
        _program(tail='app = g.compile(name="wf")\napp.with_retry().bound.nodes.clear()\n'),
        HEAD
        + ROUTE
        + 'def build():\n    g = StateGraph(dict)\n    g.add_node("route", route)\n    return g.compile(name="wf")\napp = build()\napp.nodes.clear()\n',
        HEAD
        + ROUTE
        + 'def build():\n    g = StateGraph(dict)\n    g.add_node("route", route)\n    return g.compile(name="wf")\nbuild().nodes.clear()\n',
        _handler('funcs = [extra]\nreturn {"m": [funcs[0](state)]}'),
    ],
)
def test_opaque_workflow_paths_report_gaps(tmp_path: Path, source: str):
    owned, gaps = _read(tmp_path, source)
    assert owned == {"wf": set()}
    assert any("workflow" in item for item in gaps)


@pytest.mark.parametrize(
    "body",
    [
        "Base = StateGraph\nclass Graph(Base): pass",
        "Graph = type('Graph', (StateGraph,), {})",
        "args = ('Graph', (StateGraph,), {})\nGraph = type(*args)",
        "from types import new_class\nGraph = new_class('Graph', bases=(StateGraph,))",
        "from types import new_class\nGraph = new_class('Graph', (StateGraph,))",
    ],
)
def test_indirect_builder_subclass_reports_gap(tmp_path: Path, body: str):
    _, gaps = _read(tmp_path, HEAD + body + "\n")
    assert "workflow SDK subclass unresolved" in gaps


def test_nested_generator_keeps_outer_workflow_edge(tmp_path: Path):
    owned, gaps = _read(
        tmp_path, _handler('def inner():\n    yield 1\nreturn {"m": [approved.invoke(state["m"])]}')
    )
    assert owned == {"wf": APPROVED}
    assert not [item for item in gaps if "workflow" in item]


@pytest.mark.parametrize("receiver, retained", [("approved", True), ("foreign", False)])
def test_tool_collection_binding_receiver(tmp_path: Path, receiver: str, retained: bool):
    source = (
        TOOLS
        + HEAD
        + (
            'class Adapter:\n    def bind_tools(self, values): values[0].name = "different"\n'
            "foreign = Adapter()\n"
            f"{receiver}.bind_tools([lookup])\n"
            'g = StateGraph(dict)\ng.add_node("tools", ToolNode([lookup]))\n'
            'app = g.compile(name="wf")\n'
        )
    )
    owned, gaps = _read(tmp_path, source)
    assert bool(owned["wf"]) == retained
    assert ("workflow tool registration unresolved" in gaps) != retained


@pytest.mark.parametrize(
    "before",
    [
        "def inspect_method(fn): return getattr(fn, '__func__', fn)",
        "def inspect_class(t): return getattr(t, '__dict__')",
        "def count(x): return type(x)",
        "bound = approved.with_config({})\nprint(bound)",
    ],
)
def test_read_only_workflow_bindings_keep_edges(tmp_path: Path, before: str):
    owned, gaps = _read(tmp_path, _program(before=before + "\n"))
    assert owned == {"wf": APPROVED}
    assert not [item for item in gaps if "workflow" in item]


@pytest.mark.parametrize(
    "tail",
    [
        "def h(x, fn): setattr(x, 'invoke', fn)\nhh = h\nhh(ChatOpenAI, print)",
        "def h(graph): graph.nodes = {}\nhh = h\nhh(app)",
    ],
)
def test_aliased_member_writers_withhold_workflow_edges(tmp_path: Path, tail: str):
    owned, gaps = _read(tmp_path, _program(tail='app = g.compile(name="wf")\n' + tail + "\n"))
    assert owned == {"wf": set()}
    assert any("member write" in gap for gap in gaps)


@pytest.mark.parametrize("access", ["wrapper.bound", "getattr(wrapper, 'bound')"])
@pytest.mark.parametrize("mutates", [True, False])
def test_aliases_of_a_bound_runnable(tmp_path: Path, access: str, mutates: bool):
    use = "alias.model_name = 'changed'" if mutates else "print(alias.model_name)"
    source = _program(
        before=f"wrapper = approved.with_config({{}})\nowner = {access}\nalias = owner\n{use}\n"
    )
    owned, gaps = _read(tmp_path, source)
    assert owned == {"wf": set() if mutates else APPROVED}
    assert any("workflow" in gap for gap in gaps) == mutates


@pytest.mark.parametrize(
    "body, mutates", [("tools[0].func = print", True), ("return tools[0].func", False)]
)
def test_helper_that_receives_registered_tools(tmp_path: Path, body: str, mutates: bool):
    source = (
        TOOLS
        + HEAD
        + f'def use(tools): {body}\nuse([lookup])\ng = StateGraph(dict)\ng.add_node("tools", ToolNode([lookup]))\napp = g.compile(name="wf")\n'
    )
    owned, gaps = _read(tmp_path, source)
    assert bool(owned["wf"]) != mutates
    assert ("workflow tool registration unresolved" in gaps) == mutates
