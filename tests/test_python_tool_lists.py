"""Static declarations from Python MCP list handlers never establish runtime behavior."""

import ast
import json
from pathlib import Path
from textwrap import indent

import pytest

from nexus_symbiote.core.enums import AssuranceLevel
from nexus_symbiote.core.models import MCPServerComponent, ToolComponent
from nexus_symbiote.scanners.base import KnownValues, ScanResult
from nexus_symbiote.scanners.mcp import MCPScanner
from nexus_symbiote.scanners.python_tools import collect_python_tools

IMPORTS = """from enum import Enum as Choice
from mcp.server import Server as Factory
from mcp.types import Tool as Declaration
"""
ENUM = """class Operations(str, Choice):
    READ = "read_status"
    WRITE = "save_status"
"""
SERVER = 'app = Factory("service")\n'
HANDLER = """@app.list_tools()
async def list_items():
    return [Declaration(name=Operations.READ.value, inputSchema={})]
"""
SOURCE = IMPORTS + ENUM + SERVER + HANDLER


def inventory(root: Path, source: str):
    (root / "server.py").write_text(source, encoding="utf-8")
    report = MCPScanner().scan(root)
    return report, [c for c in report.components if isinstance(c, ToolComponent)]


def test_bound_list_declares_only_returned_tools_and_keeps_the_dispatch_gap(tmp_path):
    marker = tmp_path / "executed"
    source = (
        IMPORTS.replace("Tool as Declaration", "Tool as Declaration, ToolAnnotations")
        + ENUM
        + f"""
async def startup(zone, settings):
    app = Factory("service")
    settings.option = True
    @app.list_tools()
    async def list_items() -> list[Declaration]:
        "Describe the available tools."
        return [
            Declaration(name=Operations.READ.value, inputSchema={{"description": f"zone {{zone}}"}}),
            Declaration(name="other-tool", inputSchema={{}}, annotations=ToolAnnotations(readOnlyHint=True)),
        ]
    @app.call_tool()
    async def dispatch(name, arguments):
        return [Declaration(name="decoy", inputSchema={{}})]

open({str(marker)!r}, "w").close()
"""
    )
    result, tools = inventory(tmp_path, source)
    assert not marker.exists()
    assert not result.scan_failures
    assert [t.name for t in tools] == ["read_status", "other-tool"]
    (server,) = (c for c in result.components if isinstance(c, MCPServerComponent))
    assert server.name == "service" and server.tool_count == 2
    assert server.tool_refs == [t.bom_ref for t in tools]
    for tool in tools:
        assert tool.assurance_level == AssuranceLevel.DECLARED
        assert tool.mcp_server_ref == server.bom_ref
        assert tool.properties["source_sha256"] == server.properties["source_sha256"]
        assert "Declaration(" in source.splitlines()[tool.properties["declaration_line"] - 1]
        assert tool.claims["tool_definition"].unknown_reason
        assert tool.input_schema is None and tool.definition_hash is None
        assert tool.capabilities is None and not tool.annotations
    assert any(
        "dispatch and effective descriptors uncollected" in s for s in result.surfaces_excluded
    )


def test_module_list_accepts_direct_low_level_and_strenum_aliases(tmp_path):
    source = (
        SOURCE.replace("from mcp.server import", "from mcp.server.lowlevel import")
        .replace("Enum as Choice", "StrEnum as Choice")
        .replace("str, Choice", "Choice")
    )
    result, tools = inventory(tmp_path, source)
    assert not result.scan_failures and [t.name for t in tools] == ["read_status"]


@pytest.mark.parametrize(
    "source",
    [
        SOURCE.replace("from mcp.types", "from other"),
        SOURCE.replace("from enum", "from other"),
        SOURCE + "app = make_app()\n",
        SOURCE + "alias = app\n",
        SOURCE + "alias = app.run\n",
        SOURCE + "Operations = other\n",
        SOURCE + "Declaration = other\n",
        SOURCE + "Operations.READ._value_ = 'another'\n",
        SOURCE + "del Operations.READ\n",
        SOURCE + "from somewhere import *\n",
        SOURCE + "other = globals()\n",
        SOURCE + HANDLER,
        SOURCE.replace("str, Choice", "str, Fake"),
        SOURCE.replace("str, Choice", "Choice"),
        SOURCE.replace("str, Choice", "Other, Choice"),
        SOURCE.replace("class Operations", "@wrap\nclass Operations"),
        SOURCE.replace('"read_status"', "choose()"),
        SOURCE.replace("Operations.READ.value", "Operations.MISSING.value"),
        SOURCE.replace("Operations.READ.value", "Operations.READ"),
        SOURCE.replace("Operations.READ.value", '"contains whitespace"'),
        SOURCE.replace("inputSchema={}", "**options"),
        SOURCE.replace("return [", "if condition:\n        return ["),
        SOURCE.replace("@app", "@wrap\n@app"),
        SOURCE.replace("list_tools()", "list_tools(options)"),
        SOURCE.replace("async def list_items()", "async def list_items(Declaration)"),
        SOURCE.replace("app.list_tools", "alias.list_tools"),
        SOURCE.replace("app = Factory", "app = other = Factory"),
        SOURCE.replace("app = Factory", "app = Local"),
        SOURCE.replace("app = Factory", "if flag:\n    app = Factory"),
        IMPORTS + ENUM + "def setup():\n    " + SERVER + HANDLER,
        IMPORTS + ENUM + HANDLER + SERVER,
        IMPORTS + ENUM + SERVER + "if enabled:\n" + indent(HANDLER, "    "),
        IMPORTS + ENUM + SERVER + "raise RuntimeError()\n" + HANDLER,
        ENUM + IMPORTS + SERVER + HANDLER,
        IMPORTS + SERVER + HANDLER + ENUM,
    ],
)
def test_unresolved_or_nonliteral_handlers_stay_gaps(tmp_path, source):
    report, tools = inventory(tmp_path, source)
    assert not tools
    assert any("low-level MCP server tool list uncollected" in g for g in report.surfaces_excluded)


def test_unrelated_server_using_tool_records_is_not_an_mcp_declaration(tmp_path):
    _, tools = inventory(tmp_path, SOURCE.replace("from mcp.server", "from other"))
    assert not tools


@pytest.mark.parametrize("module", ["enum", "mcp"])
def test_checkout_shadow_is_not_attributed_to_the_sdk(tmp_path, module):
    (tmp_path / f"{module}.py").write_text("from somewhere import *\n")
    report, tools = inventory(tmp_path, SOURCE)
    assert not tools and report.surfaces_excluded


def test_a_mixed_list_preserves_the_visible_declaration_and_reports_a_gap(tmp_path):
    source = SOURCE.replace("inputSchema={})]", "inputSchema={}), unknown(), *extra]")
    report, tools = inventory(tmp_path, source)
    assert [tool.name for tool in tools] == ["read_status"]
    assert any("unresolved Python MCP tool" in g for g in report.surfaces_excluded)


def test_a_configuration_value_must_not_become_a_tool_reference():
    tree = ast.parse(SOURCE)
    result = ScanResult(scanner_name="mcp")
    collect_python_tools(
        tree, list(ast.walk(tree)), SOURCE, Path("server.py"), result, KnownValues(["read_status"])
    )
    assert not result.components and result.surfaces_excluded
    assert "read_status" not in json.dumps(result.surfaces_excluded)


def test_duplicate_names_fail_collection(tmp_path):
    source = SOURCE.replace("inputSchema={})]", 'inputSchema={}), Declaration(name="read_status")]')
    report, tools = inventory(tmp_path, source)
    assert [tool.name for tool in tools] == ["read_status"]
    assert any("duplicate Python MCP tool" in failure for failure in report.scan_failures)


def test_direct_list_obeys_the_source_registration_limit(tmp_path):
    names = ", ".join(f'Declaration(name="tool_{i}", inputSchema={{}})' for i in range(1001))
    source = (
        IMPORTS + SERVER + "@app.list_tools()\nasync def items():\n    return [" + names + "]\n"
    )
    report, tools = inventory(tmp_path, source)
    assert not tools
    assert any("registration limit exceeded" in failure for failure in report.scan_failures)
