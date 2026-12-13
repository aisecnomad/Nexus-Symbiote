"""Static Go declarations remain unverified, even on fully literal tool sets."""

from pathlib import Path

import pytest

from nexus_symbiote.core.enums import AssuranceLevel
from nexus_symbiote.core.hashing import hash_bytes
from nexus_symbiote.core.models import ToolComponent
from nexus_symbiote.scanners import go_tokens
from nexus_symbiote.scanners.base import ScanResult
from nexus_symbiote.scanners.go_mcp import collect_go_source
from nexus_symbiote.scanners.mcp import MCPScanner

SDK = "github.com/modelcontextprotocol/go-sdk/mcp"
IMPORT = f'package demo\nimport "{SDK}"\n'


def collect(code: str) -> ScanResult:
    result = ScanResult(scanner_name="mcp")
    collect_go_source(Path("lib/list.go"), code.encode(), result)
    return result


def test_names_hidden_in_comments_runes_strings_or_nested_fields_do_not_count(tmp_path):
    content = (
        f'package control\nimport (\n  sdk "{SDK}"\n)\n'
        '/* sdk.Tool{Name:"comment"}\n */\n'
        'var text = `sdk.Tool{Name:"string"}`\n'
        "var quote = '\"'\n"
        'var sample = sdk.Tool{Meta: entry{Name:"nested"}, Name:"read_notes",}\n'
        "var other = &sdk.Tool{ Name: `lookup` }\n"
    )
    (tmp_path / "tools.go").write_text(content)
    (tmp_path / "tools_test.go").write_text(IMPORT + 'var skip = mcp.Tool{Name:"example"}')
    result = MCPScanner().scan(tmp_path)
    tools = [item for item in result.components if isinstance(item, ToolComponent)]
    assert [(t.name, t.properties["declaration_line"]) for t in tools] == [
        ("read_notes", 9),
        ("lookup", 10),
    ]
    assert "tools.go" in result.surfaces_scanned
    assert not result.scan_failures
    assert any("registrations unresolved" in x for x in result.surfaces_excluded)
    for t in tools:
        assert t.properties["source_sha256"] == hash_bytes(content.encode())
        assert t.assurance_level == AssuranceLevel.DECLARED
        assert t.mcp_server_ref is None and t.definition_hash is None
        assert t.claims["tool_definition"].unknown_reason


@pytest.mark.parametrize(
    "expr",
    [
        "mcp.Tool{Name: dynamic}",
        'mcp.Tool{Name:"x" + other}',
        'mcp.Tool{Name: "a",Name: "b"}',
        'mcp.Tool{Config: child{Name:"nested"}}',
        'mcp.Tool{Name:"white space"}',
        'mcp.Tool{Name:"read\\\\x5ffile"}',
        'mcp.Tool{Name: "x" + "z"}',
        "mcp.Tool{}",
        'mcp.NewTool("wrong_sdk")',
    ],
)
def test_dynamic_or_unrecognized_names_stay_unresolved(expr):
    result = collect(IMPORT + "var tool = " + expr)
    assert not result.components
    assert result.surfaces_excluded


@pytest.mark.parametrize(
    "code",
    [
        f'// import "{SDK}"\nvar t = mcp.Tool{{Name:"decoy"}}',
        f'var x = `import "{SDK}"`\nvar t = mcp.Tool{{Name:"decoy"}}',
        f'import "{SDK}x"\nvar t = mcp.Tool{{Name:"decoy"}}',
    ],
)
def test_import_evidence_must_be_real(code):
    result = collect("package demo\n" + code)
    assert not (result.components or result.scan_failures or result.surfaces_excluded)


def test_mark3_go_declarations_and_duplicate_names():
    content = 'package demo\nimport "github.com/mark3labs/mcp-go/mcp"\n'
    declaration = 'var x = mcp.NewTool("lookup",mcp.WithDescription("example"))\n'
    result = collect(content + declaration)
    assert [t.name for t in result.components] == ["lookup"]
    assert not result.scan_failures
    repeated = collect(content + declaration + 'var y = mcp.Tool{Name:"lookup"}')
    assert len(repeated.components) == 1
    assert repeated.scan_failures


@pytest.mark.parametrize(
    "bad",
    [
        "/*",
        '"unfinished',
        "`unfinished",
        "(",
        "}",
        "([)]",
        "import (",
        "import x",
        'var example = "a\nb"',
        "\x00",
        "\ufeff",
        "var mcp = other",
        "mcp := other",
        'import mcp "example.com/other"',
        'import . "' + SDK + '"',
    ],
)
def test_ambiguous_sources_fail_without_partial_names(bad):
    result = collect(IMPORT + 'var x = mcp.Tool{Name:"lookup"}\n' + bad)
    assert result.scan_failures and not result.components


def test_token_limit_and_good_string_boundaries(monkeypatch):
    entries = go_tokens.tokens('\ufeffα := "quoted\\"value" /* \n */ `raw\ntext` // tail')
    assert [(item.value, item.line) for item in entries] == [
        ("α", 1),
        (":=", 1),
        ('"quoted\\"value"', 1),
        ("`raw\ntext`", 2),
    ]
    monkeypatch.setattr(go_tokens, "MAX_TOKENS", 2)
    assert collect(IMPORT).scan_failures


@pytest.mark.parametrize("name", ["internalValue", "read-internalValue-now"])
def test_go_tool_names_are_checked_against_configuration(tmp_path, name):
    (tmp_path / ".mcp.json").write_text(
        '{"mcpServers":{"sample":{"command":"run","env":{"TOKEN":"internalValue"}}}}'
    )
    (tmp_path / "tools.go").write_text(
        IMPORT + f'var first = mcp.Tool{{Name:"{name}"}}\n' + 'var second = mcp.Tool{Name:"public"}'
    )
    result = MCPScanner().scan(tmp_path)
    tools = [item for item in result.components if isinstance(item, ToolComponent)]
    assert [tool.name for tool in tools] == ["public"]
    assert "internalValue" not in str(result)
    assert any("unresolved MCP tool name" in gap for gap in result.surfaces_excluded)


def test_package_clause_does_not_shadow_the_import():
    source = IMPORT.replace("package demo", "package mcp")
    result = collect(source + 'var first = mcp.Tool{Name: "lookup"}')
    assert [tool.name for tool in result.components] == ["lookup"]
    assert not result.scan_failures
    shadow = collect(source + 'var mcp = other\nvar first = mcp.Tool{Name: "lookup"}')
    assert not shadow.components and shadow.scan_failures
