"""Only follow repository helper calls carrying the exact collected MCP binding."""

from dataclasses import replace

import pytest

from nexus_symbiote import limits
from nexus_symbiote.core.enums import AssuranceLevel
from nexus_symbiote.core.hashing import hash_bytes
from nexus_symbiote.core.models import MCPServerComponent, ToolComponent
from nexus_symbiote.scanners.mcp import MCPScanner

ENTRY = """import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { bind as setup } from "./helpers.js";
const server = new McpServer({name: "demo"});
"""
HELPER = """import { declare as add } from "./tools/add.js";
export const bind = (s, opts = {}) => { add(s, opts); };
"""
TOOLS = """function provide(s, options) {
  s.registerTool("describe", {}, async () => options);
  s.tool('details', {}, handler);
  s.registerPrompt("decoy", {}, handler);
}
export { provide as declare };
"""


def _scan(root, call="setup(server);", helper=HELPER, leaf=TOOLS):
    (root / "main.js").write_text(ENTRY + call, encoding="utf-8")
    (root / "helpers.js").write_text(helper, encoding="utf-8")
    (root / "tools").mkdir(exist_ok=True)
    (root / "tools/add.js").write_text(leaf, encoding="utf-8")
    return MCPScanner().scan(root)


def _tools(result):
    return [item for item in result.components if isinstance(item, ToolComponent)]


def test_nested_helpers_are_declared_once_across_alternative_dispatchers(tmp_path):
    result = _scan(tmp_path, "if (local) { await setup(server); } else { setup(server); }")
    assert not result.scan_failures and not result.surfaces_excluded
    server = next(c for c in result.components if isinstance(c, MCPServerComponent))
    tools = _tools(result)
    assert [c.name for c in tools] == ["describe", "details"]
    assert server.tool_count == 2 and server.tool_refs == [t.bom_ref for t in tools]
    assert {"helpers.js", "tools/add.js", "main.js"} <= set(result.surfaces_scanned)
    for tool in tools:
        assert tool.source_path == "tools/add.js"
        assert tool.properties["source_sha256"] == hash_bytes(TOOLS.encode())
        assert tool.properties["registration_via"] == "imported-helper"
        assert tool.assurance_level == AssuranceLevel.DECLARED
        assert tool.mcp_server_ref == server.bom_ref
        assert tool.definition_hash is None
        assert tool.claims["tool_definition"].unknown_reason


@pytest.mark.parametrize(
    "call",
    [
        "setup(other);",
        "function unrelated(server) { setup(server); }",
        "function unrelated(setup) { setup(server); }",
        "function unrelated() { const setup = other; setup(server); }",
        "/* setup(server); */",
    ],
)
def test_unreached_helpers_and_shadowed_names_never_bind_tools(tmp_path, call):
    assert not _tools(_scan(tmp_path, call))


@pytest.mark.parametrize(
    "helper",
    [
        "export function bind(server) { server.tool(name, handler); }",
        "export function bind(server) { server = other; server.tool('wrong', handler); }",
        "export function bind(server) { {const server = other; server.tool('wrong', handler);} }",
        "export function bind(server) { forward(server); }",
        "export function bind(server) { server[method]('wrong', handler); }",
        "export function bind(server) { server.tool('wrong', handler); } bind = other;",
        "export function bind(server) { server.tool('wrong', handler); } export {other as bind};",
        "export { bind } from './other.js';",
        "function bind(server) { server.tool('wrong', handler); }",
        "export const bind = ",
        "import { bind as next } from './helpers.js'; export function bind(s) { next(s) }",
        "import { bind as next } from '../outside.js'; export function bind(s) { next(s) }",
    ],
)
def test_unresolved_helpers_report_gap_without_declaring_unproven_tools(tmp_path, helper):
    result = _scan(tmp_path, helper=helper)
    assert not _tools(result)
    assert result.surfaces_excluded or result.scan_failures


def test_duplicate_registrations_in_separate_helpers_fail_collection(tmp_path):
    helper = """import { declare as add } from "./tools/add.js";
export function bind(s) { s.registerTool("describe", {}, handler); add(s); }
"""
    result = _scan(tmp_path, helper=helper)
    assert any("duplicate MCP tool registration" in f for f in result.scan_failures)


def test_only_collected_helper_bytes_within_limits_can_supply_tools(tmp_path):
    _scan(tmp_path)
    scanner = MCPScanner()
    scanner.configure(exclude_paths=["tools"])
    result = scanner.scan(tmp_path)
    assert not _tools(result) and result.surfaces_excluded
    with limits.applied(replace(limits.DEFAULTS, syntax_bytes=300)):
        result = _scan(tmp_path, leaf=TOOLS + " " * 300)
    assert not _tools(result)
    assert any("syntax-bytes" in f for f in result.scan_failures)


def test_helper_uses_utf16_source_digest_and_supports_explicit_ts_imports(tmp_path):
    (tmp_path / "main.ts").write_text(ENTRY.replace("helpers.js", "add.ts") + "setup((server));")
    data = """export function bind(s: McpServer) { s['registerTool']("read", {}, () => {}); }""".encode(
        "utf-16"
    )
    (tmp_path / "add.ts").write_bytes(data)
    result = MCPScanner().scan(tmp_path)
    assert not result.scan_failures and not result.surfaces_excluded
    assert [t.name for t in _tools(result)] == ["read"]
    assert _tools(result)[0].properties["source_sha256"] == hash_bytes(data)


@pytest.mark.parametrize(
    ("binding", "invocation"),
    [
        ("import setup from './unconfirmed-name.js'", "setup(server)"),
        ("import * as api from './unconfirmed-name.js'", "api.setup(server)"),
        ("import {setup} from './unconfirmed-name.js'", "setup(server)"),
        ("import {setup} from './unconfirmed-name'", "setup(server)"),
        ("import {setup} from './unconfirmed-name.js'", "setup(x, server)"),
    ],
)
def test_unresolved_imports_do_not_echo_source_text(tmp_path, binding, invocation):
    code = ENTRY.replace('import { bind as setup } from "./helpers.js"', binding)
    (tmp_path / "entry.js").write_text(code + invocation)
    result = MCPScanner().scan(tmp_path)
    assert not _tools(result)
    assert any("helper unresolved" in s for s in result.surfaces_excluded)
    assert "unconfirmed-name" not in str(result)


def test_untrusted_tool_name_is_withheld_if_known_from_configuration(tmp_path):
    (tmp_path / ".mcp.json").write_text(
        '{"mcpServers":{"sample":{"command":"run","env":{"TOKEN":"internalValue"}}}}'
    )
    result = _scan(tmp_path, helper='export const bind = s => s.tool("internalValue", handler);')
    assert not _tools(result)
    assert any("unresolved MCP tool name" in s for s in result.surfaces_excluded)
    assert "internalValue" not in str(result)


def test_imported_server_helpers_are_bounded(tmp_path, monkeypatch):
    from nexus_symbiote.scanners import ts_tools

    monkeypatch.setattr(ts_tools, "MAX_REGISTRATIONS", 1)
    result = _scan(tmp_path)
    assert not _tools(result)
    assert any("imported MCP helper" in s for s in result.scan_failures)


def test_a_helper_shared_by_multiple_servers_records_a_gap(tmp_path):
    result = _scan(tmp_path, "const s = new McpServer({}); setup(server); setup(s);")
    assert any("multiple MCP servers" in s for s in result.surfaces_excluded)


def test_helper_forwarding_ends_after_two_imports(tmp_path):
    (tmp_path / "tools").mkdir()
    (tmp_path / "tools/final.js").write_text('export const leaf = s => s.tool("deep", handler);')
    leaf = """import { leaf } from './final.js'; export const declare = s => leaf(s);"""
    result = _scan(tmp_path, leaf=leaf)
    assert not _tools(result)
    assert any("helper unresolved" in s for s in result.surfaces_excluded)


def test_direct_registration_uses_the_same_name_policy(tmp_path):
    (tmp_path / ".mcp.json").write_text(
        '{"mcpServers":{"sample":{"command":"run","env":{"TOKEN":"internalValue"}}}}'
    )
    result = _scan(tmp_path, 'server.tool("internalValue", handler);')
    assert not _tools(result)
    assert "internalValue" not in str(result)
    assert any("unresolved MCP tool name" in gap for gap in result.surfaces_excluded)


@pytest.mark.parametrize("unrelated", [False, True])
def test_only_the_exact_resolved_helper_call_clears_its_receiver_gap(tmp_path, unrelated):
    (tmp_path / "main.ts").write_text(ENTRY.replace("helpers.js", "helpers.ts") + "setup(server);")
    typed = (
        ENTRY.splitlines()[0]
        + '\nexport function bind(s: McpServer) { s.tool("listed", handler); }'
    )
    if unrelated:
        typed += ' export function other(s: McpServer) { s.tool("other", handler); }'
    (tmp_path / "helpers.ts").write_text(typed)
    result = MCPScanner().scan(tmp_path)
    assert [tool.name for tool in _tools(result)] == ["listed"]
    assert sum(
        "unresolved MCP registration receiver" in s for s in result.surfaces_excluded
    ) == int(unrelated)


def test_named_class_expression_hides_the_outer_server_only_in_its_body(tmp_path):
    result = _scan(
        tmp_path,
        "const service = class server { static tool(name) {} static { setup(server); } };"
        'server.tool("owned", handler);',
        helper='export const bind = s => s.tool("unrelated", handler);',
    )
    assert [tool.name for tool in _tools(result)] == ["owned"]


@pytest.mark.parametrize("name", ["_", "-", "."])
def test_punctuation_only_tool_names_are_not_server_names(tmp_path, name):
    result = _scan(tmp_path, f'server.tool("{name}", handler);')
    assert [tool.name for tool in _tools(result)] == [name]
    assert not result.surfaces_excluded
