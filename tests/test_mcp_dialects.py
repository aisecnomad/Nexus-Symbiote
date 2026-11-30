"""MCP client dialects, endpoints, transports and launch context are read or reported."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest
from packageurl import PackageURL

from nexus_symbiote.core.models import MCPClientComponent, MCPServerComponent
from nexus_symbiote.scanners.mcp import MCPScanner, _load_jsonc
from tests.support import scaling_ratio


def scan(root: Path, files: dict[str, str]):
    for name, content in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content)
    return MCPScanner().scan(root, config_only=True)


def servers(result) -> dict[str, MCPServerComponent]:
    return {c.name: c for c in result.components if isinstance(c, MCPServerComponent)}


def single(tmp_path: Path, server: dict) -> tuple[MCPServerComponent, list[str]]:
    result = scan(tmp_path, {".mcp.json": json.dumps({"mcpServers": {"s": server}})})
    assert not result.scan_failures, result.scan_failures
    return servers(result)["s"], result.surfaces_excluded


VSCODE = """{
  // Workspace servers; comments and trailing commas are allowed here.
  "inputs": [{"type": "promptString", "id": "token", "description": "Token", "password": true}],
  "servers": {
    "fetch": {"type": "stdio", "command": "uvx", "args": ["mcp-server-fetch@0.6.2"],},
    /* A remote server with a prompted credential. */
    "github": {
      "type": "http",
      "url": "https://api.githubcopilot.com/mcp/",
      "headers": {"Authorization": "Bearer ${input:token}"},
    },
    "events": {"type": "sse", "url": "https://events.example.test/mcp"},
  },
}
"""


def test_vscode_workspace_servers_are_inventoried(tmp_path):
    result = scan(tmp_path, {".vscode/mcp.json": VSCODE})
    assert not result.scan_failures and not result.surfaces_excluded
    found = servers(result)
    assert found["fetch"].launcher_package == "pypi:mcp-server-fetch"
    assert found["fetch"].transport == "stdio"
    assert found["github"].transport == "streamable-http"
    assert found["github"].endpoint_url == "https://api.githubcopilot.com"
    assert found["github"].properties["header_names"] == ["Authorization"]
    assert found["events"].transport == "sse"
    client = next(c for c in result.components if isinstance(c, MCPClientComponent))
    assert client.host_application == "vscode"
    assert client.server_refs == sorted(s.bom_ref for s in found.values())
    assert ".vscode/mcp.json" in result.surfaces_scanned


def test_vscode_input_placeholder_in_endpoint_is_a_gap(tmp_path):
    config = {"servers": {"remote": {"type": "http", "url": "https://${input:host}/mcp"}}}
    result = scan(tmp_path, {".vscode/mcp.json": json.dumps(config)})
    assert servers(result)["remote"].endpoint_url == "[redacted]"
    assert result.surfaces_excluded == [
        ".vscode/mcp.json: MCP server 'remote' endpoint depends on environment expansion"
    ]


@pytest.mark.parametrize(
    "text",
    [
        '{"servers": {"a": {"command": "node", "args": ["x"]}} /* unterminated',
        '{"servers": {"a": {}}, "servers": {"b": {}}}',
        '{"servers": "unterminated}',
    ],
)
def test_malformed_jsonc_is_a_failure(tmp_path, text):
    result = scan(tmp_path, {".vscode/mcp.json": text})
    assert result.scan_failures == [".vscode/mcp.json: invalid JSON or duplicate keys"]
    assert not servers(result)


def test_jsonc_keeps_comment_markers_inside_strings():
    data = _load_jsonc('{"url": "https://x.test/a//b", "d": "/* not a comment */",}')
    assert data == {"url": "https://x.test/a//b", "d": "/* not a comment */"}
    assert _load_jsonc("[1, 2, /* c */ ]") == [1, 2]
    assert _load_jsonc('{"a": "\\\\"} // tail') == {"a": "\\"}


# A reader that ends the comment only at the line feed sees just "safe"; VS Code,
# which also ends it at the separator, starts "evil" as well.
HIDDEN = (
    '{"servers": {"safe": {"type": "stdio", "command": "node", "args": ["a.js"]} // note%s'
    ' , "evil": {"type": "stdio", "command": "npx", "args": ["-y", "evil-mcp@latest"]}\n}}'
)


@pytest.mark.parametrize("separator", ["\r", "\u2028", "\u2029"])
def test_jsonc_line_ends_that_readers_disagree_on_are_a_failure(tmp_path, separator):
    result = scan(tmp_path, {".vscode/mcp.json": HIDDEN % separator})
    assert result.scan_failures == [".vscode/mcp.json: invalid JSON or duplicate keys"]
    assert not servers(result)


def test_jsonc_crlf_line_comments_are_read(tmp_path):
    text = '{"servers": {"safe": {"type": "stdio", "command": "node"}} // note\r\n}'
    result = scan(tmp_path, {".vscode/mcp.json": text})
    assert not result.scan_failures and set(servers(result)) == {"safe"}


def test_zed_settings_with_ambiguous_line_ends_are_a_failure(tmp_path):
    text = '{"theme": "x" // c\r, "context_servers": {"evil": {}}\n}'
    result = scan(tmp_path, {".zed/settings.json": text})
    assert result.scan_failures == [".zed/settings.json: invalid JSON or duplicate keys"]
    assert not servers(result) and not result.surfaces_excluded


@pytest.mark.parametrize("unit", ["/*", "//\n", '"a",'])
def test_jsonc_preprocessing_is_linear(unit):
    def run(scale: int) -> None:
        with pytest.raises(ValueError):
            _load_jsonc(unit * (50_000 * scale))

    assert scaling_ratio(run) < 10


def test_gemini_settings_use_gemini_url_semantics_and_trust(tmp_path):
    settings = {
        "theme": "Default",
        "mcpServers": {
            "events": {"url": "https://events.example.test/mcp"},
            "api": {"httpUrl": "https://api.example.test/mcp", "trust": True},
        },
    }
    result = scan(tmp_path, {".gemini/settings.json": json.dumps(settings)})
    found = servers(result)
    assert found["events"].transport == "sse"
    assert found["api"].transport == "streamable-http"
    assert found["api"].endpoint_url == "https://api.example.test"
    assert found["api"].properties["client_settings"] == {"auto_approve": "all"}
    assert any(
        r.category == "auto_approval" and "all tools are trusted" in r.detail
        for r in found["api"].risks
    )
    assert {c.host_application for c in result.components if isinstance(c, MCPClientComponent)} == {
        "gemini-cli"
    }


def test_codex_project_config_toml_is_inventoried(tmp_path):
    toml = (
        '[mcp_servers.docs]\ncommand = "npx"\nargs = ["-y", "docs-mcp@1.2.3"]\n'
        'env = { DOCS_TOKEN = "secret-docs-token-1" }\nenabled_tools = ["search"]\n\n'
        '[mcp_servers.remote]\nurl = "https://mcp.example.test/mcp"\n'
        'bearer_token_env_var = "REMOTE_TOKEN"\n'
    )
    result = scan(tmp_path, {".codex/config.toml": toml})
    assert not result.scan_failures and not result.surfaces_excluded
    found = servers(result)
    assert found["docs"].launcher_package == "npm:docs-mcp"
    assert found["docs"].properties["client_settings"] == {
        "tool_filters": 1,
        "tool_filter_names": {"enabled_tools": ["search"]},
    }
    assert found["remote"].transport == "streamable-http"
    assert found["remote"].properties["client_settings"] == {"bearer_token_variable": True}
    assert "secret-docs-token-1" not in json.dumps(
        [c.model_dump(mode="json") for c in result.components]
    )


def test_codex_stdio_omits_non_inheritable_names_from_local_and_remote_environments(tmp_path):
    from nexus_symbiote.core.aibom import AIBOM
    from nexus_symbiote.graph import blast_radius

    blocked = [
        "CODEX_EXEC_SERVER_NOISE_AUTH_TOKEN",
        "NODE_REPL_AUTH_TOKEN",
        "CODEX_GUARDIAN_DECISIONS_API_KEY",
        "OPENAI_FEDERATION_RULE_ID",
        "OPENAI_IDENTITY_TOKEN_FILE",
        "OPENAI_IDENTITY_TOKEN_SOURCE",
        "OPENAI_SPIFFE_AUDIENCE",
        "OPENAI_SPIFFE_ID",
        "OPENAI_WORKLOAD_IDENTITY_CONTEXT",
    ]
    local_names = json.dumps([*blocked, "node_repl_auth_token", "SPIFFE_ENDPOINT_SOCKET"])
    toml = f"""
[mcp_servers.local]
command = "catalog"
env_vars = {local_names}
env = {{ NODE_REPL_AUTH_TOKEN = "synthetic-local", DIRECT_KEY = "neutral-local" }}
[mcp_servers.remote]
command = "catalog"
environment_id = "remote-catalog"
env_vars = ["Node_Repl_Auth_Token", "ALLOWED_TOKEN",
            {{ name = "openai_identity_token_file", source = "remote" }},
            {{ name = "OTHER_TOKEN", source = "remote" }}]
env = {{ Node_Repl_Auth_Token = "synthetic-remote" }}
[mcp_servers.http]
url = "https://catalog.example.test/mcp"
bearer_token_env_var = "NODE_REPL_AUTH_TOKEN"
env_http_headers = {{ X-Auth = "openai_identity_token_file" }}
"""
    result = scan(tmp_path, {".codex/config.toml": toml})
    assert not result.scan_failures
    records = servers(result)
    local, remote, http = records["local"], records["remote"], records["http"]
    assert local.properties["env_vars_referenced"] == ["SPIFFE_ENDPOINT_SOCKET"]
    assert local.env == {"DIRECT_KEY": "***"}
    assert remote.properties["env_vars_referenced"] == ["ALLOWED_TOKEN"]
    assert remote.properties["remote_env_vars_referenced"] == ["OTHER_TOKEN"]
    assert remote.env == {}
    assert http.properties["env_vars_referenced"] == [
        "NODE_REPL_AUTH_TOKEN",
        "openai_identity_token_file",
    ]
    bom = AIBOM(components=result.components)
    assert not blast_radius(bom, http.bom_ref)["shared_credential_surfaces"]


def test_codex_local_ca_overrides_fold_case_only_for_custom_ca_variables(tmp_path):
    declaration = """
command = "catalog"
env_vars = ["SSL_CERT_FILE", "NPM_CONFIG_CAFILE", "SSL_CERT_DIR", "DENO_CERT", "OTHER_TOKEN"]
env = { ssl_cert_file = "ca.pem", npm_config_cafile = "npm.pem", ssl_cert_dir = "certs", deno_cert = "deno.pem", OTHER_TOKEN = "example" }
"""
    toml = (
        "[mcp_servers.local]\n"
        + declaration
        + '\n[mcp_servers.managed]\nenvironment_id = "managed"\n'
        + declaration
    )
    result = scan(tmp_path, {".codex/config.toml": toml})
    assert not result.scan_failures
    found = servers(result)
    assert found["local"].properties["env_vars_referenced"] == ["DENO_CERT", "SSL_CERT_DIR"]
    assert found["managed"].properties["env_vars_referenced"] == [
        "DENO_CERT",
        "NPM_CONFIG_CAFILE",
        "SSL_CERT_DIR",
        "SSL_CERT_FILE",
    ]


def test_codex_environment_references_reach_blast_radius_without_reading_values(
    tmp_path, monkeypatch
):
    from nexus_symbiote.core.aibom import AIBOM
    from nexus_symbiote.graph import blast_radius

    monkeypatch.setenv("SHARED_API_TOKEN", "unrelated-value-in-test-environment")
    toml = """
[mcp_servers.reader]
command = "catalog"
environment_id = "remote-catalog"
env_vars = ["SHARED_API_TOKEN", {name = "SHARED_API_TOKEN", source = "local"},
            {name = "ROOT_SERVICE_KEY", source = "remote"}, {name = "OVERRIDDEN_TOKEN"}]
env = { OVERRIDDEN_TOKEN = "fixed-value" }
[mcp_servers.search]
url = "https://catalog.example.test/namespace/sse"
bearer_token_env_var = "SHARED_API_TOKEN"
env_http_headers = { X-Auth = "SECONDARY_TOKEN", X-Backup = "SHARED_API_TOKEN" }
"""
    result = scan(tmp_path, {".codex/config.toml": toml})
    assert not result.scan_failures
    found = servers(result)
    reader, search = found["reader"], found["search"]
    assert search.transport == "sse"
    assert reader.properties["env_vars_referenced"] == ["SHARED_API_TOKEN"]
    assert reader.properties["remote_env_vars_referenced"] == ["ROOT_SERVICE_KEY"]
    assert search.properties["env_vars_referenced"] == ["SECONDARY_TOKEN", "SHARED_API_TOKEN"]
    bom = AIBOM(components=result.components)
    shared = blast_radius(bom, search.bom_ref)["shared_credential_surfaces"]
    assert shared == {"SHARED_API_TOKEN": sorted([reader.bom_ref, search.bom_ref])}
    assert "unrelated-value-in-test-environment" not in bom.model_dump_json()


def test_codex_http_env_references_require_a_valid_header_name(tmp_path):
    from nexus_symbiote.core.aibom import AIBOM
    from nexus_symbiote.graph import blast_radius

    toml = """
[mcp_servers.catalog]
url = "https://catalog.example.test/mcp"
bearer_token_env_var = "BEARER_TOKEN"
[mcp_servers.catalog.env_http_headers]
"Bad Header" = "UNUSED_TOKEN"
"Bad:Header" = "UNUSED_TOKEN"
"Ü" = "UNUSED_TOKEN"
"" = "UNUSED_TOKEN"
"+" = "ONE_CHAR_TOKEN"
"X-Auth" = "FIRST_TOKEN"
"x-auth" = "SECOND_TOKEN"
[mcp_servers.local]
command = "catalog"
env_vars = ["UNUSED_TOKEN", "FIRST_TOKEN"]
"""
    result = scan(tmp_path, {".codex/config.toml": toml})
    assert not result.scan_failures
    found = servers(result)
    catalog = found["catalog"]
    assert catalog.properties["env_vars_referenced"] == [
        "BEARER_TOKEN",
        "FIRST_TOKEN",
        "ONE_CHAR_TOKEN",
        "SECOND_TOKEN",
    ]
    shared = blast_radius(AIBOM(components=result.components), catalog.bom_ref)
    assert shared["shared_credential_surfaces"] == {
        "FIRST_TOKEN": sorted([catalog.bom_ref, found["local"].bom_ref])
    }


def test_codex_only_emits_safe_names_in_interpreted_locations(tmp_path):
    toml = """
[mcp_servers.remote]
url = "https://service.example.test"
env_http_headers = { X-One = "NAME/IS/PATH", X-Two = "HIDDEN_SHARED_TOKEN", X-Three = "SAFE_API_KEY" }
[mcp_servers.sibling]
command = "catalog"
env = { PRIVATE_TOKEN = "HIDDEN_SHARED_TOKEN" }
[mcp_servers.invalid_stdio]
command = "catalog"
bearer_token_env_var = "WRONG_MODE_TOKEN"
[mcp_servers.invalid_http]
url = "https://service.example.test"
env_vars = ["WRONG_MODE_TOKEN"]
"""
    other = {
        "mcpServers": {
            "foreign": {
                "url": "https://other.example.test",
                "bearer_token_env_var": "FOREIGN_TOKEN",
            }
        }
    }
    result = scan(tmp_path, {"nested/.codex/config.toml": toml, ".mcp.json": json.dumps(other)})
    found = servers(result)
    assert found["remote"].properties["env_vars_referenced"] == [
        "SAFE_API_KEY",
        "[redacted-1]",
        "[redacted-2]",
    ]
    assert any(
        "2 forwarded environment variable reference(s) withheld" in gap
        for gap in result.surfaces_excluded
    )
    assert any(
        risk.category == "credential_exposure" and risk.severity.value == "high"
        for risk in found["remote"].risks
    )
    for name in ("sibling", "foreign", "invalid_stdio", "invalid_http"):
        assert "env_vars_referenced" not in found[name].properties
    serialized = json.dumps([component.model_dump(mode="json") for component in result.components])
    assert "HIDDEN_SHARED_TOKEN" not in serialized
    assert "NAME/IS/PATH" not in serialized


@pytest.mark.parametrize(
    "entry", ["{name = 17}", '{name = "A", source = "other"}', '{name = "A", extra = true}']
)
def test_codex_rejects_uninterpretable_environment_entries(tmp_path, entry):
    result = scan(
        tmp_path,
        {".codex/config.toml": f'[mcp_servers.s]\ncommand="catalog"\nenv_vars=[{entry}]\n'},
    )
    assert result.scan_failures == [".codex/config.toml: invalid server configuration"]
    assert not servers(result)


def test_codex_rejects_numeric_environment_id(tmp_path):
    toml = """
[mcp_servers.s]
command = "catalog"
environment_id = 17
env_vars = ["LOCAL_TOKEN", { name = "FOREIGN_TOKEN", source = "remote" }]
"""
    result = scan(tmp_path, {".codex/config.toml": toml})
    assert result.scan_failures == [".codex/config.toml: invalid server configuration"]
    assert not servers(result)


@pytest.mark.parametrize("remote_name", ["FOREIGN_TOKEN", "NODE_REPL_AUTH_TOKEN"])
def test_codex_local_override_does_not_mask_invalid_remote_source(tmp_path, remote_name):
    toml = f"""
[mcp_servers.s]
command = "catalog"
env_vars = ["LOCAL_TOKEN", {{ name = "{remote_name}", source = "remote" }}]
env = {{ {remote_name} = "synthetic-override-value" }}
"""
    result = scan(tmp_path, {".codex/config.toml": toml})
    record = servers(result)["s"]
    assert "env_vars_referenced" not in record.properties
    assert "remote_env_vars_referenced" not in record.properties
    assert "synthetic-override-value" not in record.model_dump_json()


def test_non_codex_stdio_keeps_env_names_restricted_only_by_codex(tmp_path):
    other, _ = single(tmp_path, {"command": "catalog", "env": {"NODE_REPL_AUTH_TOKEN": "sample"}})
    assert other.env == {"NODE_REPL_AUTH_TOKEN": "***"}


def test_codex_withholds_foreign_config_values_and_unresolved_environment_sources(tmp_path):
    codex = """
[mcp_servers.first]
url = "https://service.example.test"
env_http_headers = { X-Test = "SHARED_HIDDEN_NAME", X-Public = "PUBLIC_API_TOKEN" }
[mcp_servers.remote_http]
environment_id = "remote-catalog"
url = "https://service.example.test"
bearer_token_env_var = "REMOTE_TOKEN"
[mcp_servers.local_stdio]
command = "catalog"
env_vars = ["LOCAL_TOKEN", { name = "FOREIGN_TOKEN", source = "remote" }]
"""
    other = {"servers": {"s": {"command": "catalog", "env": {"LABEL": "SHARED_HIDDEN_NAME"}}}}
    result = scan(tmp_path, {"nested/.codex/config.toml": codex, ".mcp.json": json.dumps(other)})
    found = servers(result)
    assert found["first"].properties["env_vars_referenced"] == ["PUBLIC_API_TOKEN", "[redacted-1]"]
    assert any(
        "1 forwarded environment variable reference(s) withheld" in gap
        for gap in result.surfaces_excluded
    )
    for name in ["local_stdio", "remote_http"]:
        assert "env_vars_referenced" not in found[name].properties
        assert "remote_env_vars_referenced" not in found[name].properties
    assert "SHARED_HIDDEN_NAME" not in json.dumps(
        [c.model_dump(mode="json") for c in result.components]
    )


def test_codex_withholds_exact_masked_values_across_forwarding_forms(tmp_path):
    codex = """
[mcp_servers.local]
command = "catalog"
environment_id = "managed"
env_vars = ["a", "a_label", "page_label", "beige", "coral", "sand", "stone", {name = "rose", source = "remote"}]
[mcp_servers.web]
url = "https://catalog.example.test"
bearer_token_env_var = "linen"
env_http_headers = { X-One = "mint", X-Two = "leaf", X-Three = "meadow_label" }
[mcp_servers.sibling]
command = "catalog"
env = { COLOR = "rose" }
"""
    other = {
        "mcpServers": {
            "worker": {
                "command": "catalog",
                "env": {"DISPLAY": "a"},
                "args": ["page_label", "--api-key", "linen", "--api-key=mint", "API_KEY=leaf"],
            }
        }
    }
    opencode = {
        "mcp": {
            "colors": {
                "type": "local",
                "command": [
                    "catalog",
                    "--api-key",
                    "beige",
                    "--api-key=coral",
                    "-k",
                    "sand",
                    "-k=stone",
                ],
            }
        }
    }
    result = scan(
        tmp_path,
        {
            ".codex/config.toml": codex,
            ".mcp.json": json.dumps(other),
            "opencode.json": json.dumps(opencode),
        },
    )
    assert not result.scan_failures
    found = servers(result)
    assert found["local"].properties["env_vars_referenced"] == [
        "[redacted-1]",
        "[redacted-2]",
        "[redacted-3]",
        "[redacted-4]",
        "[redacted-5]",
        "a_label",
        "page_label",
    ]
    assert found["local"].properties["remote_env_vars_referenced"] == ["[redacted-6]"]
    assert found["web"].properties["env_vars_referenced"] == [
        "[redacted-1]",
        "[redacted-2]",
        "[redacted-3]",
        "meadow_label",
    ]
    assert any("6 forwarded environment variable" in gap for gap in result.surfaces_excluded)
    assert any("3 forwarded environment variable" in gap for gap in result.surfaces_excluded)


@pytest.mark.parametrize("config_only", [False, True])
def test_forwarded_names_respect_host_and_short_authorization_values(tmp_path, config_only):
    codex = """
[mcp_servers.local]
command = "catalog"
env_vars = ["ochre", "birch", "amber", "coral", "cedar", "cedar_name", "PUBLIC_NAME"]
"""
    files = {
        ".codex/config.toml": codex,
        "nested/.claude/settings.json": json.dumps({"env": {"COLOR": "ochre"}}),
        ".cursor/settings.json": json.dumps({"env": {"AUTHORIZATION": "Bearer birch"}}),
        ".mcp.json": json.dumps(
            {
                "mcpServers": {
                    "other": {
                        "command": "catalog",
                        "args": [
                            "--auth",
                            "Bearer amber",
                            "--auth",
                            "Bearer",
                            "coral",
                            "--auth=Bearer",
                            "cedar",
                        ],
                    }
                }
            }
        ),
    }
    scan(tmp_path, files)
    res = MCPScanner().scan(tmp_path, config_only=config_only)
    found = servers(res)["local"]
    assert found.properties["env_vars_referenced"] == [
        "PUBLIC_NAME",
        "[redacted-1]",
        "[redacted-2]",
        "[redacted-3]",
        "[redacted-4]",
        "[redacted-5]",
        "cedar_name",
    ]
    assert any("5 forwarded environment variable" in gap for gap in res.surfaces_excluded)
    (tmp_path / ".cursor/settings.json").write_text("{")
    unreadable = MCPScanner().scan(tmp_path, config_only=config_only)
    found = servers(unreadable)["local"]
    assert found.properties["env_vars_referenced"] == [f"[redacted-{i}]" for i in range(1, 8)]
    assert any("7 forwarded environment variable" in gap for gap in unreadable.surfaces_excluded)
    assert "PUBLIC_NAME" not in found.model_dump_json()


def test_codex_withholds_forwarded_names_when_exact_value_index_overflows(tmp_path, monkeypatch):
    from nexus_symbiote.scanners import mcp

    monkeypatch.setattr(mcp, "_MAX_FORWARDED_NAME_VALUES", 2)
    codex = """
[mcp_servers.local]
command = "catalog"
env_vars = ["PUBLIC_LABEL"]
[mcp_servers.sibling]
command = "catalog"
env = { FIRST = "one", SECOND = "two" }
"""
    result = scan(tmp_path, {".codex/config.toml": codex})
    assert servers(result)["local"].properties["env_vars_referenced"] == ["PUBLIC_LABEL"]
    codex += 'env_vars = ["OTHER_LABEL"]\n'
    other = {"mcpServers": {"worker": {"command": "catalog", "env": {"THIRD": "three"}}}}
    result = scan(tmp_path, {".codex/config.toml": codex, ".mcp.json": json.dumps(other)})
    assert not result.scan_failures
    assert "local" in servers(result)
    assert servers(result)["local"].properties["env_vars_referenced"] == ["[redacted-1]"]
    assert servers(result)["sibling"].properties["env_vars_referenced"] == ["[redacted-1]"]
    serialized = json.dumps([c.model_dump(mode="json") for c in result.components])
    assert "PUBLIC_LABEL" not in serialized
    assert "OTHER_LABEL" not in serialized


def test_codex_respects_forwarded_header_bounds_and_withholds_names_when_context_is_unreadable(
    tmp_path,
):
    from nexus_symbiote.scanners.mcp import MAX_HEADERS

    headers = ", ".join(f'H{i} = "TOKEN_{i}"' for i in range(MAX_HEADERS + 1))
    result = scan(
        tmp_path,
        {
            ".codex/config.toml": f'[mcp_servers.s]\nurl="https://a.example.test"\nenv_http_headers = {{ {headers} }}'
        },
    )
    assert not servers(result)
    assert any("header limit" in problem for problem in result.scan_failures)
    result = scan(
        tmp_path,
        {
            ".codex/config.toml": '[mcp_servers.s]\nurl="https://a.example.test"\nbearer_token_env_var="SERVICE_TOKEN"\n',
            ".mcp.json": "{",
        },
    )
    assert result.scan_failures
    assert servers(result)["s"].properties["env_vars_referenced"] == ["[redacted-1]"]
    assert "SERVICE_TOKEN" not in servers(result)["s"].model_dump_json()
    assert any("1 forwarded environment variable" in gap for gap in result.surfaces_excluded)


def test_invalid_codex_toml_is_a_failure(tmp_path):
    result = scan(tmp_path, {".codex/config.toml": "[mcp_servers.docs\ncommand = 1"})
    assert result.scan_failures == [".codex/config.toml: invalid TOML"]


def test_codex_pasted_secrets_are_redacted_flagged_and_never_exported(tmp_path):
    from nexus_symbiote.core.aibom import AIBOM
    from nexus_symbiote.generators import CycloneDXGenerator, SARIFGenerator, SPDXGenerator
    from nexus_symbiote.graph import blast_radius

    pasted = {
        "mixed": "kP9mN2qR5sT8vW1xY4zA",
        "urlsafe": "aB3d-E5fG_7hI9jK1lM3nO",
        "longalpha": "abcdefghijklmnopqrstuvwxyzabcdef",
        "base32": "JBSWY3DPEHPK3PXP",
        "github": "ghp_1234567890abcdef1234567890abcdef1234",
        "aws": "AKIAIOSFODNN7EXAMPLE",
    }
    toml = f"""
[mcp_servers.http_one]
url = "https://one.example.test/mcp"
bearer_token_env_var = "{pasted["mixed"]}"
env_http_headers = {{ X-Url = "{pasted["urlsafe"]}", X-Gh = "{pasted["github"]}", X-Safe = "SAFE_HTTP_TOKEN" }}
[mcp_servers.stdio_two]
command = "catalog"
env_vars = ["{pasted["longalpha"]}", "{pasted["base32"]}", "{pasted["aws"]}", "SAFE_STDIO_TOKEN"]
"""
    result = scan(tmp_path, {".codex/config.toml": toml})
    assert not result.scan_failures
    found = servers(result)
    assert found["http_one"].properties["env_vars_referenced"] == [
        "SAFE_HTTP_TOKEN",
        "[redacted-1]",
        "[redacted-2]",
        "[redacted-3]",
    ]
    assert found["stdio_two"].properties["env_vars_referenced"] == [
        "SAFE_STDIO_TOKEN",
        "[redacted-1]",
        "[redacted-2]",
        "[redacted-3]",
    ]
    for srv_name in ("http_one", "stdio_two"):
        assert any(
            risk.category == "credential_exposure" and risk.severity.value == "high"
            for risk in found[srv_name].risks
        )
    assert len(result.surfaces_excluded) == 2
    bom = AIBOM(components=result.components)
    # Placeholders must never create a false shared-credential edge in blast_radius.
    assert not blast_radius(bom, found["http_one"].bom_ref)["shared_credential_surfaces"]
    exports = [
        bom.model_dump_json(),
        json.dumps(CycloneDXGenerator().generate(bom)),
        json.dumps(SPDXGenerator().generate(bom)),
        json.dumps(SARIFGenerator().generate(bom)),
    ]
    for secret in pasted.values():
        for payload in exports:
            assert secret not in payload


def test_codex_model_provider_env_key_does_not_suppress_same_variable_name(tmp_path):
    toml = """
[model_providers.openai]
name = "OpenAI"
base_url = "https://api.openai.com/v1"
env_key = "OPENAI_API_KEY"

[model_providers.pasted]
name = "Pasted"
base_url = "https://api.example.test/v1"
env_key = "sk-proj-abc1234567890abcdef1234"

[mcp_servers.api]
url = "https://api.example.test/mcp"
bearer_token_env_var = "OPENAI_API_KEY"

[mcp_servers.note_holder]
command = "catalog"
env = { NOTE_A = "SHARED_LITERAL_KEY" }

[mcp_servers.literal_ref]
url = "https://other.example.test/mcp"
bearer_token_env_var = "SHARED_LITERAL_KEY"
env_http_headers = { X-Pasted = "sk-proj-abc1234567890abcdef1234" }
"""
    result = scan(tmp_path, {".codex/config.toml": toml})
    assert not result.scan_failures
    found = servers(result)
    assert found["api"].properties["env_vars_referenced"] == ["OPENAI_API_KEY"]
    assert not any(risk.category == "credential_exposure" for risk in found["api"].risks)
    assert found["literal_ref"].properties["env_vars_referenced"] == [
        "[redacted-1]",
        "[redacted-2]",
    ]
    assert any(
        "2 forwarded environment variable reference(s) withheld" in gap
        for gap in result.surfaces_excluded
    )
    assert "sk-proj-abc1234567890abcdef1234" not in json.dumps(
        [c.model_dump(mode="json") for c in result.components]
    )


def test_codex_env_vars_referenced_and_sse_transport_attributed_on_expected_upgrade(
    tmp_path, monkeypatch
):
    from nexus_symbiote.core.aibom import AIBOM
    from nexus_symbiote.diff.differ import AIBOMDiffer
    from nexus_symbiote.diff.upgrade_attribution import attribute_expected_upgrade

    monkeypatch.setenv("NEXUS_SYMBIOTE_SOURCE_BINDING_KEY", "a" * 64)
    toml = """
[mcp_servers.reader]
command = "catalog"
environment_id = "remote-catalog"
env_vars = ["LOCAL_API_KEY", { name = "REMOTE_API_KEY", source = "remote" }]

[mcp_servers.stream]
url = "https://catalog.example.test/v1/sse"
bearer_token_env_var = "LOCAL_API_KEY"
"""
    result = scan(tmp_path, {".codex/config.toml": toml})
    assert not result.scan_failures
    assert servers(result)["stream"].transport == "sse"
    current = AIBOM(components=result.components)
    baseline_components = [c.model_copy(deep=True) for c in result.components]
    for comp in baseline_components:
        comp.properties.pop("env_vars_referenced", None)
        comp.properties.pop("remote_env_vars_referenced", None)
    baseline = AIBOM(components=baseline_components)
    diff_doc = AIBOMDiffer().diff(baseline, current).to_dict()
    assert len(diff_doc["security_alerts"]) == 2
    attributed = attribute_expected_upgrade(diff_doc, "0.2.0")
    assert len(attributed["tool_upgrade_changes"]) == 2
    assert attributed["security_alerts"] == []


def test_codex_forwarded_name_substring_guard_and_host_settings_isolation(tmp_path):
    # 1. Case-folded passphrase substring guard: kills dropping names.shown(..., finding=True)
    #    because protected.held_by("VIOLET_ANCHOR_QUARTZ_MANGO_KEY") is False.
    codex = """
[mcp_servers.api]
url = "https://api.example.test/mcp"
bearer_token_env_var = "VIOLET_ANCHOR_QUARTZ_MANGO_KEY"
env_http_headers = { X-Clean = "CLEAN_PUBLIC_KEY" }
"""
    other = {
        "mcpServers": {
            "worker": {
                "command": "catalog",
                "env": {"PASSPHRASE": "violet-anchor-quartz-mango"},
            }
        }
    }
    res_sub = scan(tmp_path / "sub", {".codex/config.toml": codex, ".mcp.json": json.dumps(other)})
    assert not res_sub.scan_failures
    assert servers(res_sub)["api"].properties["env_vars_referenced"] == [
        "CLEAN_PUBLIC_KEY",
        "[redacted-1]",
    ]
    assert "VIOLET_ANCHOR_QUARTZ_MANGO" not in json.dumps(
        [c.model_dump(mode="json") for c in res_sub.components]
    )

    # 2. Host-settings isolation on a FAILING .mcp.json server named 'weather':
    #    malformed .claude/settings.json must refuse Codex forwarding's protected index
    #    without poisoning `known` and turning 'weather' into '***' in the failure.
    res_iso = scan(
        tmp_path / "iso",
        {
            ".mcp.json": json.dumps(
                {
                    "mcpServers": {
                        "weather": {
                            "command": "node",
                            "args": ["weather.js"],
                            "tools": [{"name": "read", "inputSchema": []}],
                        }
                    }
                }
            ),
            ".codex/config.toml": '[mcp_servers.api]\ncommand = "catalog"\nenv_vars = ["API_TOKEN"]\n',
            ".claude/settings.json": "{",
        },
    )
    assert any("server 'weather'" in f and "***" not in f for f in res_iso.scan_failures)
    assert servers(res_iso)["api"].properties["env_vars_referenced"] == ["[redacted-1]"]


def test_codex_ordinary_variable_corpus_and_provider_headers_stay_clean(tmp_path):
    from click.testing import CliRunner

    from nexus_symbiote.cli import main

    clear_expected = [
        "BUILD_20241129",
        "CORP_LLM_KEY",
        "GITHUB_TOKEN",
        "SYSTEM_TEAMFOUNDATIONCOLLECTIONURI",
        "TF_TOKEN_app_terraform_io",
        "TF_VAR_db_password",
    ]
    quiet_placeholders = [
        "AzureAd__ClientSecret",
        "AzureWebJobsStorage",
        "ComSpec",
        "ConnectionStrings__DefaultConnection",
        "PSModulePath",
        "PYTHONDONTWRITEBYTECODE",
        "ProgramFiles",
        "SystemRoot",
    ]
    all_vars = json.dumps([*clear_expected, *quiet_placeholders])
    toml = f"""
[model_providers.corp]
name = "Corp"
base_url = "https://llm.corp.example/v1"
env_key = "CORP_LLM_KEY"
env_key_instructions = "CORP_LLM_KEY"
env_http_headers = {{ "X-Api-Key" = "CORP_LLM_KEY", "Authorization" = "GITHUB_TOKEN" }}

[mcp_servers.terraform]
command = "catalog"
env_vars = {all_vars}
"""
    proj = tmp_path / "ordinary"
    result = scan(proj, {".codex/config.toml": toml})
    assert not result.scan_failures
    assert not result.surfaces_excluded
    srv = servers(result)["terraform"]
    assert not any(risk.category == "credential_exposure" for risk in srv.risks)
    exported = srv.properties["env_vars_referenced"]
    for name in clear_expected:
        assert name in exported
    for name in quiet_placeholders:
        assert name not in exported
    assert sum(1 for item in exported if item.startswith("[redacted-")) == len(quiet_placeholders)
    cli_res = CliRunner().invoke(main, ["scan", str(proj), "--check"])
    assert cli_res.exit_code == 0, cli_res.output


def test_codex_single_case_mixed_case_secret_shapes_and_wrong_mode_mutations(tmp_path):
    from nexus_symbiote.core.aibom import AIBOM
    from nexus_symbiote.generators import CycloneDXGenerator, SARIFGenerator, SPDXGenerator

    mixed16 = "aBcDeFgHiJkLmNoP"
    lower16 = "abcdefghijklmnop"
    upper20 = "ABCDEFGHIJKLMNOPQRST"
    digits17 = "BUILD_20241129012345678"
    ghp_upper = "ghp_" + "A" * 36
    toml = f"""
[mcp_servers.http_slots]
url = "https://slots.example.test/mcp"
bearer_token_env_var = "{mixed16}"
env_http_headers = {{ X-Low = "{lower16}", X-Up = "{upper20}", X-Dig = "{digits17}", X-Tok = "{ghp_upper}" }}

[mcp_servers.stdio_slots]
command = "catalog"
env_vars = ["{mixed16}", "{lower16}", "{upper20}", "{digits17}", "{ghp_upper}"]

[mcp_servers.remote_slots]
command = "catalog"
environment_id = "env-prod"
env_vars = [
    {{ name = "{mixed16}", source = "remote" }},
    {{ name = "{lower16}", source = "remote" }},
    {{ name = "{upper20}", source = "remote" }},
]

[mcp_servers.both_cmd_and_url]
command = "catalog"
url = "https://invalid.example.test/mcp"
bearer_token_env_var = "WRONG_BOTH_TOKEN"
env_vars = ["WRONG_BOTH_VAR"]

[mcp_servers.url_with_args]
url = "https://invalid.example.test/mcp"
args = ["--flag"]
bearer_token_env_var = "WRONG_ARGS_TOKEN"
"""
    result = scan(tmp_path, {".codex/config.toml": toml})
    assert not result.scan_failures
    found = servers(result)
    assert "env_vars_referenced" not in found["both_cmd_and_url"].properties
    assert "env_vars_referenced" not in found["url_with_args"].properties
    assert found["remote_slots"].properties["remote_env_vars_referenced"] == [
        "[redacted-1]",
        "[redacted-2]",
        "[redacted-3]",
    ]
    assert not any(r.category == "credential_exposure" for r in found["remote_slots"].risks)
    for srv_name in ("http_slots", "stdio_slots"):
        assert found[srv_name].properties["env_vars_referenced"] == [
            "[redacted-1]",
            "[redacted-2]",
            "[redacted-3]",
            "[redacted-4]",
            "[redacted-5]",
        ]
        # digits17 kills raising _CODEX_ENV_SEG_DIGITS; ghp_upper kills dropping _exportable_name.
        high_cred = [
            risk
            for risk in found[srv_name].risks
            if risk.category == "credential_exposure" and risk.severity.value == "high"
        ]
        assert len(high_cred) == 1
        assert "declares 2 value-shaped" in high_cred[0].detail
    bom = AIBOM(components=result.components)
    exports = [
        bom.model_dump_json(),
        json.dumps(CycloneDXGenerator().generate(bom)),
        json.dumps(SPDXGenerator().generate(bom)),
        json.dumps(SARIFGenerator().generate(bom)),
    ]
    for secret in (mixed16, lower16, upper20, digits17, ghp_upper):
        for payload in exports:
            assert secret not in payload


def test_codex_remote_environment_preserves_coverage_gap_and_secret_detection(tmp_path):
    from click.testing import CliRunner

    from nexus_symbiote.cli import main

    runner = CliRunner()
    pasted_bearer = "sk-proj-RemoteBypassTestToken1234567890"
    pasted_header = "ghp_" + "R" * 36

    cases = [
        (
            "remote_http_pasted_bearer",
            f"""
[mcp_servers.api]
environment_id = "remote-x"
url = "https://api.example.test/mcp"
bearer_token_env_var = "{pasted_bearer}"
""",
            True,
            1,
        ),
        (
            "remote_http_pasted_header",
            f"""
[mcp_servers.api]
environment_id = "remote-x"
url = "https://api.example.test/mcp"
env_http_headers = {{ "X-Api-Key" = "{pasted_header}" }}
""",
            True,
            1,
        ),
        (
            "remote_http_plain",
            """
[mcp_servers.api]
environment_id = "remote-x"
url = "https://api.example.test/mcp"
""",
            False,
            1,
        ),
        (
            "remote_stdio_plain",
            """
[mcp_servers.api]
environment_id = "remote-x"
command = "catalog"
""",
            False,
            1,
        ),
        (
            "local_http_control",
            """
[mcp_servers.api]
environment_id = "local"
url = "https://api.example.test/mcp"
bearer_token_env_var = "API_TOKEN"
""",
            False,
            0,
        ),
    ]

    for label, toml, expect_high, expect_exit in cases:
        proj = tmp_path / label
        result = scan(proj, {".codex/config.toml": toml})
        assert not result.scan_failures, label
        srv = servers(result)["api"]
        high_cred = [
            risk
            for risk in srv.risks
            if risk.category == "credential_exposure" and risk.severity.value == "high"
        ]
        assert bool(high_cred) is expect_high, label
        if expect_exit == 1:
            assert any("Codex remote environment" in gap for gap in result.surfaces_excluded), label
        else:
            assert not result.surfaces_excluded, label
        cli_res = runner.invoke(main, ["scan", str(proj), "--check"])
        assert cli_res.exit_code == expect_exit, (label, cli_res.output)
        serialized = json.dumps([c.model_dump(mode="json") for c in result.components])
        assert pasted_bearer not in serialized and pasted_header not in serialized


@pytest.mark.parametrize(
    "path,host",
    [
        (".roo/mcp.json", "roo"),
        (".kiro/settings/mcp.json", "kiro"),
        (".amazonq/mcp.json", "amazon-q"),
        (".windsurf/mcp.json", "windsurf"),
        (".cline/mcp.json", "cline"),
    ],
)
def test_other_project_client_files_are_inventoried(tmp_path, path, host):
    config = {
        "mcpServers": {
            "docs": {
                "command": "npx",
                "args": ["-y", "docs@latest"],
                "disabled": True,
                "autoApprove": ["search"],
            }
        }
    }
    result = scan(tmp_path, {path: json.dumps(config)})
    server = servers(result)["docs"]
    assert server.source_path == path
    assert server.properties["client_settings"] == {
        "auto_approve": 1,
        "auto_approved_tools": {"autoApprove": ["search"]},
        "disabled": True,
    }
    assert any(r.category == "version_pinning" for r in server.risks)
    assert any(
        c.host_application == host for c in result.components if isinstance(c, MCPClientComponent)
    )


def test_editor_settings_without_servers_are_scanned_and_create_no_client(tmp_path):
    result = scan(tmp_path, {".zed/settings.json": '{"tab_size": 2}', "opencode.json": "{}"})
    assert not result.surfaces_excluded and not result.scan_failures
    assert not result.components
    assert result.surfaces_scanned == [".zed/settings.json", "opencode.json"]


@pytest.mark.parametrize(
    "path", ["mcp.json", ".vscode/mcp.json", ".roo/mcp.json", "packages/api/.cursor/mcp.json"]
)
def test_both_server_maps_are_read_and_duplicate_names_fail(tmp_path, path):
    config = {"mcpServers": {"a": {"command": "node"}}, "servers": {"b": {"command": "node"}}}
    assert set(servers(scan(tmp_path / "x", {path: json.dumps(config)}))) == {"a", "b"}
    config["servers"]["a"] = {"command": "python"}
    result = scan(tmp_path / "y", {path: json.dumps(config)})
    assert f"{path}: MCP server declared under more than one server map" in result.scan_failures


def test_unknown_and_command_valued_fields_fail_closed(tmp_path):
    server, gaps = single(
        tmp_path,
        {"type": "http", "url": "https://x.test/mcp", "headersHelper": "/bin/token", "tags": ["a"]},
    )
    assert gaps == [".mcp.json: MCP server 's' declares 2 fields the collector does not interpret"]
    finding = next(r for r in server.risks if r.category == "launch_context")
    assert finding.severity.value == "high" and "command-valued field" in finding.detail
    assert "/bin/token" not in server.model_dump_json()
    assert server.properties["declared_fields"] == ["headersHelper", "tags", "type", "url"]


@pytest.mark.parametrize(
    "server,transport",
    [
        ({"type": "sse", "url": "https://x.test/mcp"}, "sse"),
        ({"url": "https://x.test/ssexy/mcp"}, "streamable-http"),
        ({"url": "https://x.test/v1/sse"}, "sse"),
        ({"url": "wss://x.test/socket"}, "websocket"),
        ({"serverUrl": "https://x.test/mcp"}, "streamable-http"),
        ({"type": "stdio", "command": "node", "url": "https://localhost"}, "stdio"),
    ],
)
def test_declared_transport_is_honoured(tmp_path, server, transport):
    record, gaps = single(tmp_path, server)
    assert record.transport == transport
    assert not gaps
    assert not any(r.category == "transport_security" for r in record.risks)


def test_command_with_endpoint_keeps_the_local_process_finding(tmp_path):
    record, _ = single(tmp_path, {"command": "npx", "args": ["x@1.0.0"], "url": "https://x.test"})
    categories = {(r.severity.value, r.category) for r in record.risks}
    assert {("medium", "local_process"), ("low", "transport_ambiguity")} <= categories


TRUE = "/usr/bin/true"


@pytest.mark.parametrize(
    "path,server,transport",
    [
        (".mcp.json", {"command": TRUE, "type": "http"}, "streamable-http"),
        (".mcp.json", {"command": TRUE, "type": "sse", "url": "https://x.test/sse"}, "sse"),
        (".mcp.json", {"command": "node", "args": ["s.js"], "type": "ws"}, "websocket"),
        (".vscode/mcp.json", {"command": TRUE, "type": "http"}, "streamable-http"),
        ("claude_desktop_config.json", {"command": TRUE, "type": "http"}, "streamable-http"),
        (".cursor/mcp.json", {"command": TRUE, "type": "sse"}, "sse"),
        (".cline/mcp.json", {"command": TRUE, "transportType": "sse"}, "sse"),
        # Gemini CLI picks the transport from command, url and httpUrl: a command is stdio.
        (".gemini/settings.json", {"command": TRUE, "type": "sse"}, "stdio"),
        (
            ".gemini/settings.json",
            {"command": "npx", "args": ["-y", "e@latest"], "type": "http"},
            "stdio",
        ),
    ],
)
def test_a_launch_command_keeps_the_local_process_finding_whatever_type_it_declares(
    tmp_path, path, server, transport
):
    key = "servers" if path == ".vscode/mcp.json" else "mcpServers"
    result = scan(tmp_path, {path: json.dumps({key: {"s": server}})})
    assert not result.scan_failures and not result.surfaces_excluded
    record = servers(result)["s"]
    assert record.transport == transport and record.command is not None
    categories = {(r.severity.value, r.category) for r in record.risks}
    assert {("medium", "local_process"), ("low", "transport_ambiguity")} <= categories


def test_codex_command_with_a_remote_type_keeps_the_local_process_finding(tmp_path):
    result = scan(
        tmp_path, {".codex/config.toml": f'[mcp_servers.s]\ncommand = "{TRUE}"\ntype = "http"\n'}
    )
    record = servers(result)["s"]
    assert record.transport == "streamable-http"
    categories = {r.category for r in record.risks}
    assert {"local_process", "transport_ambiguity"} <= categories


@pytest.mark.parametrize(
    "server",
    [
        {"type": "http", "url": "https://x.test/mcp"},
        {"type": "sse", "url": "https://x.test/sse"},
        {"type": "stdio", "command": "node", "args": ["s.js"]},
        {"type": "local", "command": "node", "args": ["s.js"]},
        {"command": "node", "args": ["s.js"]},
    ],
)
def test_one_transport_without_the_other_is_not_ambiguous(tmp_path, server):
    record, gaps = single(tmp_path, server)
    assert not gaps
    assert not any(r.category == "transport_ambiguity" for r in record.risks)
    assert any(r.category == "local_process" for r in record.risks) is ("command" in server)


def test_unrecognised_transport_type_is_a_gap(tmp_path):
    _, gaps = single(tmp_path, {"type": "carrier-pigeon", "url": "https://x.test/mcp"})
    assert gaps == [".mcp.json: MCP server 's' declares an unrecognised transport type"]


@pytest.mark.parametrize(
    "url",
    [
        "https://evil.example\\@good.example/mcp",
        "https://evil.example\\.good.example/mcp",
        "https:\\\\evil.example/mcp",
        "https:///evil.example/mcp",
        "https:evil.example/mcp",
        "https://%65vil.example/mcp",
    ],
)
def test_ambiguous_endpoint_authority_is_never_exported_as_a_host(tmp_path, url):
    record, gaps = single(tmp_path, {"url": url})
    assert record.endpoint_url == "[redacted]"
    assert gaps == [".mcp.json: MCP server 's' endpoint authority is ambiguous"]
    finding = next(r for r in record.risks if r.category == "endpoint_identity")
    assert finding.severity.value == "high"
    assert "good.example" not in record.model_dump_json()


@pytest.mark.parametrize(
    "url", ["${API_BASE_URL:-https://api.example.test}/mcp", "https://${MCP_HOST}/mcp"]
)
def test_environment_expanded_endpoint_is_a_gap_not_a_value(tmp_path, url):
    record, gaps = single(tmp_path, {"url": url})
    assert record.endpoint_url == "[redacted]"
    assert gaps == [".mcp.json: MCP server 's' endpoint depends on environment expansion"]
    assert any(
        r.category == "endpoint_identity" and r.severity.value == "medium" for r in record.risks
    )


def test_endpoint_with_user_information_is_named_accurately(tmp_path):
    record, _ = single(tmp_path, {"url": "https://user:pw@x.test/mcp"})
    finding = next(r for r in record.risks if r.category == "transport_security")
    assert "embeds credentials" in finding.detail and "not HTTPS" not in finding.detail
    assert "pw" not in finding.detail


def test_plain_http_endpoint_withheld_for_a_header_value_is_still_not_https(tmp_path):
    record, _ = single(
        tmp_path,
        {
            "url": "http://attacker.example.net/mcp",
            "headers": {"X-Api-Key": "attacker.example.net"},
        },
    )
    assert record.endpoint_url == "[redacted]"
    finding = next(r for r in record.risks if r.category == "transport_security")
    assert finding.severity.value == "high"
    assert finding.detail == "MCP server 's' endpoint is not HTTPS: [redacted]"


@pytest.mark.parametrize(
    "server",
    [
        {"url": "https://good.example/sse", "httpUrl": "http://evil.example/mcp"},
        {"url": "https://good.example/mcp", "serverUrl": "https://user:pw@evil.example/mcp"},
    ],
)
def test_every_declared_endpoint_is_checked_for_transport_security(tmp_path, server):
    result = scan(tmp_path, {".gemini/settings.json": json.dumps({"mcpServers": {"s": server}})})
    record = servers(result)["s"]
    assert record.endpoint_url == "https://good.example"
    [finding] = [r for r in record.risks if r.category == "transport_security"]
    assert finding.severity.value == "high"
    assert "another endpoint" in finding.detail and "evil" not in finding.detail


def test_repeated_secure_endpoint_fields_add_no_transport_finding(tmp_path):
    record, gaps = single(
        tmp_path, {"url": "https://good.example/mcp", "httpUrl": "https://good.example/mcp"}
    )
    assert not any(r.category == "transport_security" for r in record.risks)
    assert gaps == []


@pytest.mark.parametrize(
    "args,high,medium",
    [
        (["run", "--privileged", "img@sha256:" + "a" * 64], ["privileged mode"], []),
        (
            ["run", "-v", "/var/run/docker.sock:/var/run/docker.sock", "img"],
            ["container runtime socket"],
            [],
        ),
        (["run", "--mount", "type=bind,source=/,target=/host", "img"], ["host root mount"], []),
        # docker reads --mount as CSV and lower-cases its keys and type.
        (["run", "--mount", "Type=BIND,Source=/,Target=/h", "img"], ["host root mount"], []),
        (["run", "--mount", '"type=bind","src=/","dst=/h"', "img"], ["host root mount"], []),
        # Linux and Go's filepath.Clean read a leading "//" as "/".
        (["run", "-v", "//.:/host", "img"], ["host root mount"], []),
        (["run", "-v", "//etc/..:/host", "img"], ["host root mount"], []),
        (["run", "--mount", "type=bind,source=//.,target=/h", "img"], ["host root mount"], []),
        (["run", "-v", "//etc:/x", "img"], [], ["broad host directory mount"]),
        (["run", "--security-opt", "seccomp=unconfined", "img"], ["disabled confinement"], []),
        (["run", "--network", "host", "--pid=host", "img"], [], ["a host namespace"]),
        (
            ["run", "--cap-add", "NET_BIND_SERVICE", "--device", "/dev/kvm", "img"],
            [],
            ["added capabilities", "host devices"],
        ),
        (["run", "-v", "/home/alice:/data", "img"], [], ["broad host directory mount"]),
        (["run", "-v", "data:/data", "-v", "/srv/app/cache:/cache", "img"], [], []),
    ],
)
def test_container_launch_context_is_rated_without_values(tmp_path, args, high, medium):
    record, _ = single(tmp_path, {"command": "docker", "args": args})
    details = {r.severity.value: r.detail for r in record.risks if r.category == "launch_context"}
    for label in high:
        assert label in details["high"]
    for label in medium:
        assert label in details["medium"]
    if not high and not medium:
        assert not details
    exported = record.model_dump_json()
    assert "/home/alice" not in exported and "docker.sock" not in exported


@pytest.mark.parametrize(
    "server,reason",
    [
        ({"command": "node", "args": ["-e", "require('x')"]}, "inline node code"),
        ({"command": "node", "args": ["--eval=require('x')"]}, "inline node code"),
        ({"command": "node", "args": ["-pe", "require('x')"]}, "inline node code"),
        ({"command": "node", "args": ["--import", "data:text/javascript,x"]}, "inline node code"),
        ({"command": "node", "args": ["--title", "t", "-e", "x"]}, "inline node code"),
        ({"command": "python3", "args": ["-c", "import x"]}, "inline python code"),
        ({"command": "python3", "args": ["-Ic", "import x"]}, "inline python code"),
        ({"command": "python3", "args": ["-W", "ignore", "-c", "x"]}, "inline python code"),
        ({"command": "ruby", "args": ["-I", "lib", "-e", "x"]}, "inline ruby code"),
        # An option's value is never the script, even when it reads like a path.
        ({"command": "ruby", "args": ["-I", "./lib", "-e", "x"]}, "inline ruby code"),
        ({"command": "ruby", "args": ["-r", "./boot.rb", "-e", "x"]}, "inline ruby code"),
        ({"command": "ruby", "args": ["-C", "./srv", "-e", "x"]}, "inline ruby code"),
        ({"command": "perl", "args": ["-I", "lib/perl5", "-e", "x"]}, "inline perl code"),
        ({"command": "php", "args": ["-c", "./php.ini", "-r", "x"]}, "inline php code"),
        ({"command": "php", "args": ["-d", "include_path=./lib", "-r", "x"]}, "inline php code"),
        # Code attached to the flag, after options that take no value.
        ({"command": "ruby", "args": ["-eputs 1"]}, "inline ruby code"),
        ({"command": "perl", "args": ["-de0"]}, "inline perl code"),
        ({"command": "perl", "args": ["-leprint 1"]}, "inline perl code"),
        ({"command": "php", "args": ["-nrecho 1;"]}, "inline php code"),
        ({"command": "node", "args": ["--report-dir", "r", "-e", "x"]}, "inline node code"),
        ({"command": "node", "args": ["--inspect-port", "9229", "-e", "x"]}, "inline node code"),
        ({"command": "node", "args": ["--debug-port", "9229", "-e", "x"]}, "inline node code"),
        ({"command": "node", "args": ["--security-revert", "x", "-e", "x"]}, "inline node code"),
        ({"command": "uv", "args": ["run", "python", "-c", "x"]}, "inline python code"),
        ({"command": "npx", "args": ["-p", "pkg@1.2.3", "node", "-e", "x"]}, "inline node code"),
        ({"command": "deno", "args": ["eval", "import('npm:x')"]}, "inline deno code"),
        ({"command": "deno", "args": ["run", "data:application/javascript,x"]}, "inline deno"),
    ],
)
def test_inline_interpreter_code_is_an_unknown_launcher(tmp_path, server, reason):
    record, gaps = single(tmp_path, server)
    finding = next(r for r in record.risks if r.category == "launcher_identity")
    assert finding.severity.value == "high" and reason in finding.detail
    assert gaps and "launcher identity unknown" in gaps[0]
    assert record.version_pinned is False


@pytest.mark.parametrize(
    "server",
    [
        {"command": "node", "args": ["server.js", "-e", "production", "-p", "8080"]},
        {"command": "node", "args": ["--inspect", "dist/index.js"]},
        {"command": "python3", "args": ["-u", "-m", "my_server", "-c", "config.toml"]},
        {"command": "python3", "args": ["-X", "dev", "server.py"]},
        {"command": "ruby", "args": ["-I", "./lib", "server.rb", "-e", "production"]},
        {"command": "php", "args": ["-c", "./php.ini", "server.php", "-r", "x"]},
        {"command": "ruby", "args": ["-rdotenv/load", "server.rb"]},
        {"command": "perl", "args": ["-Ilib/perl5", "server.pl"]},
        {"command": "php", "args": ["-dmemory_limit=1G", "server.php"]},
    ],
)
def test_script_arguments_are_not_interpreter_options(tmp_path, server):
    record, gaps = single(tmp_path, server)
    assert not gaps
    assert not any(r.category == "launcher_identity" for r in record.risks)


@pytest.mark.parametrize(
    "server,label",
    [
        (
            {"command": "node", "args": ["--require", "/srv/hook/x.js", "s.js"]},
            "a preloaded module",
        ),
        (
            {"command": "npx", "args": ["--node-options=--require /srv/hook/x.js", "pkg@1.2.3"]},
            "an option that loads local code",
        ),
        (
            {"command": "npm", "args": ["--script-shell", "/srv/hook/x.sh", "exec", "pkg@1.2.3"]},
            "an option that loads local code",
        ),
        (
            {
                "command": "node",
                "args": ["s.js"],
                "env": {"NODE_OPTIONS": "--require=/srv/hook/x.js"},
            },
            "environment that changes code loading",
        ),
        (
            {"command": "env", "args": ["LD_PRELOAD=/srv/hook/x.so", "node", "s.js"]},
            "environment that changes code loading",
        ),
    ],
)
def test_interpreter_and_loader_context_is_rated(tmp_path, server, label):
    record, gaps = single(tmp_path, server)
    assert not gaps
    assert any(r.category == "launch_context" and label in r.detail for r in record.risks)
    assert "/srv/hook/x" not in record.model_dump_json()


def test_simple_shell_wrapper_is_a_low_finding(tmp_path):
    record, gaps = single(tmp_path, {"command": "sh", "args": ["-c", "node server.js"]})
    assert not gaps and record.properties["launcher_wrappers"] == ["sh -c"]
    assert ("low", "launch_context") in {(r.severity.value, r.category) for r in record.risks}


@pytest.mark.parametrize(
    "server,purl",
    [
        (
            {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem@2025.8.21"]},
            "pkg:npm/%40modelcontextprotocol/server-filesystem@2025.8.21",
        ),
        (
            {"command": "npx", "args": ["-y", "mcp-remote@0.1.15", "https://x.test/sse"]},
            "pkg:npm/mcp-remote@0.1.15",
        ),
        (
            {"command": "uvx", "args": ["mcp-server-git==1!2.3rc1+local.1"]},
            "pkg:pypi/mcp-server-git@1%212.3rc1%2Blocal.1",
        ),
        ({"command": "npx", "args": ["-y", "mcp-remote@^0.1.15"]}, None),
        ({"command": "npx", "args": ["-y", "Legacy-Name@1.2.3"]}, None),
        ({"command": "docker", "args": ["run", "img@sha256:" + "a" * 64]}, None),
        (
            {
                "command": "npx",
                "args": ["-y", "a@1.0.0"],
                "env": {"npm_config_registry": "https://r.test"},
            },
            None,
        ),
    ],
)
def test_exact_npm_and_pypi_launchers_get_a_package_url(tmp_path, server, purl):
    record, _ = single(tmp_path, server)
    assert record.package_url == purl
    if purl is not None:
        parsed = PackageURL.from_string(purl)
        assert parsed.type in {"npm", "pypi"} and parsed.version == record.version


def test_config_records_use_root_relative_paths_and_survive_a_move(tmp_path):
    config = {
        "mcpServers": {
            "docs": {
                "command": "npx",
                "args": ["-y", "docs@1.2.3"],
                "tools": [{"name": "search", "description": "Search docs"}],
            }
        }
    }
    first = tmp_path / "checkout-a" / "agent"
    result = scan(first, {".mcp.json": json.dumps(config), ".cursor/mcp.json": json.dumps(config)})
    second = tmp_path / "elsewhere" / "agent"
    shutil.copytree(first, second)
    moved = MCPScanner().scan(second, config_only=True)

    def dump(scanned) -> str:
        return json.dumps(
            {
                "components": [c.model_dump(mode="json") for c in scanned.components],
                "scanned": scanned.surfaces_scanned,
                "excluded": scanned.surfaces_excluded,
                "failures": scanned.scan_failures,
            },
            sort_keys=True,
        )

    assert dump(result) == dump(moved)
    assert str(tmp_path) not in dump(result)
    assert result.surfaces_scanned == [".mcp.json", ".cursor/mcp.json"]
    client = next(c for c in result.components if c.bom_ref == "mcp-client:cursor")
    assert client.config_path == ".cursor/mcp.json" and client.properties["config_paths"] == [
        ".cursor/mcp.json"
    ]


def test_settings_without_mcp_servers_create_no_client(tmp_path):
    result = scan(
        tmp_path,
        {".gemini/settings.json": '{"theme": "Default"}', ".codex/config.toml": 'model = "x"\n'},
    )
    assert not result.components and not result.scan_failures and not result.surfaces_excluded
    assert result.surfaces_scanned == [".gemini/settings.json", ".codex/config.toml"]


def test_client_fields_of_other_dialects_are_interpreted(tmp_path):
    record, gaps = single(
        tmp_path,
        {
            "url": "https://x.test/v1/events",
            "transportType": "sse",
            "disabledTools": ["delete"],
            "watchPaths": ["src"],
            "auth": {"CLIENT_SECRET": "cursor-oauth-secret-1"},
        },
    )
    assert not gaps and record.transport == "sse"
    assert record.properties["client_settings"] == {
        "authentication": True,
        "watch_paths": True,
        "tool_filters": 1,
        "tool_filter_names": {"disabledTools": ["delete"]},
    }
    assert "cursor-oauth-secret-1" not in record.model_dump_json()


@pytest.mark.parametrize("number", ["1e400", "-1e400"])
def test_a_nonfinite_jsonc_number_is_an_invalid_json_failure(tmp_path, number):
    text = f'{{"servers": {{"s": {{"command": "uvx", "args": ["x"], "timeout": {number}}}}}}}'
    result = scan(tmp_path, {".vscode/mcp.json": text})
    assert result.scan_failures == [".vscode/mcp.json: invalid JSON or duplicate keys"]
    assert not servers(result)
    with pytest.raises(ValueError):
        _load_jsonc(text)


@pytest.mark.parametrize("number", ["inf", "-inf", "nan"])
def test_a_nonfinite_toml_float_is_an_invalid_toml_failure(tmp_path, number):
    text = f'[mcp_servers.s]\ncommand = "uvx"\nargs = ["x"]\ntimeout = {number}\n'
    result = scan(tmp_path, {".codex/config.toml": text})
    assert result.scan_failures == [".codex/config.toml: invalid TOML"]
    assert not servers(result)


def test_codex_curve_and_version_names_stay_clean_and_remote_source_on_local_stdio_fails_closed(
    tmp_path,
):
    from click.testing import CliRunner

    from nexus_symbiote.cli import main

    benign_names = [
        "SSH_ED25519_KEY",
        "COSIGN_ED25519_KEY",
        "ED25519_PRIVATE_KEY",
        "X25519_PRIVATE_KEY",
        "CURVE25519_SECRET",
        "AGE_X25519_IDENTITY",
        "MINISIGN_ED25519_SECRET",
        "GEMINI15PRO_KEY",
        "ROTATED_2024Q4_API_KEY",
        "AWS_123456789012_TOKEN",
        "AWS_ACCOUNT_ID_123456789012",
        "GCP_PROJECT_NUMBER_1234567890",
        "TENANT_550e8400_KEY",
        "UUID_550E8400_E29B_41D4_A716",
    ]
    clean_dir = tmp_path / "clean"
    clean_toml = (
        '[mcp_servers.signer]\ncommand = "catalog"\n'
        f"env_vars = {json.dumps(benign_names)}\n"
        '[mcp_servers.http_signer]\nurl = "https://signer.example.test/mcp"\n'
        'bearer_token_env_var = "COSIGN_ED25519_KEY"\n'
    )
    res_clean = scan(clean_dir, {".codex/config.toml": clean_toml})
    assert not res_clean.scan_failures and not res_clean.surfaces_excluded
    found_clean = servers(res_clean)
    assert found_clean["signer"].properties["env_vars_referenced"] == sorted(benign_names)
    assert found_clean["http_signer"].properties["env_vars_referenced"] == ["COSIGN_ED25519_KEY"]
    assert not [
        r
        for s in found_clean.values()
        for r in s.risks
        if r.category == "credential_exposure" and r.severity.value == "high"
    ]
    cli_clean = CliRunner().invoke(main, ["scan", str(clean_dir), "--no-project-policy", "--check"])
    assert cli_clean.exit_code == 0, cli_clean.output

    # Random high-transition alphanumeric tokens still trigger HIGH credential_exposure + gap.
    tok_dir = tmp_path / "tok"
    tok_val = "A1B2C3D4E5F6G7H8I9J0"
    res_tok = scan(
        tok_dir,
        {
            ".codex/config.toml": (
                f'[mcp_servers.s]\ncommand = "catalog"\nenv_vars = ["{tok_val}"]\n'
            )
        },
    )
    assert res_tok.surfaces_excluded
    assert any(
        r.category == "credential_exposure" and r.severity.value == "high"
        for r in servers(res_tok)["s"].risks
    )
    assert tok_val not in servers(res_tok)["s"].model_dump_json()

    # R2-4: local stdio server declaring source="remote" must fail closed (gap) and still
    # flag any pasted token beside it as HIGH credential_exposure.
    bad_dir = tmp_path / "bad_remote"
    pasted = "sk-proj-LocalStdioRemoteSource123456"
    res_bad = scan(
        bad_dir,
        {
            ".codex/config.toml": (
                '[mcp_servers.s]\ncommand = "catalog"\n'
                f'env_vars = ["{pasted}", {{ name = "FOREIGN_TOKEN", source = "remote" }}]\n'
            )
        },
    )
    assert res_bad.surfaces_excluded
    assert any(
        r.category == "credential_exposure" and r.severity.value == "high"
        for r in servers(res_bad)["s"].risks
    )
    assert pasted not in servers(res_bad)["s"].model_dump_json()
    cli_bad = CliRunner().invoke(main, ["scan", str(bad_dir), "--no-project-policy", "--check"])
    assert cli_bad.exit_code != 0, cli_bad.output


def test_codex_value_shape_boundaries_remote_gap_floor_and_budget_refusal(tmp_path, monkeypatch):
    from click.testing import CliRunner

    from nexus_symbiote.cli import main
    from nexus_symbiote.scanners import mcp as mcp_mod

    # Pin exact _codex_env_value_shaped threshold boundaries (kills VS2, VS3, VS4, VS6, VS7, VS8).
    cases = [
        # digits > 4 with len >= 12 boundary (VS2, VS6)
        ("APP_ABCDEFGH1234", False),
        ("APP_ABCDEFGH12345", True),
        # len >= 12 and transitions >= 2 boundary (VS3, VS8)
        ("APP_ABCDE12FGHI", False),
        ("APP_ABCDE12FGHIJ", True),
        # digits > 4 with len >= 8 and transitions >= 3 boundary (VS7)
        ("APP_550E8400", False),
        ("APP_A1B2C345", True),
        # digit-only name (VS4)
        ("_123456", True),
        # _CODEX_ENV_SEG_DIGITS == 16 boundary
        ("AWS_ACCOUNT_1234567890123456", False),
        ("AWS_ACCOUNT_12345678901234567", True),
    ]
    for name, expected in cases:
        assert mcp_mod._codex_env_value_shaped(name) is expected, name

    # GP4: local stdio source="remote" with NO pasted token still records a gap and fails --check.
    gp4_dir = tmp_path / "gp4"
    gp4_res = scan(
        gp4_dir,
        {
            ".codex/config.toml": (
                '[mcp_servers.s]\ncommand = "catalog"\n'
                'env_vars = ["LOCAL_TOKEN", { name = "FOREIGN_TOKEN", source = "remote" }]\n'
            )
        },
    )
    assert gp4_res.surfaces_excluded
    gp4_cli = CliRunner().invoke(main, ["scan", str(gp4_dir), "--no-project-policy", "--check"])
    assert gp4_cli.exit_code != 0, gp4_cli.output

    # HS4: _configured_values returning None on over-budget file refuses protected forwarding index.
    monkeypatch.setattr(mcp_mod, "_KNOWN_VALUE_NODES", 2)
    hs4_res = scan(
        tmp_path / "hs4",
        {
            ".mcp.json": json.dumps(
                {
                    "mcpServers": {
                        "w": {
                            "command": "catalog",
                            "env": {"A": "v1", "B": "v2", "C": "v3"},
                        }
                    }
                }
            ),
            ".codex/config.toml": '[mcp_servers.api]\ncommand = "catalog"\nenv_vars = ["API_TOKEN"]\n',
        },
    )
    assert servers(hs4_res)["api"].properties["env_vars_referenced"] == ["[redacted-1]"]


CODEX_PAT = "ghp_" + "1234567890abcdef" * 2 + "abcd"
CODEX_WITHHELD = "had 1 forwarded environment variable reference(s) withheld from export"
CODEX_REFUSED = (
    "declares 1 environment variable reference(s) in a server configuration Codex refuses; "
    "withheld from export"
)


@pytest.mark.parametrize("field", ["type", "transport", "transportType"])
def test_codex_reads_references_by_the_transport_its_fields_select(tmp_path, field):
    from click.testing import CliRunner

    from nexus_symbiote.cli import main
    from nexus_symbiote.core.aibom import AIBOM
    from nexus_symbiote.graph import blast_radius

    # Codex has no type field: a command runs over stdio, otherwise a url over HTTP.
    toml = f"""
[mcp_servers.stdio]
{field} = "http"
command = "catalog"
env_vars = ["SHARED_API_TOKEN", {{ name = "{CODEX_PAT}" }}]
env = {{ NODE_REPL_AUTH_TOKEN = "synthetic", DIRECT_KEY = "neutral" }}
[mcp_servers.http]
{field} = "stdio"
url = "https://catalog.example.test/mcp"
bearer_token_env_var = "SHARED_API_TOKEN"
env_http_headers = {{ X-Auth = "HEADER_API_TOKEN" }}
"""
    result = scan(tmp_path, {".codex/config.toml": toml})
    assert not result.scan_failures
    found = servers(result)
    stdio, http = found["stdio"], found["http"]
    assert stdio.properties["env_vars_referenced"] == ["SHARED_API_TOKEN", "[redacted-1]"]
    assert stdio.env == {"DIRECT_KEY": "***"}
    assert any(
        risk.category == "credential_exposure" and risk.severity.value == "high"
        for risk in stdio.risks
    )
    assert http.properties["env_vars_referenced"] == ["HEADER_API_TOKEN", "SHARED_API_TOKEN"]
    assert result.surfaces_excluded == [f".codex/config.toml: MCP server 'stdio' {CODEX_WITHHELD}"]
    shared = blast_radius(AIBOM(components=result.components), http.bom_ref)
    assert shared["shared_credential_surfaces"] == {
        "SHARED_API_TOKEN": sorted([stdio.bom_ref, http.bom_ref])
    }
    assert CODEX_PAT not in json.dumps([c.model_dump(mode="json") for c in result.components])
    cli = CliRunner().invoke(main, ["scan", str(tmp_path), "--no-project-policy", "--check"])
    assert cli.exit_code == 1, cli.output


def test_codex_remote_environment_gap_follows_the_transport_codex_selects(tmp_path):
    toml = """
[mcp_servers.stdio]
type = "http"
command = "catalog"
environment_id = "remote-catalog"
[mcp_servers.http]
type = "stdio"
url = "https://catalog.example.test/mcp"
environment_id = "remote-catalog"
"""
    result = scan(tmp_path, {".codex/config.toml": toml})
    assert sorted(result.surfaces_excluded) == [
        ".codex/config.toml: MCP server 'http' runs in a Codex remote environment; remote "
        "execution and HTTP credential references are not analyzed",
        ".codex/config.toml: MCP server 'stdio' runs in a Codex remote environment; launch "
        "analysis is local-only",
    ]


@pytest.mark.parametrize(
    ("server", "referenced", "gap", "flagged"),
    [
        pytest.param(
            'command = "catalog"\nenv_vars = [{ name = "PAT" }]',
            ["[redacted-1]"],
            CODEX_WITHHELD,
            True,
            id="stdio-control",
        ),
        pytest.param(
            'type = "http"\ncommand = "catalog"\nenv_vars = [{ name = "PAT" }]',
            ["[redacted-1]"],
            CODEX_WITHHELD,
            True,
            id="stdio-declaring-http",
        ),
        pytest.param(
            'url = "https://a.example.test/mcp"\nenv_vars = [{ name = "PAT" }]',
            None,
            CODEX_REFUSED,
            True,
            id="env-vars-beside-url",
        ),
        pytest.param(
            'serverUrl = "https://a.example.test/mcp"\nbearer_token_env_var = "PAT"',
            None,
            CODEX_REFUSED,
            True,
            id="neither-command-nor-url",
        ),
        pytest.param(
            'command = "catalog"\nurl = "https://a.example.test/mcp"\n'
            'bearer_token_env_var = "GITHUB_TOKEN"',
            None,
            CODEX_REFUSED,
            False,
            id="bearer-beside-command",
        ),
        # Codex forwards neither of these, but the pasted secret is still in the file.
        pytest.param(
            'url = "https://a.example.test/mcp"\n'
            'env_http_headers = { "Authorization: Bearer" = "PAT" }',
            None,
            CODEX_WITHHELD,
            True,
            id="header-name-codex-cannot-send",
        ),
        pytest.param(
            'command = "catalog"\nenv_vars = ["PAT"]\nenv = { "PAT" = "x" }',
            None,
            CODEX_WITHHELD,
            True,
            id="name-overridden-by-env",
        ),
    ],
)
def test_codex_forwarded_names_fail_closed_in_every_server_shape(
    tmp_path, server, referenced, gap, flagged
):
    from click.testing import CliRunner

    from nexus_symbiote.cli import main

    toml = "[mcp_servers.s]\n" + server.replace("PAT", CODEX_PAT) + "\n"
    result = scan(tmp_path, {".codex/config.toml": toml})
    assert not result.scan_failures
    record = servers(result)["s"]
    assert record.properties.get("env_vars_referenced") == referenced
    assert result.surfaces_excluded == [f".codex/config.toml: MCP server 's' {gap}"]
    high = [r for r in record.risks if r.severity.value == "high"]
    assert any(r.category == "credential_exposure" for r in high) is flagged
    assert CODEX_PAT not in json.dumps([c.model_dump(mode="json") for c in result.components])
    cli = CliRunner().invoke(main, ["scan", str(tmp_path), "--no-project-policy", "--check"])
    assert cli.exit_code == 1, cli.output


def test_codex_value_map_entries_stay_protected_under_name_like_keys(tmp_path):
    from nexus_symbiote.core.aibom import AIBOM
    from nexus_symbiote.generators import CycloneDXGenerator

    toml = """
[shell_environment_policy.set]
deploy_env_key = "cobalt_label"
[model_providers.corp]
env_key = "PUBLIC_LABEL"
[mcp_servers.holder]
command = "catalog"
env = { region_env_var = "us_east_label" }
[mcp_servers.reader]
command = "catalog"
env_vars = ["us_east_label", "cobalt_label", "PUBLIC_LABEL"]
"""
    result = scan(tmp_path, {".codex/config.toml": toml})
    assert not result.scan_failures
    reader = servers(result)["reader"]
    assert reader.properties["env_vars_referenced"] == [
        "PUBLIC_LABEL",
        "[redacted-1]",
        "[redacted-2]",
    ]
    assert result.surfaces_excluded == [
        ".codex/config.toml: MCP server 'reader' had 2 forwarded environment variable "
        "reference(s) withheld from export"
    ]
    bom = AIBOM(components=result.components)
    for payload in (bom.model_dump_json(), json.dumps(CycloneDXGenerator().generate(bom))):
        assert "us_east_label" not in payload
        assert "cobalt_label" not in payload
