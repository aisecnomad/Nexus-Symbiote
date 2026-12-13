"""Adversarial regression suite for v0.3.x audit PR 3: parsers, MCP, SBOM & Scorecard OSV."""

from __future__ import annotations

import hashlib
import io
import json
import re
import struct
import subprocess
import tomllib
from pathlib import Path
from typing import Any

import pytest
import yaml

from nexus_symbiote import mcp_server as mcp_server_mod
from nexus_symbiote.control_plane_audit import audit_project_control_plane
from nexus_symbiote.core.aibom import AIBOM
from nexus_symbiote.core.binding import MIN_SOURCE_BINDING_KEY_LENGTH, SOURCE_BINDING_KEY_ENV
from nexus_symbiote.core.enums import AssuranceLevel, TrustTier
from nexus_symbiote.core.models import AgentComponent, DataSourceComponent, ModelComponent
from nexus_symbiote.graph import assemble_repository_agent
from nexus_symbiote.live import pinned_process
from nexus_symbiote.live.session import PinnedStdioSession
from nexus_symbiote.mcp_server import MAX_EMPTY_LINES, FrameError, OfflineMCPServer, _next_frame
from nexus_symbiote.minimum_elements import assess as real_assess_minimum_elements
from nexus_symbiote.modes import OfflineViolation
from nexus_symbiote.runtime import AuthorizationError
from nexus_symbiote.runtime_validation import (
    _WORKER_COMMAND,
    ValidationBudgetError,
    _run_worker,
    ecma_pattern,
)
from nexus_symbiote.sbom_import import import_foreign_sbom
from nexus_symbiote.scanners.live_mcp import _checked_dependency_schemas
from nexus_symbiote.scanners.prompt import PromptScanner
from nexus_symbiote.text_poisoning import _yaml_tree, apply_text_poisoning_rules


def _minimal_safetensors() -> bytes:
    header = json.dumps(
        {"weight": {"dtype": "F32", "shape": [1], "data_offsets": [0, 4]}},
        separators=(",", ":"),
    ).encode("utf-8")
    return struct.pack("<Q", len(header)) + header + b"\x00\x00\x00\x00"


def test_ecma262_regex_edge_cases_and_live_mcp_named_group_parity() -> None:
    for invalid_pat in ("[1-0]", "[a--b]", "a{5,2}", "(?<1bad>x)"):
        with pytest.raises((ValueError, re.error)):
            ecma_pattern(invalid_pat)

    for tricky_valid in ("[!--b]", "[a&&b]", "[a~~b]", "[a||b]", "[[a]", r"[\8]", r"[\9]"):
        translated = ecma_pattern(tricky_valid)
        compiled = re.compile(translated, re.ASCII)
        assert compiled is not None

    # Live MCP _checked_dependency_schemas must accept ECMA-262 (?<name>...) + \k<name>.
    tool_schema: dict[str, Any] = {
        "type": "object",
        "properties": {
            "span": {"type": "string", "pattern": r"^(?<year>\d{4})-\k<year>$"},
        },
        "patternProperties": {
            r"^x_(?<tag>[a-z]+)_\k<tag>$": {"type": "string"},
        },
    }
    original_pattern = tool_schema["properties"]["span"]["pattern"]
    _checked_dependency_schemas(tool_schema)
    # Original schema dict must not be mutated into Python (?P<name>...) syntax.
    assert tool_schema["properties"]["span"]["pattern"] == original_pattern


def test_yaml_scanners_enforce_bounded_flow_loader_on_unmatched_and_deep_flow(
    tmp_path: Path,
) -> None:
    for idx, hostile in enumerate(("] ] ]\n", "[" * 200 + "]" * 200 + "\n")):
        case_dir = tmp_path / f"yaml_case_{idx}"
        case_dir.mkdir()
        claude_md = case_dir / "CLAUDE.md"
        claude_md.write_text(f"---\n{hostile}---\nNormal instruction body.\n", encoding="utf-8")
        # 1. text_poisoning frontmatter scanner
        with pytest.raises((yaml.YAMLError, ValueError)):
            _yaml_tree(hostile)
        tp_bom = AIBOM()
        apply_text_poisoning_rules(tp_bom, case_dir)

        # 2. control_plane_audit workflow YAML scanner
        wf_dir = case_dir / ".github" / "workflows"
        wf_dir.mkdir(parents=True)
        (wf_dir / "ci.yml").write_text(hostile, encoding="utf-8")
        cp_report = audit_project_control_plane(case_dir)
        assert cp_report is not None

        # 3. PromptScanner YAML prompt inspection
        (case_dir / "prompt.yaml").write_text(hostile, encoding="utf-8")
        p_res = PromptScanner().scan(case_dir)
        assert isinstance(p_res.components, list)

        # 4. graph.assemble_repository_agent agent.yaml scan
        (case_dir / "agent.yaml").write_text(hostile, encoding="utf-8")
        graph_failures: list[str] = []
        agent = assemble_repository_agent(AIBOM(), case_dir, failures=graph_failures)
        assert isinstance(agent, AgentComponent)
        assert graph_failures


def test_mcp_server_empty_line_cap_and_minimum_elements_memoization(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    flood = io.BytesIO(b"\r\n" * (MAX_EMPTY_LINES + 2) + b"{}\n")
    with pytest.raises(FrameError, match="Too many consecutive empty lines") as exc_info:
        _next_frame(flood)
    assert exc_info.value.fatal is True

    within_cap = io.BytesIO(b"\n" * MAX_EMPTY_LINES + b'{"jsonrpc":"2.0","id":1,"method":"ping"}\n')
    frame = _next_frame(within_cap)
    assert frame is not None and frame[1] == "ndjson"

    bom = AIBOM(
        components=[
            DataSourceComponent(
                bom_ref="data:corpus",
                name="corpus",
                assurance_level=AssuranceLevel.OBSERVED,
                trust_tier=TrustTier.INTERNAL_VERIFIED,
            )
        ]
    )
    server = OfflineMCPServer(bom, inventory_sha256="sha256:" + "a" * 64)
    calls = 0

    def _counting_assess(target_bom: AIBOM) -> Any:
        nonlocal calls
        calls += 1
        return real_assess_minimum_elements(target_bom)

    monkeypatch.setattr(mcp_server_mod, "assess_minimum_elements", _counting_assess)
    first = server._tool_minimum_elements({"offset": 0, "limit": 10})
    second = server._tool_minimum_elements({"offset": 0, "limit": 10})
    assert calls == 1
    assert first == second


def test_runtime_validation_worker_offline_violation_maps_to_validation_unavailable(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    assert "-B" in _WORKER_COMMAND

    def _deny_spawn(*_args: Any, **_kwargs: Any) -> Any:
        raise OfflineViolation("subprocess denied")

    monkeypatch.setattr(subprocess, "Popen", _deny_spawn)
    with pytest.raises(ValidationBudgetError) as exc_info:
        _run_worker(b"{}")
    assert exc_info.value.reason == "validation-unavailable"


def test_pinned_stdio_session_denies_list_changed_before_first_call_and_cleans_cgroup_marker() -> (
    None
):
    assert hasattr(pinned_process, "_STATE_LOCK")
    assert 'os.unlink("cgroup")' in pinned_process._SUBREAPER_EXEC
    assert SOURCE_BINDING_KEY_ENV == "NEXUS_SYMBIOTE_SOURCE_BINDING_KEY"
    assert MIN_SOURCE_BINDING_KEY_LENGTH == 32

    session: Any = object.__new__(PinnedStdioSession)
    session._called = False
    session._next_id = 0
    session._send = lambda _msg: None
    session._inbound = iter(
        [
            {"jsonrpc": "2.0", "method": "notifications/tools/list_changed"},
            {"jsonrpc": "2.0", "id": 0, "result": {"protocolVersion": "2025-11-25"}},
        ]
    )
    with pytest.raises(AuthorizationError, match="changed a list before execution"):
        session._request("initialize", {"protocolVersion": "2025-11-25"})

    session._called = True
    session._next_id = 1
    session._inbound = iter(
        [
            {"jsonrpc": "2.0", "method": "notifications/tools/list_changed"},
            {"jsonrpc": "2.0", "id": 1, "result": {"content": []}},
        ]
    )
    assert session._request("tools/call", {"name": "ping", "arguments": {}}) == {"content": []}


def test_spdx3_agent_data_file_purl_nonstring_type_and_nested_cyclonedx_linear_import(
    tmp_path: Path,
) -> None:
    proj = tmp_path / "proj"
    proj.mkdir()
    weights_bytes = _minimal_safetensors()
    (proj / "model.safetensors").write_bytes(weights_bytes)
    weights_sha = hashlib.sha256(weights_bytes).hexdigest()

    spdx3_doc = {
        "@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld",
        "@graph": [
            {
                "type": "Organization",
                "spdxId": "urn:spdx:org-acme",
                "name": "Acme AI Lab",
            },
            {
                "type": "ai_AIPackage",
                "spdxId": "urn:spdx:agent-1",
                "name": "triage-agent",
                "software_primaryPurpose": "application",
                "software_packageVersion": "1.2.0",
            },
            {
                "type": "ai_AIPackage",
                "spdxId": "urn:spdx:data-ai",
                "name": "instruction-tuning-set",
                "software_primaryPurpose": "data",
                "suppliedBy": ["urn:spdx:org-acme"],
            },
            {
                "type": "ai_AIPackage",
                "spdxId": "urn:spdx:model-1",
                "name": "acme-reasoner",
                "software_primaryPurpose": "model",
                "suppliedBy": "urn:spdx:org-acme",
            },
            {
                "type": "software_Package",
                "spdxId": "urn:spdx:pkg-1",
                "name": "httpx",
                "externalIdentifier": [
                    {
                        "externalIdentifierType": "packageUrl",
                        "identifier": "pkg:pypi/httpx@0.27.2",
                    }
                ],
            },
            {
                "type": "software_File",
                "spdxId": "urn:spdx:file-1",
                "name": "model.safetensors",
                "verifiedUsing": [{"algorithm": "sha256", "hashValue": weights_sha}],
            },
        ],
    }
    spdx_path = tmp_path / "full.spdx3.json"
    spdx_path.write_text(json.dumps(spdx3_doc), encoding="utf-8")

    summary = import_foreign_sbom(spdx_path, project_root=proj, reveal_names=True)
    assert summary.imported_count == 5
    assert summary.bound_local_count == 1
    by_name = {c.name: c for c in summary.aibom.components}
    assert isinstance(by_name["triage-agent"], AgentComponent)
    assert by_name["triage-agent"].bom_ref.startswith("sbom:agent:")
    assert isinstance(by_name["instruction-tuning-set"], DataSourceComponent)
    assert by_name["instruction-tuning-set"].supplier == "Acme AI Lab"
    assert isinstance(by_name["acme-reasoner"], ModelComponent)
    assert by_name["acme-reasoner"].supplier == "Acme AI Lab"
    assert by_name["httpx"].version == "0.27.2"
    assert (
        by_name["model.safetensors"].properties.get("declared_digest_local_match")
        == "model.safetensors"
    )

    # Hostile list-valued @graph node "type" must raise ValueError, never TypeError.
    bad_spdx = tmp_path / "bad_type.spdx3.json"
    bad_spdx.write_text(
        json.dumps(
            {
                "@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld",
                "@graph": [{"type": ["Organization"], "spdxId": "urn:spdx:1", "name": "Bad"}],
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="unsupported SPDX element type"):
        import_foreign_sbom(bad_spdx)

    # Nested CycloneDX: modifying a deep leaf must NOT change the root component's raw_entry hash.
    def _nested_cdx(leaf_version: str) -> dict[str, Any]:
        curr: dict[str, Any] = {"type": "library", "name": "leaf-pkg", "version": leaf_version}
        for depth in range(16, 0, -1):
            curr = {
                "type": "library",
                "name": f"layer-{depth}",
                "version": "1.0.0",
                "components": [curr],
            }
        return {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [curr]}

    cdx_a = tmp_path / "nested_a.cdx.json"
    cdx_b = tmp_path / "nested_b.cdx.json"
    cdx_a.write_text(json.dumps(_nested_cdx("1.0.1")), encoding="utf-8")
    cdx_b.write_text(json.dumps(_nested_cdx("1.0.2")), encoding="utf-8")
    res_a = import_foreign_sbom(cdx_a, reveal_names=True)
    res_b = import_foreign_sbom(cdx_b, reveal_names=True)
    root_a = next(c for c in res_a.aibom.components if c.name == "layer-1")
    root_b = next(c for c in res_b.aibom.components if c.name == "layer-1")
    assert root_a.properties["imported_entry_sha256"] == root_b.properties["imported_entry_sha256"]


@pytest.mark.parametrize("invalid_type", [["packageUrl"], {"value": "purl"}])
def test_spdx3_skips_malformed_identifier_types_without_losing_valid_purls(
    tmp_path: Path, invalid_type: object
) -> None:
    source = tmp_path / "supplier.spdx.json"
    invalid = {"externalIdentifierType": invalid_type, "identifier": "pkg:pypi/httpx@1.0.0"}
    valid = {"externalIdentifierType": "purl", "identifier": "pkg:pypi/httpx@0.28.1"}
    package = {"type": "software_Package", "spdxId": "urn:spdx:pkg-1", "name": "httpx"}
    for refs, version in (([invalid], None), ([invalid, valid], "0.28.1")):
        doc = {
            "@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld",
            "@graph": [{**package, "externalIdentifier": refs}],
        }
        source.write_text(json.dumps(doc), encoding="utf-8")
        (component,) = import_foreign_sbom(source).aibom.components
        assert component.version == version
        assert component.properties["pinning_state"] == (
            "pinned-version" if version else "unpinned"
        )


def test_fixture_osv_scanner_configs_cover_inert_sboms_without_suppressing_root_locks() -> None:
    repo_root = Path(__file__).resolve().parents[1]
    assert not (repo_root / "osv-scanner.toml").exists()

    expected_dirs: set[Path] = set()
    for base_name in ("benchmarks", "tests/fixtures"):
        base = repo_root / base_name
        for path in base.rglob("*"):
            if path.is_file() and (
                path.name == "bom.json" or path.name.endswith((".cdx.json", ".spdx.json"))
            ):
                expected_dirs.add(path.parent)

    assert len(expected_dirs) >= 48
    for directory in sorted(expected_dirs):
        cfg = directory / "osv-scanner.toml"
        assert cfg.is_file(), f"missing osv-scanner.toml in {directory.relative_to(repo_root)}"
        parsed = tomllib.loads(cfg.read_text(encoding="utf-8"))
        assert set(parsed) == {"PackageOverrides"}
        overrides = parsed["PackageOverrides"]
        assert isinstance(overrides, list) and len(overrides) == 1
        assert overrides[0].get("ignore") is True
        assert isinstance(overrides[0].get("reason"), str) and len(overrides[0]["reason"]) >= 20


def test_pattern_properties_key_collision_and_deep_regex_fail_closed() -> None:
    from nexus_symbiote.scanners.live_mcp import DiscoveryError, check_served_tool

    # \d and [0-9] both translate to [0-9]; the colliding invalid subschema must not be dropped.
    colliding_tool = {
        "name": "colliding",
        "inputSchema": {
            "type": "object",
            "patternProperties": {
                r"\d": {"type": "INVALID_TYPE"},
                "[0-9]": {"type": "string"},
            },
        },
    }
    with pytest.raises(DiscoveryError, match="invalid MCP tool JSON Schema"):
        check_served_tool(colliding_tool)

    # Nesting depth > 128 must fail closed with re.error instead of skipping compilation.
    with pytest.raises(re.error, match="nests too deeply"):
        ecma_pattern("(?:" * 129 + "(?<=a+)" + ")" * 129)


def test_mcp_server_cli_content_digest_matches_raw_parsed_document(tmp_path: Path) -> None:
    from click.testing import CliRunner

    from nexus_symbiote.cli import main
    from nexus_symbiote.core.aibom import parse_native_bytes
    from nexus_symbiote.core.content_digest import inventory_content_digest

    # Write a valid native inventory whose component order is intentionally reverse-sorted so
    # native_document(bom) would re-sort components and diverge from the raw parsed document.
    bom = AIBOM(
        components=[
            ModelComponent(bom_ref="model:z", name="z-model"),
            ModelComponent(bom_ref="model:a", name="a-model"),
        ]
    )
    raw_doc = json.loads(bom.to_json())
    raw_doc["components"] = list(reversed(raw_doc["components"]))
    inv_path = tmp_path / "unsorted.aibom.json"
    inv_bytes = json.dumps(raw_doc, indent=2).encode("utf-8")
    inv_path.write_bytes(inv_bytes)
    expected_digest = inventory_content_digest(parse_native_bytes(inv_bytes))

    req = (
        json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": "inventory_summary", "arguments": {}},
            }
        )
        + "\n"
    )
    res = CliRunner().invoke(main, ["mcp-server", str(inv_path), "--max-requests", "1"], input=req)
    assert res.exit_code == 0, res.output
    reply = json.loads(res.output.strip().splitlines()[0])
    assert reply["result"]["structuredContent"]["content_digest"] == expected_digest
