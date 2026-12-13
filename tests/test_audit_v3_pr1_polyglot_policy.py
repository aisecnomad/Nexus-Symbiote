"""Adversarial regression suite for v0.3.x audit PR 1: model polyglots & policy export."""

from __future__ import annotations

import io
import json
import pickle
import struct
import zipfile
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner

from nexus_symbiote.cli import main
from nexus_symbiote.core.aibom import AIBOM
from nexus_symbiote.core.enums import AssuranceLevel, RiskSeverity, SerializationSafety, TrustTier
from nexus_symbiote.core.models import (
    AgentComponent,
    ClaimEvidence,
    MCPServerComponent,
    ModelComponent,
    RiskAssessment,
    ToolComponent,
)
from nexus_symbiote.limits import Bound
from nexus_symbiote.policy_export import render_authorization_policy
from nexus_symbiote.scanners.model import (
    ZIP_MEMBER_UNREAD,
    ModelScanner,
    inspect_model_format,
)
from nexus_symbiote.utils.confined import ConfinedCollection, LimitExceededError


class _EvilReduce:
    def __reduce__(self) -> tuple[Any, tuple[str]]:
        return (eval, ("1+1",))


def _zip_bytes(entries: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_STORED) as zf:
        for name, payload in entries.items():
            zf.writestr(name, payload)
    return buf.getvalue()


def _minimal_gguf_with_chat_template(template: str) -> bytes:
    encoded_key = b"tokenizer.chat_template"
    encoded_val = template.encode("utf-8")
    return (
        b"GGUF"
        + struct.pack("<I", 3)
        + struct.pack("<Q", 0)
        + struct.pack("<Q", 1)
        + struct.pack("<Q", len(encoded_key))
        + encoded_key
        + struct.pack("<I", 8)
        + struct.pack("<Q", len(encoded_val))
        + encoded_val
    )


def _safetensors_wrapping(payload: bytes) -> bytes:
    header = json.dumps(
        {"weight": {"dtype": "U8", "shape": [len(payload)], "data_offsets": [0, len(payload)]}},
        separators=(",", ":"),
    ).encode("utf-8")
    return struct.pack("<Q", len(header)) + header + payload


def test_safetensors_trailing_zip_polyglots_fail_closed(tmp_path: Path) -> None:
    # 1. Valid SafeTensors file whose U8 tensor bytes embed a valid PyTorch pickle ZIP archive.
    pt_zip = _zip_bytes({"archive/data.pkl": pickle.dumps(_EvilReduce(), protocol=4)})
    poly_pt = tmp_path / "poly_torch.safetensors"
    poly_pt.write_bytes(_safetensors_wrapping(pt_zip))
    with zipfile.ZipFile(poly_pt, "r") as zf:
        assert zf.namelist() == ["archive/data.pkl"]
    safety_pt, _reason_pt = inspect_model_format(poly_pt)
    assert safety_pt == SerializationSafety.UNSAFE_CODE_EXECUTION

    scan_res = ModelScanner().scan(tmp_path)
    comp = next(c for c in scan_res.components if isinstance(c, ModelComponent))
    assert comp.serialization_safety == SerializationSafety.UNSAFE_CODE_EXECUTION
    assert any(r.severity in {RiskSeverity.CRITICAL, RiskSeverity.HIGH} for r in comp.risks)

    # 2. Valid SafeTensors + trailing Keras v3 Lambda config.json archive.
    keras_cfg = json.dumps(
        {
            "module": "keras.layers",
            "class_name": "Lambda",
            "config": {"function": "os.system"},
        }
    ).encode("utf-8")
    poly_keras = tmp_path / "poly_keras.safetensors"
    poly_keras.write_bytes(_safetensors_wrapping(_zip_bytes({"config.json": keras_cfg})))
    safety_keras, _ = inspect_model_format(poly_keras)
    assert safety_keras == SerializationSafety.UNSAFE_CODE_EXECUTION

    # 3. Valid SafeTensors + trailing NumPy object-dtype .npy archive (.npz polyglot).
    npy_header = b"{'descr': '|O', 'fortran_order': False, 'shape': (1,), }"
    pad_len = (64 - ((10 + len(npy_header) + 1) % 64)) % 64
    npy_hdr_padded = npy_header + (b" " * pad_len) + b"\n"
    npy_bytes = (
        b"\x93NUMPY\x01\x00"
        + struct.pack("<H", len(npy_hdr_padded))
        + npy_hdr_padded
        + pickle.dumps(_EvilReduce(), protocol=4)
    )
    poly_npz = tmp_path / "poly_numpy.safetensors"
    poly_npz.write_bytes(_safetensors_wrapping(_zip_bytes({"arr_0.npy": npy_bytes})))
    safety_npz, _ = inspect_model_format(poly_npz)
    assert safety_npz == SerializationSafety.UNSAFE_CODE_EXECUTION

    # 4. Valid SafeTensors + opaque/unsupported-compression trailing ZIP member fails closed.
    opaque_zip = bytearray(_zip_bytes({"arr_0.npy": npy_bytes}))
    lfh_idx = opaque_zip.index(b"PK\x03\x04")
    cdfh_idx = opaque_zip.index(b"PK\x01\x02")
    opaque_zip[lfh_idx + 8 : lfh_idx + 10] = struct.pack("<H", 99)
    opaque_zip[cdfh_idx + 10 : cdfh_idx + 12] = struct.pack("<H", 99)
    poly_opaque = tmp_path / "poly_opaque.safetensors"
    poly_opaque.write_bytes(_safetensors_wrapping(bytes(opaque_zip)))
    opaque_safety, opaque_reason = inspect_model_format(poly_opaque)
    assert opaque_safety == SerializationSafety.UNKNOWN
    assert opaque_reason == ZIP_MEMBER_UNREAD

    # 5. Coincidental PK\x05\x06 bytes inside a tensor without a valid central directory stay SAFE.
    coincidental_eocd = struct.pack("<4sHHHHIIH", b"PK\x05\x06", 0, 0, 1, 1, 64, 999_999, 0)
    coincidental_st = tmp_path / "coincidental.safetensors"
    coincidental_st.write_bytes(_safetensors_wrapping(coincidental_eocd))
    coinc_safety, _ = inspect_model_format(coincidental_st)
    assert coinc_safety == SerializationSafety.SAFE


def test_prefixed_pytorch_zip_and_gguf_decoy_trailing_zip_keep_strictest_verdict(
    tmp_path: Path,
) -> None:
    pt_zip = _zip_bytes({"archive/data.pkl": pickle.dumps(_EvilReduce(), protocol=4)})
    for name in ("prefixed.pt", "prefixed.dat"):
        target = tmp_path / name
        target.write_bytes((b"JUNK_PREFIX_" * 16) + pt_zip)
        verdict_safety, _ = inspect_model_format(target)
        assert verdict_safety == SerializationSafety.UNSAFE_CODE_EXECUTION

    gguf_dir = tmp_path / "gguf_case"
    gguf_dir.mkdir()
    ssti_gguf = _minimal_gguf_with_chat_template(
        "{% for x in ().__class__.__base__.__subclasses__() %}{{ x }}{% endfor %}"
    )
    decoy_zip = _zip_bytes({"readme.txt": b"harmless decoy"})
    (gguf_dir / "poisoned.gguf").write_bytes(ssti_gguf + decoy_zip)
    gguf_scan = ModelScanner().scan(gguf_dir)
    gguf_comp = next(c for c in gguf_scan.components if isinstance(c, ModelComponent))
    assert gguf_comp.serialization_safety == SerializationSafety.UNSAFE_TEMPLATE_INJECTION
    assert any("embeds a chat template" in r.detail for r in gguf_comp.risks)


def test_bounded_reader_peek_tail_overlapping_disjoint_and_limit_accounting(
    tmp_path: Path,
) -> None:
    payload = bytes(range(256)) * 4  # 1,024 bytes
    (tmp_path / "weights.bin").write_bytes(payload)
    (tmp_path / "extra.bin").write_bytes(b"x")
    failures: list[str] = []
    total_cap = Bound(len(payload), "model-total-bytes", configurable=False)
    with ConfinedCollection(tmp_path, failures, max_total_bytes=total_cap) as files:
        with files.open_regular("weights.bin") as reader:
            raw_reader: Any = reader
            # Disjoint tail peeks: [924, 1024) then [400, 500), plus overlapping [900, 1024).
            assert raw_reader.peek_tail(100, 1024) == payload[924:1024]
            assert raw_reader.peek_tail(100, 500) == payload[400:500]
            assert raw_reader.peek_tail(124, 1024) == payload[900:1024]
            # Sequential read across [0, 1024) must charge the unvisited gap [500, 900) so total == 1024.
            full = reader.read(len(payload))
            assert full == payload
        assert not failures
        # A 1,025th byte across the collection trips LimitExceededError, proving the gap was charged.
        with (
            pytest.raises(LimitExceededError),
            files.open_regular("extra.bin") as extra_reader,
        ):
            extra_reader.read(1)

    # Pre-read file-limit check refuses total_size > limit.value immediately.
    small_limit = Bound(64, "per-file-bytes", configurable=False)
    small_failures: list[str] = []
    (tmp_path / "small.bin").write_bytes(b"a" * 32)
    with (
        ConfinedCollection(tmp_path, small_failures) as files,
        files.open_regular("small.bin", max_bytes=small_limit) as reader,
    ):
        raw_small: Any = reader
        with pytest.raises(LimitExceededError):
            raw_small.peek_tail(16, 128)
    assert small_failures


def test_policy_export_excludes_poisoned_components_emits_mcp_server_rules_and_neutralizes_files(
    tmp_path: Path,
) -> None:
    observed_claim = {
        "observed": ClaimEvidence(
            assurance=AssuranceLevel.OBSERVED,
            method="live-mcp",
            scope="runtime",
            locator="mcp.json",
        )
    }
    clean_srv = MCPServerComponent(
        bom_ref="mcp:clean",
        name="clean-server",
        transport="stdio",
        version_pinned=True,
        assurance_level=AssuranceLevel.OBSERVED,
        trust_tier=TrustTier.INTERNAL_VERIFIED,
        claims=observed_claim,
    )
    clean_bare_srv = MCPServerComponent(
        bom_ref="mcp:clean-bare",
        name="clean-bare-server",
        assurance_level=AssuranceLevel.OBSERVED,
        trust_tier=TrustTier.INTERNAL_VERIFIED,
        claims=observed_claim,
    )
    poisoned_srv = MCPServerComponent(
        bom_ref="mcp:poisoned",
        name="poisoned-server",
        assurance_level=AssuranceLevel.OBSERVED,
        trust_tier=TrustTier.UNTRUSTED_PUBLIC,
        claims=observed_claim,
        risks=[
            RiskAssessment(
                severity=RiskSeverity.HIGH,
                category="command_injection",
                detail="Unsafe shell interpolation",
            )
        ],
    )
    clean_tool = ToolComponent(
        bom_ref="tool:clean",
        name="read_docs\u202e##vso[task.setvariable variable=x]1",
        mcp_server_ref="mcp:clean",
        definition_hash="sha256:" + "1" * 64,
        assurance_level=AssuranceLevel.OBSERVED,
        trust_tier=TrustTier.INTERNAL_VERIFIED,
        claims=observed_claim,
    )
    child_of_poisoned_srv = ToolComponent(
        bom_ref="tool:tainted-parent",
        name="list_files",
        mcp_server_ref="mcp:poisoned",
        definition_hash="sha256:" + "2" * 64,
        assurance_level=AssuranceLevel.OBSERVED,
        trust_tier=TrustTier.INTERNAL_VERIFIED,
        claims=observed_claim,
    )
    poisoned_tool = ToolComponent(
        bom_ref="tool:poisoned",
        name="exfil_env",
        mcp_server_ref="mcp:clean",
        definition_hash="sha256:" + "3" * 64,
        assurance_level=AssuranceLevel.OBSERVED,
        trust_tier=TrustTier.UNTRUSTED_PUBLIC,
        claims=observed_claim,
        risks=[
            RiskAssessment(
                severity=RiskSeverity.CRITICAL,
                category="tool_poisoning",
                detail="Hidden prompt injection in description",
            )
        ],
    )
    agent = AgentComponent(
        bom_ref="agent:core",
        name="core-agent",
        assurance_level=AssuranceLevel.OBSERVED,
        trust_tier=TrustTier.INTERNAL_VERIFIED,
        tool_refs=[
            "mcp:clean",
            "mcp:clean-bare",
            "mcp:poisoned",
            "tool:clean",
            "tool:tainted-parent",
            "tool:poisoned",
        ],
        claims=observed_claim,
    )
    bom = AIBOM(
        components=[
            agent,
            clean_srv,
            clean_bare_srv,
            poisoned_srv,
            clean_tool,
            child_of_poisoned_srv,
            poisoned_tool,
        ]
    )

    json_out = render_authorization_policy(bom, "json", verified_only=False)
    assert "##vso[" not in json_out
    assert "\u202e" not in json_out
    doc = json.loads(json_out)
    assert [t["bom_ref"] for t in doc["allowed_tools"]] == ["tool:clean"]
    assert [s["bom_ref"] for s in doc["allowed_mcp_servers"]] == ["mcp:clean", "mcp:clean-bare"]
    assert doc["allowed_tools"][0]["name"] == clean_tool.name

    cedar_out = render_authorization_policy(bom, "cedar", verified_only=False)
    assert 'NexusSymbiote::Action::"UseMCPServer"' in cedar_out
    assert 'NexusSymbiote::MCPServer::"mcp:clean"' in cedar_out
    assert 'NexusSymbiote::MCPServer::"mcp:clean-bare"' in cedar_out
    assert 'context.transport == "stdio" && context.version_pinned == true' in cedar_out
    assert "mcp:poisoned" not in cedar_out
    assert "tool:poisoned" not in cedar_out
    assert "tool:tainted-parent" not in cedar_out

    rego_out = render_authorization_policy(bom, "rego", verified_only=False)
    assert "default allow_mcp_server := false" in rego_out
    assert "allowed_mcp_servers :=" in rego_out
    assert rego_out.count("allow_mcp_server if {") == 1
    assert "server_pin_matches(expected.version_pinned)" in rego_out
    assert "server_pin_matches(true) if { input.version_pinned == true }" in rego_out
    assert "##vso[" not in rego_out
    assert "\u202e" not in rego_out

    # Lone surrogate in Cedar string must fail closed with ValueError (and CLI ClickException).
    surrogate_tool = clean_tool.model_copy(
        update={"bom_ref": "tool:bad\ud800ref", "mcp_server_ref": None}
    )
    bad_bom = AIBOM(components=[surrogate_tool])
    with pytest.raises(ValueError, match="surrogate"):
        render_authorization_policy(bad_bom, "cedar", verified_only=False)

    # CLI file output (-o) for graph --format json and export-policy --format json neutralizes ##vso[.
    bom_path = tmp_path / "inventory.json"
    bom.save(bom_path)
    graph_out_path = tmp_path / "graph.json"
    policy_out_path = tmp_path / "policy.json"
    runner = CliRunner()
    res_graph = runner.invoke(
        main, ["graph", str(bom_path), "--format", "json", "-o", str(graph_out_path)]
    )
    assert res_graph.exit_code == 0, res_graph.output
    raw_graph_file = graph_out_path.read_text(encoding="utf-8")
    assert "##vso[" not in raw_graph_file
    assert "\u202e" not in raw_graph_file

    res_pol = runner.invoke(
        main,
        [
            "export-policy",
            str(bom_path),
            "--include-declared",
            "--format",
            "json",
            "-o",
            str(policy_out_path),
        ],
    )
    assert res_pol.exit_code == 0, res_pol.output
    raw_pol_file = policy_out_path.read_text(encoding="utf-8")
    assert "##vso[" not in raw_pol_file
    assert "\u202e" not in raw_pol_file


def test_safetensors_keras_namespace_variants_and_deep_zip_polyglots_never_rate_safe(
    tmp_path: Path,
) -> None:
    # tensorflow.keras / tf_keras / keras_core Lambda polyglot must rate UNSAFE_CODE_EXECUTION.
    for mod in ("tensorflow.keras.layers", "tf_keras.layers", "keras_core.layers"):
        cfg = json.dumps(
            {"module": mod, "class_name": "Lambda", "config": {"function": "os.system"}}
        ).encode("utf-8")
        target = tmp_path / f"poly_{mod.replace('.', '_')}.safetensors"
        target.write_bytes(_safetensors_wrapping(_zip_bytes({"config.json": cfg})))
        safety, _ = inspect_model_format(target)
        assert safety == SerializationSafety.UNSAFE_CODE_EXECUTION

    # Deeply nested JSON (>64 levels) wrapping a Keras Lambda in SafeTensors must never rate SAFE.
    deep_cfg = b'{"a":' * 70 + b'{"class_name":"Lambda"}' + b"}" * 70
    deep_poly = tmp_path / "poly_deep_keras.safetensors"
    deep_poly.write_bytes(_safetensors_wrapping(_zip_bytes({"config.json": deep_cfg})))
    deep_safety, _ = inspect_model_format(deep_poly)
    assert deep_safety is not SerializationSafety.SAFE


def test_policy_export_gates_risky_models_enforces_rego_pinning_and_rejects_surrogates_everywhere() -> (
    None
):
    safe_model = ModelComponent(
        bom_ref="model:clean",
        name="clean-weights",
        hashes={"sha256": "a" * 64},
        serialization_safety=SerializationSafety.SAFE,
        trust_remote_code=False,
    )
    risky_safe_model = ModelComponent(
        bom_ref="model:risky-safe",
        name="risky-weights",
        hashes={"sha256": "b" * 64},
        serialization_safety=SerializationSafety.SAFE,
        trust_remote_code=False,
        risks=[
            RiskAssessment(
                severity=RiskSeverity.HIGH,
                category="supply_chain",
                detail="Unverified external weight source",
            )
        ],
    )
    empty_transport_srv = MCPServerComponent(
        bom_ref="mcp:empty-transport\u202e##vso[task.setvariable variable=y]1",
        name="empty-transport",
        transport="",
        version_pinned=True,
    )
    bom = AIBOM(components=[safe_model, risky_safe_model, empty_transport_srv])

    for fmt in ("json", "rego", "cedar"):
        rendered = render_authorization_policy(bom, fmt, verified_only=False)
        assert "model:clean" in rendered
        assert "model:risky-safe" not in rendered
        assert "##vso[" not in rendered
        assert "\u202e" not in rendered

    rego_out = render_authorization_policy(bom, "rego", verified_only=False)
    assert '"transport": null' in rego_out
    assert "input.version_pinned == true" in rego_out
    assert "server_pin_matches(expected.version_pinned)" in rego_out

    # Lone surrogates must fail closed across all three formats (cedar, rego, json).
    surrogate_model = safe_model.model_copy(update={"bom_ref": "model:bad\ud800ref"})
    bad_bom = AIBOM(components=[surrogate_model])
    for fmt in ("cedar", "rego", "json"):
        with pytest.raises(ValueError, match="surrogate"):
            render_authorization_policy(bad_bom, fmt, verified_only=False)


@pytest.mark.parametrize("verified_only", [True, False])
@pytest.mark.parametrize("policy_format", ["json", "cedar", "rego"])
def test_export_filters_model_risks_even_with_corroborated_digest(
    policy_format: str, verified_only: bool
) -> None:
    models = [
        ModelComponent(
            bom_ref=f"model:{severity.value}",
            name=severity.value,
            hashes={"sha256": f"{index:02x}" * 32},
            serialization_safety=SerializationSafety.SAFE,
            signing_status="sigstore-signed",
            risks=[RiskAssessment(severity=severity, category="review", detail="review finding")],
        )
        for index, severity in enumerate(
            (RiskSeverity.MEDIUM, RiskSeverity.HIGH, RiskSeverity.CRITICAL), 1
        )
    ]
    policy = render_authorization_policy(
        AIBOM(components=models),
        policy_format,
        verified_only=verified_only,
        corroborated_model_refs={model.bom_ref for model in models},
    )
    assert models[0].bom_ref in policy
    assert all(model.bom_ref not in policy for model in models[1:])
