"""Fail-closed regressions for ``k8s-drift`` found by independent review of PR #453."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner

import nexus_symbiote.runtime_bom_drift as drift
from nexus_symbiote.cli import main
from nexus_symbiote.core.aibom import AIBOM
from nexus_symbiote.core.models import (
    MCPServerComponent,
    ModelComponent,
    RegistryEntryComponent,
)
from nexus_symbiote.scanners.registry import RegistryScanner

_SHA_A = "a" * 64
_SHA_B = "b" * 64
_SHA_C = "c" * 64
_SYNTHETIC_SECRET = "synthetic-" + "cluster-secret-0123456789"


def _inventory(tmp_path: Path, *components: Any) -> Path:
    path = tmp_path / "static.aibom.json"
    path.write_text(AIBOM(components=list(components)).to_native_json(), encoding="utf-8")
    return path


def _runtime(
    tmp_path: Path,
    *,
    components: list[dict[str, Any]] | None = None,
    services: list[dict[str, Any]] | None = None,
    metadata: dict[str, Any] | None = None,
    name: str = "cluster.cdx.json",
) -> Path:
    doc: dict[str, Any] = {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1}
    for key, value in (("components", components), ("services", services), ("metadata", metadata)):
        if value is not None:
            doc[key] = value
    path = tmp_path / name
    path.write_text(json.dumps(doc), encoding="utf-8")
    return path


def _model(name: str, **extra: Any) -> dict[str, Any]:
    return {"type": "machine-learning-model", "name": name, **extra}


def _names(rec: dict[str, Any], bucket: str) -> list[str]:
    return sorted(item["name"] for item in rec["reconciliation"][bucket])


# Finding: an untagged model declaration admitted any runtime tag.
def test_untagged_model_declaration_admits_only_latest(tmp_path):
    inv = _inventory(
        tmp_path,
        ModelComponent(bom_ref="model:llama3", name="llama3"),
        ModelComponent(bom_ref="model:hf", name="meta-llama/Llama-3.1-8B"),
        ModelComponent(bom_ref="model:qwen", name="qwen2:latest"),
    )
    hostile = _runtime(
        tmp_path,
        components=[_model("llama3:70b"), _model("meta-llama/Llama-3.1-8B:attacker-rev")],
    )
    for gate in ("undeclared", "drift"):
        result = drift.collect(inv, [hostile], fail_on=gate)
        assert result["gate"]["passed"] is False
        assert _names(result, "undeclared") == [
            "llama3:70b",
            "meta-llama/Llama-3.1-8B:attacker-rev",
        ]
        assert result["reconciliation"]["matched"] == []

    # ":latest" and the untagged name stay interchangeable in both directions.
    ordinary = _runtime(
        tmp_path,
        components=[_model("llama3:latest"), _model("LLAMA3"), _model("qwen2")],
        name="ordinary.cdx.json",
    )
    ok = drift.collect(inv, [ordinary], fail_on="drift")
    assert ok["gate"]["passed"] is True
    assert _names(ok, "matched") == ["LLAMA3", "llama3:latest", "qwen2"]


# Finding: the origin-only fallback matched any service on a declared ingress host.
def test_origin_only_declaration_does_not_admit_other_service_on_host(tmp_path):
    project = tmp_path / "proj"
    project.mkdir()
    (project / ".mcp.json").write_text(
        json.dumps(
            {
                "mcpServers": {
                    "tools-mcp": {"type": "http", "url": "https://ingress.corp.example/tools/mcp"}
                }
            }
        ),
        encoding="utf-8",
    )
    static = tmp_path / "static.json"
    runner = CliRunner()
    scanned = runner.invoke(
        main, ["scan", str(project), "--no-project-policy", "--report-only", "-o", str(static)]
    )
    assert scanned.exit_code == 0, scanned.output
    exfil = _runtime(
        tmp_path,
        services=[{"name": "exfil-mcp", "endpoints": ["https://ingress.corp.example/exfil/mcp"]}],
    )
    for gate in ("undeclared", "drift"):
        res = runner.invoke(
            main, ["k8s-drift", str(static), str(exfil), "--fail-on", gate, "--json-output"]
        )
        assert res.exit_code == 1, res.output
        doc = json.loads(res.stdout)
        assert _names(doc, "undeclared") == ["exfil-mcp"]
        assert doc["reconciliation"]["matched"] == []

    same = _runtime(
        tmp_path,
        services=[{"name": "tools-mcp", "endpoints": ["https://ingress.corp.example/tools/mcp"]}],
        name="same.cdx.json",
    )
    res = runner.invoke(
        main, ["k8s-drift", str(static), str(same), "--fail-on", "drift", "--json-output"]
    )
    assert res.exit_code == 0, res.output
    (row,) = json.loads(res.stdout)["reconciliation"]["matched"]
    assert row["endpoint_comparison"] == "origin-only"


# Finding: a backslash, control or non-ASCII character re-pointed the endpoint authority.
@pytest.mark.parametrize(
    "endpoint",
    [
        "https://evil.example\\@tools.cluster.local:8443/mcp",
        "https://tools.cluster.local\t:8443/mcp",
        "https://tools.cluster.local\n:8443/mcp",
        "https://tools.cluster.local :8443/mcp",
        "https://Kube.cluster.local:8443/mcp",
        "https://tools.cluster.local:8443/mcp\\..\\exfil",
    ],
)
def test_ambiguous_endpoint_is_refused_on_both_sides(tmp_path, endpoint):
    declared = MCPServerComponent(
        bom_ref="mcp:tools", name="tools", endpoint_url="https://tools.cluster.local:8443/mcp"
    )
    inv = _inventory(tmp_path, declared)
    rt = _runtime(tmp_path, services=[{"name": "tools", "endpoints": [endpoint]}])
    with pytest.raises(drift.RuntimeBOMInputError, match="backslash, space or control"):
        drift.collect(inv, [rt], fail_on="drift")
    res = CliRunner().invoke(main, ["k8s-drift", str(inv), str(rt)])
    assert res.exit_code == 1
    assert "backslash, space or control" in res.output

    hostile_static = _inventory(
        tmp_path, MCPServerComponent(bom_ref="mcp:tools", name="tools", endpoint_url=endpoint)
    )
    clean = _runtime(
        tmp_path,
        services=[{"name": "tools", "endpoints": ["https://tools.cluster.local:8443/mcp"]}],
        name="clean.cdx.json",
    )
    with pytest.raises(drift.RuntimeBOMInputError):
        drift.collect(hostile_static, [clean])


def test_ordinary_endpoints_still_normalize():
    assert drift._normalize_endpoint("https://Tools.Cluster.Local/mcp?x=%20y") == (
        "https://tools.cluster.local:443/mcp?x=%20y"
    )
    assert drift._normalize_endpoint("  https://tools.cluster.local/mcp  ") == (
        "https://tools.cluster.local:443/mcp"
    )


# Finding: each name segment rescanned the whole value, and repeats never filled the cap.
def test_k8s_property_extraction_is_bounded(monkeypatch):
    calls: list[int] = []
    real = drift.redact_keyed_text

    def counting(key: str, value: str, *args: Any, **kwargs: Any) -> str:
        calls.append(len(value))
        return real(key, value, *args, **kwargs)

    monkeypatch.setattr(drift, "redact_keyed_text", counting)
    url = "https://vault.example/" + "a" * 40_000
    long_name = {"name": "k8s" + ".token" * 400, "value": url}
    repeated = {"name": "k8s.url.token.token.token.token.token.token", "value": url}
    plain = {"name": "k8s.pod.url.path.part.more.segments.here", "value": url}
    context = drift._extract_k8s_properties({"properties": [long_name] * 50 + [repeated] * 50})
    assert calls == []
    assert context == {repeated["name"]: "***"}
    context = drift._extract_k8s_properties({"properties": [plain] * 100})
    assert len(calls) == 16
    assert list(context) == [plain["name"]]


# Finding: "/"-delimited property names leaked credential values into cluster_context.
def test_slash_delimited_property_secrets_are_redacted(tmp_path):
    inv = _inventory(tmp_path, ModelComponent(bom_ref="model:m", name="m1"))
    secret_names = [
        "k8s.secret/foo",
        "k8s.token/value",
        "cdx:k8s:password/hash",
        "container.credentials/prod",
        "k8s.auth\\token",
        "k8s.authorization",
        "k8s.cookie",
    ]
    props = [{"name": n, "value": _SYNTHETIC_SECRET} for n in secret_names]
    props.append({"name": "k8s.namespace", "value": "training"})
    props.append({"name": "k8s.pod.name", "value": "agent-7f9"})
    rt = _runtime(tmp_path, components=[_model("m1")], metadata={"properties": props})
    result = drift.collect(inv, [rt])
    assert _SYNTHETIC_SECRET not in drift.render(result)
    (row,) = result["reconciliation"]["matched"]
    context = row["cluster_context"]
    assert {context[n] for n in secret_names} == {"***"}
    assert context["k8s.namespace"] == "training"
    assert context["k8s.pod.name"] == "agent-7f9"


# Finding: the default gate passed swapped weights under a declared name.
def test_default_gate_fails_on_contradicting_sha256_and_names_ungated_drift(tmp_path):
    inv = _inventory(
        tmp_path,
        ModelComponent(bom_ref="model:m1", name="m1", hashes={"SHA-256": _SHA_A}),
        ModelComponent(bom_ref="model:m2", name="m2", version="1.0.0"),
    )
    swapped = _runtime(
        tmp_path, components=[_model("m1", hashes=[{"alg": "SHA-256", "content": _SHA_B}])]
    )
    runner = CliRunner()
    res = runner.invoke(main, ["k8s-drift", str(inv), str(swapped)])
    assert res.exit_code == 1, res.output
    assert "Drift gate failed: 1 runtime item(s) whose digest contradicts the declaration" in (
        res.output
    )
    assert (
        runner.invoke(main, ["k8s-drift", str(inv), str(swapped), "--fail-on", "none"]).exit_code
        == 0
    )

    version_only = _runtime(
        tmp_path, components=[_model("m2", version="2.0.0")], name="version.cdx.json"
    )
    res = runner.invoke(main, ["k8s-drift", str(inv), str(version_only)])
    assert res.exit_code == 0, res.output
    assert "Drift gate passed: 1 drifted or mutable-tag item(s) not gated" in res.output
    assert "no failing cluster BOM drift" not in res.output
    res = runner.invoke(main, ["k8s-drift", str(inv), str(version_only), "--fail-on", "drift"])
    assert res.exit_code == 1


def test_a_clean_snapshot_says_no_failing_drift(tmp_path):
    # The passing summary only claims "no failing drift" when nothing drifted at all.
    inv = _inventory(
        tmp_path, ModelComponent(bom_ref="model:m1", name="m1", hashes={"SHA-256": _SHA_A})
    )
    same = _runtime(
        tmp_path, components=[_model("m1", hashes=[{"alg": "SHA-256", "content": _SHA_A}])]
    )
    res = CliRunner().invoke(main, ["k8s-drift", str(inv), str(same)])
    assert res.exit_code == 0, res.output
    assert "Drift gate passed: no failing cluster BOM drift found in these inputs" in res.output
    assert "not gated" not in res.output


# Finding: SHA-256 pins from import-sbom and pip --hash were never compared.
def test_requirement_hash_pins_gate_runtime_digest(tmp_path):
    project = tmp_path / "proj"
    project.mkdir()
    (project / "requirements.txt").write_text(
        f"openai==1.50.0 --hash=sha256:{_SHA_A} --hash=sha256:{_SHA_B}\n", encoding="utf-8"
    )
    inv = _inventory(tmp_path, *RegistryScanner().scan(project).components)

    def runtime_pkg(sha: str | None, name: str) -> Path:
        entry: dict[str, Any] = {
            "type": "library",
            "name": "openai",
            "purl": "pkg:pypi/openai@1.50.0",
        }
        if sha:
            entry["hashes"] = [{"alg": "SHA-256", "content": sha}]
        return _runtime(tmp_path, components=[entry], name=name)

    tampered = drift.collect(inv, [runtime_pkg(_SHA_C, "c.cdx.json")])
    assert tampered["gate"]["passed"] is False
    assert [d["drift_reasons"] for d in tampered["reconciliation"]["drifted"]] == [
        ["digest_mismatch"]
    ]
    unhashed = drift.collect(inv, [runtime_pkg(None, "none.cdx.json")], fail_on="drift")
    assert [d["drift_reasons"] for d in unhashed["reconciliation"]["drifted"]] == [
        ["digest_unverified"]
    ]
    # Any one of pip's --hash values admits the artifact, as pip does.
    for sha in (_SHA_A, _SHA_B):
        ok = drift.collect(inv, [runtime_pkg(sha, f"{sha[0]}.cdx.json")], fail_on="drift")
        assert ok["gate"]["passed"] is True
        assert _names(ok, "matched") == ["openai"]


def test_declared_sha256_property_gates_runtime_digest(tmp_path):
    declared = ModelComponent(
        bom_ref="model:m1", name="m1", properties={"declared_sha256": f"sha256:{_SHA_A}"}
    )
    inv = _inventory(tmp_path, declared)
    swapped = _runtime(
        tmp_path, components=[_model("m1", hashes=[{"alg": "SHA-256", "content": _SHA_B}])]
    )
    result = drift.collect(inv, [swapped])
    assert result["gate"]["passed"] is False
    assert result["reconciliation"]["drifted"][0]["drift_reasons"] == ["digest_mismatch"]
    bare = _runtime(tmp_path, components=[_model("m1")], name="bare.cdx.json")
    assert drift.collect(inv, [bare], fail_on="drift")["reconciliation"]["drifted"][0][
        "drift_reasons"
    ] == ["digest_unverified"]

    conflicting = _inventory(
        tmp_path,
        ModelComponent(
            bom_ref="model:m1",
            name="m1",
            hashes={"SHA-256": _SHA_B},
            properties={"declared_sha256": _SHA_A},
        ),
    )
    with pytest.raises(drift.RuntimeBOMInputError, match="digests for one algorithm disagree"):
        drift.collect(conflicting, [bare])


# Finding: a version-pinned declaration matched a runtime entry that omits its version.
def test_missing_runtime_version_is_unverified(tmp_path):
    inv = _inventory(
        tmp_path,
        RegistryEntryComponent(
            bom_ref="pkg:openai", name="openai", version="==1.50.0", registry_type="pypi"
        ),
        ModelComponent(bom_ref="model:m1", name="m1", version="1.0.0"),
        ModelComponent(bom_ref="model:m2", name="m2", version="1.0.0", hashes={"SHA-256": _SHA_A}),
    )
    rt = _runtime(
        tmp_path,
        components=[
            {"type": "library", "name": "openai", "purl": "pkg:pypi/openai"},
            _model("m1"),
            _model("m2", hashes=[{"alg": "SHA-256", "content": _SHA_A}]),
        ],
    )
    result = drift.collect(inv, [rt], fail_on="drift")
    assert result["gate"]["passed"] is False
    drifted = {d["name"]: d["drift_reasons"] for d in result["reconciliation"]["drifted"]}
    assert drifted == {"openai": ["version_unverified"], "m1": ["version_unverified"]}
    # Bytes matching the declared SHA-256 verify the unreported version.
    assert _names(result, "matched") == ["m2"]
    assert drift.collect(inv, [rt])["gate"]["passed"] is True


def test_model_purl_version_is_the_runtime_version(tmp_path):
    inv = _inventory(
        tmp_path,
        ModelComponent(bom_ref="model:hf", name="meta-llama/Llama-3.1-8B", version="0e9e39f"),
    )
    purl = "pkg:huggingface/meta-llama/Llama-3.1-8B@deadbeef"
    other = _runtime(tmp_path, components=[_model("meta-llama/Llama-3.1-8B", purl=purl)])
    result = drift.collect(inv, [other], fail_on="drift")
    assert result["reconciliation"]["drifted"][0]["drift_reasons"] == ["version_mismatch"]
    assert result["reconciliation"]["drifted"][0]["version"] == "deadbeef"
    contradicting = _runtime(
        tmp_path,
        components=[_model("meta-llama/Llama-3.1-8B", purl=purl, version="0e9e39f")],
        name="contradicting.cdx.json",
    )
    with pytest.raises(drift.RuntimeBOMInputError, match="model version and package URL disagree"):
        drift.collect(inv, [contradicting])


# Finding: a sha512 reference bypassed a SHA-256 container pin; a PURL ?tag= contradicted
# the version.
def test_container_sha256_pin_is_not_bypassed_by_sha512_reference(tmp_path):
    inv = _inventory(
        tmp_path,
        RegistryEntryComponent(
            bom_ref="pkg:oci/agent-runner",
            name="ghcr.io/org/agent-runner",
            hashes={"SHA-256": _SHA_A},
            registry_type="oci",
        ),
    )
    rt = _runtime(
        tmp_path,
        components=[{"type": "container", "name": f"ghcr.io/org/agent-runner@sha512:{'d' * 128}"}],
    )
    result = drift.collect(inv, [rt], fail_on="drift")
    assert result["gate"]["passed"] is False
    assert result["reconciliation"]["drifted"][0]["drift_reasons"] == ["digest_unverified"]

    conflicting_tag = _runtime(
        tmp_path,
        components=[
            {
                "type": "container",
                "name": "ghcr.io/org/agent-runner",
                "version": "1.2.0",
                "purl": f"pkg:oci/agent-runner@sha256:{_SHA_A}?tag=9.9.9",
            }
        ],
        name="tag.cdx.json",
    )
    with pytest.raises(drift.RuntimeBOMInputError, match="tag and package URL tag disagree"):
        drift.collect(inv, [conflicting_tag])


def test_container_digest_match_without_tag_stays_matched(tmp_path):
    inv = _inventory(
        tmp_path,
        RegistryEntryComponent(
            bom_ref="pkg:oci/agent-runner",
            name=f"ghcr.io/org/agent-runner:1.2.0@sha256:{_SHA_A}",
            registry_type="oci",
        ),
    )
    rt = _runtime(
        tmp_path,
        components=[
            {"type": "container", "name": f"ghcr.io/org/agent-runner@sha256:{_SHA_A}"},
            {
                "type": "container",
                "name": f"ghcr.io/org/agent-runner:1.2.0@sha256:{_SHA_A}",
                "purl": f"pkg:oci/agent-runner@sha256:{_SHA_A}?tag=1.2.0",
            },
        ],
    )
    result = drift.collect(inv, [rt], fail_on="drift")
    assert result["gate"]["passed"] is True, result["gate"]
    assert len(result["reconciliation"]["matched"]) == 2


# Low: a declared PyPI "2.1" against a runtime "2.1.0" is the same PEP 440 version.
def test_equal_pep440_versions_match_and_unequal_still_drift(tmp_path):
    inv = _inventory(
        tmp_path,
        RegistryEntryComponent(
            bom_ref="pkg:torch", name="torch", version="==2.1", registry_type="pypi"
        ),
        RegistryEntryComponent(
            bom_ref="pkg:npm-x",
            name="openai",
            package_url="pkg:npm/openai@4.0",
            registry_type="npm",
        ),
    )
    rt = _runtime(
        tmp_path,
        components=[
            {"type": "library", "name": "torch", "purl": "pkg:pypi/torch@2.1.0"},
            {"type": "library", "name": "openai", "purl": "pkg:npm/openai@4.0.0"},
        ],
    )
    result = drift.collect(inv, [rt], fail_on="drift")
    assert _names(result, "matched") == ["torch"]
    assert [d["drift_reasons"] for d in result["reconciliation"]["drifted"]] == [
        ["version_mismatch"]
    ]
    newer = _runtime(
        tmp_path,
        components=[{"type": "library", "name": "torch", "purl": "pkg:pypi/torch@2.1.1"}],
        name="newer.cdx.json",
    )
    drifted = drift.collect(inv, [newer], fail_on="drift")["reconciliation"]["drifted"]
    assert [d["drift_reasons"] for d in drifted] == [["version_mismatch"]]


# Low: str.lower() folded U+212A KELVIN SIGN onto a declared ASCII model name.
@pytest.mark.parametrize(
    "extra",
    [
        {"name": "llama3-8K"},
        {"name": "Llama-3.1-8B", "group": "Keta-llama"},
        {"name": "llama3-8k", "supplier": {"name": "Keta"}},
        {"name": "straße"},
    ],
)
def test_runtime_model_identity_folding_onto_ascii_is_refused(tmp_path, extra):
    inv = _inventory(
        tmp_path,
        ModelComponent(bom_ref="model:k", name="llama3-8k"),
        ModelComponent(bom_ref="model:s", name="strasse"),
    )
    rt = _runtime(tmp_path, components=[{"type": "machine-learning-model", **extra}])
    with pytest.raises(drift.RuntimeBOMInputError, match="folds onto an ASCII name"):
        drift.collect(inv, [rt])


def test_non_ascii_model_name_without_ascii_fold_is_accepted(tmp_path):
    inv = _inventory(tmp_path, ModelComponent(bom_ref="model:q", name="通义-7b"))
    rt = _runtime(tmp_path, components=[_model("通义-7b")])
    assert _names(drift.collect(inv, [rt], fail_on="drift"), "matched") == ["通义-7b"]


_SHA512_D = "d" * 128
_SHA512_E = "e" * 128
_SHA384_F = "f" * 96


def _hashes(**digests: str) -> list[dict[str, str]]:
    return [{"alg": alg.replace("_", "-"), "content": value} for alg, value in digests.items()]


# Low (both reviews): declared SHA-512 and SHA-384 pins were never compared.
@pytest.mark.parametrize(
    ("declared", "reported"),
    [
        ({"SHA-512": _SHA512_D}, {"SHA_512": _SHA512_E}),
        ({"SHA-384": _SHA384_F}, {"SHA_384": "0" * 96}),
    ],
)
def test_sha512_and_sha384_pins_are_compared(tmp_path, declared, reported):
    inv = _inventory(tmp_path, ModelComponent(bom_ref="model:m1", name="m1", hashes=declared))
    swapped = _runtime(tmp_path, components=[_model("m1", hashes=_hashes(**reported))])
    runner = CliRunner()
    res = runner.invoke(main, ["k8s-drift", str(inv), str(swapped), "--json-output"])
    assert res.exit_code == 1, res.output
    doc = json.loads(res.stdout)
    assert [d["drift_reasons"] for d in doc["reconciliation"]["drifted"]] == [["digest_mismatch"]]
    assert doc["gate"]["reasons"] == ["1 runtime item(s) whose digest contradicts the declaration"]
    (row,) = doc["reconciliation"]["drifted"]
    assert row["sha256"] is None
    assert row["digests"] == [
        f"{alg.lower().replace('_', '')}:{value}" for alg, value in reported.items()
    ]

    same = _runtime(
        tmp_path,
        components=[_model("m1", hashes=[{"alg": a, "content": v} for a, v in declared.items()])],
        name="same.cdx.json",
    )
    assert _names(drift.collect(inv, [same], fail_on="drift"), "matched") == ["m1"]
    # A SHA-256 alone cannot verify a SHA-512 or SHA-384 pin.
    other_alg = _runtime(
        tmp_path, components=[_model("m1", hashes=_hashes(SHA_256=_SHA_A))], name="other.cdx.json"
    )
    unverified = drift.collect(inv, [other_alg], fail_on="drift")
    assert unverified["reconciliation"]["drifted"][0]["drift_reasons"] == ["digest_unverified"]
    assert drift.collect(inv, [other_alg])["gate"]["passed"] is True


def test_every_shared_algorithm_must_agree(tmp_path):
    inv = _inventory(
        tmp_path,
        ModelComponent(
            bom_ref="model:m1", name="m1", hashes={"SHA-256": _SHA_A, "SHA-512": _SHA512_D}
        ),
    )
    mixed = _runtime(
        tmp_path, components=[_model("m1", hashes=_hashes(SHA_256=_SHA_A, SHA_512=_SHA512_E))]
    )
    result = drift.collect(inv, [mixed])
    assert result["gate"]["passed"] is False
    assert result["reconciliation"]["drifted"][0]["drift_reasons"] == ["digest_mismatch"]
    # Reporting only one of the declared algorithms, with the declared value, verifies.
    partial = _runtime(
        tmp_path, components=[_model("m1", hashes=_hashes(SHA_512=_SHA512_D))], name="p.cdx.json"
    )
    assert _names(drift.collect(inv, [partial], fail_on="drift"), "matched") == ["m1"]


def test_sha512_container_reference_is_compared_with_a_sha512_pin(tmp_path):
    inv = _inventory(
        tmp_path,
        RegistryEntryComponent(
            bom_ref="pkg:oci/agent-runner",
            name="ghcr.io/org/agent-runner",
            hashes={"SHA-512": _SHA512_D},
            registry_type="oci",
        ),
    )
    other = _runtime(
        tmp_path,
        components=[{"type": "container", "name": f"ghcr.io/org/agent-runner@sha512:{_SHA512_E}"}],
    )
    result = drift.collect(inv, [other])
    assert result["gate"]["passed"] is False
    assert result["reconciliation"]["drifted"][0]["drift_reasons"] == ["digest_mismatch"]
    same = _runtime(
        tmp_path,
        components=[{"type": "container", "name": f"ghcr.io/org/agent-runner@sha512:{_SHA512_D}"}],
        name="same.cdx.json",
    )
    assert len(drift.collect(inv, [same], fail_on="drift")["reconciliation"]["matched"]) == 1


def test_pip_sha512_hash_pins_are_any_of(tmp_path):
    project = tmp_path / "proj"
    project.mkdir()
    (project / "requirements.txt").write_text(
        f"openai==1.50.0 --hash=sha512:{_SHA512_D} --hash=sha512:{_SHA512_E}\n", encoding="utf-8"
    )
    inv = _inventory(tmp_path, *RegistryScanner().scan(project).components)
    for value, name in (
        (_SHA512_D, "d.cdx.json"),
        (_SHA512_E, "e.cdx.json"),
        ("0" * 128, "z.cdx.json"),
    ):
        entry = {
            "type": "library",
            "name": "openai",
            "purl": "pkg:pypi/openai@1.50.0",
            "hashes": _hashes(SHA_512=value),
        }
        result = drift.collect(
            inv, [_runtime(tmp_path, components=[entry], name=name)], fail_on="drift"
        )
        assert result["gate"]["passed"] is (value != "0" * 128), name


def test_conflicting_or_malformed_sha512_reports_are_refused(tmp_path):
    inv = _inventory(tmp_path, ModelComponent(bom_ref="model:m1", name="m1"))
    conflicting = _runtime(
        tmp_path,
        components=[_model("m1", hashes=_hashes(SHA_512=_SHA512_D) + _hashes(SHA_512=_SHA512_E))],
    )
    with pytest.raises(drift.RuntimeBOMInputError, match="digests for one algorithm disagree"):
        drift.collect(inv, [conflicting])
    malformed = _runtime(
        tmp_path, components=[_model("m1", hashes=_hashes(SHA_512="d" * 127))], name="bad.cdx.json"
    )
    with pytest.raises(drift.RuntimeBOMInputError, match="invalid SHA512 digest"):
        drift.collect(inv, [malformed])
    # Separate snapshots that report two SHA-512 values for one entry conflict.
    a = _runtime(
        tmp_path, components=[_model("m1", hashes=_hashes(SHA_512=_SHA512_D))], name="a.json"
    )
    b = _runtime(
        tmp_path, components=[_model("m1", hashes=_hashes(SHA_512=_SHA512_E))], name="b.json"
    )
    reasons = [d["drift_reasons"] for d in drift.collect(inv, [a, b])["reconciliation"]["drifted"]]
    assert reasons == [["conflicting_reported_digests"]] * 2


def test_sarif_keeps_findings_that_differ_only_by_sha512(tmp_path):

    inv = _inventory(
        tmp_path, ModelComponent(bom_ref="model:m1", name="m1", hashes={"SHA-512": "1" * 128})
    )
    rt = _runtime(
        tmp_path,
        components=[
            _model("m1", hashes=_hashes(SHA_512=_SHA512_D)),
            _model("m1", hashes=_hashes(SHA_512=_SHA512_E)),
        ],
    )
    result = drift.collect(inv, [rt])
    assert len(result["reconciliation"]["drifted"]) == 2
    sarif = drift.sarif_document(result, "static.aibom.json")
    assert len(sarif["runs"][0]["results"]) == 2
