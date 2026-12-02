"""Structured dataset declarations from the rag collector."""

import json
from pathlib import Path

import pytest

from nexus_symbiote.core.collection import merge_collected
from nexus_symbiote.core.enums import AssuranceLevel
from nexus_symbiote.core.models import DataSourceComponent
from nexus_symbiote.scanners.base import sanitized_origin
from nexus_symbiote.scanners.rag import RAGScanner
from nexus_symbiote.scanners.source_binding import origin
from nexus_symbiote.utils.secrets import redact_url


def write(root: Path, name: str, content: str) -> None:
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


@pytest.mark.parametrize("suffix", ["yaml", "yml"])
def test_manifest_and_dvc_emit_declared_records_with_evidence(tmp_path, suffix):
    manifest = f"data/datasets.{suffix}"
    write(tmp_path, manifest, "datasets:\n- id: acme/tickets\n  license: made-up\n  pii: true\n")
    write(tmp_path, "datasets/batch/table.dvc", "outs:\n- path: events.CSV\n  md5: never-trusted\n")
    result = RAGScanner().scan(tmp_path)
    assert result.scan_failures == []
    assert len(result.components) == 2
    by_name = {comp.name: comp for comp in result.components}
    declared = by_name["acme/tickets"]
    pointer = by_name["datasets/batch/events.CSV"]
    assert declared.source_uri is None
    assert declared.source_path == manifest
    assert declared.properties["declaration"] == "datasets[0].id"
    assert pointer.source_uri == "datasets/batch/events.CSV"
    assert pointer.source_path == "datasets/batch/table.dvc"
    assert pointer.properties["declaration"] == "outs[0].path"
    for comp in by_name.values():
        assert isinstance(comp, DataSourceComponent)
        assert comp.content_hash is comp.dataset_type is comp.license is comp.consent_status is None
        assert not comp.hashes
        assert merge_collected({}, comp, result.scanner_name, None) == "added"
        assert comp.assurance_level == AssuranceLevel.DECLARED
        assert any(
            e.locator == comp.source_path and e.collector == "rag" for e in comp.claims.values()
        )


def test_partial_and_secret_locators_keep_distinct_declarations_without_secrets(tmp_path):
    private = "customer-private-canary"
    secret = "ghp_" + "A" * 36
    url = f"https://operator:{secret}@catalog.example/{private}?token={secret}"
    write(
        tmp_path,
        "data/datasets.yaml",
        json.dumps({"datasets": [{"id": url}, {"id": url}, {"id": secret}]}),
    )
    result = RAGScanner().scan(tmp_path)
    assert len(result.components) == len({comp.bom_ref for comp in result.components}) == 3
    assert len(result.scan_failures) == 3
    assert result.components[0].source_uri == "https://catalog.example"
    assert result.components[2].name == "[redacted]"
    rendered = repr(result)
    assert secret not in rendered and private not in rendered


def test_credential_shaped_dataset_origin_is_withheld(tmp_path):
    host = "FixtureLabel" + "Ab9c" * 6
    write(tmp_path, "data/datasets.yaml", f"datasets: [{{id: 'https://{host}.example/events'}}]")
    result = RAGScanner().scan(tmp_path)
    [component] = result.components
    assert component.name == "[redacted]"
    assert result.scan_failures
    assert host.lower() not in repr(result).lower()


@pytest.mark.parametrize(
    ("name", "contents"),
    [
        ("data/datasets.yaml", "datasets: ["),
        ("data/datasets.yaml", "other: 1"),
        ("data/datasets.yaml", "datasets: {}"),
        ("data/datasets.yaml", "datasets: [{id: 3}]"),
        ("data/datasets.yaml", "datasets: [{name: missing}]"),
        ("data/datasets.yaml", "datasets:\n- id: ${INPUT}\n"),
        ("data/datasets.yaml", "datasets: [{id: load_dataset(INPUT)}]"),
        ("data/datasets.yaml", "datasets: [{id: \"load_dataset('https://example.com')\"}]"),
        ("data/table.dvc", "outs: [{path: ../elsewhere.csv}]"),
        ("data/table.dvc", "outs: [{path: /elsewhere.csv}]"),
        ("data/table.dvc", "outs: [{path: a.csv}]\nwdir: ../elsewhere"),
        ("data/table.dvc", "outs: [{path: x.csv}, {path: y.csv}]\nouts: []"),
        ("data/table.dvc", "md5: 0"),
        ("data/datasets.yaml", "datasets: [acme/tickets]"),
        ("data/table.dvc", "outs: [events.csv]"),
    ],
)
def test_unreadable_or_dynamic_declaration_fails_without_inventing_datasets(
    tmp_path, name, contents
):
    write(tmp_path, name, contents)
    result = RAGScanner().scan(tmp_path)
    assert not result.components
    assert any(name in failure for failure in result.scan_failures)


def test_file_names_and_nontabular_outputs_do_not_declare_datasets(tmp_path):
    for name in ["data/events.csv", "data/copy.json", "vendor/datasets.yaml", "models/weights.dvc"]:
        write(tmp_path, name, "outs: [{path: some.csv}]")
    write(tmp_path, "data/assets.dvc", "outs: [{path: weights.onnx}, {path: raw-directory}]")
    result = RAGScanner().scan(tmp_path)
    assert not result.components and not result.scan_failures


def test_dataset_declaration_uses_confined_reader(tmp_path):
    project = tmp_path / "repo"
    write(tmp_path, "outside.yaml", "datasets: [{id: private/canary}]")
    (project / "data").mkdir(parents=True)
    (project / "data" / "datasets.yaml").symlink_to(tmp_path / "outside.yaml")
    result = RAGScanner().scan(project)
    assert not result.components
    assert result.scan_failures or result.surfaces_excluded
    assert "private/canary" not in repr(result)


@pytest.mark.parametrize(
    ("name", "canonical"),
    [
        ("Data/datasets.yaml", "data/datasets.yaml"),
        ("data/Datasets.yaml", "data/datasets.yaml"),
        ("data/datasets.YAML", "data/datasets.yaml"),
        ("DATA/datasets.yml", "data/datasets.yml"),
        ("DATA/t.dvc", "data/t.dvc"),
        ("data/t.DVC", "data/t.dvc"),
        ("Datasets/batch/t.Dvc", "datasets/batch/t.dvc"),
        ("data/x.csv.DVC", "data/x.csv.dvc"),
    ],
)
def test_case_variants_of_declarations_fail_without_being_read(tmp_path, name, canonical):
    write(tmp_path, name, "datasets: [{id: acme/tickets}]\nouts: [{path: t.csv}]\n")
    result = RAGScanner().scan(tmp_path)
    assert not result.components
    assert result.scan_failures == [
        f"{name}: case variant of {canonical} is the active file on case-insensitive "
        "file systems and is not inventoried"
    ]


def test_exact_spellings_and_other_directories_need_no_gap(tmp_path):
    write(tmp_path, "datasets/Batch/t.dvc", "outs: [{path: t.jsonl}]")
    for name in ["pkg/data/datasets.yaml", "pkg/Data/t.DVC", "data/v1/Datasets.yaml"]:
        write(tmp_path, name, "datasets: [{id: acme/tickets}]\nouts: [{path: t.csv}]\n")
    result = RAGScanner().scan(tmp_path)
    assert [c.name for c in result.components] == ["datasets/Batch/t.jsonl"]
    assert not result.scan_failures


def test_token_named_case_variant_is_withheld(tmp_path):
    token = "ghp_" + "Ab1" * 12
    write(tmp_path, f"data/{token}.DVC", "outs: [{path: t.csv}]")
    result = RAGScanner().scan(tmp_path)
    assert not result.components
    assert result.scan_failures == ["dataset declaration: source file name withheld"]
    assert token.lower() not in repr(result).lower()


def test_directory_symlink_to_declarations_is_a_gap(tmp_path):
    token = "ghp_" + "Ab1" * 12
    write(tmp_path, "shared/datasets.yaml", "datasets: [{id: acme/tickets}]")
    write(tmp_path, "datasets/v1/t.dvc", "outs: [{path: t.csv}]")
    (tmp_path / "data").symlink_to("shared")
    (tmp_path / "datasets" / token).symlink_to("v1")
    (tmp_path / "models").symlink_to("shared")
    result = RAGScanner().scan(tmp_path)
    assert [c.name for c in result.components] == ["datasets/v1/t.csv"]
    assert sorted(result.scan_failures) == [
        "data: directory symlink is not followed",
        "dataset declaration: directory symlink is not followed",
    ]


@pytest.mark.parametrize(
    "token",
    [
        "sk-or-v1-" + "a" * 64,
        "glpat-" + "a" * 24,
        "xoxb-" + "a" * 20,
        "sk-ant-" + "a" * 24,
    ],
)
def test_token_shaped_url_scheme_is_withheld_across_url_sanitizers(tmp_path, token):
    raw = f"{token}://catalog.example"
    assert redact_url(raw) == "[redacted-url]"
    assert sanitized_origin(raw) == "[redacted]"
    assert origin(raw) == "[redacted]"

    write(tmp_path, "data/datasets.yaml", json.dumps({"datasets": [{"id": raw}]}))
    result = RAGScanner().scan(tmp_path)
    rendered = repr(result)
    assert token not in rendered
    assert result.scan_failures
    for component in result.components:
        assert component.name == "[redacted]"
        assert component.source_uri == "[redacted]"


def test_glued_host_token_and_oversized_url_origin_are_withheld(tmp_path):
    gh = "ghp_" + "A" * 36
    glued = f"https://1{gh}.example.com/events"
    schemeless = f"//1{gh}.example.com/events"
    oversized = "https://" + "a" * 260 + ".example.com/events"
    assert redact_url(glued) == "[redacted-url]"
    assert sanitized_origin(glued) == "[redacted]"
    assert origin(glued) == "[redacted]"
    assert origin(schemeless) == "[redacted]"

    write(
        tmp_path,
        "data/datasets.yaml",
        json.dumps({"datasets": [{"id": glued}, {"id": oversized}]}),
    )
    result = RAGScanner().scan(tmp_path)
    assert len(result.components) == 2
    assert all(c.name == "[redacted]" and c.source_uri == "[redacted]" for c in result.components)
    assert len(result.scan_failures) == 2
    assert gh not in repr(result)
