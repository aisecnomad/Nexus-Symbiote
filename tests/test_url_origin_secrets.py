"""A credential typed where a URL's scheme goes, or hidden in its host, is never exported (#504)."""

import json
from collections.abc import Callable
from pathlib import Path
from urllib.parse import urlsplit

import pytest
from click.testing import CliRunner

from nexus_symbiote.cli import main
from nexus_symbiote.generators.cyclonedx import CycloneDXGenerator
from nexus_symbiote.scanners.base import sanitized_origin
from nexus_symbiote.scanners.mcp_launch import origin as launch_origin
from nexus_symbiote.scanners.rag import RAGScanner
from nexus_symbiote.scanners.source_binding import origin as binding_origin
from nexus_symbiote.utils.secrets import REDACTED, redact_oauth_scope, redact_url

AWS = "AKIAIOSFODNN7EXAMPLE"
HEX = "0123456789abcdef0123456789abcdef"
HELPERS: dict[str, Callable[[str], str | None]] = {
    "redact_url": redact_url,
    "sanitized_origin": sanitized_origin,
    "source_binding.origin": binding_origin,
    "mcp_launch.origin": launch_origin,
}
WITHHELD = {"[redacted-url]", "[redacted]", None}

TOKEN_SCHEMES = [
    f"{AWS}://datasets.example.com/train",
    "glpat-AbCdEfGhIjKlMnOpQrSt://h.example.com",
    "sk-proj-AbCdEfGhIjKlMnOpQrStUvWxYz012345://h.example.com",
    "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.c2lnbmF0dXJl://h.example.com",
    f"s3+{AWS}://bucket.example.com/x",
    f"x{AWS}://bucket.example.com/x",
    "Zq3Lm9Vx2Rt7Ky4W://h.example.com",
    "f3a9c27e1b8d4f6a0c5e9b2d7f1a3c8e4b6d0f2a://h.example.com",
    "abcdefghijklmnopqrstuvwxyzabcdefgh://h.example.com",
    "AK\tIAIOSFODNN7EXAMPLE://h.example.com",
    "sk-abcdefghij-klmnopqrst://h.example.com",
    "xsk-proj-abcdefghijklmnopqrstuv://h.example.com",
    "xeyJhbGciOiJ.eyJzdWIiOiIx://catalog.example/a",
    "disk-1234567890-1234567890-12://h.example.com",
    "Ab9cDe8fGh7iJk+Lm6nOp5qRs4tUv://h.example.com",
    "AbCdEfGh-IjKlMnOp.QrSt://h.example.com",
]
TOKEN_HOSTS = [
    "https://AKIA\u00adIOSFODNN7EXAMPLE.example.com/x",
    "https://AKIA\u200bIOSFODNN7EXAMPLE.example.com/x",
    "https://xeyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.example.com/a",
    "https://prod-sk-12345678901234567890.example.com/a",
    "https://xsk-12345678-901234567890.example.com/a",
    "https://svc-sk-Ab12Cd34Ef56Gh78Ij90.example.com/a",
    "https://xsk-proj-abcdefghijklmnopqrstuv.example.com/a",
    f"https://x{AWS}.example.com/x",
    "https://AKIA%49OSFODNN7EXAMPLE.example.com/x",
    f"https://[fe80::1%25{AWS}]/x",
    "https://" + "".join(chr(ord(c) + 0xFEE0) for c in AWS) + ".example.com/x",
    f"https://xtask-{HEX}.example.com/x",
    "https://risk-ant-api03-AbCdEfGhIjKlMnOpQrSt.example.com/x",
    "https://prod-sk-Jf3kX9aL-2mQp7Zr_1VtB5uA.example.com/a",
    "https://xsk-12-34-56-78-90-12-34-56.example.com/a",
]
KEPT = {
    "s3://bucket/key.parquet": "s3://bucket",
    "hf://datasets/org/name": "hf://datasets",
    "postgresql+psycopg2://db.example.com:5432/app": "postgresql+psycopg2://db.example.com:5432",
    "cockroachdb+asyncpg://db.example.com/app": "cockroachdb+asyncpg://db.example.com",
    "MS-SETTINGS-NOTIFICATIONS://h.example.com/x": "ms-settings-notifications://h.example.com",
    "Web+Mastodon://h.example.com/x": "web+mastodon://h.example.com",
    "mongodb+srv://cluster0.example.net/db": "mongodb+srv://cluster0.example.net",
    "HTTPS://Example.COM/x": "https://example.com",
    "https://xn--bcher-kva.example/x": "https://xn--bcher-kva.example",
    "https://d1234abcd5678ef.cloudfront.net/x": "https://d1234abcd5678ef.cloudfront.net",
    "https://batch-sk-20241201.example.com/x": "https://batch-sk-20241201.example.com",
    "https://whisk-service-prod-v2-01-cluster.example.com/x": (
        "https://whisk-service-prod-v2-01-cluster.example.com"
    ),
    "chromeextensionprotocol://h.example.com/x": "chromeextensionprotocol://h.example.com",
    "s3+1234567890123456://h.example.com/x": "s3+1234567890123456://h.example.com",
    "https://[::1]:8443/x": "https://[::1]:8443",
    f"https://task-{HEX}.svc.example/x": f"https://task-{HEX}.svc.example",
    f"https://my-disk-{HEX}.example.com/x": f"https://my-disk-{HEX}.example.com",
    f"https://Kiosk-{HEX}.example.com/x": f"https://kiosk-{HEX}.example.com",
    "ht\ttps://Example.com/x": "https://example.com",
}


@pytest.mark.parametrize("helper", HELPERS)
@pytest.mark.parametrize("url", TOKEN_SCHEMES + TOKEN_HOSTS)
def test_a_token_in_the_scheme_or_host_withholds_the_origin(helper: str, url: str) -> None:
    assert HELPERS[helper](url) in WITHHELD


@pytest.mark.parametrize("helper", HELPERS)
@pytest.mark.parametrize(("url", "shown"), KEPT.items())
def test_a_scheme_word_and_a_plain_host_keep_the_origin(helper: str, url: str, shown: str) -> None:
    assert HELPERS[helper](url) == shown


@pytest.mark.parametrize("helper", HELPERS)
@pytest.mark.parametrize(
    "word",
    [
        "ask",
        "asterisk",
        "brisk",
        "cask",
        "harddisk",
        "mydisk",
        "netdisk",
        "obelisk",
        "ramdisk",
        "subtask",
        "vdisk",
        "whisk",
    ],
)
def test_a_lexical_word_ending_in_sk_before_a_hex_id_keeps_the_origin(
    helper: str, word: str
) -> None:
    url = f"https://{word}-0123456789abcdef01234567.example.com/a"
    assert HELPERS[helper](url) == f"https://{word}-0123456789abcdef01234567.example.com"


@pytest.mark.parametrize("helper", HELPERS)
def test_a_long_region_label_that_starts_with_asia_is_not_an_aws_key(
    helper: str,
) -> None:
    url = "https://REGION-ASIAPACIFICSOUTHEAST1.example.com/a"
    assert HELPERS[helper](url) == "https://region-asiapacificsoutheast1.example.com"


@pytest.mark.parametrize("helper", HELPERS)
def test_the_scheme_is_read_where_urlsplit_reads_it(helper: str) -> None:
    url = " \x01https://Example.com/x"
    # Python 3.11.4 and later strip leading C0 controls and spaces before the scheme.
    expected = "https://example.com" if urlsplit(url).scheme else HELPERS[helper](url)
    assert HELPERS[helper](url) == expected


@pytest.mark.parametrize("helper", [redact_url, sanitized_origin])
def test_an_internationalized_host_keeps_the_origin(helper: Callable[[str], str]) -> None:
    assert helper("https://München.example/x") == "https://münchen.example"


def test_a_schemeless_authority_with_a_hidden_token_is_withheld() -> None:
    assert binding_origin(f"//x{AWS}.example.com:443") == "[redacted]"
    assert binding_origin("//api.example.com:443") == "//api.example.com:443"


def _write(root: Path, name: str, text: str) -> None:
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def test_scan_exports_no_token_typed_as_a_scheme(tmp_path: Path) -> None:
    project = tmp_path / "project"
    _write(project, "data/datasets.yaml", f"datasets:\n  - id: {AWS}://datasets.example.com/a\n")
    servers = {"s": {"type": "http", "url": f"{AWS}://mcp.example.com/mcp"}}
    _write(project, ".mcp.json", json.dumps({"mcpServers": servers}))
    out = tmp_path / "out.json"
    CliRunner().invoke(main, ["scan", "--report-only", str(project), "-o", str(out)])
    text = out.read_text(encoding="utf-8")
    assert "datasets.example.com" not in text
    assert AWS.lower() not in text.lower()


def _rag_names(root: Path) -> str:
    result = RAGScanner().scan(root)
    return json.dumps([component.model_dump(mode="json") for component in result.components])


@pytest.mark.parametrize(
    "locator",
    [
        f"data/x{AWS}/a.csv",
        "data/1ghp_AbCdEfGhIjKlMnOpQrStUvWxYz0123456789.parquet",
        "https://Zq3Lm9Vx2Rt7Ky4Wp8Hs6Nd1Gf5Jc0Bb.example.com/x",
    ],
)
def test_a_rag_locator_with_a_hidden_token_is_withheld(tmp_path: Path, locator: str) -> None:
    sources = [{"name": "docs", "store_type": "chroma", "source_uris": [locator]}]
    _write(tmp_path, "rag_config.json", json.dumps({"sources": sources}))
    text = _rag_names(tmp_path)
    assert locator.split("//")[-1][5:25] not in text
    assert '"source_uris": ["[redacted' in text


def test_a_dataset_id_or_dvc_output_with_a_glued_token_is_withheld(tmp_path: Path) -> None:
    _write(tmp_path, "data/datasets.yaml", f"datasets:\n  - id: org/x{AWS}\n")
    _write(tmp_path, "data/table.dvc", f"outs:\n  - path: x{AWS}/events.csv\n")
    text = _rag_names(tmp_path)
    assert AWS not in text
    assert text.count('"name": "[redacted]"') == 2


def test_a_rag_source_name_with_a_glued_token_is_withheld_by_index(tmp_path: Path) -> None:
    shape = "ghp_AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"
    sources = [{"name": f"x{shape}"}, {"name": f"docs {shape}"}, {"name": "docs_v2"}]
    _write(tmp_path, "rag_config.json", json.dumps({"sources": sources}))
    components = RAGScanner().scan(tmp_path).components
    by_ref = {component.bom_ref: component.name for component in components}
    assert by_ref["rag:rag_config.json#0"] == "[redacted]"
    assert shape not in json.dumps(by_ref)
    assert "docs_v2" in by_ref.values()
    assert any(name.startswith("docs ") for name in by_ref.values())


@pytest.mark.parametrize("prefix", ["AKIA", "ASIA"])
def test_rag_name_with_an_embedded_access_key_uses_an_index_reference(
    tmp_path: Path, prefix: str
) -> None:
    name = f"docs env{prefix}{AWS[4:]}x"
    _write(tmp_path, "rag_config.json", json.dumps({"sources": [{"name": name}]}))
    components = RAGScanner().scan(tmp_path).components
    assert [(component.bom_ref, component.name) for component in components] == [
        ("rag:rag_config.json#0", "[redacted]")
    ]


def test_a_percent_encoded_token_in_a_rag_source_name_is_withheld_by_index(
    tmp_path: Path,
) -> None:
    sources = [{"name": "docs %41KIAIOSFODNN7EXAMPLE"}]
    _write(tmp_path, "rag_config.json", json.dumps({"sources": sources}))
    components = RAGScanner().scan(tmp_path).components
    assert [(component.bom_ref, component.name) for component in components] == [
        ("rag:rag_config.json#0", "[redacted]")
    ]


@pytest.mark.parametrize("url", [f"{AWS}://api.example.com/v1", f"https://x{AWS}.example.com/v1"])
def test_cyclonedx_drops_a_service_endpoint_whose_origin_hides_a_token(url: str) -> None:
    assert CycloneDXGenerator._service_endpoint(url) is None
    assert CycloneDXGenerator._service_endpoint("https://api.example.com/v1") == (
        "https://api.example.com/v1"
    )


def test_a_word_ending_in_sk_before_a_hex_id_is_kept_in_rag_fields(tmp_path: Path) -> None:
    sources = [
        {"name": f"risk-{HEX}", "source_uris": [f"data/task-{HEX}.parquet"]},
        {"name": "docs", "source_uris": [f"data/disk-{HEX}/a.csv"]},
    ]
    _write(tmp_path, "rag_config.json", json.dumps({"sources": sources}))
    _write(tmp_path, "data/datasets.yaml", f"datasets:\n  - id: org/task-{HEX}\n")
    components = RAGScanner().scan(tmp_path).components
    by_ref = {c.bom_ref: c.model_dump(mode="json") for c in components}
    assert by_ref[f"rag:risk-{HEX}"]["source_uris"] == [f"data/task-{HEX}.parquet"]
    assert by_ref["rag:docs"]["source_uris"] == [f"data/disk-{HEX}/a.csv"]
    assert by_ref["dataset:data/datasets.yaml#datasets[0].id"]["name"] == f"org/task-{HEX}"


@pytest.mark.parametrize(
    "raw",
    [
        "https://whisk-service-prod-v2-01-cluster.example.com/a",
        "s3://whisk-service-prod-v2-01-cluster/key",
    ],
)
def test_a_dataset_url_on_a_plain_host_keeps_its_origin(tmp_path: Path, raw: str) -> None:
    _write(tmp_path, "data/datasets.yaml", f"datasets:\n  - id: {raw}\n")
    components = RAGScanner().scan(tmp_path).components
    assert [component.name for component in components] == [raw.rsplit("/", 1)[0]]


def test_a_dataset_url_whose_scheme_reads_as_an_assignment_is_withheld(tmp_path: Path) -> None:
    _write(tmp_path, "data/datasets.yaml", "datasets:\n  - id: password://h.example.com/a\n")
    components = RAGScanner().scan(tmp_path).components
    assert [component.name for component in components] == ["[redacted]"]


def test_a_long_token_scheme_is_one_redacted_dataset_component(tmp_path: Path) -> None:
    raw = "sk-or-v1-" + "a" * 64 + "://catalog.example/a"
    _write(tmp_path, "data/datasets.yaml", f"datasets:\n  - id: {raw}\n")
    result = RAGScanner().scan(tmp_path)
    assert [component.name for component in result.components] == ["[redacted]"]


def test_an_oversized_dvc_output_name_is_redacted(tmp_path: Path) -> None:
    raw = "a" * 300 + ".csv"
    _write(tmp_path, "data/table.dvc", f"outs:\n  - path: {raw}\n")
    result = RAGScanner().scan(tmp_path)
    assert [component.name for component in result.components] == ["[redacted]"]
    assert result.scan_failures


def test_cyclonedx_rejects_opaque_malformed_and_secret_endpoints() -> None:
    rejected = [
        "//xsk-12-34-56-78-90-12-34-56.example.com:443/v1",
        "jdbc:postgresql://user:SecretPass123@db.example.com:5432/app",
        "https:user:SecretPass123@db.example.com:5432/app",
        "mailto:alice:hunter2@example.com",
        "SecretSchemeAb9cSecretSchemeAb9c:/v1",
        "https://admin:SecretPass123456/v1",
        "https://Zq3Lm9Vx2Rt7Ky4Wp8Hs6Nd1Gf5Jc0Bb.example.com/mcp",
    ]
    assert all(CycloneDXGenerator._service_endpoint(value) is None for value in rejected)
    assert CycloneDXGenerator._service_endpoint("//api.example.com:443/v1") == (
        "//api.example.com:443/v1"
    )
    assert (
        CycloneDXGenerator._service_endpoint("//REGION-ASIAPACIFICSOUTHEAST1.example.com/v1")
        == "//REGION-ASIAPACIFICSOUTHEAST1.example.com/v1"
    )


@pytest.mark.parametrize(
    "endpoint",
    [
        "https://d1234abcd5678ef90.cloudfront.net/x",
        "https://myaccount1234567.blob.core.windows.net/c",
        "https://abcd1234efgh5678.execute-api.us-east-1.amazonaws.com/prod",
        "https://ab12cd34ef56gh78.lambda-url.us-east-1.on.aws/",
        "mailto:team@example.com",
        "tel:+15551234567",
    ],
)
def test_cyclonedx_keeps_plain_cloud_and_opaque_endpoints(endpoint: str) -> None:
    assert CycloneDXGenerator._service_endpoint(endpoint) == endpoint


@pytest.mark.parametrize(
    "scope",
    [
        "https://" + "".join(chr(ord(c) + 0xFEE0) for c in AWS) + ".example.com/read",
        "a1b2c3d4e5f60718293a4b5c6d7e8f90://catalog.example/read",
        "SecretSchemeAb9cSecretSchemeAb9c://catalog.example/read",
        ("a" * 64) + "://catalog.example/read",
        "AKIAIOSFODNN7\tEXAMPLE://catalog.example/read",
    ],
)
def test_oauth_scope_with_a_secret_origin_is_redacted(scope: str) -> None:
    assert redact_oauth_scope(scope) == REDACTED


@pytest.mark.parametrize(
    "endpoint",
    [
        "mailto:1ghp_" + "a" * 36 + "@example.com",
        "urn:id:1ghp_" + "a" * 36,
        "mailto:AKIAIOSFO%44NN7EXAMPLE@example.com",
        "mailto:ＡＫＩＡＩＯＳＦＯＤＮＮ７ＥＸＡＭＰＬＥ@example.com",
        "mailto:AKIAIOSFOD\u00adNN7EXAMPLE@example.com",
        "urn:https:user:SecretPass@db.example.com/app",
        "tel:admin:hunter2@pbx.example.com",
        "mailto:team@example.com?body=hunter29#fragSecret",
        "https://api\u00ad.example.com/v1",
    ],
)
def test_cyclonedx_rejects_opaque_and_format_disguised_secret_endpoints(endpoint: str) -> None:
    assert CycloneDXGenerator._service_endpoint(endpoint) is None


@pytest.mark.parametrize(
    ("endpoint", "expected"),
    [
        ("https://api.example.com/v1/Zq3Lm9Vx\u00ad2Rt7Ky4W", "https://api.example.com"),
        ("https://api.example.com/v1/Ｚｑ３Ｌｍ９Ｖｘ２Ｒｔ７Ｋｙ４Ｗ", "https://api.example.com"),
        (
            "https://hooks.slack.com/services/T00000000/B00000000/onlywordshere",
            "https://hooks.slack.com",
        ),
        (
            "mailto:ops@d1234abcd5678ef90.cloudfront.net",
            "mailto:ops@d1234abcd5678ef90.cloudfront.net",
        ),
        ("urn:example:svc", "urn:example:svc"),
        (
            "urn:ietf:params:oauth:grant-type:jwt-bearer",
            "urn:ietf:params:oauth:grant-type:jwt-bearer",
        ),
        (
            "urn:uuid:f81d4fae-7dec-11d0-a765-00a0c91e6bf6",
            "urn:uuid:f81d4fae-7dec-11d0-a765-00a0c91e6bf6",
        ),
        (
            "https://api.example.com/orgs/11111111-2222-3333-4444-555555555555/mcp",
            "https://api.example.com/orgs/11111111-2222-3333-4444-555555555555/mcp",
        ),
    ],
)
def test_cyclonedx_strips_normalized_secret_paths_and_keeps_benign_opaque_endpoints(
    endpoint: str, expected: str
) -> None:
    assert CycloneDXGenerator._service_endpoint(endpoint) == expected


@pytest.mark.parametrize(
    ("scope", "expected"),
    [
        ("https://admin:SecretPass12/read", "[redacted-url]"),
        ("https://catalog.example/Zq3Lm9Vx\u00ad2Rt7Ky4W", "https://catalog.example"),
        ("https://catalog.example/Ｚｑ３Ｌｍ９Ｖｘ２Ｒｔ７Ｋｙ４Ｗ", "https://catalog.example"),
        ("https://discord.com/api/web\u00adhooks/1/onlywordshere", "https://discord.com"),
        ("hooks.slack.com\u00ad/services/T/B/onlywordshere", REDACTED),
        ("ＡＰＩ＿ＫＥＹ=pw-cccccccccccc", REDACTED),
        ("https://catalog.example:8443/auth/read", "https://catalog.example:8443/auth/read"),
        (
            "https://catalog.example/read openid",
            "https://catalog.example openid",
        ),
    ],
)
def test_oauth_scope_redacts_invalid_port_and_normalized_path_or_webhook_secrets(
    scope: str, expected: str
) -> None:
    assert redact_oauth_scope(scope) == expected


def test_rag_withholds_fullwidth_and_cf_split_secrets_in_names_and_uris(tmp_path: Path) -> None:
    sources = [
        {
            "name": "docs xＡＫＩＡＩＯＳＦＯＤＮＮ７ＥＸＡＭＰＬＥ",
            "source_uris": [
                "https://Zq3Lm9Vx2Rt7\u00adKy4Wp8Hs6Nd1.example.com/a",
                "https://Ｚｑ３Ｌｍ９Ｖｘ２Ｒｔ７Ｋｙ４Ｗｐ８Ｈｓ６Ｎｄ１Ｇｆ５Ｊｃ０Ｂｂ.example.com/a",
            ],
        },
        {"name": "docs xAKIAIOSFOD\u00adNN7EXAMPLE"},
        {"name": "docs AKIAIOSFOD\u00adNN7EXAMPLE"},
    ]
    _write(tmp_path, "rag_config.json", json.dumps({"sources": sources}))
    components = RAGScanner().scan(tmp_path).components
    assert [(c.bom_ref, c.name) for c in components] == [
        ("rag:rag_config.json#0", "[redacted]"),
        ("rag:rag_config.json#1", "[redacted]"),
        ("rag:rag_config.json#2", "[redacted]"),
    ]
    assert components[0].source_uris == ["[redacted-url]", "[redacted-url]"]


def test_spdx_clean_url_refuses_glued_tokens_and_webhook_paths() -> None:
    from nexus_symbiote.spdx_profiles import _clean_url

    assert _clean_url("https://example.com/1ghp_" + "a" * 36 + "/agent.tgz") is None
    assert _clean_url("https://example.com/AKIAIOSFOD%C2%ADNN7EXAMPLE/agent.tgz") is None
    assert _clean_url("https://example.com/%2541KIAIOSFODNN7EXAMPLE/agent.tgz") is None
    assert _clean_url("https://example.com/pass%C2%ADword=hunter29/agent.tgz") is None
    assert (
        _clean_url(
            "https://example.com/"
            "%EF%BD%90%EF%BD%81%EF%BD%93%EF%BD%93%EF%BD%97%EF%BD%8F%EF%BD%92%EF%BD%84=hunter29"
            "/agent.tgz"
        )
        is None
    )
    assert _clean_url("https://example.com/Zq3Lm9Vx2Rt7%C2%ADKy4Wp8Hs6Nd1/agent.tgz") is None
    assert _clean_url("https://hooks.slack.com/services/T00000000/B00000000/onlywordshere") is None
    assert _clean_url("https://discord.com/api/%2577ebhooks/1/onlywordshere") is None
    assert _clean_url("https://api.example.com;password=hunter29/v1") is None
    commit_url = (
        "https://huggingface.co/org/model/resolve/"
        "0e9e39f249a16976918f6564b8830bc894c89659/model.safetensors"
    )
    assert _clean_url(commit_url) == commit_url


@pytest.mark.parametrize(
    "endpoint",
    [
        "mailto:alice：hunter29@example.com",
        "tel:admin：hunter2＠pbx.example.com",
        "urn:id:admin：hunter2＠db.example.com",
        "mailto:team@admin:SecretPass12",
        "mailto:ops@ｐａｓｓｗｏｒｄ=hunter29.example.com",
        "tel:+1-555-123-4567;key=hunter29",
        "tel:+1-555-123-4567;postd=98765432",
        "https://api.example.com;password=hunter29/v1",
        "password://hunter29.example.com/v1",
    ],
)
def test_cyclonedx_rejects_nfkc_delimiters_semicolon_authorities_and_credential_schemes(
    endpoint: str,
) -> None:
    assert CycloneDXGenerator._service_endpoint(endpoint) is None


@pytest.mark.parametrize(
    ("endpoint", "expected"),
    [
        (
            "https://hooks\u3002slack\u3002com/services/T00000000/B00000000/onlywordshere",
            "https://hooks\u3002slack\u3002com",
        ),
        ("tel:+1-555-123-4567;ext=123", "tel:+1-555-123-4567;ext=123"),
        ("mailto:user+tag@sub.example.com", "mailto:user+tag@sub.example.com"),
        ("http://token-service:8080/v1", "http://token-service:8080/v1"),
    ],
)
def test_cyclonedx_handles_idna_webhook_dots_and_preserves_tel_ext_and_service_ports(
    endpoint: str, expected: str
) -> None:
    assert CycloneDXGenerator._service_endpoint(endpoint) == expected


@pytest.mark.parametrize(
    ("scope", "expected"),
    [
        ("read:key JournalEntry.ReadWrite", "read:key JournalEntry.ReadWrite"),
        ("read:gpg_key JiraProject.ReadOnly", "read:gpg_key JiraProject.ReadOnly"),
        ("survey JenkinsBuild.ReadWrite", "survey JenkinsBuild.ReadWrite"),
        ("https://discord\uff61com/api/webhooks/1/onlywordshere", "https://discord\uff61com"),
        ("hooks\u3002slack\u3002com/services/T00000000/B00000000/onlywordshere", REDACTED),
        ("https://ｐａｓｓｗｏｒｄ=hunter29.example.com/read", REDACTED),
        ("https://pass\u00adword=hunter29.example.com/read", REDACTED),
        ("https://ｐａｓｓｗｏｒｄ=hunter29.example.com", REDACTED),
        ("password://hunter29.example.com/v1", REDACTED),
        ("https://admin:hunter2/read", "[redacted-url]"),
    ],
)
def test_oauth_scope_preserves_multi_scope_pairs_and_redacts_idna_or_nfkc_authority_secrets(
    scope: str, expected: str
) -> None:
    assert redact_oauth_scope(scope) == expected


def test_rag_preserves_multiword_titles_and_withholds_disguised_name_assignments(
    tmp_path: Path,
) -> None:
    sources = [
        {"name": "Internal Engineering Docs 2026"},
        {"name": "Customer Support Knowledge Base v2"},
        {"name": "docs ＡＰＩ＿ＫＥＹ=pw-cccccccccccc"},
        {"name": "docs pass\u00adword=hunter29"},
        {"name": "docs %70assword=hunter29"},
    ]
    _write(tmp_path, "rag_config.json", json.dumps({"sources": sources}))
    components = RAGScanner().scan(tmp_path).components
    assert [(c.bom_ref, c.name) for c in components] == [
        ("rag:Internal Engineering Docs 2026", "Internal Engineering Docs 2026"),
        ("rag:Customer Support Knowledge Base v2", "Customer Support Knowledge Base v2"),
        ("rag:rag_config.json#2", "[redacted]"),
        ("rag:rag_config.json#3", "[redacted]"),
        ("rag:rag_config.json#4", "[redacted]"),
    ]
    assert redact_url("https://api.example.com;password=hunter29/v1") == "[redacted-url]"
    assert redact_url("http://token-service:8080/v1") == "http://token-service:8080"


def test_idna_dot_tokens_prefixed_credential_schemes_and_spaced_disguised_assignments(
    tmp_path: Path,
) -> None:
    from nexus_symbiote.spdx_profiles import _clean_url

    for endpoint in (
        "https://eyJhbGciOiJIUzI1\u3002eyJzdWIiOiIxMjM0.example.com/v1",
        "https://SG\u3002AbCdEfGhIjKlMnOp\u3002QrStUvWxYz012345.example.com/v1",
        "//ｓｋ－1234567890123456789012.example.com/v1",
        "x-api-key://hunter29.example.com/v1",
        "my-password://hunter29.example.com/v1",
        "client-secret://hunter29.example.com/v1",
    ):
        assert CycloneDXGenerator._service_endpoint(endpoint) is None

    for benign_scheme_url, expected_origin in (
        ("valkey://cache.example.com:6379/0", "valkey://cache.example.com:6379"),
        ("git+https://git.example.com/org/repo.git", "git+https://git.example.com"),
    ):
        assert redact_url(benign_scheme_url) == expected_origin

    assert redact_url("https://dp\u3002pt\u3002" + "a" * 40 + ".example.com/v1") == "[redacted-url]"
    assert redact_url("client-secret://hunter29.example.com/v1") == "[redacted-url]"

    for scope in (
        "https://ya29\u3002abcdefghij0123456789abcd.example.com/v1",
        "my-password://hunter29.example.com/v1",
        "ｐａｓｓｗｏｒｄ: hunter29",
        "pass\u00adword: hunter29",
        "ＡＰＩ＿ＫＥＹ = pw-cccccccccccc",
        "--pass\u00adword hunter29",
        "https://catalog.example/read Bearer\u00ad SecretToken123456",
    ):
        assert redact_oauth_scope(scope) == REDACTED

    sources = [
        {"name": "docs ｐａｓｓｗｏｒｄ: hunter29"},
        {"name": "docs pass\u00adword: hunter29"},
        {"name": "docs ＡＰＩ＿ＫＥＹ = pw-cccccccccccc"},
        {"name": "docs --pass\u00adword hunter29"},
    ]
    _write(tmp_path, "rag_config.json", json.dumps({"sources": sources}))
    components = RAGScanner().scan(tmp_path).components
    assert [(c.bom_ref, c.name) for c in components] == [
        (f"rag:rag_config.json#{idx}", "[redacted]") for idx in range(4)
    ]

    spaced_model = (
        "https://example.com/My%20Model%20Release%202026%20Knowledge%20Base/m.safetensors"
    )
    spaced_s3 = "s3://bucket/Customer%20Support%20Dataset%202026/train.parquet"
    assert _clean_url(spaced_model) == spaced_model
    assert _clean_url(spaced_s3) == spaced_s3
    assert _clean_url("https://example.com/pass%C2%ADword:%20hunter29/agent.tgz") is None


@pytest.mark.parametrize(
    ("scope", "expected"),
    [
        ("https：//hooks.slack.com/services/T00000000/B00000000/onlywordshere", REDACTED),
        ("https:\u00ad//hooks.slack.com/services/T00000000/B00000000/onlywordshere", REDACTED),
        ("https：//catalog.example/Zq3Lm9Vx2Rt7Ky4W", REDACTED),
        ("https:\u00ad//catalog.example/Zq3Lm9Vx2Rt7Ky4W", REDACTED),
        ("https：//admin:SecretPass12/read", REDACTED),
        ("https:\u00ad//admin:SecretPass12/read", REDACTED),
        ("//admin:SecretPass12/read", REDACTED),
        ("//admin:hunter2/read", REDACTED),
        ("//catalog.example/Zq3Lm9Vx2Rt7Ky4W", REDACTED),
        ("//catalog.example/Zq3Lm9Vx\u00ad2Rt7Ky4W", REDACTED),
        ("//catalog.example:8443/auth/read", "//catalog.example:8443/auth/read"),
    ],
)
def test_oauth_scope_redacts_disguised_scheme_delimiters_and_schemeless_secret_locators(
    scope: str, expected: str
) -> None:
    assert redact_oauth_scope(scope) == expected
