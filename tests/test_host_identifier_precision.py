"""Public URL-origin and service endpoint controls for issue #515."""

import pytest

from nexus_symbiote.generators.cyclonedx import CycloneDXGenerator
from nexus_symbiote.utils.secrets import redact_url

from .test_url_origin_secrets import AWS, HELPERS, WITHHELD


@pytest.mark.parametrize("suffix", ["x", "Z", "9"])
@pytest.mark.parametrize("prefix", ["AKIA", "ASIA"])
def test_glued_host_id_is_withheld_for_every_suffix(prefix: str, suffix: str):
    label = "service-" + prefix + AWS[4:] + suffix
    authority = label + ".example.test"
    url = "https://" + authority + "/v1"
    assert all(helper(url) in WITHHELD for helper in HELPERS.values())
    assert CycloneDXGenerator._service_endpoint(url) is None
    assert CycloneDXGenerator._service_endpoint("//" + authority + "/v1") is None


@pytest.mark.parametrize(
    "host",
    [
        "REGION-ASIAPACIFICSOUTHEAST1.example.com",
        "dask-scheduler-2024-01-15.example.com",
        "msk-broker-1-2024-11-05-01.kafka.us-east-1.amazonaws.com",
    ],
)
def test_known_host_words_and_geography_are_preserved(host: str):
    url = f"https://{host}/v1"
    assert all(helper(url) == f"https://{host.lower()}" for helper in HELPERS.values())
    assert CycloneDXGenerator._service_endpoint(url) == url


@pytest.mark.parametrize("word", ["dask", "msk"])
def test_registry_host_word_cannot_hide_a_provider_marker(word: str):
    url = f"https://{word}-proj-" + "a" * 25 + ".example.test"
    assert redact_url(url) == "[redacted-url]"


@pytest.mark.parametrize(
    "label",
    [
        "xASIAPACIFICSOUTHEAST1",
        "ASIAPACIFICSOUTHEAST1extra",
        "dask-scheduler-2024-01-15." + AWS + "x",
    ],
)
def test_a_partial_geography_or_neighboring_service_label_cannot_clear_a_key(label: str):
    assert redact_url(f"https://{label}.example.test/v1") == "[redacted-url]"
