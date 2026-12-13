"""Exercise the in-memory lockfile parser independently of dependency selection."""

import pytest

from nexus_symbiote.scanners.yarn_lockfile import _yarn_lockfile_stanzas


def test_classic_preserves_grouped_selectors_and_ignores_nested_fields():
    text = """# yarn lockfile v1
"client@^1.0.0", client@1.2.0:
  version "1.2.0"
  dependencies:
    version "3.0.0"
    resolution "4.0.0"
"""
    assert _yarn_lockfile_stanzas(text.replace("\n", "\r\n")) == (
        None,
        [(["client@^1.0.0", "client@1.2.0"], {"version": "1.2.0"})],
    )


def test_berry_metadata_and_selector_order_are_separate_from_package_fields():
    text = """__metadata:
  version: 8
  cacheKey: 10c0

"client@npm:^1.0.0, client@npm:1.2.0":
  version: 1.2.0
  resolution: "client@npm:1.2.0"
  dependencies:
    version: 3.0.0
"""
    assert _yarn_lockfile_stanzas(text) == (
        {"version": "8", "cacheKey": "10c0"},
        [
            (
                ["client@npm:^1.0.0", "client@npm:1.2.0"],
                {"version": "1.2.0", "resolution": "client@npm:1.2.0"},
            )
        ],
    )


@pytest.mark.parametrize(
    ("text", "reason"),
    [
        ("# yarn lockfile v1\n__metadata:\n  version: 8", "conflicting yarn.lock format headers"),
        ('client@1:\n  version "1"\n  version "2"', "duplicate key in yarn.lock stanza"),
        ("\n" * 100_000, "yarn.lock line limit exceeded"),
        (
            "__metadata:\n  version: 8\n"
            + '"client@npm:1":\n'
            + "".join("  " * level + "nested:\n" for level in range(1, 9)),
            "yarn.lock nesting limit exceeded",
        ),
    ],
)
def test_unsupported_input_retains_the_failure_reason(text, reason):
    with pytest.raises(ValueError) as exc:
        _yarn_lockfile_stanzas(text)
    assert str(exc.value) == reason
