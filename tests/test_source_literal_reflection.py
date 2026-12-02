"""Precision controls for reflection through a literal positional argument pack."""

from pathlib import Path

import pytest

from nexus_symbiote.scanners.source import SourceScanner


@pytest.mark.parametrize(
    ("statement", "expect_gap"),
    [
        ("getattr(*(Invoice, 'total'))", False),
        ("getattr(*[Invoice], 'total', 0)", False),
        ("getattr(*(AutoModel, 'config_class'), None)", False),
        ("class Mine(AutoModel): pass\ngetattr(*(Mine, 'from_pretrained'))", True),
        ("def inspect(receiver):\n    return getattr(*[receiver, 'from_pretrained'])", True),
    ],
)
def test_literal_argument_packs_preserve_sdk_coverage(
    tmp_path: Path, statement: str, expect_gap: bool
) -> None:
    (tmp_path / "orders.py").write_text(
        "from transformers import AutoModel\nclass Invoice: total = 42\n" + statement + "\n",
        encoding="utf-8",
    )
    result = SourceScanner().scan(tmp_path)
    assert result.scan_failures == []
    if expect_gap:
        assert any("an SDK name is reached" in gap for gap in result.surfaces_excluded)
    else:
        assert result.surfaces_excluded == []
