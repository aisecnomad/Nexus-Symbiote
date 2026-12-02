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


@pytest.mark.parametrize(
    ("statement", "expect_gap"),
    [
        ("saved = vars(AutoModel)['from_pretrained']", True),
        ("saved = AutoModel.__dict__['from_pretrained']", True),
        ("saved = AutoModel.__dict__.get('from_pretrained')", True),
        ("saved = vars(AutoModel).get('config_class')", False),
        ("saved = vars(Invoice).get('from_pretrained')", False),
        ("saved = getattr(transformers, 'pipeline')", True),
        ("saved = getattr(transformers, 'get_logger')", False),
        ("operator.attrgetter('from_pretrained')(*(AutoModel,))", True),
        ("operator.attrgetter('total')(*(Invoice,))", False),
    ],
)
def test_model_lookup_is_reported_at_the_read(
    tmp_path: Path, statement: str, expect_gap: bool
) -> None:
    (tmp_path / "lookup.py").write_text(
        "import operator\nimport transformers\nfrom transformers import AutoModel\n"
        "class Invoice: total = 42\n" + statement + "\n",
        encoding="utf-8",
    )
    result = SourceScanner().scan(tmp_path)
    assert result.scan_failures == []
    if expect_gap:
        assert len(result.surfaces_excluded) == 1
        assert "an SDK name is reached" in result.surfaces_excluded[0]
    else:
        assert result.surfaces_excluded == []


def test_unresolved_loader_uses_function_scoped_import_evidence(tmp_path: Path) -> None:
    (tmp_path / "models.py").write_text(
        "def load():\n"
        "    from transformers import AutoModel\n"
        "    loaders = {'model': AutoModel}\n"
        "    return loaders['model'].from_pretrained('example/model')\n",
        encoding="utf-8",
    )
    result = SourceScanner().scan(tmp_path)
    assert result.scan_failures == []
    assert any("object the collector cannot resolve" in gap for gap in result.surfaces_excluded)
