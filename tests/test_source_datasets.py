"""Dataset declarations come from direct SDK calls with publishable literal paths."""

from pathlib import Path

import pytest

from nexus_symbiote.cli import main
from nexus_symbiote.core.collection import SOURCE_REFERENCE_MODE, merge_collected
from nexus_symbiote.core.enums import AssuranceLevel
from nexus_symbiote.core.models import DataSourceComponent
from nexus_symbiote.scanners import source_datasets
from nexus_symbiote.scanners.base import ScanResult
from nexus_symbiote.scanners.source import SourceScanner

_TOKEN = "ghp_" + "Ab1" * 12


def scan(root: Path, source: str, filename: str = "train.py") -> ScanResult:
    (root / filename).write_text(source, encoding="utf-8")
    return SourceScanner().scan(root)


def test_dataset_source_preserves_only_declared_identity_and_evidence(tmp_path):
    result = scan(
        tmp_path,
        f"""\
from datasets import load_dataset as read
import datasets as hf
from transformers import AutoModel
read("research-lab/Books_v1.0", "unlisted-config", revision="unlisted-tag", token="{_TOKEN}")
hf.load_dataset(path="reviews", split="unlisted-split")
AutoModel.from_pretrained("research-lab/encoder")
raise RuntimeError("must never run")
""",
    )
    assert not result.scan_failures and not result.surfaces_excluded
    assert _TOKEN not in repr(result) and "unlisted-" not in repr(result)
    assert {c.name for c in result.components} == {
        "research-lab/Books_v1.0",
        "reviews",
        "research-lab/encoder",
    }
    datasets = [c for c in result.components if isinstance(c, DataSourceComponent)]
    assert len(datasets) == 2
    for line, component in enumerate(datasets, 4):
        assert component.source_path == "train.py"
        assert component.properties["collection_mode"] == SOURCE_REFERENCE_MODE
        assert component.properties["declaration_line"] == line
        assert merge_collected({}, component, result.scanner_name, None) == "added"
        assert component.assurance_level == AssuranceLevel.DECLARED
        claim = component.claims["source_reference"]
        assert claim.assurance == AssuranceLevel.DECLARED
        assert claim.method == "python-ast" and claim.collector == "source"
        assert claim.locator == f"train.py:{line}"
        assert component.source_uri is component.content_hash is component.version is None
        assert component.dataset_type is component.license is component.consent_status is None
        assert not component.hashes


def test_nested_import_with_repeated_calls_produces_distinct_stable_references(tmp_path):
    result = scan(
        tmp_path,
        """\
def read():
    from datasets.load import load_dataset as get
    return get("org/books"), get("org/books")
""",
    )
    refs = [c.bom_ref for c in result.components]
    assert len(refs) == len(set(refs)) == 2
    assert [c.bom_ref for c in SourceScanner().scan(tmp_path).components] == refs


def test_project_reconciliation_detects_a_changed_dataset_at_the_same_line(tmp_path, runner):
    root = tmp_path / "project"
    root.mkdir()
    (root / "CLAUDE.md").write_text("Be brief.\n", encoding="utf-8")
    file = root / "train.py"
    code = 'import datasets\ndatasets.load_dataset("reviews")\n'
    file.write_text(code, encoding="utf-8")
    inventory = tmp_path / "bom.json"
    result = runner.invoke(main, ["scan", str(root), "--no-project-policy", "-o", str(inventory)])
    assert result.exit_code == 0, result.output
    validate = ["validate", str(inventory), "--project", str(root), "--no-project-policy"]
    result = runner.invoke(main, validate)
    assert result.exit_code == 0, result.output
    file.write_text(code.replace("reviews", "books"), encoding="utf-8")
    result = runner.invoke(main, validate)
    assert result.exit_code == 1 and "dataset:train.py#load_dataset" in result.output


@pytest.mark.parametrize(
    "source",
    [
        'import datasets\n# datasets.load_dataset("absent")\n"datasets.load_dataset()"',
        'import datasets\nclient.load_dataset("absent")',
        'import datasets\ndef f(datasets): return datasets.load_dataset("absent")',
        'from datasets import load_dataset\ndef load_dataset(path): pass\nload_dataset("absent")',
        'from datasets import load_dataset\nfrom other import load_dataset\nload_dataset("absent")',
        'import datasets\nfrom .datasets import load_dataset\nload_dataset("absent")',
        'import datasets\ndatasets.load_dataset = another\ndatasets.load_dataset("absent")',
        'from datasets import load_dataset\nfrom other import *\nload_dataset("absent")',
        (
            "from datasets import load_dataset as read\nfrom functools import partial\n"
            'loader = partial(read, "held")\nloader("absent")'
        ),
    ],
)
def test_other_or_ambiguous_callees_cannot_declare_a_dataset(tmp_path, source):
    assert not scan(tmp_path, source).components


@pytest.mark.parametrize("local", ["datasets.py", "datasets/__init__.py"])
def test_project_module_shadows_the_sdk_even_beside_another_sdk(tmp_path, local):
    path = tmp_path / local
    path.parent.mkdir(exist_ok=True)
    path.write_text("def load_dataset(path): pass", encoding="utf-8")
    result = scan(tmp_path, 'import transformers, datasets\ndatasets.load_dataset("absent")')
    assert not result.components


@pytest.mark.parametrize(
    "args",
    [
        "",
        "name='config'",
        "None",
        "source",
        'f"{owner}/books"',
        "*args",
        'path="books", **options',
        '"books", path="other"',
        '"books", "config", "data"',
        '"csv", data_files="private.csv"',
        '"imagefolder"',
        '"books", data_dir="private"',
        '"./books"',
        '"../books"',
        '"/private/books"',
        '"data/books.parquet"',
        '"a/b/c"',
        '"org/name.git"',
        '"org/leading--dash"',
        '"org/trailing."',
        '"https://examples.invalid/books"',
        repr(_TOKEN),
        repr("prefix/" + _TOKEN),
        repr("Ab3" * 10),
        repr("org/" + "a" * 32),
        repr("org/" + "b" * 97),
    ],
)
def test_ambiguous_or_sensitive_paths_leave_a_gap_without_the_value(tmp_path, args):
    result = scan(tmp_path, f"from datasets import load_dataset\nload_dataset({args})")
    assert not result.components
    [gap] = result.surfaces_excluded
    assert gap == "train.py:2: load_dataset has no unambiguous literal dataset ID"
    assert _TOKEN not in repr(result)


def test_sensitive_source_name_is_withheld_from_the_gap(tmp_path):
    result = scan(tmp_path, 'import datasets\ndatasets.load_dataset("books")', f"{_TOKEN}.py")
    assert not result.components and result.surfaces_excluded
    assert _TOKEN not in repr(result)


def test_dataset_calls_are_bounded_across_files_including_gaps(tmp_path, monkeypatch):
    monkeypatch.setattr(source_datasets, "MAX_RECORDS", 2)
    (tmp_path / "other.py").write_text(
        'from datasets import load_dataset\nload_dataset("books")\nload_dataset(name)',
        encoding="utf-8",
    )
    result = scan(tmp_path, 'import datasets\ndatasets.load_dataset("later")\n' * 2)
    assert [c.name for c in result.components] == ["books"]
    assert len(result.surfaces_excluded) == 2
    assert sum("more than 2 dataset calls" in gap for gap in result.surfaces_excluded) == 1
