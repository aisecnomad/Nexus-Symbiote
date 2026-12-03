"""Check project wildcard re-exports with the public source scanner."""

from pathlib import Path

import pytest

from tests.test_source_collector import GIVEN, models, scan


@pytest.mark.parametrize("package", [False, True])
@pytest.mark.parametrize("sdk_import", ["", "import openai\n"])
def test_forwarded_loader_is_a_gap_at_its_use(tmp_path: Path, package: bool, sdk_import: str):
    bridge = "public_api/__init__.py" if package else "public_api.py"
    provider = "public_api/impl.py" if package else "impl.py"
    result = scan(
        tmp_path,
        {
            provider: "from sentence_transformers import SentenceTransformer\n"
            "class Loader(SentenceTransformer): pass\n",
            bridge: "from .impl import *\n" if package else "from impl import *\n",
            "client.py": sdk_import + "from public_api import *\n"
            "Loader(model_name_or_path='sample/model')\n",
        },
    )
    assert not models(result)
    assert any(gap.startswith("client.py:") and GIVEN in gap for gap in result.surfaces_excluded)


@pytest.mark.parametrize(
    ("name", "visibility", "gap"),
    [
        ("Loader", "", True),
        ("Loader", "__all__ = []", False),
        ("_Loader", "", False),
        ("_Loader", "__all__ = ['_Loader']", True),
        ("Loader", "__all__ = select_exports()", True),
    ],
)
def test_each_bridge_filters_exports_even_across_a_cycle(
    tmp_path: Path, name: str, visibility: str, gap: bool
):
    result = scan(
        tmp_path,
        {
            "impl.py": "from sentence_transformers import SentenceTransformer\n"
            f"class {name}(SentenceTransformer): pass\n__all__ = ['{name}']\n",
            "b.py": f"from impl import *\nfrom a import *\n{visibility}\n",
            "a.py": f"from b import *\n__all__ = ['{name}']\n",
            "client.py": f"from a import *\n{name}('sample/model')\n",
        },
    )
    assert not models(result)
    assert any(s.startswith("client.py:") and GIVEN in s for s in result.surfaces_excluded) is gap


def test_unrelated_wildcard_namespaces_do_not_create_a_loader_gap(tmp_path: Path):
    result = scan(
        tmp_path,
        {
            "loaders.py": "from transformers import AutoModel\nclass Loader(AutoModel): pass\n",
            "exports.py": "from loaders import *\n",
            "labels.py": "def Loader(value): return value\n",
            "public.py": "from labels import *\n",
            "client.py": "from public import *\nLoader('sample/label')\n",
        },
    )
    assert not models(result)
    assert not result.surfaces_excluded
