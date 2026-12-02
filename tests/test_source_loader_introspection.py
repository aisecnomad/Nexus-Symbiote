"""Coverage contracts for loader metadata, saved namespaces and deferred calls."""

from pathlib import Path

import pytest

from tests.test_source_collector import _loader_scan_all, scan


@pytest.mark.parametrize(
    "statement",
    [
        "SentenceTransformer.__init__.__kwdefaults__['option'] = 1",
        "SentenceTransformer.__init__.__kwdefaults__.update(option=1)",
        "init = SentenceTransformer.__init__\ninit.__defaults__ = ()",
        "fn = AutoModel.from_pretrained.__func__\nfn.__defaults__ = ()",
        "SentenceTransformer.__init__.__closure__[0].cell_contents = None",
        "pipeline.__defaults__ = ()",
        "setattr(LLM.__init__, '__defaults__', ())",
        "import transformers\nvars(transformers)['pipeline'] = print",
        "table = vars(AutoModel)\nentry = table['from_pretrained']",
        "table = AutoModel.__dict__\nentry = table.get('from_pretrained')",
        "entry = AutoModel.__dict__.__getitem__('from_pretrained')",
        "class Mine(AutoModel): pass\nentry = getattr(Mine, 'from_pretrained')",
        "import transformers\nmod = getattr(transformers, 'pipelines')",
        "getter = partial(getattr, AutoModel, 'from_pretrained')\ngetter()",
        "partial(setattr, AutoModel, 'from_pretrained', print)()",
        "import asyncio\nasyncio.to_thread(*(SentenceTransformer, 'org/model'))",
        "import concurrent.futures as cf\ncf.ThreadPoolExecutor().submit(*(AutoModel.from_pretrained, 'org/model'))",
        "partial(dispatch, AutoModel.from_pretrained)",
        "from threading import Thread\nThread(**{'target': AutoModel.from_pretrained})",
        "reg = {'m': AutoModel}\nreg['m'].from_pretrained(**{'pretrained_model_name_or_path': 'org/model'})",
        "from peft import PeftModel\nreg = {'p': PeftModel}\nreg['p'].from_pretrained(base, 'org/model')",
        "class Loader:\n    def load(self): return AutoModel\nLoader().load().from_pretrained('org/model')",
        "reg = {'s': SentenceTransformer}\nreg['s']('org/model', trust_remote_code=True)",
    ],
)
def test_loader_introspection_and_forwarding_report_coverage(tmp_path: Path, statement: str):
    _, gaps = _loader_scan_all(tmp_path, statement + "\n")
    assert gaps and all("not inventoried" in gap for gap in gaps), gaps


@pytest.mark.parametrize(
    "statement",
    [
        "getattr(*('hello', 'upper'))",
        "getattr(*(object(), 'field'))",
        "class Inv:\n    def __init__(self): pass\ngetattr(*(Inv, 'total'))",
        "import operator\noperator.attrgetter('__name__')(AutoModel)",
        "import operator\noperator.attrgetter('__name__.upper')(AutoModel)",
        "import operator\noperator.methodcaller('__getattribute__', '__name__')(AutoModel)",
        "def inspect(factory): return factory.__defaults__",
        "class Plain:\n    def build(self): pass\nPlain.build.__defaults__ = ()",
        "class Plain: pass\ntbl = vars(Plain)\ntbl.get('from_pretrained')",
        "partial(print, 'ordinary')()",
        "partial(print, AutoModel)",
        "import transformers\ntransformers.logging.get_logger.__defaults__ = ()",
    ],
)
def test_non_loader_introspection_is_quiet(tmp_path: Path, statement: str):
    assert _loader_scan_all(tmp_path, statement + "\n") == ({}, [])


@pytest.mark.parametrize("receiver", ["MyLoader", "loaders.MyLoader", "get_cls()"])
def test_starred_reflection_of_unresolved_project_loader(tmp_path: Path, receiver: str):
    project = {
        "loaders.py": "from transformers import AutoModel\nclass MyLoader(AutoModel): pass\ndef get_cls(): return AutoModel\n",
        "app.py": f"from transformers import AutoModel\nimport loaders\nfrom loaders import MyLoader, get_cls\nentry = getattr(*({receiver}, 'from_pretrained'))\n",
    }
    result = scan(tmp_path, project)
    assert not result.scan_failures
    assert any("app.py:4: an SDK name is reached" in gap for gap in result.surfaces_excluded)


@pytest.mark.parametrize(
    "selection",
    [
        "operator.attrgetter('from_pretrained.__func__')(AutoModel)",
        "operator.attrgetter('__init__.__kwdefaults__')(SentenceTransformer)",
        "operator.methodcaller('__getattribute__', 'from_pretrained')(AutoModel)",
        "operator.methodcaller('__getattr__', 'from_pretrained')(AutoModel)",
    ],
)
def test_operator_paths_to_loader_members_are_reported(tmp_path: Path, selection: str):
    _, gaps = _loader_scan_all(tmp_path, "import operator\nentry = " + selection + "\n")
    assert len(gaps) == 1 and "an SDK name is reached" in gaps[0]
