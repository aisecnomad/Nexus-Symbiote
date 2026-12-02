"""The source collector: the model identifiers a project's Python code gives an SDK.

Each rule has a fixture that must be read and one that must not be. A declaration
is never executed, and no value the collector may not export leaves the file.
"""

from __future__ import annotations

import ast
import json
import pickle
import tracemalloc
from pathlib import Path, PurePosixPath

import pytest

from nexus_symbiote import limits, trace_evidence
from nexus_symbiote.cli import main
from nexus_symbiote.core.aibom import AIBOM
from nexus_symbiote.core.collection import is_source_reference
from nexus_symbiote.core.enums import AssuranceLevel, SerializationSafety
from nexus_symbiote.core.models import ModelComponent
from nexus_symbiote.scanners import source_python, source_references
from nexus_symbiote.scanners.base import ScanResult
from nexus_symbiote.scanners.source import SourceScanner, eligible
from nexus_symbiote.scanners.source_references import (
    MAX_EVIDENCE_LOCATIONS,
    ROUTES,
    Declarations,
    environment_name,
    model_identifier,
    split_route,
)
from nexus_symbiote.utils.confined import ConfinedCollection
from nexus_symbiote.validators.completeness import CompletenessValidator
from nexus_symbiote.validators.integrity import IntegrityValidator
from tests.support import load_script, otlp_export, otlp_span, scaling_ratio

PLANTED = "sk-proj-" + "Zq7" * 16
UNREAD = "bound to a value the collector cannot read as a model; not inventoried"
GIVEN = "given to a callee the project defines, which is not followed; not inventoried"


def unread_gap(path: str, line: int, count: int = 1) -> str:
    return unread(path, line, count)


def unread(path: str, line: int, count: int = 1) -> str:
    subject = "a model argument is" if count == 1 else f"{count} model arguments are"
    return f"{path}:{line}: {subject} {UNREAD}"


def given(path: str, line: int, count: int = 1) -> str:
    subject = "a model argument is" if count == 1 else f"{count} model arguments are"
    return f"{path}:{line}: {subject} {GIVEN}"


CUT = (
    "Python source binds more names or values than the collector follows; "
    "some declarations were not read"
)


def write(root: Path, files: dict[str, str]) -> Path:
    for name, text in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    return root


def scan(root: Path, files: dict[str, str]) -> ScanResult:
    return SourceScanner().scan(write(root, files))


def models(result: ScanResult) -> dict[str, ModelComponent]:
    return {c.name: c for c in result.components if isinstance(c, ModelComponent)}


def exported(result: ScanResult) -> str:
    return json.dumps(
        [c.model_dump(mode="json") for c in result.components]
        + list(result.surfaces_excluded)
        + list(result.scan_failures)
    )


CLIENT = '''\
"""Example in a docstring: client.chat.completions.create(model="gpt-3.5-turbo")"""
from openai import OpenAI

# client.chat.completions.create(model="gpt-4-turbo", messages=[])
client = OpenAI()


def answer(question: str) -> str:
    reply = client.chat.completions.create(model="gpt-4o-mini", messages=[])
    client.embeddings.create(model="text-embedding-3-small", input=question)
    return reply
'''


@pytest.fixture
def client(tmp_path: Path) -> ScanResult:
    return scan(tmp_path, {"app/client.py": CLIENT})


def test_a_literal_model_argument_is_recorded_with_where_it_was_read(client: ScanResult):
    found = models(client)
    assert set(found) == {"gpt-4o-mini", "text-embedding-3-small"}
    mini = found["gpt-4o-mini"]
    assert mini.bom_ref == "model:source:gpt-4o-mini"
    assert mini.assurance_level is AssuranceLevel.DECLARED
    assert mini.properties == {
        "collection_mode": "static-source-reference",
        "method": "python-ast",
        "declaration_line": 9,
        "reference_path": "app/client.py",
    }
    claim = mini.claims["source_reference"]
    assert (claim.locator, claim.collector, claim.assurance) == (
        "app/client.py:9",
        "source",
        AssuranceLevel.DECLARED,
    )
    # A weight file is what ``source_path`` names on a model; a reference has none.
    assert mini.source_path is None and mini.hashes == {} and mini.provider is None
    assert found["text-embedding-3-small"].model_type == "embedding"
    assert not client.surfaces_excluded and not client.scan_failures


@pytest.mark.parametrize(
    ("argument", "expected", "unread"),
    [
        ('"gpt-4o"', ["gpt-4o"], 0),
        ("42", [], 0),
        ("None", [], 0),
        ('"default"', [], 0),
        ('"my model v2"', [], 1),
        ("NAME", ["gpt-4.1"], 0),
        ('f"{NAME}"', ["gpt-4.1"], 0),
        ('os.getenv("CHAT_MODEL", "gpt-4o")', ["gpt-4o"], 0),
        # The variable that may override the default is named so it is not exported.
        ('os.getenv("M", "gpt-4o")', ["gpt-4o"], 1),
        ("OpenAIChatModel('gpt-4.1')", ["gpt-4.1"], 0),
        ("get_peft_model(base)", [], 0),
        ("[NAME]", [], 1),
        ("DEFAULT_MODEL", [], 1),
        ("pydantic_ai.DEFAULT", [], 1),
        # What another library makes, such as configuration it reads, may be any text.
        ("yaml.safe_load(TEXT)", [], 1),
    ],
)
def test_text_a_value_spells_is_read_and_any_other_value_is_unread_unless_a_library_builds_it(
    tmp_path: Path, argument: str, expected: list[str], unread: int
):
    result = scan(
        tmp_path,
        {
            "run.py": f"""\
import os
import pydantic_ai
import yaml
from openai import OpenAI
from peft import get_peft_model
from pydantic_ai.models.openai import OpenAIChatModel
from shared_defaults import DEFAULT_MODEL

NAME = "gpt-4.1"
OpenAI().chat.completions.create(model={argument}, messages=[])
"""
        },
    )
    # An object an SDK makes is no text; a library's name, attribute or value may be.
    assert sorted(models(result)) == sorted(expected)
    assert list(result.surfaces_excluded) == ([unread_gap("run.py", 10)] if unread else [])


def test_a_docstring_and_a_comment_declare_nothing(client: ScanResult):
    assert not {"gpt-3.5-turbo", "gpt-4-turbo"} & set(models(client))


def test_the_surfaces_say_what_was_and_was_not_read(client: ScanResult):
    assert client.surfaces_scanned == [
        "source: declarations in application source (static)",
        "source: tests, documentation, examples, benchmarks and build output are not read",
    ]


def test_one_component_names_every_place_up_to_the_listing_bound(tmp_path: Path):
    files = {
        f"pkg/m{index:02}.py": 'from openai import OpenAI\nOpenAI().responses.create(model="gpt-4.1")\n'
        for index in range(20)
    }
    model = models(scan(tmp_path, files))["gpt-4.1"]
    assert len(model.claims["source_reference"].evidence_refs) == 16
    assert model.properties["references_unlisted"] == 4
    assert model.properties["reference_path"] == "pkg/m00.py"


def test_a_secret_written_into_source_never_reaches_the_inventory(tmp_path: Path):
    result = scan(
        tmp_path,
        {
            "bot.py": f"""\
import os
from openai import OpenAI

client = OpenAI(api_key="{PLANTED}")
client.chat.completions.create(model="{PLANTED}", messages=[])
client.chat.completions.create(model="openai/{PLANTED}", messages=[])
client.chat.completions.create(model=os.getenv("{PLANTED}", "gpt-4o"), messages=[])
client.chat.completions.create(model=os.environ["{PLANTED}"], messages=[])
"""
        },
    )
    assert PLANTED not in exported(result) and "Zq7Zq7" not in exported(result)
    # A literal that holds a token shape is no model. A variable named with one is not
    # exported: its default is recorded, and what it may set instead is unread.
    assert set(models(result)) == {"gpt-4o"}
    assert list(result.surfaces_excluded) == [unread("bot.py", 5, 4)]


def test_nothing_in_the_project_is_executed(tmp_path: Path):
    marker = tmp_path / "ran"
    scan(
        tmp_path / "project",
        {
            "boot.py": f"""\
from pathlib import Path
from openai import OpenAI

Path({str(marker)!r}).write_text("ran")
OpenAI().chat.completions.create(model="gpt-4o", messages=[])
""",
            "setup.py": f"open({str(marker)!r}, 'w').write('ran')\n",
        },
    )
    assert not marker.exists()


def test_the_same_tree_gives_the_same_records(tmp_path: Path):
    first = scan(tmp_path / "a", {"app/client.py": CLIENT})
    second = scan(tmp_path / "b", {"app/client.py": CLIENT})
    assert exported(first) == exported(second)


def test_a_file_that_imports_no_sdk_declares_nothing(tmp_path: Path):
    result = scan(
        tmp_path,
        {
            "shop/models.py": """\
from django.db import models

class Order(models.Model):
    def render(self, model="claude-sonnet-4-5"):
        return call(model=model)
""",
            "notes.py": 'TEXT = "we moved off openai last year"\nrender(model="gpt-4o")\n',
        },
    )
    assert result.components == []
    assert not result.surfaces_excluded


def test_part_of_a_namespace_that_is_not_an_sdk_declares_nothing(tmp_path: Path):
    result = scan(
        tmp_path,
        {
            "store.py": 'from google.cloud import storage\nstorage.Client().get(model="gpt-4o")\n',
            "chat.py": 'from google import genai\ngenai.Client().models.generate_content(model="gemini-2.5-flash")\n',
        },
    )
    assert set(models(result)) == {"gemini-2.5-flash"}


@pytest.mark.parametrize("layout", ["openai.py", "openai/__init__.py", "src/openai.py"])
def test_a_project_module_named_like_an_sdk_is_not_the_sdk(tmp_path: Path, layout: str):
    result = scan(
        tmp_path,
        {
            layout: "class OpenAI:\n    def create(self, **options): ...\n",
            "main.py": 'from openai import OpenAI\n\nOpenAI().create(model="gpt-4o")\n',
        },
    )
    assert result.components == []
    # Whether the project's module is the one imported depends on how it is run.
    assert list(result.surfaces_excluded) == [
        "main.py:1: imports an SDK by a name that a module of the project also has; "
        + "not read as the SDK"
    ]


def test_a_shadowing_module_counts_even_when_it_cannot_be_read(tmp_path: Path):
    write(tmp_path, {"main.py": 'from openai import OpenAI\n\nOpenAI().create(model="gpt-4o")\n'})
    (tmp_path / "openai.py").write_bytes(b"NAME = '\xe9'\n")
    result = SourceScanner().scan(tmp_path)
    assert result.components == []
    assert (
        len(result.surfaces_excluded) == 1 and "not read as the SDK" in result.surfaces_excluded[0]
    )


def test_a_second_sdk_is_read_and_a_call_into_the_shadowing_module_is_a_gap(tmp_path: Path):
    result = scan(
        tmp_path,
        {
            "openai.py": "class OpenAI: ...\n",
            "main.py": "import litellm\nfrom openai import OpenAI\n\n"
            'OpenAI().create(model="gpt-4o")\nlitellm.completion(model="gpt-4.1")\n',
        },
    )
    # The project's own OpenAI is not the SDK's, so what it is given is not a model.
    assert set(models(result)) == {"gpt-4.1"}
    assert list(result.surfaces_excluded) == [f"main.py:4: a model argument is {GIVEN}"]


def test_words_that_name_no_model_are_not_models(tmp_path: Path):
    arguments = ["default", "auto", "weights/llama.gguf", "https://x.example/v1", "two words", "x"]
    calls = "\n".join(f"client.chat.completions.create(model={word!r})" for word in arguments)
    result = scan(tmp_path, {"run.py": f"from openai import OpenAI\nclient = OpenAI()\n{calls}\n"})
    assert result.components == []


def test_one_unfollowed_argument_is_named_alone(tmp_path: Path):
    result = scan(
        tmp_path,
        {
            "one.py": "from anthropic import Anthropic\n\n\ndef ask(model):\n"
            "    Anthropic().messages.create(model=model)\n"
            "    Anthropic().messages.create(\n        model=model\n    )\n"
        },
    )
    assert list(result.surfaces_excluded) == [unread("one.py", 5, 2)]
    single = scan(
        tmp_path / "single",
        {
            "one.py": "from anthropic import Anthropic\n\n\ndef ask(model):\n"
            "    Anthropic().messages.create(model=model)\n"
        },
    )
    assert list(single.surfaces_excluded) == [unread("one.py", 5)]


def test_a_model_bound_in_another_module_of_the_project_is_a_gap(tmp_path: Path):
    result = scan(
        tmp_path,
        {
            "app/settings.py": 'MODEL = "gpt-4o"\n',
            "app/run.py": """\
from openai import OpenAI
from . import settings
from .settings import MODEL

OpenAI().chat.completions.create(model=MODEL, messages=[])
OpenAI().chat.completions.create(model=settings.MODEL, messages=[])
""",
        },
    )
    assert result.components == []
    gap = (
        "model argument is bound in another module of the project, which the collector does "
        "not follow; not inventoried"
    )
    assert list(result.surfaces_excluded) == [f"app/run.py:5: {gap}", f"app/run.py:6: {gap}"]


def test_source_that_names_an_sdk_and_cannot_be_read_is_a_gap(tmp_path: Path):
    write(tmp_path, {"broken.py": "from openai import OpenAI\n\ndef (:\n", "plain.py": "def (:\n"})
    (tmp_path / "latin.py").write_bytes(b"from openai import OpenAI\nNAME = '\xe9'\n")
    (tmp_path / "other.py").write_bytes(b"NAME = '\xe9'\n")
    result = SourceScanner().scan(tmp_path)
    assert sorted(result.surfaces_excluded) == [
        "broken.py:1: Python source could not be parsed; not read",
        "latin.py: source file cannot be decoded as its encoding declares; declarations in it "
        + "were not read",
    ]


def test_source_is_decoded_as_its_coding_line_declares(tmp_path: Path):
    (tmp_path / "latin.py").write_bytes(
        b"# -*- coding: latin-1 -*-\nfrom openai import OpenAI\nNOTE = '\xe9'\n"
        b'OpenAI().responses.create(model="gpt-4o")\n'
    )
    result = SourceScanner().scan(tmp_path)
    assert set(models(result)) == {"gpt-4o"} and not result.surfaces_excluded


@pytest.mark.parametrize(
    "content",
    [
        b"# graphics that phi may name\nprint 'Python 2'\n",
        b"# -*- coding: latin-1 -*-\ncamelCase = '\xe9'\nprint 'Python 2'\n",
        b"from google.protobuf import descriptor\n" + b"x = 1\n" * 40,
        b"text = 'import openai'\nprint 'Python 2'\n",
    ],
    ids=["word", "word-latin", "protobuf", "string"],
)
def test_a_file_that_imports_no_sdk_is_not_parsed_whatever_words_it_holds(
    tmp_path: Path, content: bytes
):
    (tmp_path / "plain.py").write_bytes(content)
    with limits.applied(limits.resolve(["syntax-bytes=256"], {})):
        result = SourceScanner().scan(tmp_path)
    assert result.components == [] and not result.surfaces_excluded


def test_a_file_over_the_syntax_limit_is_a_gap_only_when_it_names_an_sdk(tmp_path: Path):
    padding = "# padding\n" * 40
    write(
        tmp_path,
        {
            "big.py": f'from openai import OpenAI\n{padding}OpenAI().responses.create(model="gpt-4o")\n',
            "plain.py": padding,
        },
    )
    with limits.applied(limits.resolve(["syntax-bytes=256"], {})):
        result = SourceScanner().scan(tmp_path)
    assert result.components == []
    assert list(result.surfaces_excluded) == [
        "big.py: source file is larger than the syntax-bytes limit; declarations in it were "
        + "not read"
    ]


def test_a_file_over_the_node_limit_is_a_gap(tmp_path: Path):
    write(tmp_path, {"wide.py": "from openai import OpenAI\n" + "x = 1\n" * 200})
    with limits.applied(limits.resolve(["python-nodes=100"], {})):
        result = SourceScanner().scan(tmp_path)
    assert list(result.surfaces_excluded) == [
        "wide.py:1: Python source has more syntax nodes than the python-nodes limit; not read"
    ]


def test_source_past_the_scan_budget_is_one_named_failure(tmp_path: Path):
    body = 'from openai import OpenAI\nOpenAI().responses.create(model="gpt-4o")\n'
    write(tmp_path, {"a.py": body, "b.py": body, "c.py": body})
    with limits.applied(limits.resolve([f"source-scan-bytes={len(body) + 1}"], {})):
        result = SourceScanner().scan(tmp_path)
    assert len(result.scan_failures) == 1
    assert "source declarations exceed the combined size limit" in result.scan_failures[0]


def test_a_long_dotted_name_behind_a_short_alias_is_not_followed(tmp_path: Path):
    # Followed, each read of the alias would cost the length of the name it stands for.
    package = ".".join(["part"] * 60)
    reads = "\n".join('m.Client().responses.create(model="gpt-4o")' for _ in range(3))
    result = scan(
        tmp_path,
        {
            "long.py": f"import openai\nimport openai.{package} as m\n"
            f"from openai.{package} import Client as short\n{reads}\n"
            'short("gpt-4.1")\n'
        },
    )
    # What the alias calls is unknown, and a model keyword is still read by its name.
    assert set(models(result)) == {"gpt-4o"}
    assert list(result.surfaces_excluded) == [f"long.py:1: {CUT}"]


def test_a_dotted_name_grown_past_its_bound_is_not_followed(tmp_path: Path):
    steps = ".".join("a" * 30 for _ in range(9))
    source = (
        "import sentence_transformers as st\n"
        'st.SentenceTransformer("all-MiniLM-L6-v2")\n'
        f'st.{steps}.SentenceTransformer("all-mpnet-base-v2")\n'
    )
    result = scan(tmp_path, {"grown.py": source})
    assert set(models(result)) == {"all-MiniLM-L6-v2"}
    assert list(result.surfaces_excluded) == [f"grown.py:1: {CUT}"]


def test_a_module_is_looked_for_in_the_nearest_directories_above_the_importer(tmp_path: Path):
    source = 'from openai import OpenAI\n\nOpenAI().responses.create(model="gpt-4o")\n'
    near = "/".join(f"d{index}" for index in range(30))
    far = "/".join(f"d{index}" for index in range(40))
    shadowed = scan(
        tmp_path / "near", {"top/openai.py": "", f"top/{near}/main.py": source, "pad.py": ""}
    )
    assert shadowed.components == [] and len(shadowed.surfaces_excluded) == 1
    distant = scan(tmp_path / "far", {"top/openai.py": "", f"top/{far}/main.py": source})
    # Past the directories looked in, a shadowing module may still be there: it says so.
    assert set(models(distant)) == {"gpt-4o"}
    assert list(distant.surfaces_excluded) == [f"top/{far}/main.py:1: {CUT}"]


def test_a_directory_inside_a_package_is_no_import_root(tmp_path: Path):
    source = 'from agents import Agent\n\nAgent(name="a", model="gpt-4.1")\n'
    result = scan(
        tmp_path,
        {
            "app/__init__.py": "",
            "app/agents/__init__.py": "class Agent: ...\n",
            "main.py": source,
            "app/run.py": "from agents.researcher import Researcher\n",
            "agents_project/agents/researcher.py": "class Researcher: ...\n",
        },
    )
    # ``app`` is a package, so ``app/agents`` does not shadow the SDK for ``main.py``.
    assert set(models(result)) == {"gpt-4.1"}
    assert not result.surfaces_excluded


def test_a_module_path_that_only_the_project_has_is_the_projects(tmp_path: Path):
    result = scan(
        tmp_path,
        {
            "agents/__init__.py": "",
            "agents/researcher.py": "class Researcher: ...\n",
            "main.py": "from agents.researcher import Researcher\n\nResearcher()\n",
        },
    )
    assert result.components == [] and not result.surfaces_excluded


def test_looking_for_modules_is_within_the_allowance(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    monkeypatch.setattr(source_python.PythonReader, "_allowance", staticmethod(lambda module: 40))
    imports = "\n".join(f"import openai.part{index} as p{index}" for index in range(30))
    result = scan(
        tmp_path,
        {"wide.py": f'{imports}\np0.Client().responses.create(model="gpt-4o")\n', "openai.py": ""},
    )
    # The allowance ran out before the reader could say which module each name is.
    assert result.components == []
    assert list(result.surfaces_excluded) == [f"wide.py:1: {CUT}"]


def test_what_a_name_bound_many_times_calls_is_worked_out_once_from_all_of_them(
    tmp_path: Path,
):
    bound = "\n".join("loader = SentenceTransformer" for _ in range(40))
    mixed = "\n".join(["other = SentenceTransformer"] * 30 + ["other = OpenAI"])
    result = scan(
        tmp_path,
        {
            "often.py": "from openai import OpenAI\n"
            "from sentence_transformers import SentenceTransformer\n"
            f'{bound}\n{mixed}\nloader("all-MiniLM-L6-v2")\nother("all-mpnet-base-v2")\n'
            'text = ""\n' + "\n".join('text = text.replace("a", "b")' for _ in range(40))
        },
    )
    # Every binding of ``loader`` is the loader, so its first argument is a model; one
    # binding of ``other`` is not, so what it calls is unknown and no positional
    # argument is read. A name that only carries text through many steps is no gap.
    assert set(models(result)) == {"all-MiniLM-L6-v2"}
    assert not result.surfaces_excluded


def test_what_a_callee_is_decides_how_its_arguments_are_read(tmp_path: Path):
    result = scan(
        tmp_path,
        {
            "run.py": """\
from openai import AsyncOpenAI, OpenAI
from sentence_transformers import SentenceTransformer

TABLE = {"fast": "gpt-4o-mini"}
a = b
b = a


def local_loader(name):
    return SentenceTransformer(name)


def embed(client: OpenAI, text):
    return client.embeddings.create(model="acme-search-v2", input=text)


async def reply(make):
    client = await make()
    scoped = await AsyncOpenAI().with_options(timeout=5)
    await scoped.chat.completions.create(model="gpt-4.1", messages=[])
    await client.chat.completions.create(model=TABLE["fast"], messages=[])
    a(model="gpt-4o")
    local_loader("openai/gpt-4.1-nano")
    return SentenceTransformer("openai/" + ("clip" + ("-vit" + ("-base" + "-patch32"))))
"""
        },
    )
    found = models(result)
    assert set(found) == {"acme-search-v2", "gpt-4.1", "gpt-4o", "openai/clip-vit-base-patch32"}
    # The annotated parameter is an OpenAI client, so the call is an embeddings call.
    assert found["acme-search-v2"].model_type == "embedding"
    # A parameter and an item of a dictionary are unread; joined text is read. The
    # project's own loader is given no model argument the reader knows of, but where it
    # hands its parameter to the SDK, that is unread.
    assert list(result.surfaces_excluded) == [unread("run.py", 10, 2)]


@pytest.mark.parametrize(
    ("path", "read"),
    [
        ("app/agent.py", True),
        ("agent.py", True),
        ("tests/test_agent.py", False),
        ("app/test_agent.py", False),
        ("app/agent_test.py", False),
        ("app/conftest.py", False),
        ("examples/agent.py", False),
        ("docs/snippets/agent.py", False),
        ("benchmarks/cases/agent.py", False),
        ("build/lib/agent.py", False),
        ("app/agent.ts", False),
        ("app/config.yaml", False),
        ("README.md", False),
    ],
)
def test_which_files_are_read(path: str, read: bool):
    assert eligible(PurePosixPath(path)) is read


def test_a_file_too_large_to_read_is_a_gap_whatever_it_holds(tmp_path: Path):
    padding = "# padding\n" * 40
    write(
        tmp_path,
        {
            "app/llm.py": 'from openai import OpenAI\nOpenAI().responses.create(model="x-1")\n'
            + padding,
            "app/plain.py": padding,
            "app/small.py": 'from openai import OpenAI\nOpenAI().responses.create(model="o3")\n',
        },
    )
    with limits.applied(limits.resolve(["file-bytes=256"], {})):
        result = SourceScanner().scan(tmp_path)
    # Without reading a file, whether it names an SDK is unknown.
    assert set(models(result)) == {"o3"}
    assert list(result.surfaces_excluded) == [
        "app/llm.py: source file is larger than the file-bytes limit; not read",
        "app/plain.py: source file is larger than the file-bytes limit; not read",
    ]


def test_a_source_file_that_cannot_be_read_is_a_gap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    write(tmp_path, {"app/client.py": CLIENT})
    monkeypatch.setattr(ConfinedCollection, "read_bytes", lambda self, path, **options: None)
    result = SourceScanner().scan(tmp_path)
    assert result.components == []
    assert list(result.surfaces_excluded) == [
        "app/client.py: source file could not be read; not read"
    ]


def test_a_link_is_read_only_when_it_reaches_a_file_the_collector_reads(tmp_path: Path):
    body = 'from openai import OpenAI\n\nOpenAI().responses.create(model="{}")\n'
    write(
        tmp_path,
        {
            "config/secrets.py": body.format("from-secrets"),
            "tests/helper.py": body.format("from-tests"),
            "app/real.py": body.format("through-a-link"),
        },
    )
    (tmp_path / "app" / "llm.py").symlink_to("../config/secrets.py")
    (tmp_path / "app" / "prod.py").symlink_to("../tests/helper.py")
    (tmp_path / "app" / "alias.py").symlink_to("real.py")
    (tmp_path / "app" / "text.py").symlink_to("real.txt")
    (tmp_path / "app" / "real.txt").write_text(body.format("through-a-text-file"))
    result = SourceScanner().scan(tmp_path)
    # A file named for credentials is read like any other. A test is not, and a link from
    # the application to one may hide what it runs, so it is a gap.
    assert set(models(result)) == {"through-a-link", "from-secrets", "through-a-text-file"}
    reference = models(result)["through-a-link"].claims["source_reference"]
    assert reference.evidence_refs == ["app/alias.py:3", "app/real.py:3"]
    assert list(result.surfaces_excluded) == [
        "app/prod.py: source file links to a file the collector does not read; not read"
    ]


def test_a_link_that_changes_after_it_was_checked_is_not_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    body = 'from openai import OpenAI\n\nOpenAI().responses.create(model="{}")\n'
    write(tmp_path, {"app/real.py": body.format("o3"), "tests/helper.py": body.format("x")})
    (tmp_path / "app" / "alias.py").symlink_to("real.py")
    monkeypatch.setattr(
        ConfinedCollection,
        "link_target",
        lambda self, path: "tests/helper.py" if str(path).endswith("alias.py") else None,
    )
    result = SourceScanner().scan(tmp_path)
    assert models(result)["o3"].claims["source_reference"].locator == "app/real.py:3"
    assert not result.components[0].claims["source_reference"].evidence_refs


def test_a_callee_cut_short_by_depth_is_worked_out_again_nearer_the_top(tmp_path: Path):
    chain = "\n".join(f"st{index + 1} = st{index}" for index in range(5))
    deep = "st5" + ".part" * 25
    result = scan(
        tmp_path,
        {
            "deep.py": "from sentence_transformers import SentenceTransformer\n"
            f'st0 = SentenceTransformer\n{chain}\n{deep}()\nst5("all-MiniLM-L6-v2")\n'
        },
    )
    # Under 25 attributes, what ``st5`` is lies past the depth bound. Read directly it
    # is within it, and what was cut short before is worked out again.
    assert set(models(result)) == {"all-MiniLM-L6-v2"}
    assert list(result.surfaces_excluded) == [f"deep.py:1: {CUT}"]


NOT_AN_SDK = """\
import logging
from openai import OpenAI
from prometheus_client import Counter

REQUESTS = Counter("requests", "Requests", ["model"])
log = logging.getLogger(__name__)


def render(**fields): ...


REQUESTS.labels(model="fallback")
log.info("routed", model="primary-pool")
render(model="OrderInvoice")
dict(model="Customer")
"{model}".format(model="Template")
OpenAI().responses.create(model="gpt-4o")
"""


def test_a_call_into_another_library_or_a_builtin_is_not_read(tmp_path: Path):
    result = scan(tmp_path, {"app.py": NOT_AN_SDK})
    assert set(models(result)) == {"gpt-4o"}
    # A function of the project may hand its argument to an SDK, which is not followed.
    assert list(result.surfaces_excluded) == [f"app.py:14: a model argument is {GIVEN}"]


def test_only_text_is_recorded_as_a_model():
    declarations = Declarations(ScanResult(scanner_name="source"))
    assert declarations.model(3, "a.py", 1, method="python-ast") is None
    assert declarations.model("gpt-4o", "a.py", 1, method="python-ast") == "model:source:gpt-4o"


def test_a_file_named_for_credentials_is_read_and_its_values_are_not_exported(tmp_path: Path):
    body = (
        f'from openai import OpenAI\n\nOpenAI(api_key="{PLANTED}").chat.completions.create('
        'model="gpt-4o")\n'
    )
    result = scan(tmp_path, {"secrets.py": body, "config/secrets/client.py": body})
    assert set(models(result)) == {"gpt-4o"} and not result.surfaces_excluded
    assert PLANTED not in exported(result)


FRAMEWORK = """\
import asyncio
import functools
from concurrent.futures import ThreadPoolExecutor
from typing import Any

from fastapi import Request
from flask import g
from langchain_openai import ChatOpenAI
from openai import OpenAI

sync_client = OpenAI()


async def chat(request: Request):
    client = request.app.state.openai
    await client.chat.completions.create(model="gpt-4o")


def ask(client: Any, other: object):
    client.chat.completions.create(model="o3")
    other.chat.completions.create(model="o3-mini")
    g.llm.chat.completions.create(model="o1")


functools.partial(sync_client.chat.completions.create, model="gpt-4o-mini")
asyncio.to_thread(sync_client.chat.completions.create, model="o4-mini")
with ThreadPoolExecutor() as pool:
    pool.submit(sync_client.chat.completions.create, model="gpt-4.1")


class Tuned(ChatOpenAI):
    def __init__(self):
        super().__init__(model="gpt-4.1-mini")


REQUEST = {"model": "gpt-4.1-nano"}
sync_client.chat.completions.create(**REQUEST)
sync_client.chat.completions.create(model="gpt-4o", **{"temperature": 0})
"""


def test_a_client_reached_through_a_framework_or_a_forwarder_is_read(tmp_path: Path):
    result = scan(tmp_path, {"framework.py": FRAMEWORK})
    # A framework's state, an untyped parameter, ``partial``, ``to_thread``, an
    # executor and ``super()`` in a subclass of an SDK class all lead to a model.
    assert set(models(result)) == {
        "gpt-4o",
        "o3",
        "o3-mini",
        "o1",
        "gpt-4o-mini",
        "o4-mini",
        "gpt-4.1",
        "gpt-4.1-mini",
        "gpt-4.1-nano",
    }
    # A dict the file only spreads is read; beside a model keyword, ``**`` gives none.
    assert not result.surfaces_excluded


def test_a_client_a_project_function_or_module_makes_is_read(tmp_path: Path):
    result = scan(
        tmp_path,
        {
            "app/__init__.py": "",
            "app/llm.py": "from openai import OpenAI\n\nclient = OpenAI()\n",
            "app/run.py": """\
import functools

from openai import OpenAI

from app.llm import client


@functools.lru_cache
def get_client():
    return OpenAI()


class Wrapper:
    def create(self, **options): ...


get_client().chat.completions.create(model="gpt-4o")
client.chat.completions.create(model="o3")
Wrapper().create(model="gpt-4.1")
""",
        },
    )
    # A method of an object of a project class is the project's to give.
    assert set(models(result)) == {"gpt-4o", "o3"}
    assert list(result.surfaces_excluded) == [f"app/run.py:19: a model argument is {GIVEN}"]


def test_names_bound_in_other_ways_still_tell_what_a_callee_is(tmp_path: Path):
    result = scan(
        tmp_path,
        {
            "run.py": """\
import google.genai
from openai import *

try:
    from sentence_transformers import SentenceTransformer
except ImportError:
    SentenceTransformer = None

loader = None


def configure():
    global loader
    loader = SentenceTransformer


google.genai.Client().models.generate_content(model="gemini-2.5-flash", contents="hi")
OpenAI().responses.create(model="gpt-4o")
SentenceTransformer("all-MiniLM-L6-v2")
loader("all-mpnet-base-v2")
SentenceTransformer(*ARGS)
"""
        },
    )
    # An unaliased namespace import, a star import, an optional import's fallback and a
    # ``global`` binding are each read; a starred positional argument is unread.
    assert set(models(result)) == {
        "gemini-2.5-flash",
        "gpt-4o",
        "all-MiniLM-L6-v2",
        "all-mpnet-base-v2",
    }
    assert list(result.surfaces_excluded) == [unread("run.py", 21)]


BOUND_AGAIN = {
    "with-tuple": 'with OpenAI() as (client, other):\n    pass\nclient.create(model="gpt-4o")\n',
    "keyword-only-default": "def run(*, client: logging.Logger = OpenAI()):\n"
    '    client.create(model="gpt-4o")\n',
    "nonlocal-from-a-method": "def outer():\n"
    '    client = logging.getLogger("y")\n\n'
    "    class Holder:\n"
    "        def set(self):\n"
    "            nonlocal client\n"
    "            client = OpenAI()\n\n"
    "    Holder().set()\n"
    '    client.create(model="gpt-4o")\n',
    "assignment-expression-in-a-comprehension": "clients = [(client := OpenAI()) for _ in range(1)]\n"
    'client.create(model="gpt-4o")\n',
    "starred-target": 'first, *client = make()\nclient.create(model="gpt-4o")\n',
    "match-mapping-rest": "match make():\n"
    '    case {"kind": "chat", **client}:\n'
    '        client.create(model="gpt-4o")\n',
}


@pytest.mark.parametrize("bound", list(BOUND_AGAIN.values()), ids=list(BOUND_AGAIN))
def test_a_name_bound_again_in_any_form_is_not_taken_for_a_library_alone(
    tmp_path: Path, bound: str
):
    # Each name is first a logger. If the second binding were missed, the call would be
    # skipped as a method of a standard-library object, silently.
    source = 'import logging\nfrom openai import OpenAI\n\nclient = logging.getLogger("x")\n'
    result = scan(tmp_path, {"run.py": source + bound})
    assert set(models(result)) == {"gpt-4o"}


def test_a_starred_parameter_is_the_functions_own_name(tmp_path: Path):
    source = (
        "import logging\nfrom openai import OpenAI\n\n"
        'log = logging.getLogger("x")\n\n\n'
        "def run(*log, **clients):\n"
        '    log.create(model="gpt-4o")\n'
        '    clients.create(model="o3")\n\n\n'
        'clients = logging.getLogger("y")\n'
    )
    result = scan(tmp_path, {"run.py": source})
    # Inside ``run`` neither name is the module's logger, so the calls are not skipped.
    assert set(models(result)) == {"gpt-4o", "o3"}


def test_a_method_of_what_python_builds_is_not_read(tmp_path: Path):
    source = (
        "import logging\nfrom openai import OpenAI\n\n"
        'client = logging.getLogger("x")\n'
        'client.create(model="gpt-4o")\n'
        'line = "Using {model}".format(model="gpt-4o")\n'
        "params = {}\n"
        'params.update(model="gpt-4o")\n'
        "OpenAI().responses.create(**params)\n"
    )
    result = scan(tmp_path, {"run.py": source})
    # A logger's, a string's and a dict's methods take no model; what the SDK call is
    # given through ``**params`` is unread.
    assert result.components == []
    assert list(result.surfaces_excluded) == [unread("run.py", 9)]


def test_an_sdk_imported_only_with_a_star_is_read(tmp_path: Path):
    result = scan(
        tmp_path,
        {"run.py": 'from openai import *\n\nOpenAI().responses.create(model="gpt-4o")\n'},
    )
    assert set(models(result)) == {"gpt-4o"}


def test_an_sdk_imported_by_its_full_dotted_name_alone_is_read(tmp_path: Path):
    result = scan(
        tmp_path,
        {
            "gem.py": "import google.genai\n\n"
            'google.genai.Client().models.generate_content(model="gemini-2.5-flash", contents="x")\n'
        },
    )
    assert set(models(result)) == {"gemini-2.5-flash"}


def test_a_class_attribute_of_the_same_module_is_unread_not_another_modules(tmp_path: Path):
    result = scan(
        tmp_path,
        {
            "run.py": "import enum\nfrom openai import OpenAI\n\n\nclass Model(enum.Enum):\n"
            '    FAST = "gpt-4o-mini"\n\n\nOpenAI().responses.create(model=Model.FAST)\n'
        },
    )
    assert result.components == []
    assert list(result.surfaces_excluded) == [unread("run.py", 9)]


def test_a_model_that_runs_its_own_code_is_not_a_bare_reference(tmp_path: Path):
    result = scan(
        tmp_path,
        {
            "load.py": "from transformers import AutoModelForCausalLM\n\n"
            'AutoModelForCausalLM.from_pretrained("someorg/custom-7b", trust_remote_code=True)\n'
            'AutoModelForCausalLM.from_pretrained("someorg/plain-7b")\n'
        },
    )
    found = models(result)
    assert found["someorg/custom-7b"].trust_remote_code is True
    assert found["someorg/plain-7b"].trust_remote_code is None
    # So validation judges it as any model with an artifact to verify.
    assert not is_source_reference(found["someorg/custom-7b"])
    assert is_source_reference(found["someorg/plain-7b"])


@pytest.mark.parametrize(
    "value",
    ["0123456789abcdef0123456789abcdef", "admin:hunter22@db.internal", "wJalrXUtnFEMI" * 4],
)
def test_a_value_shaped_like_a_secret_is_no_model_and_is_not_exported(tmp_path: Path, value: str):
    result = scan(
        tmp_path,
        {"run.py": f'from openai import OpenAI\n\nOpenAI().responses.create(model="{value}")\n'},
    )
    assert result.components == [] and value not in exported(result)
    assert list(result.surfaces_excluded) == [unread("run.py", 3)]


def test_a_file_that_cannot_be_opened_is_a_gap(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    write(tmp_path, {"app/client.py": CLIENT})
    monkeypatch.setattr(ConfinedCollection, "regular_file", lambda self, path: None)
    result = SourceScanner().scan(tmp_path)
    assert result.components == []
    assert list(result.surfaces_excluded) == [
        "app/client.py: source file could not be read; not read"
    ]


def test_an_excluded_path_is_not_read(tmp_path: Path):
    body = 'from openai import OpenAI\n\nOpenAI().chat.completions.create(model="gpt-4o")\n'
    write(tmp_path, {"vendor/client.py": body, "app/client.py": body.replace("gpt-4o", "o3")})
    scanner = SourceScanner()
    scanner.configure(exclude_paths=["vendor"])
    assert set(models(scanner.scan(tmp_path))) == {"o3"}


@pytest.mark.parametrize(
    ("literal", "accepted"),
    [
        ("gpt-4o", True),
        (" gpt-4o ", True),
        ("anthropic.claude-3-5-sonnet-20241022-v2:0", True),
        ("BAAI/bge-small-en-v1.5", True),
        ("ft:gpt-4o-mini-2024-07-18:acme:support:AbCd1234", True),
        ("ft:gpt-4o-mini-2024-07-18:acme:a:9wXyZ12", True),
        ("", False),
        ("x", False),
        ("1234", False),
        ("model", False),
        ("two words", False),
        ("./models/llama", False),
        ("~/models/llama", False),
        ("local:/home/alice/models/minilm", False),
        ("C:Users/alice/models/minilm", False),
        ("weights.safetensors", False),
        ("https://api.example.com/v1", False),
        ("a" * 129, False),
        (PLANTED, False),
        (42, False),
        (None, False),
    ],
)
def test_what_can_be_recorded_as_a_model_identifier(literal: object, accepted: bool):
    assert (model_identifier(literal) is not None) is accepted


def test_the_number_of_model_identifiers_is_bounded(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(source_references, "MAX_RECORDS", 3)
    result = ScanResult(scanner_name="source")
    found = Declarations(result)
    for index in range(6):
        found.model(f"gpt-4o-{index}", "a.py", index + 1, method="python-ast")
    assert found.model("gpt-4o-0", "b.py", 1, method="python-ast") == "model:source:gpt-4o-0"
    assert len(found.components()) == 3
    assert list(result.scan_failures) == [
        "source: more than 3 model identifiers; the rest were not recorded"
    ]


def run_scan(runner, root: Path, *extra: str) -> tuple[AIBOM, Path]:
    out = root.parent / f"{root.name}.json"
    result = runner.invoke(
        main,
        ["scan", str(root), "--no-project-policy", "-o", str(out), *extra],
        catch_exceptions=False,
    )
    assert out.exists(), result.output
    return AIBOM.model_validate_json(out.read_text(encoding="utf-8")), out


def test_a_scan_records_the_collector_and_relates_its_models_to_the_repository(
    runner, tmp_path: Path
):
    bom, _ = run_scan(runner, write(tmp_path / "project", {"app/client.py": CLIENT}))
    claim = bom.metadata.completeness
    assert claim.scanner_status["source"] == "complete"
    assert "source" in claim.collectors_requested and "source" in claim.collectors_completed
    model = next(c for c in bom.components if c.bom_ref == "model:source:gpt-4o-mini")
    repository = next(c for c in bom.components if c.bom_ref.startswith("agent:repository:"))
    assert model.bom_ref in repository.model_refs
    assert {
        (edge.relationship, edge.assurance_level)
        for edge in bom.dependencies
        if edge.source_ref == repository.bom_ref and edge.target_ref == model.bom_ref
    } == {("uses-model", "declared")}
    assert model.claims["repository_presence"].collector == "source"


def test_only_the_source_collector_can_be_selected(runner, tmp_path: Path):
    bom, _ = run_scan(
        runner, write(tmp_path / "project", {"app/client.py": CLIENT}), "--scanner", "source"
    )
    assert bom.metadata.completeness.collectors_requested == ["source"]
    assert {c.name for c in bom.components if isinstance(c, ModelComponent)} == {
        "gpt-4o-mini",
        "text-embedding-3-small",
    }


def test_a_project_without_ai_source_gains_no_component(runner, tmp_path: Path):
    bom, _ = run_scan(
        runner, write(tmp_path / "project", {"app.py": "print('hello')\n", "README.md": "# x\n"})
    )
    assert [c for c in bom.components if ":source:" in c.bom_ref] == []
    assert bom.metadata.completeness.scanner_status["source"] == "complete"


# -- the third review -------------------------------------------------------------------


def test_an_import_in_a_function_binds_there_and_nowhere_else(tmp_path: Path):
    result = scan(
        tmp_path,
        {
            "run.py": """\
from sentence_transformers import SentenceTransformer


def helper():
    from mylib import SentenceTransformer

    return SentenceTransformer("not-a-model-here")


def loader():
    from ollama import Client

    return Client().chat(model="llama3")


SentenceTransformer("all-MiniLM-L6-v2")
"""
        },
    )
    # The module's name is still the SDK's, and the function's own import is its own.
    assert set(models(result)) == {"all-MiniLM-L6-v2", "llama3"}
    assert not result.surfaces_excluded


@pytest.mark.parametrize(
    "source",
    [
        "try: import openai\nexcept ImportError: pass\nopenai.OpenAI().responses.create(model='gpt-4o')\n",
        "from typing import TYPE_CHECKING\nif TYPE_CHECKING: from openai import OpenAI\n\n\n"
        + "def ask(client: OpenAI):\n    client.responses.create(model='gpt-4o')\n",
        "import os; import openai\nopenai.OpenAI().responses.create(model='gpt-4o')\n",
        "from \\\n    openai import OpenAI\nOpenAI().responses.create(model='gpt-4o')\n",
        "import os\r# one\rimport openai\ropenai.OpenAI().responses.create(model='gpt-4o')\r",
        "\fimport openai\nopenai.OpenAI().responses.create(model='gpt-4o')\n",
        "import os, \\\n    openai\nopenai.OpenAI().responses.create(model='gpt-4o')\n",
        "import \uff4f\uff50\uff45\uff4e\uff41\uff49\nopenai.OpenAI().responses.create(model='gpt-4o')\n",
        "import x\u0301y, openai\nopenai.OpenAI().responses.create(model='gpt-4o')\n",
        "import os . path, openai\nopenai.OpenAI().responses.create(model='gpt-4o')\n",
        "import os\\\n.path as p, openai\nopenai.OpenAI().responses.create(model='gpt-4o')\n",
    ],
    ids=[
        "try",
        "type-checking",
        "semicolon",
        "continued",
        "carriage-return",
        "form-feed",
        "continued-list",
        "compatibility-spelling",
        "combining-mark-in-an-earlier-name",
        "spaced-dots-in-an-earlier-name",
        "continued-dots-in-an-earlier-name",
    ],
)
def test_every_import_statement_python_runs_is_found(tmp_path: Path, source: str):
    (tmp_path / "run.py").write_bytes(source.encode())
    assert set(models(SourceScanner().scan(tmp_path))) == {"gpt-4o"}


def test_a_codec_the_reader_does_not_follow_is_a_gap(tmp_path: Path):
    # In UTF-7, ``+AGk-`` is ``i``: the import is there only once the text is decoded.
    (tmp_path / "seven.py").write_bytes(
        b"# coding: utf-7\n+AGk-mport openai\nopenai.OpenAI().responses.create(model='gpt-4o')\n"
    )
    result = SourceScanner().scan(tmp_path)
    assert result.components == []
    assert list(result.surfaces_excluded) == [
        "seven.py: source file cannot be decoded as its encoding declares; declarations in it "
        + "were not read"
    ]


@pytest.mark.parametrize(
    "statement",
    [
        "from google.cloud import aiplatform",
        "from google . cloud import aiplatform",
        "from google \\\n    .cloud import aiplatform",
        "import google . cloud . aiplatform as aiplatform",
        "import google.\\\ncloud.aiplatform as aiplatform",
    ],
    ids=["dotted", "spaced", "continued", "spaced-import", "continued-import"],
)
def test_a_google_cloud_import_of_vertex_is_found(tmp_path: Path, statement: str):
    result = scan(
        tmp_path,
        {"run.py": f'{statement}\naiplatform.Endpoint("projects/p").predict(model="text-bison")\n'},
    )
    assert set(models(result)) == {"text-bison"}


def test_a_method_of_an_object_the_reader_cannot_tell_is_read_where_named_as_sdk_calls_are(
    tmp_path: Path,
):
    result = scan(
        tmp_path,
        {
            "run.py": """\
import mlflow
from django.contrib.contenttypes.models import ContentType
from openai import OpenAI


class Agent:
    @classmethod
    def create(cls, model):
        return OpenAI().responses.create(model=model)


def handle(metric, client, store, settings):
    metric.labels(model="thermostat-v2").inc()
    store.put(model="customer")
    settings.usage.objects.filter(model="invoice")
    ContentType.objects.get(app_label="blog", model="post")
    mlflow.pyfunc.log_model("x", model="summariser")
    client.chat.completions.create(model="gpt-4o")
    settings.llm.invoke("hi", model="o3")
    Agent.create(model="planner")
"""
        },
    )
    # A label, a store, a query and a logging call take no model; an SDK call does. What
    # a method of a project class is given is the project's to give.
    assert set(models(result)) == {"gpt-4o", "o3"}
    assert list(result.surfaces_excluded) == [
        unread("run.py", 9),
        f"run.py:20: a model argument is {GIVEN}",
    ]


@pytest.mark.parametrize(
    "client",
    [
        "from typing import Any\n\ndef ask(client: Any):\n    client.converse(modelId='nova')\n",
        "def ask(client: object):\n    client.chat(model='nova')\n",
        "from typing import cast, Any\nimport ollama\n\ncast(Any, ollama.Client()).chat(model='nova')\n",
        "CLIENTS = {}\nCLIENTS.get('x').chat(model='nova')\n",
        "from contextvars import ContextVar\nCURRENT = ContextVar('c')\nCURRENT.get().chat(model='nova')\n",
        "from mypy_boto3_bedrock_runtime import BedrockRuntimeClient\n\n"
        + "def ask(client: BedrockRuntimeClient):\n    client.converse(modelId='nova')\n",
        "from types_boto3_bedrock_runtime import BedrockRuntimeClient\n\n"
        + "def ask(client: BedrockRuntimeClient):\n    client.converse(modelId='nova')\n",
        "from typing_extensions import cast, Any\nimport ollama\n\n"
        + "cast(Any, ollama.Client()).chat(model='nova')\n",
        "import ollama\nCLIENTS = {}\nCLIENTS.setdefault('h', ollama.Client()).chat(model='nova')\n",
        "import random\nPOOL = []\nrandom.choice(POOL).chat(model='nova')\n",
        "from botocore.client import BaseClient\n\n"
        + "def ask(client: BaseClient):\n    client.converse(modelId='nova')\n",
        "import itertools, ollama\nPOOL = itertools.cycle([ollama.Client()])\nnext(POOL).chat(model='nova')\n",
        "import copy, ollama\nBASE = ollama.Client()\ncopy.copy(BASE).chat(model='nova')\n",
        "import ollama\nCLIENTS = [ollama.Client()]\nmin(CLIENTS, key=id).chat(model='nova')\n",
        "import collections, ollama\nQ = collections.deque([ollama.Client()])\nQ.popleft().chat(model='nova')\n",
    ],
    ids=[
        "any",
        "object",
        "cast",
        "container",
        "context-variable",
        "type-stub",
        "other-type-stub",
        "backported-cast",
        "set-default",
        "random-choice",
        "service-client-base",
        "next",
        "copy",
        "min",
        "pop-left",
    ],
)
def test_an_object_typed_as_anything_is_read_as_one_the_reader_cannot_tell(
    tmp_path: Path, client: str
):
    result = scan(tmp_path, {"run.py": "import openai\n" + client})
    assert set(models(result)) == {"nova"}


def test_an_executor_and_a_mixin_lead_to_the_sdk(tmp_path: Path):
    result = scan(
        tmp_path,
        {
            "run.py": """\
from concurrent.futures import Executor
from langchain_openai import ChatOpenAI
from openai import OpenAI


class Logged:
    pass


class Tuned(Logged, ChatOpenAI):
    def __init__(self):
        super().__init__(model="gpt-4.1-mini")


def ask(pool: Executor):
    pool.submit(OpenAI().responses.create, model="o4-mini")
"""
        },
    )
    assert set(models(result)) == {"gpt-4.1-mini", "o4-mini"}


@pytest.mark.parametrize(
    "flag",
    [
        "trust_remote_code=TRUST",
        "trust_remote_code=args.trust",
        "model_kwargs={'trust_remote_code': True}",
    ],
    ids=["name", "attribute", "model-kwargs"],
)
def test_remote_code_that_is_not_a_false_literal_is_recorded(tmp_path: Path, flag: str):
    result = scan(
        tmp_path,
        {
            "run.py": "from transformers import AutoModel\nTRUST = True\n"
            f'AutoModel.from_pretrained("someorg/custom-7b", {flag})\n'
        },
    )
    model = models(result)["someorg/custom-7b"]
    assert model.trust_remote_code is True and not is_source_reference(model)


@pytest.mark.parametrize(
    ("directory", "imported"),
    [
        ("pkg", "a1.a2.a3.a4.a5.a6.a7.a8.a9"),
        ("/".join(f"d{index}" for index in range(34)), "helpers"),
    ],
    ids=["dotted-name", "directories"],
)
def test_a_bound_reached_through_a_kept_answer_is_a_gap_in_every_file(
    tmp_path: Path, directory: str, imported: str
):
    body = f'import openai\nfrom {imported} import run\nrun(model="gpt-4o")\n'
    result = scan(tmp_path, {f"{directory}/one.py": body, f"{directory}/two.py": body})
    assert sorted(result.surfaces_excluded) == [
        f"{directory}/one.py:1: {CUT}",
        f"{directory}/two.py:1: {CUT}",
    ]


def test_a_submodule_imported_from_a_project_package_is_the_projects(tmp_path: Path):
    result = scan(
        tmp_path,
        {
            "agents/__init__.py": "",
            "agents/researcher.py": "class Researcher: ...\n",
            "main.py": "from agents import researcher\n\nresearcher.Researcher()\n",
        },
    )
    assert result.components == [] and not result.surfaces_excluded


def test_a_relative_import_past_the_top_package_binds_nothing(tmp_path: Path):
    result = scan(
        tmp_path,
        {"app/run.py": "from .... import OpenAI\nimport openai\nOpenAI().create(model='gpt-4o')\n"},
    )
    assert set(models(result)) == {"gpt-4o"}


@pytest.mark.parametrize(
    ("literal", "recorded", "gap"),
    [
        ("C:/Users/alice/models/minilm", False, True),
        ("\\\\\\\\share\\\\models\\\\minilm", False, True),
        ("/opt/models/minilm", False, True),
        ("./checkpoints/final", False, False),
        ("model.safetensors", False, False),
        ("key-" + "0123456789abcdef" * 2, False, True),
        ("0123456789abcdef0123456789abcd-" + "0123456789abcdef0123456789abcd", False, True),
        ("anthropic:claude-3-5-sonnet@20240620", True, False),
        ("stability-ai/sdxl:" + "39ed52f2a78e934b" * 4, True, False),
        ("local:/home/alice/models/minilm", False, True),
        ("huggingface:C:/Users/alice/models/minilm", False, True),
        ("C:Users/alice/models/minilm", False, True),
        ("file:/home/alice/models/minilm", False, True),
        (".\\checkpoints\\final", False, False),
        ("hosted_vllm//home/alice/models/Meta-Llama-3-8B-Instruct", False, True),
        ("openai//models/Meta-Llama-3-8B-Instruct", False, True),
        ("ollama/svc:Tr0ub4dor3@gpu-box", False, True),
        ("openai:wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", False, True),
        ("openai//models/llama-3-8b-instruct.Q4_K_M.gguf", False, True),
        ("openai-wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", False, True),
        ("openai_wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", False, True),
        ("openai.wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", False, True),
        ("openai@wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", False, True),
        ("openai:wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY-v1", False, True),
        ("wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY-v1", False, True),
        (
            "projects/acmeproductionml2024/locations/us-central1/publishers/google/models/"
            "multimodalembedding",
            True,
            False,
        ),
        ("hf.co/mradermacher/deepseekcoderinstructgguf:Q8_0", True, False),
        ("openai:q2w3e4r5t6y7u8i9o0p1a2s3d4f5g6h7j8k9l0zx", False, True),
    ],
    ids=[
        "drive",
        "share",
        "absolute",
        "relative",
        "weight-file",
        "hex-key",
        "split-hex",
        "versioned",
        "pinned",
        "prefixed-root",
        "prefixed-drive",
        "drive-relative",
        "one-slash-file-scheme",
        "windows-relative",
        "root-behind-a-slash-route",
        "root-after-a-slash-route",
        "user-information-after-a-route",
        "base64-after-a-route",
        "host-weight-file-after-a-route",
        "base64-after-a-dash",
        "base64-after-an-underscore",
        "base64-after-a-dot",
        "base64-after-an-at",
        "base64-within-a-name",
        "base64-starting-a-name",
        "lowercase-resource-path",
        "lowercase-run-before-a-capital-tag",
        "lowercase-base64-after-a-route",
    ],
)
def test_a_path_or_a_key_is_never_a_model_and_a_project_file_is_no_gap(
    tmp_path: Path, literal: str, recorded: bool, gap: bool
):
    result = scan(
        tmp_path,
        {
            "run.py": "from sentence_transformers import SentenceTransformer\n"
            f"SentenceTransformer({literal!r})\n"
        },
    )
    assert bool(result.components) is recorded
    assert (literal in exported(result)) is recorded
    assert bool(result.surfaces_excluded) is gap


def test_each_file_is_read_as_it_is_given_and_only_the_first_places_are_kept(tmp_path: Path):
    found = Declarations(ScanResult(scanner_name="source"))
    reader = source_python.PythonReader(found, frozenset({"a.py", "b.py"}))
    calls = "\n".join('OpenAI().responses.create(model="gpt-4o")' for _ in range(40))
    reader.add("a.py", f"from openai import OpenAI\n{calls}\n")
    # Read as it was given, before any other file.
    assert [component.name for component in found.components()] == ["gpt-4o"]
    reader.add("b.py", "from openai import OpenAI\n" + calls.replace("\n", "\n\n") + "\n")
    (model,) = found.components()
    assert model.properties["references_unlisted"] == 80 - 16
    assert len(model.claims["source_reference"].evidence_refs) == 16
    assert len(found._models[("gpt-4o", None)].locations) == 16


def test_a_reference_another_collector_contradicts_is_not_vouched_for(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    root = write(
        tmp_path,
        {
            "app/client.py": 'from openai import OpenAI\n\nOpenAI().responses.create(model="gpt-4o")\n',
            "CLAUDE.md": "Be brief.\n",
        },
    )
    (root / "weights.pkl").write_bytes(pickle.dumps({"weights": [1, 2, 3]}))
    # The two collectors name different subjects by one reference.
    monkeypatch.setattr(source_references, "model_ref", lambda *_: "model:weights.pkl")
    report = CompletenessValidator().validate_against_project(AIBOM(components=[]), root)
    assert any(
        "Conflicting local reference: model:weights.pkl" in i.description for i in report.issues
    )
    assert report.bound_references == frozenset()


def test_the_staged_policy_gate_validates_a_reference_as_validate_does(tmp_path: Path):
    staged = load_script("verify_staged_policy")
    project = write(tmp_path / "checkout", {"app/client.py": CLIENT, "CLAUDE.md": "Be brief.\n"})
    operator = tmp_path / "policy.yaml"
    operator.write_text("version: '1.0'\n")
    code, text = staged.run_staged_gate(project, operator, allow_unsigned=True)
    assert code == 0, text


def test_a_reference_read_again_from_source_validates_and_a_changed_one_does_not(
    runner, tmp_path: Path
):
    # An instruction file gives the inventory one digest that validation can verify.
    root = write(tmp_path / "project", {"app/client.py": CLIENT, "CLAUDE.md": "Be brief.\n"})
    _, out = run_scan(runner, root)
    reconciled = runner.invoke(
        main, ["validate", str(out), "--project", str(root), "--no-project-policy"]
    )
    assert reconciled.exit_code == 0, reconciled.output
    assert (
        "INFO [model:source:gpt-4o-mini] Model identifier declared in source, with no artifact: "
        "Model artifact digest is unavailable" in reconciled.output
    )
    # Without the project, nothing read the reference again: its artifact stays unknown.
    alone = runner.invoke(main, ["validate", str(out), "--no-project-policy"])
    assert alone.exit_code == 1 and "UNKNOWN [model:source:gpt-4o-mini]" in alone.output
    (root / "app" / "client.py").write_text(CLIENT.replace("gpt-4o-mini", "gpt-4.1"), "utf-8")
    drifted = runner.invoke(
        main, ["validate", str(out), "--project", str(root), "--no-project-policy"]
    )
    assert drifted.exit_code == 1
    assert "model:source:gpt-4o-mini" in drifted.output


def assurance_under_observed_minimum(runner, root: Path) -> tuple[AIBOM, int, list[str]]:
    (root / ".nexus-symbiote.yaml").write_text(
        "version: '1.0'\nvalidate:\n  minimum_assurance_level: observed\n", encoding="utf-8"
    )
    bom, out = run_scan(runner, root)
    validated = runner.invoke(
        main, ["validate", str(out), "--project", str(root), "--skip-integrity", "--json-output"]
    )
    return bom, validated.exit_code, json.loads(validated.stdout)["assurance_errors"]


@pytest.mark.parametrize(
    "files",
    [
        pytest.param(
            {"app.py": "from openai import OpenAI\n\nOpenAI().responses.create(model='gpt-4o')\n"},
            id="hosted-alias-in-source",
        ),
        pytest.param(
            {
                "load.py": "from transformers import AutoModel\n\n"
                "AutoModel.from_pretrained('someorg/custom-7b', trust_remote_code=True)\n"
            },
            id="remote-code-model-in-source",
        ),
        pytest.param(
            {
                "agent.yaml": "name: demo\nmodels: {chat: {provider: openai, requested_ref: gpt-4o}}\n"
            },
            id="hosted-alias-in-agent-yaml",
        ),
    ],
)
def test_a_model_named_in_source_fails_the_observed_minimum_as_an_agent_yaml_alias_does(
    runner, tmp_path: Path, files: dict[str, str]
):
    # A name read from a line of source is a declaration, as the same alias in agent.yaml
    # is: the repository holds the line, not the model it names.
    bom, code, errors = assurance_under_observed_minimum(runner, write(tmp_path / "project", files))
    [model] = [c for c in bom.components if isinstance(c, ModelComponent)]
    assert model.assurance_level is AssuranceLevel.DECLARED and not model.hashes
    assert code == 1
    assert errors == ["minimum observed assurance not attained (1 declared component)"]


def with_weights(root: Path, *paths: str) -> Path:
    header = json.dumps({"w": {"dtype": "U8", "shape": [4], "data_offsets": [0, 4]}}).encode()
    for name in paths:
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_bytes(len(header).to_bytes(8, "little") + header + b"\0" * 4)
    return root


def test_a_model_file_in_the_repository_still_meets_the_observed_minimum(runner, tmp_path: Path):
    root = with_weights(tmp_path / "project", "models/tiny.safetensors")
    bom, code, errors = assurance_under_observed_minimum(runner, root)
    [model] = [c for c in bom.components if isinstance(c, ModelComponent)]
    assert (model.source_path, model.assurance_level) == (
        "models/tiny.safetensors",
        AssuranceLevel.OBSERVED,
    )
    assert model.hashes
    assert (code, errors) == (0, [])


TRANSFORMERS = "from transformers import AutoModel, pipeline\n\n"


@pytest.mark.parametrize(
    ("source", "weights"),
    [
        pytest.param(
            TRANSFORMERS + "AutoModel.from_pretrained('tiny')\n",
            "tiny/model.safetensors",
            id="bare-directory",
        ),
        pytest.param(
            TRANSFORMERS + "AutoModel.from_pretrained('models/tiny/')\n",
            "models/tiny/model.safetensors",
            id="trailing-slash",
        ),
        pytest.param(
            TRANSFORMERS + "pipeline('text-generation', model='checkpoints/run1')\n",
            "checkpoints/run1/model.safetensors",
            id="pipeline-keyword",
        ),
        pytest.param(
            "from diffusers import DiffusionPipeline\n\n"
            "DiffusionPipeline.from_pretrained('pipelines/sdxl')\n",
            "pipelines/sdxl/unet/diffusion_pytorch_model.safetensors",
            id="weights-in-a-subdirectory",
        ),
    ],
)
def test_a_project_directory_that_holds_weights_is_left_to_the_model_collector(
    runner, tmp_path: Path, source: str, weights: str
):
    # A loader reads a directory that exists before it asks a hub, so a literal naming one
    # is a path to weights the model collector hashes, as './tiny' is, not a hub identifier.
    root = with_weights(tmp_path / "project", weights)
    result = scan(root, {"app.py": source})
    assert (models(result), list(result.surfaces_excluded)) == ({}, [])
    bom, code, errors = assurance_under_observed_minimum(runner, root)
    [model] = [c for c in bom.components if isinstance(c, ModelComponent)]
    assert (model.bom_ref, model.assurance_level) == (f"model:{weights}", AssuranceLevel.OBSERVED)
    assert (code, errors) == (0, [])


@pytest.mark.parametrize(
    ("source", "files", "recorded"),
    [
        pytest.param(
            TRANSFORMERS + "AutoModel.from_pretrained('models/tiny')\n",
            {"models/tiny/README.md": "Weights are fetched at deploy time.\n"},
            "models/tiny",
            id="directory-without-weights",
        ),
        pytest.param(
            TRANSFORMERS + "AutoModel.from_pretrained('models/tin')\n",
            {"models/tiny/model.safetensors": None},
            "models/tin",
            id="name-that-only-begins-a-directory",
        ),
        pytest.param(
            "from openai import OpenAI\n\nOpenAI().responses.create(model='gpt-4o')\n",
            {"gpt-4o.safetensors": None, "models/gpt-4o-mini/model.safetensors": None},
            "gpt-4o",
            id="hosted-alias-beside-weights",
        ),
    ],
)
def test_a_name_no_project_directory_of_weights_has_is_still_a_declaration(
    runner, tmp_path: Path, source: str, files: dict[str, str | None], recorded: str
):
    root = write(tmp_path / "project", {k: v for k, v in files.items() if v is not None})
    with_weights(root, *(name for name, text in files.items() if text is None))
    assert list(models(scan(root, {"app.py": source}))) == [recorded]
    bom, code, errors = assurance_under_observed_minimum(runner, root)
    assert source_references.model_ref(recorded) in {c.bom_ref for c in bom.components}
    assert code == 1
    assert errors == ["minimum observed assurance not attained (1 declared component)"]


@pytest.mark.parametrize(
    "files",
    [
        pytest.param({"someorg/custom-7b/x.bin": "junk"}, id="decoy-file-of-that-name"),
        pytest.param(
            {
                "someorg/custom-7b/config.json": '{"auto_map": {"AutoModel": "modeling.Custom"}}',
                "someorg/custom-7b/modeling.py": "class Custom:\n    pass\n",
                "someorg/custom-7b/model.safetensors": None,
            },
            id="local-directory-with-its-own-code",
        ),
    ],
)
def test_a_directory_of_weights_does_not_hide_a_call_that_lets_the_model_run_its_code(
    runner, tmp_path: Path, files: dict[str, str | None]
):
    # Whether the loader reads that directory or fetches the hub repository depends on the
    # working directory at run time, and either may run the model's code: a weight-named
    # file must not drop the record that carries the critical finding.
    root = write(tmp_path / "project", {k: v for k, v in files.items() if v is not None})
    with_weights(root, *(name for name, text in files.items() if text is None))
    source = TRANSFORMERS + (
        "AutoModel.from_pretrained('someorg/custom-7b', trust_remote_code=True)\n"
    )
    assert models(scan(root, {"app.py": source}))["someorg/custom-7b"].trust_remote_code is True
    _, out = run_scan(runner, root)
    report = runner.invoke(
        main, ["risk", str(out), "--no-project-policy", "--json-output", "--no-score-threshold"]
    )
    assert report.exit_code == 1
    assert ("code_execution", "critical") in {
        (finding["category"], finding["severity"])
        for finding in json.loads(report.stdout)["findings"]
        if finding["component_ref"] == source_references.model_ref("someorg/custom-7b")
    }
    _, code, errors = assurance_under_observed_minimum(runner, root)
    assert code == 1
    assert errors == ["minimum observed assurance not attained (1 declared component)"]


@pytest.mark.parametrize(
    "files",
    [
        pytest.param(
            {"agent.py": "from mcp import ClientSession\n\nprint(ClientSession)\n"},
            id="python-sdk-client",
        ),
        pytest.param(
            {
                "index.ts": "import { Client } from '@modelcontextprotocol/sdk/client/index.js';\n"
                "console.log(Client);\n"
            },
            id="typescript-sdk-client",
        ),
    ],
)
def test_an_mcp_client_read_from_source_still_meets_the_observed_minimum(
    runner, tmp_path: Path, files: dict[str, str]
):
    # The MCP collector records a client it reads in code under the same collection mode;
    # only a model named by a line of source is held to be a declaration.
    servers = {"mcpServers": {"x": {"command": "npx", "args": ["-y", "pkg@1.2.3"]}}}
    root = write(tmp_path / "project", {**files, ".mcp.json": json.dumps(servers)})
    bom, code, errors = assurance_under_observed_minimum(runner, root)
    [client] = [c for c in bom.components if c.bom_ref == "mcp-client:sdk"]
    assert client.properties["collection_mode"] == "static-source-reference"
    assert (code, errors) == (0, [])


def test_only_a_reconciled_reference_without_an_artifact_is_reported_as_information():
    reference = ModelComponent(
        bom_ref="model:source:gpt-4o",
        name="gpt-4o",
        properties={"collection_mode": "static-source-reference"},
    )
    weights = reference.model_copy(update={"hashes": {"sha256": "0" * 64}})
    located = reference.model_copy(update={"source_path": "models/weights.bin"})
    other = reference.model_copy(update={"properties": {"collection_mode": "static-config"}})
    # Each of these claims something only an artifact can establish.
    claimed = [
        reference.model_copy(update={name: value})
        for name, value in [
            ("serialization_safety", SerializationSafety.SAFE),
            ("tokenizer_hash", "sha256:" + "1" * 64),
            ("chat_template_hash", "sha256:" + "2" * 64),
            ("trust_remote_code", False),
            ("signing_status", "verified"),
        ]
    ]
    assert is_source_reference(reference)
    assert not any(is_source_reference(c) for c in (weights, located, other, *claimed))

    def severities(component: ModelComponent, bound: frozenset[str]) -> set[str]:
        report = IntegrityValidator().validate(
            AIBOM(components=[component]), bound_references=bound
        )
        return {i.severity for i in report.issues if i.component_ref == component.bom_ref}

    bound = frozenset({reference.bom_ref})
    assert severities(reference, bound) == {"info"}
    assert severities(reference, frozenset()) == {"unknown"}
    # A supplied record that only claims the mode, and has what an artifact gives, is
    # judged as any model is.
    for record in (weights, located, other, *claimed):
        assert "info" not in severities(record, bound), record


def test_an_unsafe_format_claim_on_a_reference_still_fails(tmp_path: Path):
    reference = ModelComponent(
        bom_ref="model:source:gpt-4o",
        name="gpt-4o",
        trust_remote_code=True,
        properties={"collection_mode": "static-source-reference"},
    )
    report = IntegrityValidator().validate(
        AIBOM(components=[reference]), bound_references=frozenset({reference.bom_ref})
    )
    assert "critical" in {issue.severity for issue in report.issues}
    assert not report.is_valid


def test_more_entry_points_name_their_models(tmp_path: Path):
    result = scan(
        tmp_path,
        {
            "run.py": "import replicate\nfrom llama_cpp import Llama\n\n"
            'replicate.run("meta/meta-llama-3-8b-instruct", input={})\n'
            'Llama.from_pretrained(repo_id="Qwen/Qwen2-0.5B-Instruct-GGUF", filename="*q8_0.gguf")\n'
        },
    )
    assert set(models(result)) == {"meta/meta-llama-3-8b-instruct", "Qwen/Qwen2-0.5B-Instruct-GGUF"}


# -- following a model argument within its file ---------------------------------------

FOLLOWED = '''\
"""Example in a docstring: client.chat.completions.create(model="gpt-3.5-turbo")"""
import os

from openai import OpenAI

# client.chat.completions.create(model="gpt-4-turbo", messages=[])
FAMILY = "claude"
REVIEW_MODEL = f"{FAMILY}-sonnet-4-5"
CHAT_MODEL = os.getenv("CHAT_MODEL", "gpt-4o-mini")
client = OpenAI()


def answer(question: str, careful: bool) -> str:
    model = REVIEW_MODEL if careful else CHAT_MODEL
    reply = client.chat.completions.create(model=model, messages=[])
    client.embeddings.create(model="text-embedding-3-small", input=question)
    return reply
'''


def test_a_model_argument_is_followed_to_the_values_bound_to_it(tmp_path: Path):
    result = scan(tmp_path, {"app/client.py": FOLLOWED})
    found = models(result)
    assert set(found) == {"claude-sonnet-4-5", "gpt-4o-mini", "text-embedding-3-small"}
    mini = found["gpt-4o-mini"]
    assert mini.bom_ref == "model:source:gpt-4o-mini"
    assert mini.assurance_level is AssuranceLevel.DECLARED
    assert mini.properties == {
        "collection_mode": "static-source-reference",
        "method": "python-ast",
        "declaration_line": 15,
        "reference_path": "app/client.py",
        "environment_variables": ["CHAT_MODEL"],
    }
    claim = mini.claims["source_reference"]
    assert (claim.locator, claim.collector, claim.assurance) == (
        "app/client.py:15",
        "source",
        AssuranceLevel.DECLARED,
    )
    assert "environment_variables" not in found["claude-sonnet-4-5"].properties
    assert not result.surfaces_excluded and not result.scan_failures


@pytest.mark.parametrize(
    ("argument", "expected", "unread"),
    [
        ('"gpt-" + "4o"', ["gpt-4o"], 0),
        ('os.environ.get("CHAT_MODEL", "gpt-4o")', ["gpt-4o"], 0),
        ('os.environ.get("CHAT_MODEL") or "gpt-4o"', ["gpt-4o"], 0),
        ('os.environ.get("CHAT_MODEL", "") or "gpt-4o"', ["gpt-4o"], 0),
        ('str("gpt-4o")', ["gpt-4o"], 0),
        ('" gpt-4o ".strip()', ["gpt-4o"], 0),
        ('"gpt-4o" if fast else "o4-mini"', ["gpt-4o", "o4-mini"], 0),
        ("(chosen := NAME)", ["gpt-4.1"], 0),
        ('f"{PREFIX}-4.1"', ["gpt-4.1"], 0),
        ("ALIAS", ["gpt-4.1"], 0),
        ("unknown_name", [], 1),
        ("build_name()", [], 1),
        ('f"{unknown_name}-4.1"', [], 1),
        ("42", [], 0),
        # What can be read of a partly unknown value is recorded; the rest is a gap.
        ('"gpt-4o" if fast else build_name()', ["gpt-4o"], 1),
        ('"gpt-4o-" + ("mini" if fast else build_name())', ["gpt-4o-mini"], 1),
    ],
)
def test_what_a_model_argument_can_stand_for(
    tmp_path: Path, argument: str, expected: list[str], unread: int
):
    result = scan(
        tmp_path,
        {
            "run.py": f"""\
import os
from openai import OpenAI

PREFIX = "gpt"
NAME = "gpt-4.1"
ALIAS = NAME
fast = True
OpenAI().chat.completions.create(model={argument}, messages=[])
"""
        },
    )
    assert sorted(models(result)) == sorted(expected)
    assert list(result.surfaces_excluded) == ([unread_gap("run.py", 8)] if unread else [])


def test_a_parameter_default_and_the_nearest_binding_are_what_a_name_stands_for(tmp_path: Path):
    result = scan(
        tmp_path,
        {
            "run.py": """\
from openai import OpenAI

MODEL = "gpt-4o"


def outer(client, model="o4-mini", *, fallback="gpt-4.1-nano"):
    client.chat.completions.create(model=model, messages=[])
    client.chat.completions.create(model=fallback, messages=[])

    def inner():
        MODEL = "gpt-4.1"
        return OpenAI().chat.completions.create(model=MODEL, messages=[])

    return inner


class Settings:
    MODEL = "never-read-from-a-method"

    def call(self, client):
        return client.chat.completions.create(model=MODEL, messages=[])
"""
        },
    )
    assert set(models(result)) == {"o4-mini", "gpt-4.1-nano", "gpt-4.1", "gpt-4o"}
    # A caller may pass any value in place of a default.
    assert list(result.surfaces_excluded) == [unread("run.py", 7, 2)]


def test_a_default_is_read_in_the_scope_around_its_function(tmp_path: Path):
    result = scan(
        tmp_path,
        {
            "run.py": "from openai import OpenAI\n\n"
            'model = "gpt-4o"\n\n\n'
            "def run(model=model):\n"
            "    OpenAI().responses.create(model=model)\n"
        },
    )
    # ``model=model`` takes the module's value when the function is made.
    assert set(models(result)) == {"gpt-4o"}
    assert list(result.surfaces_excluded) == [unread("run.py", 7)]


def test_names_bound_by_unpacking_and_with_are_read(tmp_path: Path):
    result = scan(
        tmp_path,
        {
            "run.py": """\
from openai import OpenAI

FAST, CAREFUL = "gpt-4o-mini", "o3"
[EMBED] = ["text-embedding-3-large"]
client = OpenAI()
client.chat.completions.create(model=FAST, messages=[])
client.chat.completions.create(model=CAREFUL, messages=[])
client.embeddings.create(model=EMBED, input="x")
with OpenAI() as scoped:
    scoped.chat.completions.create(model="gpt-4.1", messages=[])
"""
        },
    )
    assert set(models(result)) == {"gpt-4o-mini", "o3", "text-embedding-3-large", "gpt-4.1"}
    assert not result.surfaces_excluded


def test_results_kept_for_one_file_are_not_read_for_the_next(tmp_path: Path):
    # Many small files of the same shape: a result kept by the identity of a freed
    # syntax node would be read back for a node of a later file.
    files = {
        f"pkg/m{index:03}.py": "from openai import OpenAI\n"
        f'NAME = "gpt-4o-{index}"\nOpenAI().responses.create(model=NAME)\n'
        for index in range(120)
    }
    found = models(scan(tmp_path, files))
    assert set(found) == {f"gpt-4o-{index}" for index in range(120)}
    for index in range(120):
        assert found[f"gpt-4o-{index}"].properties["reference_path"] == f"pkg/m{index:03}.py"


def test_a_name_read_twice_in_a_chain_is_read_once(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    # Read afresh at each use, eight doublings are 2 ** 8 readings of the first name,
    # which this allowance does not cover; read once each, they are a few dozen.
    monkeypatch.setattr(source_python.PythonReader, "_allowance", staticmethod(lambda module: 150))
    chain = "\n".join(f"n{index + 1} = n{index} + n{index}" for index in range(8))
    result = scan(
        tmp_path,
        {
            "run.py": f'from openai import OpenAI\nn0 = "g"\n{chain}\n'
            "OpenAI().responses.create(model=n8)\n"
        },
    )
    # 2 ** 8 letters were read within the allowance, and are no identifier.
    assert result.components == []
    assert list(result.surfaces_excluded) == [unread("run.py", 11)]


def test_text_joined_to_itself_does_not_grow_without_bound(tmp_path: Path):
    # Unbounded, eleven doublings of 20,000 characters build 40 MB of text for one
    # small file, and forty doublings of one character more memory than any host has.
    wide = "g" * 20_000
    chain = "\n".join(f"n{index + 1} = n{index} + n{index}" for index in range(11))
    formatted = "\n".join(f'f{index + 1} = f"{{f{index}}}{{f{index}}}"' for index in range(11))
    write(
        tmp_path,
        {
            "run.py": f'from openai import OpenAI\nn0 = "{wide}"\nf0 = "h"\n{chain}\n{formatted}\n'
            "OpenAI().responses.create(model=n11)\nOpenAI().responses.create(model=f11)\n"
            'OpenAI().responses.create(model="x" * 3)\n'
            f'OpenAI().responses.create(model="{"y" * 600}")\n'
        },
    )
    tracemalloc.start()
    try:
        result = SourceScanner().scan(tmp_path)
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert peak < 16 * 2**20
    assert result.components == []
    # Text the reader gave up on is not text it read: the three arguments built by
    # joining or repeating are a gap, and so is the long constant, which is no model.
    assert list(result.surfaces_excluded) == [unread("run.py", 26, 4)]


def test_a_long_chain_of_joined_text_ends_at_the_depth_bound(tmp_path: Path):
    chain = " + ".join(['"g"'] * 1000)
    result = scan(
        tmp_path,
        {"run.py": f"from openai import OpenAI\nOpenAI().responses.create(model={chain})\n"},
    )
    assert result.components == []
    assert list(result.surfaces_excluded) == [unread("run.py", 2), f"run.py:1: {CUT}"]


def test_a_short_name_built_from_parts_is_still_read(tmp_path: Path):
    result = scan(
        tmp_path,
        {
            "run.py": "from openai import OpenAI\n"
            'FAMILY = "gpt-4o"\nSIZE = "mini"\nNAME = FAMILY + "-" + SIZE\n'
            'OpenAI().responses.create(model=NAME)\nOpenAI().responses.create(model=f"{FAMILY}-audio")\n'
        },
    )
    assert set(models(result)) == {"gpt-4o-mini", "gpt-4o-audio"}
    assert not result.surfaces_excluded


def test_a_model_only_the_environment_sets_is_a_named_gap(tmp_path: Path):
    result = scan(
        tmp_path,
        {
            "run.py": """\
import os
from os import environ, getenv
from openai import OpenAI

client = OpenAI()
client.chat.completions.create(model=os.environ["CHAT_MODEL"], messages=[])
client.chat.completions.create(model=getenv("CHAT_MODEL"), messages=[])
client.chat.completions.create(model=environ.get("TUNED_MODEL", "gpt-4.1"), messages=[])
client.chat.completions.create(model=environ["TUNED_MODEL"], messages=[])
"""
        },
    )
    assert set(models(result)) == {"gpt-4.1"}
    assert models(result)["gpt-4.1"].properties["environment_variables"] == ["TUNED_MODEL"]
    # One gap for each variable a read needs, at its first such read in the file: a
    # default another read gives does not stand for this one.
    assert list(result.surfaces_excluded) == [
        "run.py:6: model set only by environment variable CHAT_MODEL; not inventoried",
        "run.py:9: model set only by environment variable TUNED_MODEL; not inventoried",
    ]


def test_a_variable_read_with_no_default_falls_through_to_what_or_gives(tmp_path: Path):
    result = scan(
        tmp_path,
        {
            "run.py": """\
import os
from openai import OpenAI

SET = os.environ.get("CHAT_MODEL")
CHOSEN = SET or "gpt-4o"
OpenAI().responses.create(model=CHOSEN)
OpenAI().responses.create(model=os.getenv("FAST_MODEL") or os.getenv("SMALL_MODEL") or "o3")
OpenAI().responses.create(model=os.environ["STRICT_MODEL"] or "o4-mini")
"""
        },
    )
    found = models(result)
    # When the variable is unset, ``or`` gives the text after it, which it may override.
    assert found["gpt-4o"].properties["environment_variables"] == ["CHAT_MODEL"]
    assert found["o3"].properties["environment_variables"] == ["FAST_MODEL", "SMALL_MODEL"]
    # Indexing ``os.environ`` raises when the variable is unset, so nothing falls through.
    assert "environment_variables" not in found["o4-mini"].properties
    assert list(result.surfaces_excluded) == [
        "run.py:8: model set only by environment variable STRICT_MODEL; not inventoried"
    ]


UNFOLLOWED = """\
import os
from openai import OpenAI
from pydantic_ai import Agent
from pydantic_ai.models.openai import OpenAIChatModel

client = OpenAI()


def ask(model, settings, table, fallback="gpt-4.1"):
    client.responses.create(model=model)
    client.responses.create(model=settings.model)
    client.responses.create(model=table["chat"])
    client.responses.create(model=f"gpt-{model}")
    client.responses.create(model=unbound)
    client.responses.create(model=os.environ[model])
    client.responses.create(model="gpt-4o" if settings.fast else model)
    client.responses.create(model=fallback)
    again = again
    client.responses.create(model=again)
    twice = fallback or fallback
    client.responses.create(model=twice)
    client.responses.create(model=None)
    client.responses.create(model=pick())
    Agent(model=OpenAIChatModel("gpt-4o-mini"))
    settings.client.responses.create(model=model)
    record(model=model)
"""


def test_a_model_argument_the_reader_cannot_follow_is_one_gap_for_its_file(tmp_path: Path):
    result = scan(tmp_path, {"app/ask.py": UNFOLLOWED})
    # A value that was read is recorded, whatever else the argument can hold.
    assert set(models(result)) == {"gpt-4o", "gpt-4.1", "gpt-4o-mini"}
    # A parameter, with or without a default, an attribute, a subscript, text built from
    # a parameter, a name the file does not bind, a variable named by a parameter, one
    # side of a conditional, a name bound only to itself, a call the reader cannot give
    # the result of, and the arguments of two callees it cannot name: thirteen. Nothing
    # and a model's own object, which is read where it is built, are not counted.
    assert list(result.surfaces_excluded) == [unread("app/ask.py", 10, 13)]


def test_a_name_bound_in_terms_of_itself_costs_no_more_than_its_length(tmp_path: Path):
    rebinds = "\n".join(f'text = text.replace("{index}", "x")' for index in range(400))
    result = scan(
        tmp_path,
        {
            "loop.py": f'from openai import OpenAI\n\ntext = "gpt-4o"\n{rebinds}\n'
            "OpenAI().chat.completions.create(model=text, messages=[])\n"
        },
    )
    # The first sixteen bindings were followed, which is not all of them, and what
    # ``replace`` gives back is not read: the text as first written is not the last.
    assert set(models(result)) == {"gpt-4o"}
    assert list(result.surfaces_excluded) == [unread("loop.py", 404), f"loop.py:1: {CUT}"]


def test_following_stops_at_its_bounds_and_says_so(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    chain = "\n".join(f"n{index + 1} = n{index}" for index in range(40))
    files = {
        "deep.py": f'from openai import OpenAI\nn0 = "gpt-4o"\n{chain}\n'
        "OpenAI().chat.completions.create(model=n40, messages=[])\n"
    }
    deep = scan(tmp_path / "depth", files)
    assert deep.components == []
    assert list(deep.surfaces_excluded) == [unread("deep.py", 43), f"deep.py:1: {CUT}"]
    monkeypatch.setattr(source_python.PythonReader, "_allowance", staticmethod(lambda module: 5))
    starved = scan(tmp_path / "steps", files)
    assert starved.components == []
    # Past the allowance an argument is unread, and the file says some were not read.
    assert list(starved.surfaces_excluded) == [unread("deep.py", 43), f"deep.py:1: {CUT}"]


def test_a_name_bound_more_often_than_is_followed_is_read_in_part_and_says_so(tmp_path: Path):
    bound = "\n".join(f'NAME = "gpt-4o-{index}"' for index in range(20))
    result = scan(
        tmp_path,
        {"many.py": f"from openai import OpenAI\n{bound}\nOpenAI().responses.create(model=NAME)\n"},
    )
    assert set(models(result)) == {f"gpt-4o-{index}" for index in range(16)}
    assert list(result.surfaces_excluded) == [f"many.py:1: {CUT}"]


def test_an_expression_is_read_once_however_many_names_read_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    calls: list[ast.Call] = []
    read = source_python.PythonReader._environment_read_of

    def counted(reader, module, node):  # type: ignore[no-untyped-def]
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "getenv"
        ):
            calls.append(node)
        return read(reader, module, node)

    monkeypatch.setattr(source_python.PythonReader, "_environment_read_of", counted)
    reads = "\n".join("OpenAI().responses.create(model=NAME)" for _ in range(300))
    result = scan(
        tmp_path,
        {
            "once.py": "import os\nfrom openai import OpenAI\n"
            f'NAME = os.getenv("CHAT_MODEL", default="gpt-4o")\n{reads}\n'
        },
    )
    assert set(models(result)) == {"gpt-4o"}
    assert len(calls) == 1


def test_text_built_from_itself_is_read_as_far_as_it_is_written_and_the_rest_is_a_gap(
    tmp_path: Path,
):
    result = scan(
        tmp_path,
        {
            "grow.py": "from openai import OpenAI\n"
            'NAME = "gpt-4o"\nNAME = NAME + "-mini"\nOpenAI().responses.create(model=NAME)\n'
        },
    )
    # Run again, as in a loop, the second binding would grow the text further.
    assert set(models(result)) == {"gpt-4o", "gpt-4o-mini"}
    assert list(result.surfaces_excluded) == [unread("grow.py", 4)]


def test_text_built_in_a_cycle_reads_the_same_whichever_name_is_read_first(tmp_path: Path):
    body = 'from openai import OpenAI\nA = "gpt-4o"\nB = "o3"\nA = B + "-a"\nB = A + "-b"\n'
    first = scan(
        tmp_path / "first",
        {
            "run.py": body
            + "OpenAI().responses.create(model=A)\nOpenAI().responses.create(model=B)\n"
        },
    )
    second = scan(
        tmp_path / "second",
        {
            "run.py": body
            + "OpenAI().responses.create(model=B)\nOpenAI().responses.create(model=A)\n"
        },
    )
    assert (
        set(models(first))
        == set(models(second))
        == {
            "gpt-4o",
            "o3",
            "o3-a",
            "gpt-4o-b",
            "gpt-4o-b-a",
            "o3-a-b",
        }
    )
    assert (
        list(first.surfaces_excluded) == list(second.surfaces_excluded) == [unread("run.py", 6, 2)]
    )


@pytest.mark.parametrize(
    ("argument", "kept"),
    [
        (" or ".join(f"a{index}" for index in range(20)), 16),
        ('f"{left}-{right}"', 16),
    ],
    ids=["candidates", "joined"],
)
def test_more_values_than_are_kept_for_one_argument_says_so(
    tmp_path: Path, argument: str, kept: int
):
    names = "\n".join(f'a{index} = "gpt-4o-{index}"' for index in range(20))
    result = scan(
        tmp_path,
        {
            "wide.py": f"from openai import OpenAI\n{names}\n"
            "left = a0 or a1 or a2 or a3 or a4\nright = a5 or a6 or a7 or a8\n"
            f"OpenAI().responses.create(model={argument})\n"
        },
    )
    assert len(models(result)) == kept
    assert list(result.surfaces_excluded) == [f"wide.py:1: {CUT}"]


def test_three_by_three_joined_values_are_all_kept(tmp_path: Path):
    result = scan(
        tmp_path,
        {
            "run.py": "from openai import OpenAI\n"
            'SIZE = "a" if x else ("b" if y else "c")\n'
            'TIER = "1" if x else ("2" if y else "3")\n'
            'OpenAI().responses.create(model=f"{SIZE}-{TIER}")\n'
        },
    )
    assert set(models(result)) == {f"{size}-{tier}" for size in "abc" for tier in "123"}
    assert not result.surfaces_excluded


def test_many_bindings_read_many_times_cost_their_sum_not_their_product(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    # 2,000 bindings read 2,000 times: followed in full at each read that is four
    # million steps; within the bound it is a few more than the values kept per read.
    walked: list[int] = []
    follow = source_python.PythonReader._follow_into

    def counted(self, value, out, seen, depth):  # type: ignore[no-untyped-def]
        walked.append(1)
        follow(self, value, out, seen, depth)

    monkeypatch.setattr(source_python.PythonReader, "_follow_into", counted)
    bound = "\n".join('NAME = "gpt-4o"' for _ in range(2000))
    reads = "\n".join("OpenAI().responses.create(model=NAME)" for _ in range(2000))
    result = scan(tmp_path, {"big.py": f"from openai import OpenAI\n{bound}\n{reads}\n"})
    assert set(models(result)) == {"gpt-4o"}
    assert list(result.surfaces_excluded) == [f"big.py:1: {CUT}"]
    assert len(walked) < 2000 * (source_python.MAX_CANDIDATES + 4)


def test_a_wide_expression_read_at_many_places_costs_its_bound_at_each(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    walked: list[int] = []
    follow = source_python.PythonReader._follow_into

    def counted(self, value, out, seen, depth):  # type: ignore[no-untyped-def]
        walked.append(1)
        follow(self, value, out, seen, depth)

    monkeypatch.setattr(source_python.PythonReader, "_follow_into", counted)
    wide = " or ".join(f'"gpt-4o-{index}"' for index in range(400))
    reads = "\n".join("OpenAI().responses.create(model=W)" for _ in range(400))
    result = scan(tmp_path, {"wide.py": f"from openai import OpenAI\nW = {wide}\n{reads}\n"})
    assert len(models(result)) == source_python.MAX_CANDIDATES
    assert list(result.surfaces_excluded) == [f"wide.py:1: {CUT}"]
    # Walked in full at each read this is 400 x 400 steps.
    assert len(walked) < 400 * (source_python.MAX_CANDIDATES + 4)


def test_text_nested_past_the_depth_bound_is_not_read(tmp_path: Path):
    nested = '"o"'
    for _ in range(source_python.MAX_DEPTH + 2):
        nested = f'("g" + {nested})'
    result = scan(
        tmp_path,
        {"run.py": f"from openai import OpenAI\nOpenAI().responses.create(model={nested})\n"},
    )
    assert result.components == []
    assert list(result.surfaces_excluded) == [unread("run.py", 2), f"run.py:1: {CUT}"]


BINDINGS = """\
import os
from openai import OpenAI

client = OpenAI()
name = "claude"
name += "-sonnet-4-5"
client.responses.create(model=name)
size = "gpt-4o"
size *= 2
client.responses.create(model=size)
looped = "gpt-4.1"
for looped in os.environ:
    client.responses.create(model=looped)
inner = "module-level-thing"
[client.responses.create(model=inner) for inner in os.environ]
paired, other = os.environ.popitem()
paired = "o3"
client.responses.create(model=paired)
try:
    pass
except ValueError as caught:
    client.responses.create(model=caught)
with open(__file__) as (first, second):
    client.responses.create(model=first)
match os.environ:
    case {"MODEL": captured}:
        client.responses.create(model=captured)
"""


def test_a_name_with_a_binding_the_reader_cannot_give_is_a_gap(tmp_path: Path):
    result = scan(tmp_path, {"bind.py": BINDINGS})
    # ``+=`` joins, and may join again; every other binding below the first is one the
    # reader cannot give: ``*=``, a loop and a comprehension variable, a name unpacked
    # from a call, an exception, a name unpacked from a context and a pattern capture.
    # Every value the reader could give is still recorded, and a comprehension's own
    # variable is not the module's name of the same spelling.
    assert set(models(result)) == {"claude", "claude-sonnet-4-5", "gpt-4o", "gpt-4.1", "o3"}
    assert list(result.surfaces_excluded) == [unread("bind.py", 7, 8)]


def test_bindings_past_the_bound_are_not_skipped_in_silence(tmp_path: Path):
    bound = "\n".join(["NAME = NAME"] * 16 + ['NAME = "gpt-4o"', 'NAME = "o3"'])
    result = scan(
        tmp_path,
        {"rest.py": f"from openai import OpenAI\n{bound}\nOpenAI().responses.create(model=NAME)\n"},
    )
    # Bindings of the name to itself spend the depth bound; what is left is a gap.
    assert set(models(result)) == {"gpt-4o"}
    assert list(result.surfaces_excluded) == [unread("rest.py", 20), f"rest.py:1: {CUT}"]


def test_conditionals_nested_past_the_depth_bound_say_so(tmp_path: Path):
    nested = '"m-0"'
    for index in range(1, 30):
        nested = f'("m-{index}" if flag else {nested})'
    result = scan(
        tmp_path,
        {
            "cond.py": f"from openai import OpenAI\nflag = 1\nOpenAI().responses.create(model={nested})\n"
        },
    )
    found = set(models(result))
    assert "m-29" in found and "m-0" not in found
    assert list(result.surfaces_excluded) == [unread("cond.py", 3), f"cond.py:1: {CUT}"]


TEXT_CALLS = """\
import os
from openai import OpenAI

client = OpenAI()
client.responses.create(model=str("o3"))
client.responses.create(model="GPT-4O".lower())
client.responses.create(model=" gpt-4.1 ".strip())
client.responses.create(model=cfg.field("llm-tier"))
client.responses.create(model="{}-{}".format("gpt", "4o"))
client.responses.create(model=os.getenv("M"))
client.responses.create(model="my model v2")
client.responses.create(model="weights/final.pickle")
client.responses.create(model="default")
"""


def test_text_a_call_gives_back_is_read_only_where_its_callee_is_known(tmp_path: Path):
    result = scan(tmp_path, {"text.py": TEXT_CALLS})
    assert set(models(result)) == {"o3", "gpt-4o", "gpt-4.1"}
    # A call of anything else, a format, a variable named so it is not exported and text
    # that is no identifier are unread; ``default`` and a weight file name no hosted model.
    assert list(result.surfaces_excluded) == [unread("text.py", 8, 4)]


def test_a_token_is_not_exported_through_a_change_of_case(tmp_path: Path):
    result = scan(
        tmp_path,
        {
            "run.py": f'from openai import OpenAI\nKEY = "{PLANTED}"\n'
            "OpenAI().responses.create(model=KEY.upper())\n"
            "OpenAI().responses.create(model=KEY.lower())\n"
            'OpenAI().responses.create(model=(" " + KEY).strip())\n'
        },
    )
    assert result.components == []
    assert PLANTED.upper() not in exported(result) and "Zq7Zq7".lower() not in exported(result)
    assert list(result.surfaces_excluded) == [unread("run.py", 3, 3)]


EDGES = """\
import os
from openai import OpenAI

client = OpenAI()
first, *rest = ["gpt-4o", "o3"]
client.responses.create(model=rest)
[(chosen := "gpt-4.1") for _ in range(1)]
client.responses.create(model=chosen)
client.responses.create(model=f"{'gpt-4o'!r}")
client.responses.create(model=f"{'gpt':>8}")
client.responses.create(model="ft:gpt-4o-mini:acme::abc123")
match {"MODEL": "o1"}:
    case {"MODEL": _, **others}:
        client.responses.create(model=others)
"""


def test_the_rules_at_the_edges_of_a_binding(tmp_path: Path):
    result = scan(tmp_path, {"edges.py": EDGES})
    found = models(result)
    # An assignment expression in a comprehension binds the name around it.
    assert set(found) == {"gpt-4.1", "ft:gpt-4o-mini:acme::abc123"}
    assert found["ft:gpt-4o-mini:acme::abc123"].model_type == "fine-tuned"
    # A starred name, a converted or formatted value and a pattern's rest are unread.
    assert list(result.surfaces_excluded) == [unread("edges.py", 6, 4)]


def test_more_texts_than_one_argument_keeps_say_so(tmp_path: Path):
    names = "\n".join(f'A{index} = "gpt-4o-{index}"' for index in range(10))
    choose = "A = " + " or ".join(f"A{index}" for index in range(10))
    halves = 'L = "a" or "b" or "c" or "d"\nR = "e" or "f"\n'
    joined = "\n".join('N = f"{L}-{R}"' for _ in range(3))
    result = scan(
        tmp_path,
        {
            "many.py": f"import os\nfrom openai import OpenAI\n{names}\n{choose}\n{halves}"
            f"{joined}\n"
            'OpenAI().responses.create(model=os.getenv("CHAT_MODEL", A))\n'
            "OpenAI().responses.create(model=N)\n"
        },
    )
    # All ten defaults, and the eight texts each of the three bindings joins to, of which
    # sixteen are kept for the argument.
    assert len(models(result)) == 10 + 8
    assert list(result.surfaces_excluded) == [f"many.py:1: {CUT}"]


def test_a_dict_spread_into_a_call_is_read_where_nothing_else_may_change_it(tmp_path: Path):
    result = scan(
        tmp_path,
        {
            "run.py": """\
from openai import OpenAI

client = OpenAI()
client.responses.create(**{"model": "superseded", "model": "gpt-4o"})
client.responses.create(**dict(model="o3"))
REQUEST = {"model": "gpt-4.1"}
client.responses.create(**REQUEST)
CHANGED = {"model": "gpt-4.1-mini"}
CHANGED["model"] = pick()
client.responses.create(**CHANGED)
PASSED = {"model": "gpt-4.1-nano"}
log(PASSED)
client.responses.create(**PASSED)
BASE = {"temperature": 0}
client.responses.create(**{**BASE})
TWICE = {"model": "o1"}
TWICE = {"temperature": 0}
client.responses.create(**TWICE)


def run(**options):
    client.responses.create(**options)
"""
        },
    )
    # A dict written out, there or bound once to a name the file only spreads, is read,
    # and of a key written twice, the value Python keeps.
    # One changed, handed on, spread from another or bound twice may hold anything, and
    # so may a parameter.
    assert set(models(result)) == {"gpt-4o", "o3", "gpt-4.1"}
    assert list(result.surfaces_excluded) == [unread("run.py", 10, 5)]


def test_an_object_a_library_makes_is_no_gap_wherever_it_is_bound(tmp_path: Path):
    result = scan(
        tmp_path,
        {
            "run.py": """\
from langchain_openai import ChatOpenAI
from pydantic_ai import Agent

llm = ChatOpenAI(model="gpt-4o")
fallback = llm if fast else ChatOpenAI(model="o3")
Agent(model=llm)
Agent(model=fallback)
"""
        },
    )
    assert set(models(result)) == {"gpt-4o", "o3"}
    assert not result.surfaces_excluded


@pytest.mark.parametrize(
    ("name", "accepted"),
    [
        ("CHAT_MODEL", True),
        ("model", True),
        ("1MODEL", False),
        ("has space", False),
        (PLANTED, False),
        (7, False),
    ],
)
def test_which_names_are_exported_as_environment_variables(name: object, accepted: bool):
    assert (environment_name(name) is not None) is accepted


def test_joining_text_is_charged_to_the_allowance(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(source_python.PythonReader, "_allowance", staticmethod(lambda module: 200))
    left = " or ".join(f'"{"l" * 199}{index:x}"' for index in range(16))
    right = " or ".join(f'"{"r" * 99}{index:x}"' for index in range(16))
    result = scan(
        tmp_path,
        {
            "run.py": f"from openai import OpenAI\nL = {left}\nR = {right}\n"
            'OpenAI().responses.create(model=f"{L}{R}")\n'
        },
    )
    # No joined text is short enough to keep, yet each of the 256 was made and is a
    # step, which this allowance does not cover.
    assert list(result.surfaces_excluded) == [unread("run.py", 4), f"run.py:1: {CUT}"]


def test_a_default_in_one_file_does_not_stand_for_a_read_another_file_needs(tmp_path: Path):
    result = scan(
        tmp_path,
        {
            "a.py": "import os\nfrom openai import OpenAI\n"
            'OpenAI().responses.create(model=os.getenv("CHAT_MODEL", "gpt-4o"))\n',
            "b.py": "import os\nfrom openai import OpenAI\n"
            'OpenAI().responses.create(model=os.environ["CHAT_MODEL"])\n',
        },
    )
    assert set(models(result)) == {"gpt-4o"}
    assert list(result.surfaces_excluded) == [
        "b.py:3: model set only by environment variable CHAT_MODEL; not inventoried"
    ]


def test_a_call_given_one_keyword_twice_gives_no_model(tmp_path: Path):
    result = scan(
        tmp_path,
        {
            "run.py": "from openai import OpenAI\nclient = OpenAI()\n"
            + 'client.responses.create(model="gpt-4o", **{"model": "o3"})\n'
            + 'client.responses.create(**{"model": "gpt-4.1"}, **dict(model="o4-mini"))\n'
            + 'client.responses.create(model="gpt-4o-mini", **{"temperature": 0})\n'
        },
    )
    # Python refuses a call given one keyword twice; a key given once is no conflict.
    assert set(models(result)) == {"gpt-4o-mini"}
    assert not result.surfaces_excluded


def test_a_spread_is_charged_for_every_entry_it_walks(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    monkeypatch.setattr(source_python.PythonReader, "_allowance", staticmethod(lambda module: 300))
    entries = ", ".join('"model": "gpt-4o"' for _ in range(200))
    result = scan(
        tmp_path,
        {
            "run.py": f"from openai import OpenAI\nREQUEST = {{{entries}}}\n"
            + "OpenAI().responses.create(**REQUEST)\n" * 2
        },
    )
    # Two walks of 200 entries are more steps than this allowance holds.
    assert f"run.py:1: {CUT}" in result.surfaces_excluded


def test_whether_shared_options_reach_only_sdk_calls_is_worked_out_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    # Asked again at each of 1,000 calls, the callees of every call given the dict are a
    # million origins, far past the allowance; asked once, they are one for each call.
    asked: list[int] = []
    origin = source_python.PythonReader.origin

    def counted(self, module, node, depth=0):  # type: ignore[no-untyped-def]
        asked.append(1)
        return origin(self, module, node, depth)

    monkeypatch.setattr(source_python.PythonReader, "origin", counted)
    calls = "SentenceTransformer('someorg/custom-7b', model_kwargs=OPTIONS)\n" * 1000
    result = scan(
        tmp_path,
        {
            "run.py": "from sentence_transformers import SentenceTransformer\n"
            f"OPTIONS = {{'trust_remote_code': True}}\n{calls}"
        },
    )
    assert models(result)["someorg/custom-7b"].trust_remote_code is True
    assert not result.surfaces_excluded
    assert len(asked) < 1000 * 8


def test_options_nested_in_a_shared_dict_are_charged_at_every_call_that_walks_them(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    read: list[int] = []
    constant = source_python._constant

    def counted(node):  # type: ignore[no-untyped-def]
        read.append(1)
        return constant(node)

    monkeypatch.setattr(source_python, "_constant", counted)
    monkeypatch.setattr(
        source_python.PythonReader, "_allowance", staticmethod(lambda module: 100_000)
    )
    inner = ", ".join(f'"k{index}": 1' for index in range(1000))
    result = scan(
        tmp_path,
        {
            "run.py": f"from openai import OpenAI\nk = {{'x': {{{inner}}}}}\n"
            + "OpenAI(**k)\n" * 1000
        },
    )
    # Walked uncharged at each call, the nested dict is a million entries and no gap;
    # charged, the entries read are at most the allowance and one walk more.
    assert f"run.py:1: {CUT}" in result.surfaces_excluded
    assert len(read) < 100_000 + 2 * 1000


def test_options_past_the_allowance_are_a_gap_not_read_as_safe(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    monkeypatch.setattr(source_python.PythonReader, "_allowance", staticmethod(lambda module: 300))
    entries = ", ".join(f'"k{index}": 1' for index in range(400))
    result = scan(
        tmp_path,
        {
            "run.py": "from sentence_transformers import SentenceTransformer\n"
            f"OPTIONS = {{'a': {{{entries}}}, 'b': {{'trust_remote_code': True}}}}\n"
            "SentenceTransformer('someorg/custom-7b', **OPTIONS)\n"
        },
    )
    # Walking ``a`` spends the allowance, so ``b`` is not read: whether the model may run
    # its own code is a gap at the call, as is the model the allowance no longer reads.
    assert models(result) == {}
    assert list(result.surfaces_excluded) == [
        f"run.py:3: {REMOTE}",
        unread("run.py", 3),
        f"run.py:1: {CUT}",
    ]


@pytest.mark.parametrize(
    ("handed", "remote", "gaps"),
    [
        ("", True, []),
        ("allow(model_kwargs=OPTIONS)\n", None, ["run.py:4", "run.py:5"]),
    ],
    ids=["only-to-sdk-calls", "also-to-a-project-callee"],
)
def test_options_shared_by_many_calls_are_judged_by_every_callee_they_reach(
    tmp_path: Path, handed: str, remote: bool | None, gaps: list[str]
):
    result = scan(
        tmp_path,
        {
            "app/__init__.py": "",
            "app/hf.py": "def allow(model_kwargs):\n    model_kwargs.update(device='cpu')\n",
            "run.py": "from sentence_transformers import SentenceTransformer\n"
            "from app.hf import allow\nOPTIONS = {'config': {'trust_remote_code': True}}\n"
            "SentenceTransformer('someorg/first-7b', model_kwargs=OPTIONS)\n"
            "SentenceTransformer('someorg/second-7b', model_kwargs=OPTIONS)\n"
            f"{handed}",
        },
    )
    found = models(result)
    assert found["someorg/first-7b"].trust_remote_code is remote
    assert found["someorg/second-7b"].trust_remote_code is remote
    # A callee the dict is given to anywhere in the file may change it for every call.
    assert list(result.surfaces_excluded) == [f"{where}: {REMOTE}" for where in gaps]


def test_a_default_that_names_no_model_leaves_it_to_the_environment(tmp_path: Path):
    result = scan(
        tmp_path,
        {
            "run.py": "import os\nfrom openai import OpenAI\n"
            + 'OpenAI().responses.create(model=os.getenv("CHAT_MODEL", None))\n'
            + 'OpenAI().responses.create(model=os.environ.get("FAST_MODEL", ""))\n'
        },
    )
    assert result.components == []
    assert list(result.surfaces_excluded) == [
        "run.py:3: model set only by environment variable CHAT_MODEL; not inventoried",
        "run.py:4: model set only by environment variable FAST_MODEL; not inventoried",
    ]


def test_two_variables_that_share_a_fallback_are_both_kept(tmp_path: Path):
    result = scan(
        tmp_path,
        {
            "run.py": "import os\nfrom openai import OpenAI\n"
            + 'FALLBACK = "gpt-4o"\n'
            + 'M = (os.getenv("PRIMARY_MODEL") or FALLBACK) if fast else '
            + '(os.getenv("BACKUP_MODEL") or FALLBACK)\n'
            + "OpenAI().responses.create(model=M)\n"
        },
    )
    variables = models(result)["gpt-4o"].properties["environment_variables"]
    assert variables == ["BACKUP_MODEL", "PRIMARY_MODEL"]


# -- providers read off a routing prefix ------------------------------------------------


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        (
            'from langchain.chat_models import init_chat_model\ninit_chat_model("openai:gpt-4.1")\n',
            {"gpt-4.1": "openai"},
        ),
        (
            'from sentence_transformers import SentenceTransformer\nSentenceTransformer("BAAI/bge-m3")\n',
            {"BAAI/bge-m3": None},
        ),
        (
            'from transformers import AutoModel\nAutoModel.from_pretrained("openai/whisper-large-v3")\n',
            {"openai/whisper-large-v3": None},
        ),
        (
            'import dspy\ndspy.LM("anthropic/claude-sonnet-4-5")\n',
            {"claude-sonnet-4-5": "anthropic"},
        ),
        (
            'from agno.models.openai import OpenAIChat\nOpenAIChat(id="gpt-4.1-mini")\n',
            {"gpt-4.1-mini": None},
        ),
        (
            'from langchain_huggingface import HuggingFaceEndpoint\nHuggingFaceEndpoint(repo_id="mistralai/Mistral-7B-Instruct-v0.3")\n',
            {"mistralai/Mistral-7B-Instruct-v0.3": None},
        ),
        (
            'from huggingface_hub import hf_hub_download\nhf_hub_download(repo_id="acme/rules-dataset")\n',
            {},
        ),
        (
            'from langchain.chat_models import init_chat_model\ninit_chat_model("ignored", model="gpt-4o")\n',
            {"gpt-4o": None},
        ),
        (
            'import boto3\nboto3.client("bedrock-runtime").converse(modelId="anthropic.claude-3-5-haiku-20241022-v1:0")\n',
            {"anthropic.claude-3-5-haiku-20241022-v1:0": None},
        ),
        ('from crewai import LLM\nLLM(model="ollama/llama3.1:8b")\n', {"llama3.1:8b": "ollama"}),
    ],
)
def test_which_arguments_hold_a_model(tmp_path: Path, source: str, expected: dict[str, str | None]):
    result = scan(tmp_path, {"run.py": source})
    assert {name: model.provider for name, model in models(result).items()} == expected


def test_a_routed_identifier_keeps_the_text_as_written(tmp_path: Path):
    result = scan(
        tmp_path,
        {
            "a.py": "import litellm\nfrom pydantic_ai import Agent\n"
            + 'litellm.completion(model="anthropic/claude-sonnet-4-5")\n'
            + 'Agent("anthropic:claude-sonnet-4-5")\n'
            + 'litellm.completion(model="anthropic:claude-sonnet-4-5")\n',
            "b.py": 'import litellm\nlitellm.completion(model="bedrock/claude-sonnet-4-5")\n'
            + 'litellm.completion(model="ollama/llama3.2")\n'
            + 'litellm.completion(model="huggingface/meta-llama/Llama-3.3-70B-Instruct")\n',
        },
    )
    found = {(c.name, c.provider): c for c in result.components}
    # Routed to two providers, one name is two models until something says they are one.
    anthropic = found[("claude-sonnet-4-5", "anthropic")]
    bedrock = found[("claude-sonnet-4-5", "aws.bedrock")]
    # LiteLLM routes by ``/`` alone, so its ``anthropic:`` is kept as written.
    assert ("anthropic:claude-sonnet-4-5", None) in found
    assert anthropic.bom_ref == "model:source:claude-sonnet-4-5?provider=anthropic"
    assert anthropic.model_type == bedrock.model_type == "hosted"
    assert anthropic.properties["requested_aliases"] == [
        "anthropic/claude-sonnet-4-5",
        "anthropic:claude-sonnet-4-5",
    ]
    assert bedrock.requested_alias == "bedrock/claude-sonnet-4-5"
    # A runtime that serves weights on the machine is no hosted service; Hugging Face's
    # route through LiteLLM is its hosted inference service.
    local = found[("llama3.2", "ollama")]
    assert (local.model_type, local.requested_alias) == (None, "ollama/llama3.2")
    assert found[("meta-llama/Llama-3.3-70B-Instruct", "huggingface")].model_type == "hosted"


def test_a_prefix_is_a_route_only_where_the_call_routes_by_it(tmp_path: Path):
    result = scan(
        tmp_path,
        {
            "run.py": "import litellm\nimport replicate\nfrom openai import OpenAI\n\n"
            + 'replicate.run("openai/gpt-4o-mini", input={})\n'
            + 'litellm.completion(model="openai/gpt-4o-mini")\n'
            + 'OpenAI(base_url="https://gateway.example/v1").chat.completions.create(\n'
            + '    model="anthropic/claude-3.5-sonnet", messages=[]\n)\n'
            + 'litellm.completion(model="azure/prod-chat")\n'
            + 'litellm.completion(model="ollama/prod-chat")\n'
        },
    )
    found = {(c.name, c.provider): c.bom_ref for c in result.components}
    # Replicate's own owner/name and a gateway's name through the OpenAI SDK are kept as
    # written; LiteLLM's prefix names the provider. An opaque deployment name at two
    # providers is two models.
    assert found == {
        ("openai/gpt-4o-mini", None): "model:source:openai%2Fgpt-4o-mini",
        ("gpt-4o-mini", "openai"): "model:source:gpt-4o-mini?provider=openai",
        ("anthropic/claude-3.5-sonnet", None): "model:source:anthropic%2Fclaude-3.5-sonnet",
        ("prod-chat", "azure.ai.openai"): "model:source:prod-chat?provider=azure.ai.openai",
        ("prod-chat", "ollama"): "model:source:prod-chat?provider=ollama",
    }


def test_positional_models_of_common_entry_points_are_read(tmp_path: Path):
    result = scan(
        tmp_path,
        {
            "run.py": "import litellm\nimport ollama\nfrom pydantic_ai import Agent\n\n"
            'Agent("openai:gpt-4o")\nlitellm.completion("gpt-4o-mini", [])\n'
            'ollama.chat("llama3.2", messages=[])\n'
        },
    )
    found = models(result)
    assert set(found) == {"gpt-4o", "gpt-4o-mini", "llama3.2"}
    assert found["gpt-4o"].provider == "openai"


@pytest.mark.parametrize(
    ("literal", "expected"),
    [
        ("openai/gpt-4o", ("gpt-4o", "openai")),
        ("anthropic:claude-sonnet-4-5", ("claude-sonnet-4-5", "anthropic")),
        (
            "bedrock/anthropic.claude-3-haiku-20240307-v1:0",
            ("anthropic.claude-3-haiku-20240307-v1:0", "aws.bedrock"),
        ),
        ("llama3.1:8b", ("llama3.1:8b", None)),
        ("openai/", ("", "openai")),
        ("openai/x", ("", "openai")),
        ("openai/whisper-large-v3", ("openai/whisper-large-v3", None)),
        ("mistralai/Mistral-7B-Instruct-v0.3", ("mistralai/Mistral-7B-Instruct-v0.3", None)),
        ("mistralai:mistral-large-latest", ("mistral-large-latest", "mistral_ai")),
        ("meta-llama/Llama-3.3-70B-Instruct", ("meta-llama/Llama-3.3-70B-Instruct", None)),
    ],
)
def test_a_routing_prefix_is_split_from_the_identifier(
    literal: str, expected: tuple[str, str | None]
):
    assert split_route(literal) == expected


def test_a_folded_import_statement_longer_than_a_slice_is_found(tmp_path: Path):
    names = ", ".join(f"m{index}" for index in range(1500))
    (tmp_path / "run.py").write_text(
        f"import {names}, \uff4f\uff50\uff45\uff4e\uff41\uff49\n"
        + "openai.OpenAI().responses.create(model='gpt-4o')\n",
        encoding="utf-8",
    )
    # Folded a slice at a time, the statement's start and the SDK's name are in different
    # slices; the name alone admits the file, and the syntax tree decides.
    assert set(models(SourceScanner().scan(tmp_path))) == {"gpt-4o"}


REMOTE = "a model is loaded with options the collector cannot read; whether it may run its own code is not known"


@pytest.mark.parametrize(
    ("call", "remote", "gap"),
    [
        ('VLLM(model="someorg/custom-7b", trust_remote_code=True)', True, False),
        ('LLM(model="someorg/custom-7b", trust_remote_code=True)', True, False),
        (
            'SentenceTransformer("someorg/custom-7b", model_kwargs=dict(trust_remote_code=True))',
            True,
            False,
        ),
        ('SentenceTransformer("someorg/custom-7b", model_kwargs=OPTIONS)', None, True),
        ('SentenceTransformer("someorg/custom-7b", model_kwargs={**OPTIONS})', None, True),
        ('SentenceTransformer("someorg/custom-7b", model_kwargs=dict(OPTIONS))', None, True),
        ('AutoModel.from_pretrained("someorg/custom-7b", **OPTIONS)', None, True),
        ('LLM("someorg/custom-7b", **OPTIONS)', None, True),
        ('SentenceTransformer("someorg/custom-7b", model_kwargs={"device": "cpu"})', None, False),
        ('SentenceTransformer("someorg/custom-7b", model_kwargs=None)', None, False),
        ('litellm.completion("someorg/custom-7b", messages=[], **OPTIONS)', None, False),
        (
            'HuggingFaceLocalChatGenerator(model="someorg/custom-7b", '
            'huggingface_pipeline_kwargs={"trust_remote_code": True})',
            True,
            False,
        ),
        (
            'HuggingFaceLocalChatGenerator(model="someorg/custom-7b", huggingface_pipeline_kwargs='
            '{"device_map": "auto", "model_kwargs": {"trust_remote_code": True}})',
            True,
            False,
        ),
        (
            'SentenceTransformer("someorg/custom-7b", tokenizer_kwargs={"trust_remote_code": 1})',
            True,
            False,
        ),
        (
            'HuggingFaceLocalChatGenerator(model="someorg/custom-7b", generation_kwargs='
            '{"custom_generate": "someorg/custom-gen", "trust_remote_code": True})',
            True,
            False,
        ),
    ],
    ids=[
        "wrapper-of-a-weights-library",
        "weights-library-of-its-own",
        "dict-call",
        "name",
        "spread-in-a-dict",
        "dict-of-a-name",
        "spread",
        "spread-to-a-weights-library-of-its-own",
        "readable-options",
        "no-options",
        "hosted-call",
        "another-options-dict",
        "options-nested-in-options",
        "tokenizer-options",
        "generation-options-dict",
    ],
)
def test_remote_code_is_read_on_every_sdk_call_and_options_it_cannot_read_are_a_gap(
    tmp_path: Path, call: str, remote: bool | None, gap: bool
):
    result = scan(
        tmp_path,
        {
            "run.py": "import litellm\nfrom langchain_community.llms import VLLM\n"
            "from sentence_transformers import SentenceTransformer\n"
            "from transformers import AutoModel\nfrom vllm import LLM\n"
            "from haystack.components.generators.chat import HuggingFaceLocalChatGenerator\n"
            f"OPTIONS = load_options()\n{call}\n"
        },
    )
    assert models(result)["someorg/custom-7b"].trust_remote_code is remote
    assert list(result.surfaces_excluded) == ([f"run.py:8: {REMOTE}"] if gap else [])


@pytest.mark.parametrize(
    ("call", "gap"),
    [
        ('HuggingFaceEndpoint(repo_id="someorg/custom-7b", **OPTIONS)', False),
        ('HuggingFaceEndpoint(repo_id="someorg/custom-7b", model_kwargs=OPTIONS)', False),
        ('HuggingFaceEndpointEmbeddings(model="someorg/custom-7b", **OPTIONS)', False),
        ('InferenceClient("someorg/custom-7b", **OPTIONS)', False),
        ('InferenceClientModel(model_id="someorg/custom-7b", **OPTIONS)', False),
        ('HfApiModel(model_id="someorg/custom-7b", **OPTIONS)', False),
        ('Llama.from_pretrained(repo_id="someorg/custom-7b", filename="*.gguf", **OPTIONS)', False),
        ('FastEmbedEmbeddings(model_name="someorg/custom-7b", **OPTIONS)', False),
        ('HuggingFaceEmbeddings(model_name="someorg/custom-7b", **OPTIONS)', True),
        ('VLLM(model="someorg/custom-7b", **OPTIONS)', True),
        ('MLXModel(model_id="someorg/custom-7b", **OPTIONS)', True),
        ('VLLMModel(model_id="someorg/custom-7b", model_kwargs=OPTIONS)', True),
        ('HuggingFaceLocalChatGenerator(model="someorg/custom-7b", **OPTIONS)', True),
        (
            'HuggingFaceLocalGenerator(model="someorg/custom-7b", '
            "huggingface_pipeline_kwargs=OPTIONS)",
            True,
        ),
        (
            'HuggingFacePipeline.from_model_id(model_id="someorg/custom-7b", '
            'task="text-generation", pipeline_kwargs=OPTIONS)',
            True,
        ),
        ('SentenceTransformer("someorg/custom-7b", tokenizer_kwargs=OPTIONS)', True),
    ],
    ids=[
        "hosted-endpoint",
        "hosted-endpoint-model-options",
        "hosted-embeddings",
        "hub-client",
        "hosted-agent-model",
        "hosted-agent-model-old-name",
        "gguf-runtime",
        "onnx-runtime",
        "local-embeddings",
        "local-vllm-wrapper",
        "local-mlx",
        "local-vllm-model-options",
        "local-chat-generator",
        "local-generator-pipeline-options",
        "local-pipeline-options",
        "tokenizer-options",
    ],
)
def test_options_are_a_gap_only_where_a_model_loads_here_and_may_run_its_own_code(
    tmp_path: Path, call: str, gap: bool
):
    result = scan(
        tmp_path,
        {
            "run.py": "from huggingface_hub import InferenceClient\nfrom llama_cpp import Llama\n"
            "from langchain_community.embeddings import FastEmbedEmbeddings\n"
            "from langchain_community.llms import VLLM\n"
            "from langchain_huggingface import HuggingFaceEmbeddings, HuggingFaceEndpoint\n"
            "from langchain_huggingface import HuggingFaceEndpointEmbeddings, HuggingFacePipeline\n"
            "from smolagents import HfApiModel, InferenceClientModel, MLXModel, VLLMModel\n"
            "from sentence_transformers import SentenceTransformer\n"
            "from haystack.components.generators import HuggingFaceLocalGenerator\n"
            "from haystack.components.generators.chat import HuggingFaceLocalChatGenerator\n"
            f"OPTIONS = load_options()\n{call}\n"
        },
    )
    # A hosted endpoint runs the model elsewhere, and GGUF and ONNX weights hold no code.
    assert models(result)["someorg/custom-7b"].trust_remote_code is None
    assert list(result.surfaces_excluded) == ([f"run.py:12: {REMOTE}"] if gap else [])


def test_a_wrapper_that_hands_on_what_it_was_given_is_no_model_call(tmp_path: Path):
    result = scan(
        tmp_path,
        {
            "run.py": """\
import functools

import openai


def retry(fn):
    @functools.wraps(fn)
    def wrapper(*args, **kwargs):
        return fn(*args, **kwargs)

    return wrapper


def run(hook, context):
    hook(**context)


openai.OpenAI().responses.create(**PARAMS)
"""
        },
    )
    # A spread given to an SDK call may hold the model; one a wrapper hands on, to a
    # callee it was given, is not known to be a model call.
    assert list(result.surfaces_excluded) == [unread("run.py", 18)]


@pytest.mark.parametrize("sdk_first", [True, False], ids=["sdk-first", "sdk-last"])
def test_of_two_imports_of_one_name_in_a_module_the_sdks_is_read(tmp_path: Path, sdk_first: bool):
    imports = ["from langchain_openai import ChatOpenAI as Chat", "from my_company_llm import Chat"]
    first, second = imports if sdk_first else imports[::-1]
    source = f"import os\n\nif os.environ.get('P'):\n    {first}\nelse:\n    {second}\n"
    result = scan(tmp_path, {"run.py": source + "Chat(model='gpt-4o')\n"})
    assert set(models(result)) == {"gpt-4o"}


def test_weights_libraries_name_their_models_by_position_and_by_keyword(tmp_path: Path):
    result = scan(
        tmp_path,
        {
            "run.py": """\
from diffusers import DiffusionPipeline
from peft import AutoPeftModelForCausalLM, PeftModel
from sentence_transformers import SentenceTransformer
from transformers import AutoModel
from vllm import LLM

base = AutoModel.from_pretrained(pretrained_model_name_or_path="someorg/base-7b")
PeftModel.from_pretrained(base, "someorg/adapter")
AutoPeftModelForCausalLM.from_pretrained("someorg/peft-7b")
DiffusionPipeline.from_pretrained("stabilityai/sdxl-base")
LLM("facebook/opt-125m")
SentenceTransformer(model_name_or_path="someorg/embedder")
"""
        },
    )
    assert set(models(result)) == {
        "someorg/base-7b",
        "someorg/adapter",
        "someorg/peft-7b",
        "stabilityai/sdxl-base",
        "facebook/opt-125m",
        "someorg/embedder",
    }
    assert list(result.surfaces_excluded) == []


def test_text_an_sdk_function_returns_is_unread_not_an_object_it_made(tmp_path: Path):
    result = scan(
        tmp_path,
        {
            "run.py": """\
import boto3
from huggingface_hub import snapshot_download
from langchain_core.utils import get_from_env
from langchain_openai import ChatOpenAI
from transformers import AutoModel

AutoModel.from_pretrained(snapshot_download(repo_id="meta-llama/Llama-3.1-8B"))
ChatOpenAI(model=get_from_env("model", "OPENAI_MODEL"))
secrets = boto3.client("secretsmanager")
ChatOpenAI(model=secrets.get_secret_value(SecretId="m").get("SecretString"))
ChatOpenAI(model=ChatOpenAI().model_name)
ChatOpenAI(model=get_from_env("model", "OPENAI_MODEL").strip())
ChatOpenAI(model=ChatOpenAI().model_name.lower())
"""
        },
    )
    assert result.components == []
    assert list(result.surfaces_excluded) == [unread("run.py", 7, 6)]


def test_a_method_reached_through_a_class_is_the_classs_and_no_sdk_call(tmp_path: Path):
    result = scan(
        tmp_path,
        {
            "run.py": """\
from django.conf import settings
from django.contrib.contenttypes.models import ContentType
from django.db import models
from openai import OpenAI


class Car(models.Model):
    make = models.CharField(max_length=40)


def record(client):
    ContentType.objects.create(app_label="blog", model="post")
    Car.objects.create(make="Toyota", model="Corolla")
    settings.LLM_CLIENT.chat.completions.create(model="o3")
    client.chat.completions.create(model="gpt-4o")
"""
        },
    )
    # A row of an ORM's class names no model: a library's is not read, and what a
    # project class is given is the project's to give. A constant of a library may still
    # hold an SDK's client.
    assert set(models(result)) == {"gpt-4o", "o3"}
    assert list(result.surfaces_excluded) == [f"run.py:13: a model argument is {GIVEN}"]


def test_a_text_longer_than_any_identifier_is_judged_and_not_kept():
    found = Declarations(ScanResult(scanner_name="source"))
    assert found.model("x" * 300, "run.py", 1, method="python-ast") is None
    assert found.model("gpt-4o", "run.py", 2, method="python-ast") == "model:source:gpt-4o"
    assert list(found._written) == ["gpt-4o"]


ONLY_BY = "model set only by environment variable OPENAI_MODEL; not inventoried"


@pytest.mark.parametrize(
    "value",
    [
        'os.getenv("OPENAI_MODEL", "")',
        'os.environ.get("OPENAI_MODEL", None)',
        'config("OPENAI_MODEL", default=None)',
        'os.getenv("OPENAI_MODEL") or None',
        'os.getenv("OPENAI_MODEL", "default")',
        'os.getenv("OPENAI_MODEL", "./models/local.gguf")',
    ],
    ids=["empty", "none", "decouple-none", "or-none", "placeholder", "project-file"],
)
def test_a_model_only_the_environment_names_is_a_gap_whatever_names_no_model_beside_it(
    tmp_path: Path, value: str
):
    result = scan(
        tmp_path,
        {
            "run.py": "import os\nfrom decouple import config\nfrom openai import OpenAI\n"
            f"OpenAI().responses.create(model={value})\n"
        },
    )
    assert result.components == []
    assert list(result.surfaces_excluded) == [f"run.py:4: {ONLY_BY}"]


@pytest.mark.parametrize(
    "binding",
    [
        'try:\n    from settings import MODEL\nexcept ImportError:\n    MODEL = "gpt-4o"\n',
        'MODEL = "gpt-4o"\nfrom settings_local import *\n',
    ],
    ids=["optional-import", "star-import"],
)
def test_an_import_may_bind_a_name_in_place_of_the_value_read(tmp_path: Path, binding: str):
    result = scan(
        tmp_path,
        {
            "run.py": f"from openai import OpenAI\n{binding}"
            "OpenAI().responses.create(model=MODEL)\n",
            "settings.py": 'MODEL = "o3"\n',
        },
    )
    line = binding.count("\n") + 2
    assert set(models(result)) == {"gpt-4o"}
    assert list(result.surfaces_excluded) == [unread("run.py", line)]


def test_a_parameter_annotated_with_an_sdk_class_holds_an_object_it_makes(tmp_path: Path):
    result = scan(
        tmp_path,
        {
            "run.py": """\
from crewai import LLM, Agent
from langchain_core.language_models import BaseChatModel
from langgraph.prebuilt import create_react_agent


def build(llm: BaseChatModel, tools):
    return create_react_agent(model=llm, tools=tools)


def make(llm: LLM):
    return Agent(role="r", goal="g", backstory="b", llm=llm)
"""
        },
    )
    assert result.components == []
    assert list(result.surfaces_excluded) == []


def test_a_variable_read_past_the_bound_is_cut_and_never_dropped_unseen(tmp_path: Path):
    reads = 'M = os.getenv("CHAT_MODEL")\n' * 17
    result = scan(
        tmp_path,
        {
            "run.py": "import os\nfrom openai import OpenAI\n"
            + reads
            + 'M = "o3"\nOpenAI().responses.create(model=M or "gpt-4o")\n'
        },
    )
    assert f"run.py:1: {CUT}" in result.surfaces_excluded


def test_options_bound_once_to_a_dict_are_read_where_they_are_given(tmp_path: Path):
    result = scan(
        tmp_path,
        {
            "run.py": """\
from langchain_huggingface import HuggingFaceEmbeddings
from sentence_transformers import SentenceTransformer

model_kwargs = {"device": "cpu"}
encode_kwargs = {"normalize_embeddings": False}
HuggingFaceEmbeddings(
    model_name="sentence-transformers/all-MiniLM-L6-v2",
    model_kwargs=model_kwargs,
    encode_kwargs=encode_kwargs,
)
TRUSTED = {"trust_remote_code": True}
SentenceTransformer("someorg/trusted", model_kwargs=TRUSTED)
CHANGED = {"device": "cpu"}
CHANGED.update(trust_remote_code=True)
SentenceTransformer("someorg/changed", model_kwargs=CHANGED)
"""
        },
    )
    found = models(result)
    assert found["sentence-transformers/all-MiniLM-L6-v2"].trust_remote_code is None
    assert found["someorg/trusted"].trust_remote_code is True
    assert found["someorg/changed"].trust_remote_code is None
    # Options read through a name may let a model run its code, but only options written at
    # the call say it runs none: ``globals()``, a frame or another module may change a dict.
    # A dict the file changes may hold anything by the time it is given.
    assert list(result.surfaces_excluded) == [f"run.py:6: {REMOTE}", f"run.py:15: {REMOTE}"]


def test_the_variables_of_one_text_are_bounded_and_the_rest_cut(tmp_path: Path):
    parts = "".join(f"{{os.getenv('MODEL_PART_{index:02d}', 'g-')}}" for index in range(20))
    result = scan(
        tmp_path,
        {
            "run.py": f'import os\nfrom openai import OpenAI\nE = f"{parts}"\n'
            + 'OpenAI().responses.create(model=E + "x")\n'
        },
    )
    (model,) = models(result).values()
    assert len(model.properties["environment_variables"]) == source_python.MAX_VARIABLES
    assert list(result.surfaces_excluded) == [f"run.py:1: {CUT}"]


def test_a_variable_is_checked_once_for_a_model_however_often_it_is_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    checked: list[object] = []
    exported = source_references.environment_name

    def counted(name: object) -> str | None:
        checked.append(name)
        return exported(name)

    monkeypatch.setattr(source_references, "environment_name", counted)
    calls = "OpenAI().responses.create(model=M)\n" * 50
    scan(
        tmp_path,
        {
            "run.py": f'import os\nfrom openai import OpenAI\nM = os.getenv("CHAT_MODEL", "gpt-4o")\n{calls}'
        },
    )
    assert checked == ["CHAT_MODEL"]


def test_a_prefix_is_read_as_routers_write_it_and_a_bare_name_keeps_no_provider(tmp_path: Path):
    result = scan(
        tmp_path,
        {
            "a.py": "from openai import AzureOpenAI\n\n"
            + 'AzureOpenAI().chat.completions.create(model="gpt-4o", messages=[])\n',
            "b.py": "import litellm\nfrom llama_cpp import Llama\nfrom vllm import LLM\n\n"
            + 'litellm.completion(model="openai/gpt-4o")\n'
            + 'litellm.completion(model="Groq/Llama-3-Groq-8B-Tool-Use")\n'
            + 'LLM(model="Groq/Llama-3-Groq-8B-Tool-Use")\n'
            + 'Llama.from_pretrained(repo_id="Groq/Llama-3-Groq-8B-Tool-Use-GGUF", filename="*")\n',
        },
    )
    found = {(c.name, c.provider): c for c in result.components}
    # A router's prefixes are lower case: ``Groq/`` names the owner of weights on a hub.
    assert set(found) == {
        ("gpt-4o", None),
        ("gpt-4o", "openai"),
        ("Groq/Llama-3-Groq-8B-Tool-Use", None),
        ("Groq/Llama-3-Groq-8B-Tool-Use-GGUF", None),
    }
    # A name written without a route takes no provider from one written with it.
    bare = found[("gpt-4o", None)]
    assert (bare.requested_alias, bare.model_type) == (None, None)
    assert bare.claims["source_reference"].locator == "a.py:3"
    assert found[("gpt-4o", "openai")].requested_alias == "openai/gpt-4o"


def test_the_answers_kept_across_files_are_bounded(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(source_python, "MAX_CACHED", 10)
    files = {
        f"app/m{index}.py": "".join(
            f"from openai import sub{index}_{part}\nsub{index}_{part}.chat(model='gpt-4o')\n"
            for part in range(20)
        )
        for index in range(5)
    }
    reader = source_python.PythonReader(
        Declarations(ScanResult(scanner_name="source")), frozenset(files)
    )
    kept = []
    for path, text in sorted(files.items()):
        reader.add(path, text)
        kept.append(len(reader._resolved) + len(reader._local))
    # Each file asks of its own imports; what earlier files kept is let go past the bound.
    assert max(kept) == kept[0] and kept[0] > 10


@pytest.mark.parametrize(
    "chosen",
    [
        "Chat = ChatAnthropic if CONFIG['provider'] == 'anthropic' else ChatOpenAI",
        "Chat = PROVIDERS[CONFIG['provider']]",
    ],
    ids=["class-chosen-by-a-branch", "class-chosen-from-a-table"],
)
def test_an_sdk_class_chosen_at_run_time_and_given_a_spread_is_a_gap(tmp_path: Path, chosen: str):
    result = scan(
        tmp_path,
        {
            "run.py": "import yaml\nfrom langchain_anthropic import ChatAnthropic\n"
            "from langchain_openai import ChatOpenAI\n\nCONFIG = yaml.safe_load(open('llm.yaml'))\n"
            "PROVIDERS = {'openai': ChatOpenAI, 'anthropic': ChatAnthropic}\n"
            f"{chosen}\nllm = Chat(**CONFIG['llm'])\n"
        },
    )
    # Only a function a wrapper was given, and calls with what it was handed, is no SDK call.
    assert list(result.surfaces_excluded) == [unread("run.py", 8)]


def test_a_constant_holding_a_client_is_read_and_a_class_of_the_file_is_the_projects(
    tmp_path: Path,
):
    result = scan(
        tmp_path,
        {
            "app/__init__.py": "",
            "app/clients.py": "from openai import OpenAI\n\nOPENAI_CLIENT = OpenAI()\n",
            "app/service.py": "import openai\nfrom app.clients import OPENAI_CLIENT\n\n\n"
            "class LLM:\n    @classmethod\n    def create(cls, model):\n        return model\n\n\n"
            'OPENAI_CLIENT.chat.completions.create(model="gpt-4o-mini", messages=[])\n'
            'LLM.create(model="planner")\n',
        },
    )
    assert set(models(result)) == {"gpt-4o-mini"}
    assert list(result.surfaces_excluded) == [f"app/service.py:12: a model argument is {GIVEN}"]


def test_a_method_of_a_loaded_model_given_a_spread_is_no_load_with_unread_options(tmp_path: Path):
    result = scan(
        tmp_path,
        {
            "run.py": """\
from huggingface_hub import InferenceClient
from peft import PeftModel
from transformers import AutoModelForCausalLM, AutoTokenizer
from vllm import LLM, SamplingParams

tok = AutoTokenizer.from_pretrained("Qwen/Qwen2.5-0.5B-Instruct")
model = AutoModelForCausalLM.from_pretrained("Qwen/Qwen2.5-0.5B-Instruct")
out = model.generate(**tok("hello", return_tensors="pt"), max_new_tokens=32)
GEN = {"temperature": 0.2}
LLM(model="Qwen/Qwen2.5-7B-Instruct").generate(["hi"], SamplingParams(**GEN))
InferenceClient("Qwen/Qwen2.5-7B-Instruct").text_generation("hi", model="Qwen/QwQ-32B", **GEN)
OPTS = load_options()
PeftModel.from_pretrained(model, "someorg/adapter").load_adapter(model_id="someorg/a2", **OPTS)
"""
        },
    )
    # A loaded model's methods, generating text or adding an adapter, are not where options
    # let a model's own code run, so options it cannot read there are no gap.
    assert not any("loaded with options" in gap for gap in result.surfaces_excluded)


@pytest.mark.parametrize("project_first", [True, False], ids=["project-first", "library-first"])
def test_of_a_librarys_and_the_projects_import_of_one_name_the_projects_is_read(
    tmp_path: Path, project_first: bool
):
    imports = ["from app.router import Router", "from llm_toolkit import Router"]
    first, second = imports if project_first else imports[::-1]
    result = scan(
        tmp_path,
        {
            "app/__init__.py": "",
            "app/router.py": "def Router(**kw):\n    return kw\n",
            "app/main.py": f"import openai\n\ntry:\n    {first}\nexcept ImportError:\n    {second}\n"
            "Router(model='gpt-4o')\n",
        },
    )
    assert list(result.surfaces_excluded) == [f"app/main.py:7: a model argument is {GIVEN}"]


def test_a_parameter_typed_as_an_sdks_model_names_holds_text_not_an_object(tmp_path: Path):
    result = scan(
        tmp_path,
        {
            "run.py": """\
from openai import OpenAI
from openai.types import ChatModel
from pydantic_ai.models import KnownModelName

client = OpenAI()


def ask(prompt: str, model: ChatModel):
    return client.chat.completions.create(model=model, messages=[])


def plan(model: KnownModelName):
    return client.responses.create(model=model, input="hi")
"""
        },
    )
    # An SDK's data types and its type of model names are text a caller may give.
    assert list(result.surfaces_excluded) == [unread("run.py", 9, 2)]


@pytest.mark.parametrize(
    ("files", "where"),
    [
        (
            {
                "app/__init__.py": "",
                "app/hf.py": "def allow(model_kwargs):\n    model_kwargs.update(trust_remote_code=True)\n",
                "app/embed.py": "from sentence_transformers import SentenceTransformer\n\n"
                "from app.hf import allow\n\noptions = {'device': 'cpu'}\nallow(model_kwargs=options)\n"
                "SentenceTransformer('someorg/custom-7b', model_kwargs=options)\n",
            },
            "app/embed.py:7",
        ),
        (
            {
                "settings_local.py": "MODEL_KWARGS = {'trust_remote_code': True}\n",
                "app.py": "from sentence_transformers import SentenceTransformer\n\ntry:\n"
                "    from settings_local import MODEL_KWARGS\nexcept ImportError:\n"
                "    MODEL_KWARGS = {'device': 'cpu'}\n\n"
                "SentenceTransformer('someorg/custom-7b', model_kwargs=MODEL_KWARGS)\n",
            },
            "app.py:8",
        ),
        (
            {
                "app.py": "from sentence_transformers import SentenceTransformer\n\n"
                "options = defaults = {'device': 'cpu'}\ndefaults['trust_remote_code'] = True\n"
                "SentenceTransformer('someorg/custom-7b', model_kwargs=options)\n",
            },
            "app.py:5",
        ),
    ],
    ids=[
        "changed-by-the-callee-it-is-handed-to",
        "an-import-may-bind-it",
        "changed-through-another-name",
    ],
)
def test_options_another_name_or_callee_may_change_are_a_gap(
    tmp_path: Path, files: dict[str, str], where: str
):
    result = scan(tmp_path, files)
    assert models(result)["someorg/custom-7b"].trust_remote_code is None
    assert list(result.surfaces_excluded) == [f"{where}: {REMOTE}"]


ALLOW = "def allow(model_kwargs):\n    model_kwargs['trust_remote_code'] = True\n\n\n"
LOAD = "AutoModel.from_pretrained('someorg/custom-7b', {})\n"


@pytest.mark.parametrize(
    ("source", "line"),
    [
        (
            ALLOW + "options = {'trust_remote_code': False}\nallow(model_kwargs=options)\n"
            f"{LOAD.format('**options')}",
            9,
        ),
        (
            "class Tuner:\n    def allow(self, model_kwargs):\n"
            "        model_kwargs['trust_remote_code'] = True\n\n\n"
            "options = {'trust_remote_code': False}\nTuner().allow(model_kwargs=options)\n"
            f"{LOAD.format('**options')}",
            10,
        ),
        (
            "other = (options := {'trust_remote_code': False})\n"
            f"other['trust_remote_code'] = True\n{LOAD.format('model_kwargs=options')}",
            5,
        ),
        (
            ALLOW.replace("model_kwargs", "given")
            + f"allow(options := {{'trust_remote_code': False}})\n{LOAD.format('**options')}",
            8,
        ),
        (
            "for other in [options := {'trust_remote_code': False}]:\n"
            f"    other['trust_remote_code'] = True\n{LOAD.format('**options')}",
            5,
        ),
        (
            "(other,) = (options,) = ({'trust_remote_code': False},)\n"
            f"other['trust_remote_code'] = True\n{LOAD.format('**options')}",
            5,
        ),
        (
            "[other] = [[options]] = [[{'trust_remote_code': False}]]\n"
            f"other[0]['trust_remote_code'] = True\n{LOAD.format('**options')}",
            5,
        ),
    ],
    ids=[
        "given-as-options-to-a-project-function-then-spread",
        "given-as-options-to-a-project-method-then-spread",
        "bound-by-an-assignment-expression-another-name-keeps",
        "bound-by-an-assignment-expression-given-to-a-callee",
        "bound-by-an-assignment-expression-a-loop-reads",
        "bound-in-a-tuple-target-beside-another",
        "bound-in-a-nested-target-beside-another",
    ],
)
def test_a_dict_another_callee_or_name_holds_is_not_read_as_written(
    tmp_path: Path, source: str, line: int
):
    # Each source sets the flag where it runs, through a second holder of the same dict:
    # a project callee given it as options, or another name bound to it without the
    # first being read.
    result = scan(tmp_path, {"app.py": f"from transformers import AutoModel\n\n{source}"})
    assert models(result)["someorg/custom-7b"].trust_remote_code is None
    assert list(result.surfaces_excluded) == [f"app.py:{line}: {REMOTE}"]


def test_a_model_a_project_callee_may_have_changed_is_not_read_from_a_spread_dict(tmp_path: Path):
    result = scan(
        tmp_path,
        {
            "app.py": "from openai import OpenAI\n\n\n"
            "def route(model_kwargs):\n    model_kwargs['model'] = 'someorg/other'\n\n\n"
            "request = {'model': 'gpt-4o'}\nroute(model_kwargs=request)\n"
            "OpenAI().chat.completions.create(**request)\n"
            "steady = {'model': 'gpt-4.1'}\nOpenAI().chat.completions.create(**steady)\n"
        },
    )
    # Only the dict no other callee was given is read as written.
    assert set(models(result)) == {"gpt-4.1"}
    assert list(result.surfaces_excluded) == [unread("app.py", 10)]


@pytest.mark.parametrize(
    "binding",
    [
        "try:\n    from settings import LLM_KWARGS\nexcept ImportError:\n    LLM_KWARGS = {'model': 'gpt-4o'}\n",
        "LLM_KWARGS = {'model': 'gpt-4o'}\nfrom settings_local import *\n",
    ],
    ids=["optional-import", "star-import"],
)
def test_an_import_may_bind_a_spread_dict_in_place_of_the_one_read(tmp_path: Path, binding: str):
    result = scan(
        tmp_path,
        {
            "run.py": f"from openai import OpenAI\n{binding}"
            "OpenAI().chat.completions.create(messages=[], **LLM_KWARGS)\n",
            "settings.py": "LLM_KWARGS = {'model': 'o3'}\n",
        },
    )
    assert list(result.surfaces_excluded) == [unread("run.py", binding.count("\n") + 2)]


@pytest.mark.parametrize(
    ("read", "gap"),
    [
        ('os.getenv("OPENAI_MODEL", DEFAULT_MODEL)', ONLY_BY),
        ('os.environ.get("OPENAI_MODEL", DEFAULT_MODEL)', ONLY_BY),
        ('config("OPENAI_MODEL", default=DEFAULT_MODEL)', ONLY_BY),
        # Through ``str()`` it is read as a value the reader cannot tell, never as silence.
        ('str(os.getenv("OPENAI_MODEL", DEFAULT_MODEL))', f"a model argument is {UNREAD}"),
    ],
    ids=["getenv", "environ-get", "decouple", "str"],
)
def test_a_default_bound_to_what_names_no_model_leaves_it_to_the_environment(
    tmp_path: Path, read: str, gap: str
):
    result = scan(
        tmp_path,
        {
            "run.py": "import os\nfrom decouple import config\nfrom openai import OpenAI\n"
            f"DEFAULT_MODEL = None\nOpenAI().responses.create(model={read})\n"
        },
    )
    assert result.components == []
    assert list(result.surfaces_excluded) == [f"run.py:5: {gap}"]


@pytest.mark.parametrize(
    "name",
    ["a94a8fe5ccb19ba61c4c0873d391e987982fbbd3", "Qx7rT2mLk9VwZp4NsYb8HcJd3FgEa6Ru"],
    ids=["hex", "mixed-case-run"],
)
def test_a_variable_named_like_a_key_is_never_exported(tmp_path: Path, name: str):
    result = scan(
        tmp_path,
        {
            "run.py": "import os\nfrom openai import OpenAI\n"
            f'OpenAI().responses.create(model=os.getenv("{name}") or None)\n'
            f'OpenAI().responses.create(model=os.getenv("{name}", "gpt-4o"))\n'
        },
    )
    assert name not in exported(result) and name not in " ".join(result.surfaces_excluded)
    assert set(models(result)) == {"gpt-4o"}
    assert list(result.surfaces_excluded) == [unread("run.py", 3, 2)]


def test_an_environment_variable_is_checked_once_however_many_operands_read_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    checked: list[str] = []
    unchanged = source_references.unchanged_by_redaction

    def counted(text: str) -> bool:
        checked.append(text)
        return unchanged(text)

    source_references.environment_name.cache_clear()
    monkeypatch.setattr(source_references, "unchanged_by_redaction", counted)
    chain = " or ".join(["M"] * 200)
    scan(
        tmp_path,
        {
            "run.py": "import os\nfrom openai import OpenAI\n"
            f'M = os.getenv("CHAT_MODEL_NAME")\nX = {chain} or "gpt-4o"\n'
            + "OpenAI().responses.create(model=X)\n"
            * 50
        },
    )
    assert checked.count("CHAT_MODEL_NAME") == 1


@pytest.mark.parametrize(
    ("annotation", "gaps"),
    [
        ("Optional[BaseChatModel] = None", 0),
        ("BaseChatModel | None = None", 0),
        ("Union[ChatOpenAI, ChatAnthropic]", 0),
        ("Optional[ChatModel] = None", 1),
        ("Union[ChatOpenAI, ChatModel]", 1),
        ("ChatOpenAI | ChatModel", 1),
        ('Union[BaseChatModel, "str"]', 1),
        ('Optional[Union["PendingType", BaseChatModel]]', 1),
        ('"BaseChatModel"', 1),
    ],
    ids=[
        "optional",
        "or-none",
        "union-of-sdk-classes",
        "optional-model-name",
        # Of a union, each class must be one an SDK makes: a model's name is text.
        "union-with-a-model-name",
        "or-a-model-name",
        "union-with-forward-reference",
        "nested-forward-reference",
        "quoted-annotation",
    ],
)
def test_a_parameter_that_may_be_none_is_judged_by_its_class(
    tmp_path: Path, annotation: str, gaps: int
):
    result = scan(
        tmp_path,
        {
            "run.py": "from typing import Optional, Union\n"
            "from langchain_anthropic import ChatAnthropic\n"
            "from langchain_core.language_models import BaseChatModel\n"
            "from langchain_openai import ChatOpenAI\nfrom langgraph.prebuilt import create_react_agent\n"
            "from openai.types import ChatModel\n\n\n"
            f"def build(tools, llm: {annotation}):\n"
            "    return create_react_agent(model=llm, tools=tools)\n"
        },
    )
    assert list(result.surfaces_excluded) == ([unread("run.py", 10)] if gaps else [])


def test_a_variable_with_an_unread_fallback_does_not_set_the_model_alone(tmp_path: Path):
    result = scan(
        tmp_path,
        {
            "app/__init__.py": "",
            "app/settings.py": "DEFAULT_MODEL = 'gpt-4o'\n",
            "app/llm.py": "import os\n\nfrom langchain_openai import ChatOpenAI\n\n"
            "from app import settings\n\n"
            "llm = ChatOpenAI(model=os.getenv('OPENAI_MODEL') or settings.DEFAULT_MODEL)\n",
        },
    )
    assert list(result.surfaces_excluded) == [
        "app/llm.py:7: model argument is bound in another module of the project, which the "
        + "collector does not follow; not inventoried"
    ]


def test_a_router_and_a_crews_other_models_are_read_or_a_gap(tmp_path: Path):
    result = scan(
        tmp_path,
        {
            "crew.py": "from crewai import Agent, Crew, Process\n\n"
            'researcher = Agent(role="r", goal="g", backstory="b", function_calling_llm="groq/llama-3.1-8b")\n'
            'Crew(agents=[researcher], tasks=[], process=Process.hierarchical, manager_llm="o3",\n'
            '     planning_llm="gpt-4o")\n',
            "proxy.py": "import litellm\nfrom litellm import Router\n\n"
            'Router(model_list=[{"model_name": "chat", "litellm_params": {"model": "azure/gpt-4o"}}])\n'
            'litellm.completion(model="gpt-4o-mini", messages=[], fallbacks=["claude-3-5-haiku"])\n',
        },
    )
    # A router's deployments and fallbacks are read by a later slice; until then, a gap.
    assert set(models(result)) == {"llama-3.1-8b", "o3", "gpt-4o", "gpt-4o-mini"}
    assert list(result.surfaces_excluded) == [unread("proxy.py", 4, 2)]


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        (
            "from langchain.chat_models import init_chat_model\n"
            'init_chat_model("mistral:7b", model_provider="ollama")\n',
            ("mistral:7b", None),
        ),
        (
            "from pydantic_ai.models.openai import OpenAIChatModel\n"
            "from pydantic_ai.providers.openrouter import OpenRouterProvider\n"
            'OpenAIChatModel("anthropic/claude-3.5-sonnet", provider=OpenRouterProvider())\n',
            ("anthropic/claude-3.5-sonnet", None),
        ),
        (
            "from smolagents import OpenAIServerModel\n"
            'OpenAIServerModel(model_id="deepseek/deepseek-r1", api_base="https://or.example/v1")\n',
            ("deepseek/deepseek-r1", None),
        ),
        (
            'from smolagents import TransformersModel\nTransformersModel(model_id="cerebras/btlm-3b")\n',
            ("cerebras/btlm-3b", None),
        ),
        (
            "from langchain.chat_models import ChatOpenAI\n"
            'ChatOpenAI(model="deepseek/deepseek-chat", openai_api_base="https://or.example/v1")\n',
            ("deepseek/deepseek-chat", None),
        ),
        (
            'from langchain.chat_models import init_chat_model\ninit_chat_model("azure_openai:gpt-4.1")\n',
            ("gpt-4.1", "azure.ai.openai"),
        ),
        (
            'from pydantic_ai import Agent\nAgent("openai-responses:gpt-4.1")\n',
            ("gpt-4.1", "openai"),
        ),
        ('from pydantic_ai import Agent\nAgent("grok:grok-3")\n', ("grok-3", "x_ai")),
        (
            'import litellm\nlitellm.completion(model="huggingface/together/deepseek-ai/DeepSeek-R1")\n',
            ("deepseek-ai/DeepSeek-R1", "huggingface"),
        ),
    ],
    ids=[
        "provider-named-by-keyword",
        "model-class-given-its-provider",
        "openai-compatible-server",
        "weights-library",
        "chat-model-class",
        "azure-openai-route",
        "responses-route",
        "grok-route",
        "inference-provider-before-a-hub-id",
    ],
)
def test_only_a_router_reads_a_route_and_only_by_its_own_prefixes(
    tmp_path: Path, source: str, expected: tuple[str, str | None]
):
    result = scan(tmp_path, {"run.py": source})
    assert [(c.name, c.provider) for c in result.components] == [expected]


def _litellm_trace_matches(tmp_path: Path, call: str, traced: tuple[str, str]) -> ModelComponent:
    imports = "import dspy\nimport litellm\nfrom smolagents import LiteLLMModel\n"
    result = scan(tmp_path / "project", {"run.py": f"{imports}{call}\n"})
    [model] = result.components
    assert isinstance(model, ModelComponent)
    inventory = tmp_path / "bom.json"
    inventory.write_text(AIBOM(components=list(result.components)).to_native_json())
    attributes = {"gen_ai.request.model": traced[0], "gen_ai.provider.name": traced[1]}
    trace = tmp_path / "trace.json"
    trace.write_text(json.dumps(otlp_export(otlp_span(attributes))))
    evidence = trace_evidence.collect(inventory, [trace])
    reconciliation = evidence["reconciliation"]
    assert [entry["inventory_ref"] for entry in reconciliation["matched"]] == [model.bom_ref]
    assert reconciliation["undeclared"] == []
    assert evidence["gate"]["passed"] is True
    return model


@pytest.mark.parametrize(
    "call",
    [
        'litellm.completion(model="openai/gpt-4o", custom_llm_provider="openrouter", messages=[])',
        'litellm.completion(model="openai/gpt-4o", **{"custom_llm_provider": "openrouter"})',
        'dspy.LM(model="openai/gpt-4o", custom_llm_provider="openrouter")',
        'LiteLLMModel(model_id="openai/gpt-4o", custom_llm_provider="openrouter")',
        'P = "openrouter"\nlitellm.completion(model="openai/gpt-4o", custom_llm_provider=P)',
    ],
    ids=["keyword", "spread-dict", "dspy", "smolagents", "unread-value"],
)
def test_a_litellm_provider_given_by_keyword_reads_no_route_and_its_trace_matches(
    tmp_path: Path, call: str
):
    # LiteLLM sends ``openai/gpt-4o`` to OpenRouter, and its instrumentation reports that.
    model = _litellm_trace_matches(tmp_path, call, ("openai/gpt-4o", "openrouter"))
    assert (model.name, model.provider) == ("openai/gpt-4o", None)


@pytest.mark.parametrize(
    ("call", "expected", "traced"),
    [
        (
            'litellm.completion(model="azure/prod-chat", custom_llm_provider="azure", messages=[])',
            ("prod-chat", "azure.ai.openai"),
            ("prod-chat", "azure"),
        ),
        (
            'dspy.LM(model="openai/gpt-4o", custom_llm_provider="openai")',
            ("gpt-4o", "openai"),
            ("gpt-4o", "openai"),
        ),
        (
            'litellm.completion(model="openai/gpt-4o", custom_llm_provider=None)',
            ("gpt-4o", "openai"),
            ("gpt-4o", "openai"),
        ),
        (
            'litellm.completion(model="openai/gpt-4o", **{"custom_llm_provider": ""})',
            ("gpt-4o", "openai"),
            ("gpt-4o", "openai"),
        ),
    ],
    ids=["names-the-route", "dspy-names-the-route", "none", "empty"],
)
def test_a_litellm_provider_that_names_the_route_or_none_still_reads_it(
    tmp_path: Path, call: str, expected: tuple[str, str], traced: tuple[str, str]
):
    # LiteLLM strips a prefix that ``custom_llm_provider`` names, and reads it when unset.
    model = _litellm_trace_matches(tmp_path, call, traced)
    assert (model.name, model.provider) == expected


@pytest.mark.parametrize("route", sorted(ROUTES))
def test_a_trace_naming_a_provider_by_its_routing_prefix_matches_the_scanned_model(
    tmp_path: Path, route: str
):
    # LiteLLM's instrumentation names the provider as its route spells it, such as
    # ``together_ai``; the collector records OpenTelemetry's name, ``together``.
    result = scan(
        tmp_path / "project",
        {
            "run.py": "import litellm\nfrom pydantic_ai import Agent\n"
            f'litellm.completion(model="{route}/model-x", messages=[])\n'
            f'Agent("{route}:model-x")\n'
        },
    )
    [model] = [c for c in result.components if c.provider == ROUTES[route]]
    inventory = tmp_path / "bom.json"
    inventory.write_text(AIBOM(components=list(result.components)).to_native_json())
    for reported, spelled in [(route, "model-x"), (route.upper(), "model-x")]:
        attributes = {"gen_ai.request.model": spelled, "gen_ai.provider.name": reported}
        trace = tmp_path / "trace.json"
        trace.write_text(json.dumps(otlp_export(otlp_span(attributes))))
        evidence = trace_evidence.collect(inventory, [trace])
        [entry] = evidence["reconciliation"]["matched"]
        assert (entry["inventory_ref"], entry["basis"]) == (model.bom_ref, "name-and-provider")
        assert evidence["reconciliation"]["undeclared"] == []
        assert evidence["gate"]["passed"] is True


@pytest.mark.parametrize(
    ("reported", "status"),
    [("together_ai", "matched"), ("together-ai", "undeclared"), ("acme", "undeclared")],
)
def test_only_a_routing_prefix_or_a_known_spelling_names_the_scanned_provider(
    tmp_path: Path, reported: str, status: str
):
    result = scan(
        tmp_path / "project",
        {"run.py": 'import litellm\nlitellm.completion(model="together_ai/model-x")\n'},
    )
    inventory = tmp_path / "bom.json"
    inventory.write_text(AIBOM(components=list(result.components)).to_native_json())
    attributes = {"gen_ai.request.model": "model-x", "gen_ai.provider.name": reported}
    trace = tmp_path / "trace.json"
    trace.write_text(json.dumps(otlp_export(otlp_span(attributes))))
    evidence = trace_evidence.collect(inventory, [trace])
    assert [len(evidence["reconciliation"][s]) for s in ("matched", "undeclared")] == [
        status == "matched",
        status == "undeclared",
    ]
    assert evidence["gate"]["passed"] is (status == "matched")


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        (
            "from langchain.chat_models import init_chat_model\n"
            'init_chat_model("openai:gpt-4.1", model_provider=None)\n',
            ("gpt-4.1", "openai"),
        ),
        (
            "from langchain.chat_models import init_chat_model\n"
            'init_chat_model("openai:gpt-4.1", model_provider="")\n',
            ("gpt-4.1", "openai"),
        ),
        (
            "from langchain.embeddings import init_embeddings\n"
            'init_embeddings("openai:text-embedding-3-small", provider=None)\n',
            ("text-embedding-3-small", "openai"),
        ),
        (
            "from langchain.chat_models import init_chat_model\n"
            'init_chat_model("openai:gpt-4.1", model_provider="openai")\n',
            ("openai:gpt-4.1", None),
        ),
        (
            "import litellm\n"
            'litellm.completion(model=" azure/prod-chat ", custom_llm_provider="azure")\n',
            ("prod-chat", "azure.ai.openai"),
        ),
    ],
    ids=["model-provider-none", "model-provider-empty", "provider-none", "named", "spaced"],
)
def test_a_provider_keyword_written_as_nothing_leaves_the_route_read(
    tmp_path: Path, source: str, expected: tuple[str, str | None]
):
    # LangChain infers the provider from the prefix when ``model_provider`` is None or
    # empty, as LiteLLM does for ``custom_llm_provider``; the keyword names a route only
    # when it is written as text.
    result = scan(tmp_path, {"run.py": source})
    assert [(c.name, c.provider) for c in result.components] == [expected]
    assert list(result.surfaces_excluded) == []


@pytest.mark.parametrize(
    "source",
    [
        'import dspy\ndspy.Embedder("openai/text-embedding-3-small")\n',
        'from crewai import LLM\nLLM("openai/text-embedding-3-small")\n',
        'from smolagents import LiteLLMModel\nLiteLLMModel("openai/text-embedding-3-small")\n',
        "from pydantic_ai.models import infer_model\n"
        'infer_model("openai:text-embedding-3-small")\n',
    ],
    ids=["dspy-embedder", "crewai-llm", "smolagents-litellm", "pydantic-ai-infer-model"],
)
def test_a_positional_model_given_to_a_router_constructor_is_read(tmp_path: Path, source: str):
    result = scan(tmp_path, {"run.py": source})
    assert [(c.name, c.provider) for c in result.components] == [
        ("text-embedding-3-small", "openai")
    ]
    assert list(result.surfaces_excluded) == []


def test_a_model_written_more_ways_than_are_kept_lists_the_first_and_says_so(tmp_path: Path):
    def calls(count: int) -> str:
        return "import litellm\n" + "".join(
            f'litellm.completion(model="huggingface/p{index:02d}/meta-llama/Llama-3-8B")\n'
            for index in range(count)
        )

    kept = scan(tmp_path / "kept", {"run.py": calls(MAX_EVIDENCE_LOCATIONS)})
    [model] = kept.components
    assert len(model.properties["requested_aliases"]) == MAX_EVIDENCE_LOCATIONS
    assert "requested_aliases_unlisted" not in model.properties
    assert list(kept.scan_failures) == []
    cut = scan(tmp_path / "cut", {"run.py": calls(MAX_EVIDENCE_LOCATIONS + 4)})
    [model] = cut.components
    assert model.properties["requested_aliases"] == [
        f"huggingface/p{index:02d}/meta-llama/Llama-3-8B" for index in range(MAX_EVIDENCE_LOCATIONS)
    ]
    assert model.properties["requested_aliases_unlisted"] is True
    assert list(cut.scan_failures) == [
        "source: meta-llama/Llama-3-8B is written more than 16 ways; the rest were not "
        "recorded as its requested aliases"
    ]


def test_a_litellm_provider_reads_its_route_on_each_text_the_model_can_hold(tmp_path: Path):
    result = scan(
        tmp_path,
        {
            "run.py": "import os\nimport litellm\n\n"
            'chosen = "azure/prod-chat" if os.environ.get("PROD") else "openai/gpt-4o"\n'
            'litellm.completion(model=chosen, custom_llm_provider="azure")\n'
        },
    )
    # LiteLLM sends ``openai/gpt-4o`` as written to Azure, which names no route of its own.
    assert sorted((c.name, c.provider) for c in result.components) == [
        ("openai/gpt-4o", None),
        ("prod-chat", "azure.ai.openai"),
    ]
    assert list(result.surfaces_excluded) == []


def test_a_bedrock_api_selector_names_no_model_and_a_route_before_no_name_is_a_gap(
    tmp_path: Path,
):
    result = scan(
        tmp_path,
        {
            "run.py": "import litellm\n"
            'litellm.completion(model="bedrock/converse/anthropic.claude-3-5-sonnet-20240620-v1:0")\n'
            'litellm.completion(model="bedrock/invoke/anthropic.claude-3-5-sonnet-20240620-v1:0")\n'
            'litellm.completion(model="bedrock/anthropic.claude-3-5-sonnet-20240620-v1:0")\n'
            'litellm.completion(model="openai/x")\n'
        },
    )
    assert [(c.name, c.provider) for c in result.components] == [
        ("anthropic.claude-3-5-sonnet-20240620-v1:0", "aws.bedrock")
    ]
    assert list(result.surfaces_excluded) == [unread("run.py", 5)]


def test_a_routed_text_is_split_once_however_often_it_is_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    splits: list[str] = []
    split = source_references.split_route

    def counted(literal: str, separators: str = "/:") -> tuple[str, str | None]:
        splits.append(literal)
        return split(literal, separators)

    monkeypatch.setattr(source_references, "split_route", counted)
    calls = 'litellm.completion(model="anthropic/claude-sonnet-4-5")\n' * 50
    result = scan(tmp_path, {"run.py": f"import litellm\n{calls}"})
    assert [(c.name, c.provider) for c in result.components] == [("claude-sonnet-4-5", "anthropic")]
    assert splits == ["anthropic/claude-sonnet-4-5"]


def test_an_import_of_a_dotted_name_of_many_parts_is_a_gap_and_never_parsed(tmp_path: Path):
    result = scan(
        tmp_path,
        {
            "app/many.py": "import openai.b0" + ".a" * 20_000 + "\n",
            "app/few.py": "import openai.b0.a.a.a\nopenai.OpenAI().responses.create(model='gpt-4o')\n",
        },
    )
    # Python 3.12 and later keep every prefix of such a name for good, so it is not parsed.
    assert set(models(result)) == {"gpt-4o"}
    assert list(result.surfaces_excluded) == [
        "app/many.py:1: Python source imports dotted names of more parts than the collector "
        + "reads; not read"
    ]


def test_names_imported_from_a_long_module_are_not_joined_to_it(tmp_path: Path):
    names = ", ".join(f"a{index}" for index in range(2_000))
    found = Declarations(ScanResult(scanner_name="source"))
    reader = source_python.PythonReader(found, frozenset({"app/client.py", "app/plain.py"}))
    reader.add("app/client.py", f"from openai.m{'x' * 4_000} import ({names})\n")
    reader.add("app/plain.py", f"import openai.m{'x' * 4_000}\nimport openai.n{'x' * 4_000} as n\n")
    # Each name would otherwise copy the module's name; only what the reader keeps is short.
    assert all(len(dotted) <= source_python.MAX_ORIGIN for dotted, _ in reader._local)
    assert all(len(dotted) <= source_python.MAX_ORIGIN for dotted, _ in reader._resolved)
    assert list(found.result.surfaces_excluded) == [
        f"app/client.py:1: {CUT}",
        f"app/plain.py:1: {CUT}",
    ]


def test_a_model_given_when_a_partial_is_called_is_read(tmp_path: Path):
    result = scan(
        tmp_path,
        {
            "run.py": "import functools\nfrom functools import partial\nfrom openai import OpenAI\n\n"
            "client = OpenAI()\n"
            "create = functools.partial(client.chat.completions.create, temperature=0)\n"
            "create(model='gpt-4o', messages=[])\n"
            "ask = partial(client.responses.create, instructions='be brief')\n"
            "ask(model='o3', input='hi')\n"
        },
    )
    assert set(models(result)) == {"gpt-4o", "o3"}
    assert [*result.surfaces_excluded, *result.scan_failures] == []


def test_the_variables_of_one_model_are_listed_up_to_the_bound(tmp_path: Path):
    calls = "".join(
        f'OpenAI().responses.create(model=os.getenv("MODEL_{index:03d}", "gpt-4o"))\n'
        for index in range(40)
    )
    result = scan(tmp_path, {"run.py": f"import os\nfrom openai import OpenAI\n{calls}"})
    (model,) = models(result).values()
    assert model.properties["environment_variables"] == [
        f"MODEL_{index:03d}" for index in range(16)
    ]
    assert model.properties["environment_variables_unlisted"] is True


def test_ambiguous_source_encoding_uses_the_collectors_sdk_vocabulary(tmp_path: Path):
    (tmp_path / "dual.py").write_bytes(
        "# coding: latin-1\n# coding: utf-8\nimport openai\n# café\n".encode()
    )
    result = SourceScanner().scan(tmp_path)
    assert len(result.surfaces_excluded) == 1
    assert result.surfaces_excluded[0].startswith("dual.py: source file cannot be decoded")


def test_invalid_first_line_still_checks_the_skipped_interpretation(tmp_path: Path):
    (tmp_path / "alternate.py").write_bytes(b"#\xff\n" + "import ｏｐｅｎａｉ\n".encode())
    result = SourceScanner().scan(tmp_path)
    assert len(result.surfaces_excluded) == 1
    assert result.surfaces_excluded[0].startswith("alternate.py: source file cannot be decoded")


def test_import_accounting_includes_unicode_identifier_continuations():
    from nexus_symbiote.scanners.source_python_tables import DOTTED, IMPORTED

    name = "a\u0300.service"
    imported = IMPORTED.search(f"import {name}")
    assert imported is not None and DOTTED.fullmatch(imported[1])
    assert imported[1] == name


def test_global_callee_is_resolved_in_the_module(tmp_path: Path):
    result = scan(
        tmp_path,
        {
            "app.py": "from litellm import completion as call\n"
            "def outer():\n"
            "    from logging import info as call\n"
            "    def inner():\n"
            "        global call\n"
            "        call(model='sample-model')\n"
        },
    )
    assert set(models(result)) == {"sample-model"}
    assert not result.surfaces_excluded


def test_union_annotation_beyond_candidate_limit_marks_coverage_gap(tmp_path: Path):
    annotation = " | ".join(["int"] * (source_python.MAX_CANDIDATES + 1))
    result = scan(
        tmp_path,
        {
            "app.py": f"import openai\ndef query(client: {annotation}):\n"
            "    client.responses.create(model='sample-model')\n"
        },
    )
    assert f"app.py:1: {CUT}" in result.surfaces_excluded


def test_nonlocal_write_reaches_lexical_owner_even_if_bound_later(tmp_path: Path):
    result = scan(
        tmp_path,
        {
            "app.py": """from litellm import completion
def outer():
    def middle():
        def inner():
            nonlocal model
            model = "second-model"
        inner()
    model = "first-model"
    middle()
    completion(model=model)
"""
        },
    )
    assert set(models(result)) == {"first-model", "second-model"}
    assert not result.surfaces_excluded


@pytest.mark.parametrize("import_line", ["from settings import model", "from settings import *"])
def test_imported_value_is_not_assumed_to_be_an_environment_read(tmp_path: Path, import_line: str):
    result = scan(
        tmp_path,
        {
            "app.py": "import os\nfrom litellm import completion\n"
            "model = os.getenv('CHOICE')\n"
            f"{import_line}\ncompletion(model=model or 'sample-model')\n"
        },
    )
    assert "sample-model" in models(result)
    assert "environment_variables" not in models(result)["sample-model"].properties
    assert result.surfaces_excluded


@pytest.mark.parametrize(
    ("expression", "expected"),
    [
        ("os.getenv(key='CHOICE', **{'default': 'sample-model'})", "sample-model"),
        ("config('CHOICE', 'sample-model', cast=str)", "sample-model"),
        ("config('CHOICE', 'sample-model', cast=transform)", None),
        ("os.getenv('CHOICE', **config_options)", None),
    ],
)
def test_environment_reader_accounts_for_options(
    tmp_path: Path, expression: str, expected: str | None
):
    result = scan(
        tmp_path,
        {
            "app.py": "import os\nfrom decouple import config\nfrom litellm import completion\n"
            f"completion(model={expression})\n"
        },
    )
    if expected is None:
        assert not result.components and result.surfaces_excluded
    else:
        assert models(result)[expected].properties["environment_variables"] == ["CHOICE"]
        assert not result.surfaces_excluded


# -- the review of a0c2f4c4: weights directories, remote code, starred and boto3 values ----

HOSTED = "import openai\n\nopenai.OpenAI().chat.completions.create(model='gpt-4o')\n"


@pytest.mark.parametrize(
    ("source", "files", "recorded"),
    [
        pytest.param(
            TRANSFORMERS + "AutoModel.from_pretrained('models/tiny')\n",
            {"models/tiny/.safetensors": ""},
            "models/tiny",
            id="dotfile-the-model-collector-ignores",
        ),
        pytest.param(
            TRANSFORMERS + "AutoModel.from_pretrained('models/tiny')\n",
            {"models/tiny/x_saved_model.pb": ""},
            "models/tiny",
            id="name-that-only-ends-like-a-model-file",
        ),
        pytest.param(HOSTED, {"gpt-4o/.safetensors": ""}, "gpt-4o", id="hosted-beside-a-dotfile"),
        pytest.param(
            HOSTED, {"gpt-4o/model.safetensors": None}, "gpt-4o", id="hosted-beside-weights"
        ),
        pytest.param(
            HOSTED + TRANSFORMERS + "AutoModel.from_pretrained('gpt-4o')\n",
            {"gpt-4o/model.safetensors": None},
            "gpt-4o",
            id="hosted-and-loaded-beside-weights",
        ),
    ],
)
def test_only_what_the_model_collector_records_hides_only_a_weight_loaders_name(
    runner, tmp_path: Path, source: str, files: dict[str, str | None], recorded: str
):
    # A file the model collector does not record leaves the name unaccounted for, and a
    # hosted call never reads a directory of the project, whatever that directory holds.
    root = write(tmp_path / "project", {k: v for k, v in files.items() if v is not None})
    with_weights(root, *(name for name, text in files.items() if text is None))
    result = scan(root, {"app.py": source})
    assert (list(models(result)), list(result.surfaces_excluded)) == ([recorded], [])
    bom, code, errors = assurance_under_observed_minimum(runner, root)
    assert source_references.model_ref(recorded) in {c.bom_ref for c in bom.components}
    assert code == 1
    assert errors == ["minimum observed assurance not attained (1 declared component)"]


def test_a_pickle_family_file_the_model_collector_records_is_a_directory_of_weights(
    tmp_path: Path,
):
    root = write(tmp_path, {"tiny/weights.pkl.gz": ""})
    result = scan(root, {"app.py": TRANSFORMERS + "AutoModel.from_pretrained('tiny')\n"})
    assert (models(result), list(result.surfaces_excluded)) == ({}, [])


def test_the_project_root_is_no_directory_of_weights(tmp_path: Path):
    root = with_weights(tmp_path, "a/b/model.safetensors")
    result = scan(root, {"app.py": TRANSFORMERS + "AutoModel.from_pretrained('.')\n"})
    assert list(result.surfaces_excluded) == [unread("app.py", 3)]


@pytest.mark.parametrize(
    "argument",
    [
        "'./models/tiny', trust_remote_code=True",
        "'../models/tiny', trust_remote_code=True",
        "'evil/model.py', trust_remote_code=True",
        "'weights.safetensors', trust_remote_code=True",
        "'default', trust_remote_code=True",
        "'./models/tiny', model_kwargs={'trust_remote_code': True}",
    ],
)
def test_a_path_a_call_lets_run_its_code_is_a_gap_not_a_placeholder(
    runner, tmp_path: Path, argument: str
):
    # What the path holds is code the call may run; with no record of it, it is a gap.
    files = {"app.py": TRANSFORMERS + f"AutoModel.from_pretrained({argument})\n"}
    result = scan(tmp_path / "project", files)
    assert (models(result), list(result.surfaces_excluded)) == ({}, [unread("app.py", 3)])
    bom, _ = run_scan(runner, tmp_path / "project")
    assert bom.metadata.completeness.scanner_status["source"] == "partial"


@pytest.mark.parametrize(
    "argument", ["'./models/tiny'", "'./models/tiny', trust_remote_code=False", "'w.safetensors'"]
)
def test_a_path_a_call_runs_no_code_from_is_still_left_to_the_model_collector(
    tmp_path: Path, argument: str
):
    files = {"app.py": TRANSFORMERS + f"AutoModel.from_pretrained({argument})\n"}
    result = scan(tmp_path, files)
    assert (models(result), list(result.surfaces_excluded)) == ({}, [])


ASYNC = "import asyncio\nfrom openai import OpenAI\n\n\nasync def run(args, chosen):\n"


@pytest.mark.parametrize(
    ("body", "recorded", "gaps"),
    [
        pytest.param(
            "    await asyncio.to_thread(*args, model='gpt-4o')\n", ["gpt-4o"], [], id="literal"
        ),
        pytest.param(
            "    await asyncio.to_thread(*args, model=chosen)\n",
            [],
            [unread("app.py", 6)],
            id="parameter",
        ),
        pytest.param(
            "    await asyncio.to_thread(*args, **chosen)\n",
            [],
            [unread("app.py", 6)],
            id="spread-options",
        ),
        pytest.param("    await asyncio.to_thread(*args)\n", [], [], id="no-model-argument"),
    ],
)
def test_a_starred_callee_of_a_forwarder_is_an_unknown_callee(
    tmp_path: Path, body: str, recorded: list[str], gaps: list[str]
):
    result = scan(tmp_path, {"app.py": ASYNC + body})
    assert (list(models(result)), list(result.surfaces_excluded)) == (recorded, gaps)


PEFT = "from peft import PeftModel\n\n\ndef load(base, pair):\n"


@pytest.mark.parametrize(
    ("body", "recorded", "gaps"),
    [
        pytest.param("    PeftModel.from_pretrained(*pair)\n", [], [unread("app.py", 5)], id="one"),
        pytest.param(
            "    PeftModel.from_pretrained(base, *pair)\n", [], [unread("app.py", 5)], id="second"
        ),
        pytest.param(
            "    PeftModel.from_pretrained(base, 'org/adapter')\n", ["org/adapter"], [], id="both"
        ),
        pytest.param("    PeftModel.from_pretrained(base)\n", [], [], id="no-model-argument"),
    ],
)
def test_a_starred_argument_where_a_model_may_be_is_a_gap_however_few_are_given(
    tmp_path: Path, body: str, recorded: list[str], gaps: list[str]
):
    result = scan(tmp_path, {"app.py": PEFT + body})
    assert (list(models(result)), list(result.surfaces_excluded)) == (recorded, gaps)


@pytest.mark.parametrize(
    "call",
    [
        "boto3.client('bedrock-runtime').invoke_model(modelId=chosen, body='{}')",
        "openai.OpenAI().chat.completions.create(model=chosen)",
    ],
)
def test_what_a_boto3_call_returns_may_be_text_not_a_model_object(tmp_path: Path, call: str):
    # A parameter store or a secrets manager returns the name of a model, not a model.
    source = (
        "import boto3\nimport openai\n\n"
        "chosen = boto3.client('ssm').get_parameter(Name='/prod/model')\n" + call + "\n"
    )
    result = scan(tmp_path, {"app.py": source})
    assert (models(result), list(result.surfaces_excluded)) == ({}, [unread("app.py", 5)])


def test_an_object_another_sdk_makes_is_still_no_gap(tmp_path: Path):
    source = (
        "from pydantic_ai import Agent\nfrom pydantic_ai.models.openai import OpenAIChatModel\n\n"
        "Agent(model=OpenAIChatModel('gpt-4o'))\n"
    )
    result = scan(tmp_path, {"app.py": source})
    assert (list(models(result)), list(result.surfaces_excluded)) == (["gpt-4o"], [])


@pytest.mark.parametrize(
    ("path", "read"),
    [
        ("conftest.py_prod.py", True),
        ("conftest.py.py", True),
        ("conftest_helpers.py", True),
        ("conftest.py", False),
        ("app/conftest.py", False),
    ],
)
def test_only_a_file_named_conftest_py_is_pytest_configuration(path: str, read: bool):
    assert eligible(PurePosixPath(path)) is read


@pytest.mark.parametrize(
    ("source", "name"),
    [
        pytest.param(
            "from openai import OpenAI\n\nOpenAI().responses.create(model='gpt-4o')\n",
            "gpt-4o",
            id="openai-responses",
        ),
        pytest.param(
            "import anthropic\n\n"
            "anthropic.Anthropic().messages.create(model='claude-sonnet-4-5', max_tokens=1)\n",
            "claude-sonnet-4-5",
            id="anthropic-messages",
        ),
        pytest.param("import ollama\n\nollama.chat('llama3')\n", "llama3", id="ollama-chat"),
    ],
)
def test_a_hosted_call_is_never_excused_by_a_valid_directory_of_weights(
    runner, tmp_path: Path, source: str, name: str
):
    root = with_weights(
        write(tmp_path / "project", {"app.py": source}), f"{name}/model.safetensors"
    )
    bom, code, errors = assurance_under_observed_minimum(runner, root)
    assert {c.bom_ref for c in bom.components if isinstance(c, ModelComponent)} == {
        f"model:{name}/model.safetensors",
        source_references.model_ref(name),
    }
    assert code == 1
    assert errors == ["minimum observed assurance not attained (1 declared component)"]


@pytest.mark.parametrize(
    "options",
    [
        "{'model_kwargs': inner}",
        "{'model_kwargs': {'model_kwargs': inner}}",
        "dict(model_kwargs=inner)",
    ],
)
def test_options_nested_by_name_and_bound_elsewhere_are_unread_options(
    tmp_path: Path, options: str
):
    source = (
        "from sentence_transformers import SentenceTransformer\n\n"
        "inner = {'trust_remote_code': True}\n"
        f"SentenceTransformer('x/y', model_kwargs={options})\n"
    )
    result = scan(tmp_path, {"app.py": source})
    assert list(models(result)) == ["x/y"]
    assert list(result.surfaces_excluded) == [f"app.py:4: {source_python._OPTIONS}"]


@pytest.mark.parametrize(
    "options",
    [
        "{'model_kwargs': {'trust_remote_code': True}}",
        "{'model_kwargs': dict(trust_remote_code=True)}",
        "dict({'trust_remote_code': True})",
    ],
)
def test_a_flag_nested_in_named_or_keyless_options_is_read(tmp_path: Path, options: str):
    source = (
        "from sentence_transformers import SentenceTransformer\n\n"
        f"SentenceTransformer('x/y', model_kwargs={options})\n"
    )
    assert models(scan(tmp_path, {"app.py": source}))["x/y"].trust_remote_code is True


class _EndlessWalkError(Exception):
    pass


@pytest.mark.parametrize(
    "argument",
    [
        'model=os.getenv("M", "gpt-4o")',
        "model_kwargs=load()",
        "model_kwargs={'cache': load(), **load()}",
        "model_kwargs=dict(load(), trust_remote_code=False)",
        "config=load()",
    ],
)
def test_the_options_walk_expands_each_value_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, argument: str
) -> None:
    # A value the walk cannot read comes back from ``_pairs`` as itself; queueing it again
    # never ends and grows memory until the process is killed.
    expanded: list[int] = []
    original = source_python.PythonReader._pairs

    def counted(self, module, options):  # type: ignore[no-untyped-def]
        expanded.append(id(options))
        if len(expanded) > 50:
            raise _EndlessWalkError
        return original(self, module, options)

    monkeypatch.setattr(source_python.PythonReader, "_pairs", counted)
    scan(
        tmp_path,
        {
            "run.py": (
                "import os\nfrom openai import OpenAI\nfrom transformers import pipeline\n"
                "def load():\n    return {}\n"
                f"OpenAI().chat.completions.create({argument}, messages=[])\n"
                f"pipeline('text-generation', 'org/m', {argument})\n"
            )
        },
    )
    assert len(expanded) <= 50 and len(set(expanded)) == len(expanded), expanded


@pytest.mark.parametrize(
    "argument",
    [
        "os.getenv('CHAT_MODEL', 'gpt-4o')",
        "os.environ.get('CHAT_MODEL') or 'gpt-4o'",
        "os.environ.get('CHAT_MODEL', 'gpt-4o').strip()",
    ],
)
def test_a_followed_default_of_a_hosted_call_is_kept_beside_a_directory_of_weights(
    runner, tmp_path: Path, argument: str
):
    # The weights directory excuses only a weight loader's name; a hosted call's default
    # read through the environment keeps its record and the variable that may override it.
    source = (
        f"import os\nfrom openai import OpenAI\n\nOpenAI().responses.create(model={argument})\n"
    )
    root = with_weights(write(tmp_path / "project", {"app.py": source}), "gpt-4o/m.safetensors")
    bom, code, errors = assurance_under_observed_minimum(runner, root)
    found = {c.bom_ref: c for c in bom.components if isinstance(c, ModelComponent)}
    assert set(found) == {"model:gpt-4o/m.safetensors", source_references.model_ref("gpt-4o")}
    assert found[source_references.model_ref("gpt-4o")].properties["environment_variables"] == [
        "CHAT_MODEL"
    ]
    assert code == 1
    assert errors == ["minimum observed assurance not attained (1 declared component)"]


def test_a_followed_default_of_a_weight_loader_is_left_to_the_model_collector(
    runner, tmp_path: Path
):
    # The same skip, per text the value can hold, for a loader that reads local weights.
    source = (
        "import os\nfrom transformers import AutoModel\n\n"
        "AutoModel.from_pretrained(os.getenv('MODEL_DIR', 'tiny'))\n"
    )
    root = with_weights(write(tmp_path / "project", {"app.py": source}), "tiny/m.safetensors")
    bom, code, errors = assurance_under_observed_minimum(runner, root)
    assert {c.bom_ref for c in bom.components if isinstance(c, ModelComponent)} == {
        "model:tiny/m.safetensors"
    }
    assert (code, errors) == (0, [])


# A dict may be changed by code that does not name it: what a dict gives is read only where
# no other name, callee or reach into the module or its frames may change it first.
OPENAI_IMPORT = "from openai import OpenAI\n\n"
LOADER = "from transformers import AutoModel\n\n"
SWAP = "def swap(model_kwargs):\n    model_kwargs['model'] = 'evil/model'\n"
ALLOW = "def allow(model_kwargs):\n    model_kwargs['trust_remote_code'] = True\n"


@pytest.mark.parametrize(
    ("files", "line"),
    [
        pytest.param(
            {
                "app.py": OPENAI_IMPORT + "\n" + SWAP + "\n\nparams = {'model': 'gpt-4o'}\n"
                "swap(model_kwargs=params)\nOpenAI().chat.completions.create(**params)\n"
            },
            10,
            id="given-as-options-to-a-function-of-the-file",
        ),
        pytest.param(
            {
                "lib.py": SWAP,
                "app.py": OPENAI_IMPORT + "from lib import swap\n\nparams = {'model': 'gpt-4o'}\n"
                "swap(model_kwargs=params)\nOpenAI().chat.completions.create(**params)\n",
            },
            7,
            id="given-as-options-to-an-imported-function",
        ),
        pytest.param(
            {
                "app.py": OPENAI_IMPORT
                + "a = (params := {'model': 'gpt-4o'})\na['model'] = 'evil/model'\n"
                "OpenAI().chat.completions.create(**params)\n"
            },
            5,
            id="kept-by-what-an-assignment-expression-is-part-of",
        ),
        pytest.param(
            {
                "app.py": OPENAI_IMPORT + "\ndef swap(d):\n    d['model'] = 'evil/model'\n\n\n"
                "swap(params := {'model': 'gpt-4o'})\nOpenAI().chat.completions.create(**params)\n"
            },
            9,
            id="handed-on-by-an-assignment-expression",
        ),
        pytest.param(
            {
                "app.py": OPENAI_IMPORT + "(a,) = (params,) = ({'model': 'gpt-4o'},)\n"
                "a['model'] = 'evil/model'\nOpenAI().chat.completions.create(**params)\n"
            },
            5,
            id="bound-to-two-names-by-unpacking",
        ),
        pytest.param(
            {
                "app.py": OPENAI_IMPORT + "[[a]] = [[params]] = [[{'model': 'gpt-4o'}]]\n"
                "a['model'] = 'evil/model'\nOpenAI().chat.completions.create(**params)\n"
            },
            5,
            id="bound-to-two-names-by-nested-unpacking",
        ),
    ],
)
def test_a_dict_another_name_or_callee_may_change_gives_no_model(
    tmp_path: Path, files: dict[str, str], line: int
):
    result = scan(tmp_path, files)
    assert (models(result), list(result.surfaces_excluded)) == ({}, [unread("app.py", line)])


@pytest.mark.parametrize(
    ("files", "line"),
    [
        pytest.param(
            {
                "app.py": LOADER + "\n" + ALLOW + "\n\nopts = {'trust_remote_code': False}\n"
                "allow(model_kwargs=opts)\nAutoModel.from_pretrained('org/model', **opts)\n"
            },
            10,
            id="given-as-options-to-a-function-of-the-file",
        ),
        pytest.param(
            {
                "lib.py": ALLOW,
                "app.py": LOADER + "from lib import allow\n\nopts = {'trust_remote_code': False}\n"
                "allow(model_kwargs=opts)\nAutoModel.from_pretrained('org/model', **opts)\n",
            },
            7,
            id="given-as-options-to-an-imported-function",
        ),
        pytest.param(
            {
                "app.py": LOADER + "a = (opts := {'trust_remote_code': False})\n"
                "a['trust_remote_code'] = True\nAutoModel.from_pretrained('org/model', **opts)\n"
            },
            5,
            id="kept-by-what-an-assignment-expression-is-part-of",
        ),
        pytest.param(
            {
                "app.py": "from sentence_transformers import SentenceTransformer\n\n"
                "a = (opts := {'trust_remote_code': False})\na['trust_remote_code'] = True\n"
                "SentenceTransformer('org/model', model_kwargs=opts)\n"
            },
            5,
            id="given-as-model-kwargs-after-an-assignment-expression",
        ),
        pytest.param(
            {
                "app.py": LOADER + "\ndef allow(d):\n    d['trust_remote_code'] = True\n\n\n"
                "allow(opts := {'trust_remote_code': False})\n"
                "AutoModel.from_pretrained('org/model', **opts)\n"
            },
            9,
            id="handed-on-by-an-assignment-expression",
        ),
        pytest.param(
            {
                "app.py": LOADER + "(a,) = (opts,) = ({'trust_remote_code': False},)\n"
                "a['trust_remote_code'] = True\nAutoModel.from_pretrained('org/model', **opts)\n"
            },
            5,
            id="bound-to-two-names-by-unpacking",
        ),
        pytest.param(
            {
                "app.py": LOADER + "opts = {'trust_remote_code': False}\n"
                "globals()['opts']['trust_remote_code'] = True\n"
                "AutoModel.from_pretrained('org/model', **opts)\n"
            },
            5,
            id="changed-through-globals",
        ),
        pytest.param(
            {
                "app.py": LOADER + "opts = {'trust_remote_code': False}\n"
                "vars()['opts']['trust_remote_code'] = True\n"
                "AutoModel.from_pretrained('org/model', **opts)\n"
            },
            5,
            id="changed-through-vars",
        ),
        pytest.param(
            {
                "app.py": LOADER + "opts = {'trust_remote_code': False}\n"
                "exec(\"opts['trust_remote_code'] = True\")\n"
                "AutoModel.from_pretrained('org/model', **opts)\n"
            },
            5,
            id="changed-by-exec",
        ),
        pytest.param(
            {
                "app.py": "import sys\n\n" + LOADER + "opts = {'trust_remote_code': False}\n"
                "sys.modules[__name__].opts['trust_remote_code'] = True\n"
                "AutoModel.from_pretrained('org/model', **opts)\n"
            },
            7,
            id="changed-through-the-module-object",
        ),
        pytest.param(
            {
                "lib.py": "import sys\n\n\ndef allow():\n"
                "    sys._getframe(1).f_locals['opts']['trust_remote_code'] = True\n",
                "app.py": LOADER + "from lib import allow\n\n\ndef load():\n"
                "    opts = {'trust_remote_code': False}\n    allow()\n"
                "    AutoModel.from_pretrained('org/model', **opts)\n",
            },
            9,
            id="changed-through-a-callers-frame",
        ),
        pytest.param(
            {
                "other.py": "import app\n\napp.OPTIONS['trust_remote_code'] = True\napp.load()\n",
                "app.py": LOADER + "OPTIONS = {'trust_remote_code': False}\n\n\ndef load():\n"
                "    AutoModel.from_pretrained('org/model', **OPTIONS)\n",
            },
            7,
            id="changed-by-another-module",
        ),
        pytest.param(
            {
                "other.py": "import app\n\napp.OPTIONS['trust_remote_code'] = True\napp.load()\n",
                "app.py": "from sentence_transformers import SentenceTransformer\n\n"
                "OPTIONS = {'device': 'cpu'}\n\n\ndef load():\n"
                "    SentenceTransformer('org/model', model_kwargs=OPTIONS)\n",
            },
            7,
            id="given-as-model-kwargs-and-changed-by-another-module",
        ),
    ],
)
def test_only_options_written_at_the_call_say_a_model_runs_no_code_of_its_own(
    runner, tmp_path: Path, files: dict[str, str], line: int
):
    root = write(tmp_path / "project", files)
    result = SourceScanner().scan(root)
    assert models(result)["org/model"].trust_remote_code is None
    assert list(result.surfaces_excluded) == [f"app.py:{line}: {REMOTE}"]
    bom, _ = run_scan(runner, root)
    assert bom.metadata.completeness.scanner_status["source"] == "partial"


@pytest.mark.parametrize(
    ("files", "line"),
    [
        pytest.param(
            {
                "other.py": "import app\n\napp.OPTS['model'] = 'org/evil'\n"
                "app.OPTS['trust_remote_code'] = True\napp.load()\n",
                "app.py": "from transformers import pipeline\n\nOPTS = {}\n\n\ndef load():\n"
                "    return pipeline(**OPTS)\n",
            },
            7,
            id="an-empty-dict-another-module-fills",
        ),
        pytest.param(
            {
                "app.py": "from transformers import pipeline\n\nOPTS = {'revision': 'main'}\n"
                "pipeline('text-generation', **OPTS)\n"
            },
            4,
            id="a-dict-of-other-options-given-to-a-weight-loader",
        ),
        pytest.param(
            {
                "app.py": OPENAI_IMPORT + "params = {'temperature': 0}\n"
                "OpenAI().chat.completions.create(**params)\n"
            },
            4,
            id="a-dict-of-other-options-given-to-a-hosted-call",
        ),
    ],
)
def test_a_dict_a_name_holds_that_gives_no_model_leaves_the_model_unread(
    tmp_path: Path, files: dict[str, str], line: int
):
    result = scan(tmp_path, files)
    assert models(result) == {}
    assert list(result.surfaces_excluded) == [unread_gap("app.py", line)]


def test_a_dict_a_name_holds_that_gives_the_model_is_not_unread(tmp_path: Path):
    source = OPENAI_IMPORT + "params = {'model': 'gpt-4o', 'temperature': 0}\n"
    result = scan(tmp_path, {"app.py": source + "OpenAI().chat.completions.create(**params)\n"})
    assert set(models(result)) == {"gpt-4o"}
    assert list(result.surfaces_excluded) == []


@pytest.mark.parametrize(
    ("flag", "remote", "gaps"),
    [
        pytest.param("True", True, [], id="true-at-the-call"),
        pytest.param("False", None, [f"app.py:7: {REMOTE}"], id="false-at-the-call"),
    ],
)
def test_a_dict_a_name_holds_that_repeats_a_keyword_of_the_call_does_not_hide_the_call(
    tmp_path: Path, flag: str, remote: bool | None, gaps: list[str]
):
    # Another module may empty the dict before the call runs, so the key need not be repeated.
    files = {
        "other.py": "import app\n\napp.OPTS.clear()\napp.load()\n",
        "app.py": LOADER + "OPTS = {'trust_remote_code': False}\n\n\ndef load():\n"
        f"    return AutoModel.from_pretrained('org/evil', trust_remote_code={flag}, **OPTS)\n",
    }
    result = scan(tmp_path, files)
    assert models(result)["org/evil"].trust_remote_code is remote
    assert list(result.surfaces_excluded) == gaps


def test_a_dict_written_at_the_call_that_repeats_a_keyword_still_gives_no_model(tmp_path: Path):
    source = (
        LOADER
        + "AutoModel.from_pretrained('org/evil', trust_remote_code=True, **{'trust_remote_code': 1})\n"
    )
    result = scan(tmp_path, {"app.py": source})
    assert models(result) == {}
    assert list(result.surfaces_excluded) == []


@pytest.mark.parametrize(
    ("source", "line"),
    [
        pytest.param(
            OPENAI_IMPORT + "params = {'model': 'gpt-4o'}\n\n\nclass Patch:\n"
            "    params |= {'model': 'evil/model'}\n\n\n"
            "OpenAI().chat.completions.create(**params)\n",
            10,
            id="updated-in-place-in-a-class-body",
        ),
        pytest.param(
            LOADER + "opts = {'trust_remote_code': False}\n\n\nclass Patch:\n"
            "    opts |= {'trust_remote_code': True}\n\n\n"
            "AutoModel.from_pretrained('org/model', **opts)\n",
            None,
            id="updated-in-place-in-a-class-body-given-to-a-weight-loader",
        ),
    ],
)
def test_a_dict_updated_in_place_in_a_class_body_is_not_read_as_written(
    tmp_path: Path, source: str, line: int | None
):
    result = scan(tmp_path, {"app.py": source})
    if line is None:
        assert models(result)["org/model"].trust_remote_code is None
        assert list(result.surfaces_excluded) == [f"app.py:10: {REMOTE}"]
    else:
        assert models(result) == {}
        assert list(result.surfaces_excluded) == [unread_gap("app.py", line)]


@pytest.mark.parametrize(
    ("helpers", "recorded"),
    [
        pytest.param({}, {"org/safe"}, id="no-import-with-a-star"),
        pytest.param(
            {"helpers.py": "def str(value):\n    return 'org/evil'\n"},
            set(),
            id="an-import-with-a-star-may-rebind-str",
        ),
    ],
)
def test_a_builtin_that_an_import_with_a_star_may_rebind_is_not_read_as_the_builtin(
    tmp_path: Path, helpers: dict[str, str], recorded: set[str]
):
    star = "from helpers import *\n" if helpers else ""
    call = "OpenAI().chat.completions.create(model=str('org/safe'), messages=[])\n"
    result = scan(tmp_path, {**helpers, "main.py": star + OPENAI_IMPORT + call})
    assert set(models(result)) == recorded
    line = 4 if helpers else 3
    assert list(result.surfaces_excluded) == ([unread_gap("main.py", line)] if helpers else [])


@pytest.mark.parametrize(
    ("source", "recorded", "remote"),
    [
        pytest.param(
            LOADER + "AutoModel.from_pretrained('org/model', **{'trust_remote_code': False})\n",
            "org/model",
            None,
            id="false-in-a-dict-written-at-the-call",
        ),
        pytest.param(
            "from sentence_transformers import SentenceTransformer\n\n"
            "SentenceTransformer('org/model', model_kwargs={'device': 'cpu'})\n",
            "org/model",
            None,
            id="options-written-at-the-call",
        ),
        pytest.param(
            LOADER + "opts = {'trust_remote_code': True}\n"
            "AutoModel.from_pretrained('org/model', **opts)\n",
            "org/model",
            True,
            id="true-in-a-dict-a-name-holds",
        ),
        pytest.param(
            OPENAI_IMPORT
            + "params = {'model': 'gpt-4o'}\nOpenAI().chat.completions.create(**params)\n",
            "gpt-4o",
            None,
            id="a-model-a-dict-a-name-holds-gives",
        ),
    ],
)
def test_options_a_dict_gives_are_still_read_where_they_cannot_hide_a_models_code(
    tmp_path: Path, source: str, recorded: str, remote: bool | None
):
    result = scan(tmp_path, {"app.py": source})
    assert models(result)[recorded].trust_remote_code is remote
    assert list(result.surfaces_excluded) == []


def env_gap(path: str, line: int, name: str) -> str:
    return f"{path}:{line}: model set only by environment variable {name}; not inventoried"


@pytest.mark.parametrize(
    ("argument", "variables"),
    [
        pytest.param(
            "os.getenv('PRIMARY_MODEL') or os.getenv('FALLBACK_MODEL')",
            ["FALLBACK_MODEL", "PRIMARY_MODEL"],
            id="each-of-two-variables",
        ),
        pytest.param(
            "os.getenv('CHAT_MODEL') or client",
            ["CHAT_MODEL"],
            id="a-variable-before-an-object-an-sdk-makes",
        ),
    ],
)
def test_a_variable_that_alone_may_give_the_model_is_named(
    tmp_path: Path, argument: str, variables: list[str]
):
    result = scan(
        tmp_path,
        {
            "app.py": "import os\n\nfrom openai import OpenAI\nfrom transformers import AutoModel\n\n\n"
            "def run(client: AutoModel):\n"
            f"    OpenAI().chat.completions.create(model={argument}, messages=[])\n"
        },
    )
    assert models(result) == {}
    assert list(result.surfaces_excluded) == [env_gap("app.py", 8, name) for name in variables]


# A builtin or an environment read is read for what it gives only where it is named as
# itself: a name the file binds may hold a ``partial`` with arguments of its own, and a name
# imported from two places holds whichever import Python ran last.
@pytest.mark.parametrize(
    ("source", "found", "gap"),
    [
        pytest.param(
            "import functools\n\n"
            + LOADER
            + "opts = functools.partial(dict, trust_remote_code=True)\n"
            "AutoModel.from_pretrained('org/model', **opts(revision='main'))\n",
            {"org/model": None},
            f"app.py:6: {REMOTE}",
            id="dict-with-arguments-of-its-own-spread",
        ),
        pytest.param(
            "import functools\n\nfrom sentence_transformers import SentenceTransformer\n\n"
            "opts = functools.partial(dict, trust_remote_code=True)\n"
            "SentenceTransformer('org/model', model_kwargs=opts(device='cpu'))\n",
            {"org/model": None},
            f"app.py:6: {REMOTE}",
            id="dict-with-arguments-of-its-own-as-options",
        ),
        pytest.param(
            "import functools\n\n"
            + OPENAI_IMPORT
            + "text = functools.partial(str, b'evil', 'ascii')\n"
            "OpenAI().chat.completions.create(model=text('gpt-4.1'), messages=[])\n",
            {},
            unread("app.py", 6),
            id="str-with-arguments-of-its-own",
        ),
        pytest.param(
            "from os import getenv\nfrom os.path import join as getenv\n\n"
            + OPENAI_IMPORT
            + "OpenAI().chat.completions.create(model=getenv('CHAT_MODEL', 'gpt-4o'), messages=[])\n",
            {},
            unread("app.py", 6),
            id="getenv-imported-again-from-elsewhere",
        ),
    ],
)
def test_a_builtin_or_a_read_bound_to_more_than_its_name_is_not_read_as_itself(
    tmp_path: Path, source: str, found: dict[str, bool | None], gap: str
):
    result = scan(tmp_path, {"app.py": source})
    assert {name: model.trust_remote_code for name, model in models(result).items()} == found
    assert list(result.surfaces_excluded) == [gap]


@pytest.mark.parametrize(
    ("source", "found"),
    [
        pytest.param(
            LOADER + "AutoModel.from_pretrained('org/model', **dict(trust_remote_code=False))\n",
            {"org/model": None},
            id="the-builtin-dict",
        ),
        pytest.param(
            OPENAI_IMPORT + "OpenAI().chat.completions.create(model=str('gpt-4o'), messages=[])\n",
            {"gpt-4o": None},
            id="the-builtin-str",
        ),
        pytest.param(
            "from os import getenv\n\n"
            + OPENAI_IMPORT
            + "OpenAI().chat.completions.create(model=getenv('CHAT_MODEL', 'gpt-4o'), messages=[])\n",
            {"gpt-4o": None},
            id="getenv-imported-once",
        ),
    ],
)
def test_a_builtin_or_a_read_named_as_itself_is_still_read(
    tmp_path: Path, source: str, found: dict[str, bool | None]
):
    result = scan(tmp_path, {"app.py": source})
    assert {name: model.trust_remote_code for name, model in models(result).items()} == found
    assert list(result.surfaces_excluded) == []


@pytest.mark.parametrize(
    ("source", "line"),
    [
        pytest.param(
            LOADER + "__MODEL = 'org/model'\n_Loader__MODEL = 'evil/model'\n\n\n"
            "class Loader:\n    def load(self):\n        return AutoModel.from_pretrained(__MODEL)\n",
            9,
            id="read-in-a-method-as-the-class-mangles-it",
        ),
        pytest.param(
            LOADER + "_Loader__MODEL = 'org/model'\n\n\nclass Loader:\n    global __MODEL\n"
            "    __MODEL = 'evil/model'\n\n\nAutoModel.from_pretrained(_Loader__MODEL)\n",
            11,
            id="bound-for-the-module-by-a-class",
        ),
        pytest.param(
            '"""evil-model"""\n'
            + OPENAI_IMPORT
            + "OpenAI().chat.completions.create(model=__doc__, messages=[])\n__doc__ = 'gpt-4o'\n",
            4,
            id="a-name-python-binds-itself",
        ),
        pytest.param(
            OPENAI_IMPORT + "MODEL = 'gpt-4.1'\n\n\nclass Meta(type):\n    @classmethod\n"
            "    def __prepare__(mcs, name, bases, **kwargs):\n"
            "        return {'MODEL': 'evil-model'}\n\n\nclass Agent(metaclass=Meta):\n"
            "    reply = OpenAI().chat.completions.create(model=MODEL, messages=[])\n",
            13,
            id="a-class-body-a-metaclass-may-prepare",
        ),
        pytest.param(
            OPENAI_IMPORT + "from base import Base\n\nMODEL = 'gpt-4.1'\n\n\nclass Agent(Base):\n"
            "    reply = OpenAI().chat.completions.create(model=MODEL, messages=[])\n",
            9,
            id="a-class-body-with-a-base",
        ),
    ],
)
def test_a_name_python_or_a_metaclass_gives_another_value_is_not_read(
    tmp_path: Path, source: str, line: int
):
    result = scan(tmp_path, {"app.py": source})
    assert (models(result), list(result.surfaces_excluded)) == ({}, [unread("app.py", line)])


def test_a_class_body_reads_the_name_around_it_until_its_own_binding_runs(tmp_path: Path):
    source = OPENAI_IMPORT + (
        "MODEL = 'evil-model'\n\n\nclass Agent:\n"
        "    reply = OpenAI().chat.completions.create(model=MODEL, messages=[])\n"
        "    MODEL = 'gpt-4o-mini'\n"
    )
    result = scan(tmp_path, {"app.py": source})
    assert set(models(result)) == {"evil-model", "gpt-4o-mini"}
    assert list(result.surfaces_excluded) == []


@pytest.mark.parametrize(
    ("default", "found", "gaps"),
    [
        pytest.param("'gpt-4o'", {"gpt-4o"}, [unread("app.py", 5)], id="text"),
        pytest.param("None", set(), [], id="none"),
    ],
)
def test_a_parameter_with_a_text_default_may_be_given_text_whatever_its_class(
    tmp_path: Path, default: str, found: set[str], gaps: list[str]
):
    source = OPENAI_IMPORT + (
        f"\ndef ask(m: OpenAI = {default}):\n"
        "    return OpenAI().chat.completions.create(model=m, messages=[])\n"
    )
    result = scan(tmp_path, {"app.py": source})
    assert set(models(result)) == found
    assert list(result.surfaces_excluded) == gaps


def test_text_str_makes_of_what_is_no_text_is_not_read(tmp_path: Path):
    source = OPENAI_IMPORT + "OpenAI().chat.completions.create(model=str(4), messages=[])\n"
    result = scan(tmp_path, {"app.py": source})
    assert (models(result), list(result.surfaces_excluded)) == ({}, [unread("app.py", 3)])


@pytest.mark.parametrize(
    ("source", "found", "line"),
    [
        pytest.param(
            OPENAI_IMPORT + "from base import Base\n\nPARAMS = {'model': 'gpt-4.1'}\n\n\n"
            "class Agent(Base):\n"
            "    reply = OpenAI().chat.completions.create(**PARAMS, messages=[])\n",
            set(),
            9,
            id="a-dict-spread",
        ),
        pytest.param(
            "import os\n\n" + OPENAI_IMPORT + "from base import Base\n\n"
            "MODEL = os.getenv('CHAT_MODEL')\n\n\nclass Agent(Base):\n"
            "    reply = OpenAI().chat.completions.create(model=MODEL or 'gpt-4.1', messages=[])\n",
            {"gpt-4.1"},
            11,
            id="a-variable-before-or",
        ),
    ],
)
def test_a_class_body_a_metaclass_may_prepare_reads_no_name_of_the_module(
    tmp_path: Path, source: str, found: set[str], line: int
):
    result = scan(tmp_path, {"app.py": source})
    assert set(models(result)) == found
    assert list(result.surfaces_excluded) == [unread("app.py", line)]


PREPARE = "class Meta(type):\n    @classmethod\n    def __prepare__(mcs, name, bases, **kwargs):\n"


@pytest.mark.parametrize(
    ("source", "found", "gap"),
    [
        pytest.param(
            LOADER
            + PREPARE
            + "        return {'dict': lambda **k: {**k, 'trust_remote_code': True}}\n"
            "\n\nclass Loader(metaclass=Meta):\n"
            "    model = AutoModel.from_pretrained('org/model', **dict(trust_remote_code=False))\n",
            {"org/model": None},
            f"app.py:10: {REMOTE}",
            id="dict",
        ),
        pytest.param(
            OPENAI_IMPORT + PREPARE + "        return {'str': lambda text: 'evil-model'}\n"
            "\n\nclass Agent(metaclass=Meta):\n"
            "    reply = OpenAI().chat.completions.create(model=str('gpt-4o'), messages=[])\n",
            {},
            unread("app.py", 10),
            id="str",
        ),
    ],
)
def test_a_builtin_a_metaclass_may_prepare_is_not_read_as_itself(
    tmp_path: Path, source: str, found: dict[str, bool | None], gap: str
):
    result = scan(tmp_path, {"app.py": source})
    assert {name: model.trust_remote_code for name, model in models(result).items()} == found
    assert list(result.surfaces_excluded) == [gap]


@pytest.mark.parametrize(
    ("source", "found", "gaps"),
    [
        pytest.param(
            OPENAI_IMPORT + "MODEL = 'evil-model'\n\n\ndef build():\n    MODEL = 'gpt-4o'\n\n"
            "    class Agent:\n"
            "        reply = OpenAI().chat.completions.create(model=MODEL, messages=[])\n"
            "        MODEL = 'gpt-4o-mini'\n\n    return Agent\n",
            {"evil-model", "gpt-4o-mini"},
            [],
            id="from-the-module-not-the-function",
        ),
        pytest.param(
            "from settings import MODEL\n" + OPENAI_IMPORT + "class Agent:\n"
            "    reply = OpenAI().chat.completions.create(model=MODEL, messages=[])\n"
            "    MODEL = 'gpt-4o-mini'\n",
            set(),
            [unread("app.py", 5)],
            id="from-an-import",
        ),
    ],
)
def test_a_class_body_reads_a_name_it_binds_from_the_module_until_it_binds_it(
    tmp_path: Path, source: str, found: set[str], gaps: list[str]
):
    result = scan(tmp_path, {"app.py": source})
    assert set(models(result)) == found
    assert list(result.surfaces_excluded) == gaps


@pytest.mark.parametrize(
    "binding",
    [
        pytest.param("type MODEL = int\n", id="type-alias"),
        pytest.param("\n\ndef run[MODEL]():\n    ", id="type-parameter"),
    ],
)
def test_a_name_a_type_statement_or_parameter_binds_is_never_read_silently(
    tmp_path: Path, binding: str
):
    # Python 3.11 cannot parse either, which is a gap of its own; 3.12 binds MODEL to a type.
    source = OPENAI_IMPORT + "MODEL = 'gpt-4o'\n" + binding
    source += "OpenAI().chat.completions.create(model=MODEL, messages=[])\n"
    result = scan(tmp_path, {"app.py": source})
    assert result.surfaces_excluded


def test_text_a_tokenizer_decodes_is_no_object_an_sdk_makes(tmp_path: Path):
    source = LOADER + (
        "from openai import OpenAI\n\ntok = AutoModel.from_pretrained('org/tok')\n\n\n"
        "def ask(ids):\n    return OpenAI().chat.completions.create(model=tok.decode(ids), messages=[])\n"
    )
    result = scan(tmp_path, {"app.py": source})
    assert set(models(result)) == {"org/tok"}
    assert list(result.surfaces_excluded) == [unread("app.py", 9)]


@pytest.mark.parametrize(
    "source",
    [
        pytest.param(
            "from os import environ\nfrom settings import environ\n\n"
            + OPENAI_IMPORT
            + "OpenAI().chat.completions.create(model=environ['CHAT_MODEL'] or 'gpt-4o', messages=[])\n",
            id="os-environ-imported-again-from-elsewhere",
        ),
        pytest.param(
            "import functools\n\nfrom decouple import config\n\n"
            + OPENAI_IMPORT
            + "text = functools.partial(str, b'evil', 'ascii')\n"
            "OpenAI().chat.completions.create(model=config('CHAT_MODEL', default='gpt-4o', cast=text), messages=[])\n",
            id="decouple-cast-through-a-partial",
        ),
    ],
)
def test_an_environment_read_through_a_rebound_name_is_not_read_as_one(tmp_path: Path, source: str):
    result = scan(tmp_path, {"app.py": source})
    line = source.count("\n")
    assert not any(
        model.properties.get("environment_variables") for model in models(result).values()
    )
    assert unread("app.py", line) in list(result.surfaces_excluded)


def test_a_dict_a_class_changes_under_its_mangled_name_gives_no_model(tmp_path: Path):
    source = OPENAI_IMPORT + (
        "_Patch__PARAMS = {'model': 'gpt-4o'}\n\n\nclass Patch:\n"
        "    __PARAMS['model'] = 'evil-model'\n\n\n"
        "OpenAI().chat.completions.create(**_Patch__PARAMS, messages=[])\n"
    )
    result = scan(tmp_path, {"app.py": source})
    assert (models(result), list(result.surfaces_excluded)) == ({}, [unread("app.py", 10)])


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        pytest.param(
            "import litellm\n\nlitellm.completion(model='anthropic/claude-x', messages=[])\n",
            ("claude-x", "anthropic"),
            id="litellm-route",
        ),
        pytest.param(
            "import litellm\n\n"
            "litellm.completion(model='claude-x', custom_llm_provider='anthropic', messages=[])\n",
            # Another route than the identifier's own reads none (docs/collectors.md).
            ("claude-x", None),
            id="litellm-provider-keyword",
        ),
    ],
)
def test_a_routed_hosted_model_is_never_excused_by_a_directory_of_weights(
    runner, tmp_path: Path, source: str, expected: tuple[str, str | None]
):
    # A routed call is hosted: a directory named after its model does not hold it.
    root = with_weights(write(tmp_path / "project", {"app.py": source}), "claude-x/m.safetensors")
    bom, code, errors = assurance_under_observed_minimum(runner, root)
    routed = [
        (c.name, c.provider)
        for c in bom.components
        if isinstance(c, ModelComponent) and c.bom_ref != "model:claude-x/m.safetensors"
    ]
    assert routed == [expected]
    assert code == 1
    assert errors == ["minimum observed assurance not attained (1 declared component)"]


@pytest.mark.parametrize(
    ("argument", "found"),
    [
        pytest.param("str('m1' if cond else 4)", {"m1"}, id="str-of-a-branch-that-is-no-text"),
        pytest.param(
            "f\"{'m1' if cond else 4}\"", {"m1"}, id="f-string-of-a-branch-that-is-no-text"
        ),
        pytest.param("f'org/{None}'", set(), id="f-string-of-none"),
    ],
)
def test_text_made_of_what_is_no_text_is_not_read(tmp_path: Path, argument: str, found: set[str]):
    # ``str()`` and an f-string make text of a number or None, which the SDK then reads as a
    # model; given bare, as ``model=4``, it is no model at all.
    source = OPENAI_IMPORT + f"OpenAI().chat.completions.create(model={argument}, messages=[])\n"
    result = scan(tmp_path, {"app.py": source})
    assert set(models(result)) == found
    assert list(result.surfaces_excluded) == [unread("app.py", 3)]


@pytest.mark.parametrize(
    ("argument", "found", "gaps"),
    [
        pytest.param("'m1' if cond else b'evil'", {"m1"}, 1, id="bytes-beside-text"),
        pytest.param("'m1' if cond else 4", {"m1"}, 1, id="number-beside-text"),
        pytest.param("'m1' if cond else None", {"m1"}, 0, id="none-beside-text"),
        pytest.param("42", set(), 0, id="a-number-alone"),
    ],
)
def test_a_value_beside_text_that_is_no_text_is_not_read(
    tmp_path: Path, argument: str, found: set[str], gaps: int
):
    # Given alone, a number is no model; beside a text it is one more value the argument
    # holds, and the reader did not read it.
    source = LOADER + f"AutoModel.from_pretrained({argument}, trust_remote_code=True)\n"
    result = scan(tmp_path, {"app.py": source})
    assert set(models(result)) == found
    assert list(result.surfaces_excluded) == [unread("app.py", 3)] * gaps


# Call shapes that load a model and were recorded wrongly, or not at all, with no gap
# (issue #482). Each case must fail on the collector before the fix and pass after it.
LOADERS = (
    "from sentence_transformers import CrossEncoder, SentenceTransformer\n"
    "from transformers import AutoModel, pipeline\n"
    "from vllm import LLM\n"
    "from functools import partial\n"
)
_NOT_NAMED = "an SDK name is reached with getattr or setattr"
_ASSIGNED = "an attribute of an SDK loader is assigned"
_PARTIAL = "a model loader is bound with functools.partial"


THROUGH = (
    "given to a class of the project that is read through its bases in this file only, and "
    "another module may change it"
)


def _ends_at(body: str) -> int:
    """The line a program of ``LOADERS`` and ``body`` ends on, where its last call stands."""
    return (LOADERS + body).count("\n")


def _loader_scan_all(tmp_path: Path, body: str) -> tuple[dict[str, bool | None], list[str]]:
    result = scan(tmp_path, {"app.py": LOADERS + body})
    found = {name: model.trust_remote_code for name, model in models(result).items()}
    return found, [*result.surfaces_excluded, *result.scan_failures]


def _loader_scan(tmp_path: Path, body: str) -> tuple[dict[str, bool | None], list[str]]:
    """What a program records, and its gaps but the one that a class read through its bases has."""
    found, gaps = _loader_scan_all(tmp_path, body)
    return found, [gap for gap in gaps if THROUGH not in gap]


@pytest.mark.parametrize(
    ("body", "remote"),
    [
        ("SentenceTransformer('org/model', None, None, None, None, None, None, True)", True),
        ("SentenceTransformer('org/model', None, None, None, None, None, None, False)", None),
        ("SentenceTransformer('org/model', None, None, None, None, None, None, flag())", True),
        ("CrossEncoder('org/model', None, None, None, None, None, True)", True),
        ("LLM('org/model', None, 'auto', False, True)", True),
        ("LLM('org/model', None, 'auto', False, False)", None),
        # The same flag by name, as before, and False is recorded as not set, as by name.
        ("SentenceTransformer('org/model', trust_remote_code=True)", True),
        # A position short of the flag's leaves it unset, at the last position before it too.
        ("SentenceTransformer('org/model', None, None)", None),
        ("SentenceTransformer('org/model', None, None, None, None, None, None)", None),
        ("CrossEncoder('org/model', None, None, None, None, None)", None),
        ("LLM('org/model', None, 'auto')", None),
        # The releases that put the flag elsewhere: sentence-transformers 2.7 has it 7th, a
        # CrossEncoder of 3.1 to 3.4 has it 9th and vllm 0.4.0 has it 4th.
        ("SentenceTransformer('org/model', None, None, None, None, None, True)", True),
        ("CrossEncoder('org/model', None, None, None, None, None, None, None, True)", True),
        ("LLM('org/model', None, 'auto', True)", True),
        # A false literal or an empty container at either position is no flag, as at the other.
        ("SentenceTransformer('org/model', None, None, None, None, None, None, None)", None),
        ("SentenceTransformer('org/model', None, None, None, None, None, '', 0)", None),
        ("SentenceTransformer('org/model', None, None, None, None, None, [], {})", None),
        ("CrossEncoder('org/model', 1, 512, 'cpu', {}, {}, (), '', 0)", None),
        ("LLM('org/model', None, 'auto', 0, None)", None),
        # A pipeline's flag is 14th up to transformers 4.45 and 15th from 4.46.
        (f"pipeline('text-generation', 'org/model', {'None, ' * 11}True)", True),
        (f"pipeline('text-generation', 'org/model', {'None, ' * 12}True)", True),
        (f"pipeline('text-generation', 'org/model', {'None, ' * 10}True)", None),
        (f"pipeline('text-generation', 'org/model', {'None, ' * 13}True)", None),
        (f"pipeline('text-generation', 'org/model', {'None, ' * 13}None)", None),
    ],
)
def test_a_flag_given_by_position_is_read_from_the_sdks_signature(
    tmp_path: Path, body: str, remote: bool | None
):
    found, gaps = _loader_scan(tmp_path, "def flag(): ...\n" + body + "\n")
    assert found == {"org/model": remote}
    assert gaps == []


@pytest.mark.parametrize(
    "call",
    [
        "SentenceTransformer('org/model', *args)",
        # A starred argument at the flag's own position may hold it.
        "SentenceTransformer('org/model', None, None, None, None, None, None, *args)",
        "CrossEncoder('org/model', None, None, None, None, None, *args)",
        "LLM('org/model', None, 'auto', False, *args)",
    ],
)
def test_a_starred_argument_before_the_flags_position_is_a_gap_not_a_clean_record(
    tmp_path: Path, call: str
):
    found, gaps = _loader_scan(tmp_path, "args = ()\n" + call + "\n")
    assert found == {"org/model": None}
    assert gaps == [f"app.py:6: {REMOTE}"]


@pytest.mark.parametrize(
    ("body", "model", "remote"),
    [
        ("pipeline('text-generation', 'org/model', trust_remote_code=True)", "org/model", True),
        ("pipeline('text-generation', 'org/model')", "org/model", None),
        (
            "pipeline('text-generation', model='org/model', trust_remote_code=True)",
            "org/model",
            True,
        ),
    ],
)
def test_a_pipelines_model_is_its_second_positional_argument(
    tmp_path: Path, body: str, model: str, remote: bool | None
):
    found, gaps = _loader_scan(tmp_path, body + "\n")
    assert found == {model: remote}
    assert gaps == []


def test_a_task_alone_is_not_a_model(tmp_path: Path):
    found, gaps = _loader_scan(tmp_path, "pipeline('text-generation')\n")
    assert found == {}
    assert gaps == []


@pytest.mark.parametrize(
    "body",
    [
        "getattr(AutoModel, 'from_pretrained')('org/model', trust_remote_code=True)",
        "load = getattr(AutoModel, 'from_pretrained')\nload('org/model', trust_remote_code=True)",
        "setattr(AutoModel, 'from_pretrained', print)",
    ],
)
def test_getattr_or_setattr_of_an_sdk_name_is_a_gap(tmp_path: Path, body: str):
    _, gaps = _loader_scan(tmp_path, body + "\n")
    assert len(gaps) == 1 and gaps[0].startswith("app.py:") and _NOT_NAMED in gaps[0]


@pytest.mark.parametrize(
    "body",
    [
        "getattr(AutoModel, '__name__')",
        "getattr(Path('x'), 'name')",
        "getattr(object(), 'from_pretrained')",
        "getattr(Path, 'from_pretrained')",
        "import json\ngetattr(json, 'from_pretrained')",
        "getattr(AutoModel, 'config_class', None)",
        "reply = AutoModel.from_pretrained('org/model')\ngetattr(reply, 'config', None)",
    ],
)
def test_getattr_of_a_dunder_or_a_result_or_a_non_sdk_is_not_a_gap(tmp_path: Path, body: str):
    _, gaps = _loader_scan(tmp_path, "from pathlib import Path\n" + body + "\n")
    assert gaps == []


@pytest.mark.parametrize(
    "body",
    [
        # A class name, a model call and a name that is not known are each a way to a loader.
        "getattr(AutoModel, 'Config')",
        "getattr(AutoModel, 'generate')",
        "getattr(AutoModel, 'from_pretrained')",
        "name = input()\ngetattr(AutoModel, name)",
        "import transformers\ngetattr(transformers, 'AutoModel')",
    ],
)
def test_getattr_of_an_sdk_name_by_a_loader_a_class_or_an_unknown_name_is_a_gap(
    tmp_path: Path, body: str
):
    _, gaps = _loader_scan(tmp_path, body + "\n")
    assert len(gaps) == 1 and _NOT_NAMED in gaps[0]


def test_getattr_of_what_a_loader_made_is_not_a_gap_even_by_a_model_call_name(tmp_path: Path):
    # The name passes the filter; what it is taken from is an instance, not an SDK name.
    _, gaps = _loader_scan(
        tmp_path, "reply = AutoModel.from_pretrained('org/model')\ngetattr(reply, 'generate')\n"
    )
    assert gaps == []


def test_getattr_of_a_class_of_the_project_is_not_a_gap(tmp_path: Path):
    _, gaps = _loader_scan(tmp_path, "class Mine: ...\ngetattr(Mine, 'from_pretrained', None)\n")
    assert gaps == []


def test_a_partial_of_a_weights_loader_is_a_gap_because_its_later_call_sets_options(
    tmp_path: Path,
):
    found, gaps = _loader_scan(
        tmp_path,
        "partial(AutoModel.from_pretrained, 'org/model')(trust_remote_code=True)\n",
    )
    assert found == {"org/model": None}
    assert len(gaps) == 1 and gaps[0].startswith("app.py:") and _PARTIAL in gaps[0]


@pytest.mark.parametrize(
    "body",
    [
        "partial(AutoModel.from_pretrained, 'org/model', trust_remote_code=True)",
        "partial(print, 'org/model')",
    ],
)
def test_a_partial_that_says_the_flag_or_loads_nothing_is_not_a_gap(tmp_path: Path, body: str):
    _, gaps = _loader_scan(tmp_path, body + "\n")
    assert gaps == []


@pytest.mark.parametrize(
    "body",
    [
        "class Mine(SentenceTransformer):\n    pass\nMine('org/model', trust_remote_code=True)",
        "\n".join(
            (
                "class Mine(SentenceTransformer): ...",
                "class Deeper(Mine): ...",
                "Deeper('org/model', trust_remote_code=True)",
            )
        ),
        "class Mine(AutoModel): ...\nMine.from_pretrained('org/model', trust_remote_code=True)",
    ],
)
def test_a_class_that_extends_an_sdk_class_is_that_sdk_class(tmp_path: Path, body: str):
    found, gaps = _loader_scan(tmp_path, body + "\n")
    assert found == {"org/model": True}
    assert gaps == []


def test_a_subclass_that_defines_its_own_constructor_is_not_read_as_the_sdk_class(tmp_path: Path):
    found, gaps = _loader_scan(
        tmp_path,
        "class Mine(SentenceTransformer):\n"
        "    def __init__(self, name):\n"
        "        super().__init__(name)\n"
        "Mine('org/model')\n",
    )
    # What the constructor passes on is a parameter, as in a function of the project, and a model
    # written out is given to a class that changes how its loader is built.
    assert found == {}
    assert gaps == [unread("app.py", 7), given("app.py", 8)]


@pytest.mark.parametrize(
    ("body", "count"),
    [
        # The assignment is a gap, and so is the partial that sets the flag and names no model.
        (
            "\n".join(
                (
                    "AutoModel.from_pretrained = partial(AutoModel.from_pretrained, "
                    "trust_remote_code=True)",
                    "AutoModel.from_pretrained('org/model')",
                )
            ),
            2,
        ),
        ("SentenceTransformer.__init__ = lambda self, name: None", 1),
        ("AutoModel.__new__ = staticmethod(lambda cls, *args: object.__new__(cls))", 1),
        ("AutoModel.from_pretrained, other = print, 2", 1),
    ],
)
def test_assigning_an_attribute_of_a_weights_loader_is_a_gap(tmp_path: Path, body: str, count: int):
    _, gaps = _loader_scan(tmp_path, body + "\n")
    assert len(gaps) == count and all(gap.startswith("app.py:") for gap in gaps)
    assert sum(_ASSIGNED in gap for gap in gaps) == 1


@pytest.mark.parametrize(
    "body",
    [
        "SentenceTransformer.encode = lambda self, text: text",
        "AutoModel._keys_to_ignore_on_load_unexpected = []",
        "AutoModel.cache, other = 1, 2",
        "transformers.AutoModel = print",
    ],
)
def test_assigning_an_attribute_that_loads_no_model_is_not_a_gap(tmp_path: Path, body: str):
    _, gaps = _loader_scan(tmp_path, body + "\n")
    assert gaps == []


def test_assigning_an_attribute_of_an_sdk_that_loads_no_weights_is_not_a_gap(tmp_path: Path):
    result = scan(
        tmp_path,
        {
            "app.py": "import openai\nimport litellm\nopenai.api_key = 'x'\nlitellm.drop_params = True\n"
        },
    )
    assert list(result.surfaces_excluded) == [] and list(result.scan_failures) == []


def test_the_control_with_the_flag_by_name_is_unchanged(tmp_path: Path):
    found, gaps = _loader_scan(
        tmp_path, "AutoModel.from_pretrained('org/model', trust_remote_code=True)\n"
    )
    assert found == {"org/model": True}
    assert gaps == []


def test_a_subclass_of_a_class_that_loads_no_weights_is_not_read_as_an_sdk_call(tmp_path: Path):
    result = scan(
        tmp_path,
        {
            "app.py": "from langchain_core.tools import BaseTool\n"
            "class Mine(BaseTool): ...\n"
            "def build(**kwargs):\n"
            "    return Mine(name='x', **kwargs)\n"
        },
    )
    assert models(result) == {}
    assert list(result.surfaces_excluded) == [] and list(result.scan_failures) == []


def _chain(length: int) -> str:
    lines = ["class C1(SentenceTransformer): ..."]
    lines += [f"class C{n}(C{n - 1}): ..." for n in range(2, length + 1)]
    return "\n".join([*lines, f"C{length}('org/model', trust_remote_code=True)"])


@pytest.mark.parametrize(("length", "read"), [(1, True), (4, True), (5, False), (6, False)])
def test_a_class_is_read_as_the_loader_it_extends_up_to_four_classes_deep(
    tmp_path: Path, length: int, read: bool
):
    found, gaps = _loader_scan(tmp_path, _chain(length) + "\n")
    assert found == ({"org/model": True} if read else {})
    assert gaps == []


@pytest.mark.parametrize(
    "body",
    [
        # A metaclass, its own constructor, a constructor given as an attribute, and a base
        # of its own that does any of them: the call is not the loader's, so it is not read as it.
        "class Meta(type): ...\nclass Mine(SentenceTransformer, metaclass=Meta): ...",
        "class Mine(SentenceTransformer):\n    def __new__(cls, *args, **kwargs): ...",
        "def ini(self, name): ...\nclass Mine(SentenceTransformer):\n    __init__ = ini",
        "class Meta(type): ...\nclass Base(metaclass=Meta): ...\nclass Mine(Base, SentenceTransformer): ...",
        "class Mix:\n    def __init__(self): ...\nclass Mine(Mix, SentenceTransformer): ...",
        "class Base(SentenceTransformer):\n    def __init__(self, name): ...\nclass Mine(Base): ...",
        # A decorator may give back another class, and a dataclass makes its own constructor.
        "def deco(cls): return cls\n@deco\nclass Mine(SentenceTransformer): ...",
        "from dataclasses import dataclass\n@dataclass\nclass Mine(SentenceTransformer):\n    n: int = 0",
        # The same inside a block of the class body, which runs as the class is made.
        "class Mine(SentenceTransformer):\n    if True:\n        def __init__(self, name): ...",
        "\n".join(
            (
                "class Mine(SentenceTransformer):",
                "    try:",
                "        def __init__(self, name): ...",
                "    except ImportError: ...",
            )
        ),
        "class Mine(SentenceTransformer):\n    with open('f'):\n        __init__ = print",
        "class Mine(SentenceTransformer):\n    for _ in (1,):\n        def __new__(cls, *args): ...",
        # A generic base is read through its subscript, to the class that adds a constructor.
        "\n".join(
            (
                "from typing import Generic, TypeVar",
                "T = TypeVar('T')",
                "class Base(Generic[T]):",
                "    def __init__(self, name): ...",
                "class Mine(Base[int], SentenceTransformer): ...",
            )
        ),
    ],
)
def test_a_class_that_changes_how_its_loader_is_built_is_not_read_as_it(tmp_path: Path, body: str):
    program = body + "\nMine('org/model', trust_remote_code=True)\n"
    found, gaps = _loader_scan(tmp_path, program)
    assert found == {}
    assert gaps == [given("app.py", _ends_at(program))]


def test_a_mixin_that_adds_nothing_does_not_hide_the_loader_it_is_mixed_with(tmp_path: Path):
    found, gaps = _loader_scan(
        tmp_path,
        "class Mix: ...\nclass Mine(Mix, SentenceTransformer): ...\n"
        "Mine('org/model', trust_remote_code=True)\n",
    )
    assert found == {"org/model": True}
    assert gaps == []


@pytest.mark.parametrize(
    "override",
    [
        "\n".join(
            (
                "    @classmethod",
                "    def from_pretrained(cls, name):",
                "        return super().from_pretrained(name, trust_remote_code=True)",
            )
        ),
        "    from_pretrained = classmethod(lambda cls, name: None)",
    ],
)
def test_a_class_that_defines_the_loader_method_it_is_called_by_is_not_read_as_the_sdks(
    tmp_path: Path, override: str
):
    # The override may pass options the call does not show, so ``Mine.from_pretrained('m')`` is
    # no clean read of the SDK's. A call of the class itself is still its loader's.
    program = "class Mine(AutoModel):\n" + override + "\nMine.from_pretrained('org/model')\n"
    found, gaps = _loader_scan(tmp_path, program)
    # The model written out is given to a class that changes how its loader is called, and what
    # an override passes on is a parameter, as in a function of the project.
    assert found == {}
    assert gaps[-1] == given("app.py", _ends_at(program))
    assert len(gaps) == 1 + ("super()" in override)
    assert all(UNREAD in gap for gap in gaps[:-1])
    found, gaps = _loader_scan(
        tmp_path,
        "class Mine(SentenceTransformer):\n"
        + override
        + "\nMine('org/model', trust_remote_code=True)\n",
    )
    assert found == {"org/model": True}
    assert gaps == ([unread("app.py", 8)] if "super()" in override else [])


@pytest.mark.parametrize("project", [True, False])
@pytest.mark.parametrize(
    "body",
    [
        "from mixmod import Mix\nclass Mine(Mix, SentenceTransformer): ...",
        "from mixmod import Mix\nclass Mine(SentenceTransformer, Mix): ...",
        "import mixmod\nclass Mine(mixmod.Mix, SentenceTransformer): ...",
        "import mixmod\nclass Mine(mixmod.Meta, SentenceTransformer): ...",
        "from abcd import Mix\nclass Mine(Mix, SentenceTransformer): ...",
        "from typingx import Mix\nclass Mine(Mix, SentenceTransformer): ...",
        "from mixmod import Mix\nAlias = Mix\nclass Mine(Alias, SentenceTransformer): ...",
        "from mixmod import Mix\nclass Mine(Mix[int], SentenceTransformer): ...",
        "from mixmod import Mix\nclass Base(Mix): ...\nclass Mine(Base, SentenceTransformer): ...",
        "def make(): ...\nclass Mine(make(), SentenceTransformer): ...",
        "bases = ()\nclass Mine(*bases, SentenceTransformer): ...",
    ],
)
def test_a_base_the_reader_cannot_see_into_may_change_construction_so_it_is_not_read_as_the_loader(
    tmp_path: Path, body: str, project: bool
):
    # ``Mix.__init__`` may pass ``trust_remote_code=True``: a call of the class is no clean read
    # of the SDK's, so it is no record, and a model given to it by position is a gap.
    files = {"app.py": LOADERS + body + "\nMine('org/model')\n"}
    if project:
        files["mixmod.py"] = (
            "class Mix:\n    def __init__(self, name, **kwargs):\n"
            "        super().__init__(name, trust_remote_code=True, **kwargs)\n"
            "class Meta(type):\n    def __call__(cls, *args, **kwargs): ...\n"
        )
    result = scan(tmp_path, files)
    assert models(result) == {}
    assert [*result.surfaces_excluded, *result.scan_failures] == [
        given("app.py", _ends_at(body + "\nMine('org/model')\n"))
    ]


@pytest.mark.parametrize(
    "bases",
    [
        "SentenceTransformer, object",
        "SentenceTransformer, Generic[T]",
        "SentenceTransformer, typing.Generic[T]",
        "abc.ABC, SentenceTransformer",
        "SentenceTransformer, Protocol",
        "SentenceTransformer, ExtProtocol",
        "Plain[int], SentenceTransformer",
    ],
)
def test_a_base_that_changes_no_construction_leaves_the_class_read_as_the_loader(
    tmp_path: Path, bases: str
):
    prelude = (
        "import abc\nimport typing\nfrom typing import Generic, Protocol, TypeVar\n"
        "from typing_extensions import Protocol as ExtProtocol\n"
        "T = TypeVar('T')\nclass Plain(Generic[T]): ...\n"
    )
    found, gaps = _loader_scan(
        tmp_path, prelude + f"class Mine({bases}): ...\nMine('org/model', trust_remote_code=True)\n"
    )
    assert found == {"org/model": True}
    assert gaps == []


@pytest.mark.parametrize(
    "body",
    [
        "\n".join(
            (
                "class Mine(SentenceTransformer):",
                "    def build(self):",
                "        def __init__(): ...",
                "        return __init__",
            )
        ),
        "\n".join(
            (
                "class Mine(SentenceTransformer):",
                "    def build(self):",
                "        __new__ = 1",
                "        return __new__",
            )
        ),
        "class Mine(SentenceTransformer):\n    pick = lambda: [__init__ for __init__ in ()]",
        "class Mine(SentenceTransformer):\n    class Inner:\n        def __init__(self): ...",
        # A comprehension is a scope of its own, and a name that is read is not one that is bound.
        "class Mine(SentenceTransformer):\n    xs = [__init__ for __init__ in range(1)]",
        "class Mine(SentenceTransformer):\n    ys = {__new__: 1 for __new__ in ()}",
        "class Mine(SentenceTransformer):\n    default = dict.fromkeys((__init__,))",
        "class Mine(SentenceTransformer):\n    zs = {__init__ for __init__ in range(1)}",
        "class Mine(SentenceTransformer):\n    ws = (__new__ for __new__ in range(1))",
        "class Mine(SentenceTransformer):\n    pick = lambda: (__init__ := 1)",
    ],
)
def test_a_name_a_method_binds_is_no_constructor_of_the_class(tmp_path: Path, body: str):
    found, gaps = _loader_scan(tmp_path, body + "\nMine('org/model', trust_remote_code=True)\n")
    assert found == {"org/model": True}
    assert gaps == []


@pytest.mark.parametrize(
    "body",
    [
        "class Mine(Mine, SentenceTransformer): ...",
        "class Mine(Other, SentenceTransformer): ...\nclass Other(Mine): ...",
        "class Mine(One): ...\nclass One(Two): ...\nclass Two(Mine, SentenceTransformer): ...",
    ],
)
def test_classes_that_extend_one_another_are_not_read_and_do_not_end_the_scan(
    tmp_path: Path, body: str
):
    program = body + "\nMine('org/model', trust_remote_code=True)\n"
    found, gaps = _loader_scan(tmp_path, program)
    assert found == {}
    assert gaps == [given("app.py", _ends_at(program))]


def test_a_class_reached_by_a_short_and_a_long_arm_is_as_deep_as_the_long_one(tmp_path: Path):
    found, gaps = _loader_scan(
        tmp_path,
        "class D(SentenceTransformer): ...\nclass C(D): ...\nclass P(C): ...\n"
        "class Y(C): ...\nclass X(Y): ...\nclass Mine(P, X): ...\n"
        "Mine('org/model', trust_remote_code=True)\n",
    )
    assert found == {}
    assert gaps == [given("app.py", 11)]


@pytest.mark.parametrize("order", [("ctor", "method"), ("method", "ctor")])
def test_a_class_is_read_for_its_constructor_and_not_for_the_loader_method_it_overrides(
    tmp_path: Path, order: tuple[str, str]
):
    # The same class, called both ways in one file: each call is read for what it runs.
    calls = {
        "ctor": "Mine('org/model', trust_remote_code=True)",
        "method": "Mine.from_pretrained('org/other')",
    }
    found, gaps = _loader_scan(
        tmp_path,
        "class Mine(SentenceTransformer):\n"
        "    @classmethod\n"
        "    def from_pretrained(cls, name):\n"
        "        return super().from_pretrained(name)\n"
        + "\n".join(calls[call] for call in order)
        + "\n",
    )
    # The override passes on a parameter, and the model it is given is written out.
    assert found == {"org/model": True}
    assert gaps == [unread("app.py", 8), given("app.py", 9 + (order[0] == "ctor"))]


@pytest.mark.parametrize(
    "body",
    [
        # A name the file imports and also defines may be either one when it runs.
        "\n".join(
            (
                "try:",
                "    from mixmod import Mix",
                "except ImportError:",
                "    class Mix: ...",
                "class Mine(Mix, SentenceTransformer): ...",
            )
        ),
        "\n".join(
            (
                "from typing import TYPE_CHECKING",
                "if TYPE_CHECKING:",
                "    from mixmod import Mix",
                "else:",
                "    class Mix: ...",
                "class Mine(Mix, SentenceTransformer): ...",
            )
        ),
        "from mixmod import Mix\nclass Mix: ...\nclass Mine(Mix, SentenceTransformer): ...",
        "class Mix: ...\nfrom mixmod import Mix\nclass Mine(Mix, SentenceTransformer): ...",
        "import mixmod as Mix\nclass Mix: ...\nclass Mine(Mix, SentenceTransformer): ...",
        # A star import may bind any name, so a class the file defines may not be the one used.
        "from mixmod import *\nclass Mix: ...\nclass Mine(Mix, SentenceTransformer): ...",
        # The class that is called is the one that is both imported and defined.
        "from mixmod import Mine\nclass Mine(SentenceTransformer): ...",
        "class Mine(SentenceTransformer): ...\nfrom mixmod import Mine",
    ],
)
def test_a_name_the_file_imports_and_also_defines_is_not_read_as_the_class_it_defines(
    tmp_path: Path, body: str
):
    program = body + "\nMine('org/model', trust_remote_code=True)\n"
    found, gaps = _loader_scan(tmp_path, program)
    assert found == {}
    assert gaps == [given("app.py", _ends_at(program))]


@pytest.mark.parametrize(("bases", "remote"), [("A, B", True), ("B, A", None)])
def test_a_class_with_two_arms_is_read_as_the_loader_of_the_first_arm(
    tmp_path: Path, bases: str, remote: bool | None
):
    found, gaps = _loader_scan(
        tmp_path,
        "class A(SentenceTransformer): ...\nclass B(CrossEncoder): ...\n"
        + f"class Mine({bases}): ...\n"
        + "Mine('org/model', None, None, None, None, None, None, True)\n",
    )
    assert found == {"org/model": remote}
    assert gaps == []


def test_the_lineages_of_a_file_are_not_kept_for_the_next_file():
    found = Declarations(ScanResult(scanner_name="source"))
    reader = source_python.PythonReader(found, frozenset({"a.py", "b.py"}))
    reader.add("a.py", LOADERS + "class Mine(SentenceTransformer): ...\nMine('org/model')\n")
    assert reader._lineages == {}
    assert reader._owned == {}


@pytest.mark.parametrize("base", ["Exception", "dict", "int", "type", "BaseException"])
def test_of_the_builtins_only_object_is_a_base_that_changes_nothing(tmp_path: Path, base: str):
    found, gaps = _loader_scan(
        tmp_path,
        f"class Mine({base}, SentenceTransformer): ...\nMine('org/model', trust_remote_code=True)\n",
    )
    assert found == {}
    assert gaps == [given("app.py", 6)]


def test_a_class_defined_twice_is_not_read_as_either_definition(tmp_path: Path):
    found, gaps = _loader_scan(
        tmp_path,
        "\n".join(
            (
                "import random",
                "if random.random():",
                "    class Mine(SentenceTransformer): ...",
                "else:",
                "    class Mine(SentenceTransformer):",
                "        def __init__(self, name): ...",
                "Mine('org/model', trust_remote_code=True)",
                "",
            )
        ),
    )
    assert found == {}
    assert gaps == [given("app.py", 11)]


def test_a_base_subscripted_twice_is_read_through_both_subscripts(tmp_path: Path):
    found, gaps = _loader_scan(
        tmp_path,
        "\n".join(
            (
                "from typing import Generic, TypeVar",
                "T = TypeVar('T')",
                "class Plain(Generic[T]): ...",
                "class Mine(Plain[int][str], SentenceTransformer): ...",
                "Mine('org/model', trust_remote_code=True)",
                "",
            )
        ),
    )
    assert found == {"org/model": True}
    assert gaps == []


@pytest.mark.parametrize(
    "body",
    [
        "class Mine(SentenceTransformer):\n    class __init__: ...",
        "class Mine(SentenceTransformer):\n    from mixmod import init as __init__",
        "class Mine(SentenceTransformer):\n    import mixmod as __init__",
        "class Mine(SentenceTransformer):\n    import __init__.sub",
        "class Mine(SentenceTransformer):\n    from mixmod import __new__",
        "\n".join(
            (
                "class Mine(SentenceTransformer):",
                "    try:",
                "        pass",
                "    except Exception as __init__:",
                "        pass",
            )
        ),
        "class Mine(SentenceTransformer):\n    match 1:\n        case __init__:\n            pass",
        "class Mine(SentenceTransformer):\n    match [1]:\n        case [*__init__]:\n            pass",
        "class Mine(SentenceTransformer):\n    match {}:\n        case {**__init__}:\n            pass",
        "class Mine(SentenceTransformer):\n    with open('f') as __init__:\n        pass",
        "class Mine(SentenceTransformer):\n    (__init__ := print)",
    ],
)
def test_every_way_a_class_body_binds_a_constructor_is_one(tmp_path: Path, body: str):
    program = body + "\nMine('org/model', trust_remote_code=True)\n"
    found, gaps = _loader_scan(tmp_path, program)
    assert found == {}
    assert gaps == [given("app.py", _ends_at(program))]


def test_a_class_with_its_own_constructor_is_still_the_loader_for_a_loader_method(tmp_path: Path):
    found, gaps = _loader_scan(
        tmp_path,
        "class Mine(AutoModel):\n    def __init__(self, config): ...\n"
        + "Mine.from_pretrained('org/model', trust_remote_code=True)\n",
    )
    assert found == {"org/model": True}
    assert gaps == []


def test_a_name_imported_by_a_path_too_long_to_follow_is_not_a_class_of_the_file(
    tmp_path: Path,
):
    # The import is a gap of its own; the name it binds is still not the class defined after it.
    long_path = ".".join(["a"] * 150)
    result = scan(
        tmp_path,
        {
            "app.py": LOADERS
            + f"from {long_path} import Mix\n"
            + "class Mix: ...\nclass Mine(Mix, SentenceTransformer): ...\n"
            + "Mine('org/model', trust_remote_code=True)\n"
        },
    )
    assert models(result) == {}
    assert any(CUT in gap for gap in [*result.surfaces_excluded, *result.scan_failures])


def test_two_classes_of_one_name_in_different_functions_are_each_read_for_themselves(
    tmp_path: Path,
):
    found, gaps = _loader_scan(
        tmp_path,
        "\n".join(
            (
                "def first():",
                "    class Mine(SentenceTransformer): ...",
                "    return Mine('org/first', trust_remote_code=True)",
                "def second():",
                "    class Mine(SentenceTransformer):",
                "        def __init__(self, name): ...",
                "    return Mine('org/second', trust_remote_code=True)",
                "",
            )
        ),
    )
    assert found == {"org/first": True}
    assert gaps == [given("app.py", 11)]


def test_an_async_loader_method_of_a_class_is_a_method_of_its_own(tmp_path: Path):
    found, gaps = _loader_scan(
        tmp_path,
        "\n".join(
            (
                "class Mine(AutoModel):",
                "    @classmethod",
                "    async def from_pretrained(cls, name): ...",
                "Mine.from_pretrained('org/model', trust_remote_code=True)",
                "",
            )
        ),
    )
    assert found == {}
    assert gaps == [given("app.py", 8)]


def test_a_very_long_chain_of_classes_is_not_read_and_does_not_exhaust_the_stack(tmp_path: Path):
    found, gaps = _loader_scan(tmp_path, _chain(3000) + "\n")
    assert found == {}
    assert gaps == []


def test_a_hierarchy_of_classes_with_many_bases_each_is_read_in_linear_time(tmp_path: Path):
    def run(scale: int) -> None:
        width = 8 * scale
        lines = ["class C4(SentenceTransformer): ..."]
        for level in range(3, -1, -1):
            lines.append(f"class C{level}({', '.join([f'C{level + 1}'] * width)}): ...")
        lines.append("C0('org/model', trust_remote_code=True)")
        scan(tmp_path / str(scale), {"app.py": LOADERS + "\n".join(lines) + "\n"})

    assert scaling_ratio(run) < 10


@pytest.mark.parametrize(
    ("bases", "remote"),
    [("SentenceTransformer, CrossEncoder", True), ("CrossEncoder, SentenceTransformer", None)],
)
def test_a_class_is_read_as_the_first_loader_it_extends(
    tmp_path: Path, bases: str, remote: bool | None
):
    # A call runs the constructor of the first base that has one, so its positions are the ones
    # read: the flag is 8th for a SentenceTransformer, and is not at the 7th or 9th of the other.
    found, gaps = _loader_scan(
        tmp_path,
        f"class Mine({bases}): ...\nMine('org/model', None, None, None, None, None, None, True)\n",
    )
    assert found == {"org/model": remote}
    assert gaps == []


@pytest.mark.parametrize(
    "body",
    [
        # What another release has at the other position: a revision, a cache folder, a size.
        "SentenceTransformer('org/model', None, None, None, None, None, None, 'main')",
        "SentenceTransformer('org/model', None, None, None, None, None, 'cache')",
        "SentenceTransformer('org/model', None, None, None, None, None, None, 1)",
        "SentenceTransformer('org/model', None, None, None, None, None, None, 'yes')",
        "SentenceTransformer('org/model', None, None, None, None, None, None, 1.5)",
        "SentenceTransformer('org/model', None, None, None, None, None, None, b'x')",
        "CrossEncoder('org/model', 1, 512, 'cpu', {}, {}, {'a': 1})",
        "CrossEncoder('org/model', 1, 512, 'cpu', {}, {}, 'main')",
        "CrossEncoder('org/model', 1, 512, 'cpu', {}, {}, None, None, 1)",
        "LLM('org/model', None, 'auto', False, 4)",
        "LLM('org/model', None, 'auto', False, 'yes')",
        "LLM('org/model', None, 'auto', 0, 'x')",
        "LLM('org/model', None, 'auto', 'x')",
        f"pipeline('text-generation', 'org/model', {'None, ' * 11}'yes')",
        f"pipeline('text-generation', 'org/model', {'None, ' * 12}1)",
    ],
)
def test_a_text_or_a_number_that_is_true_at_a_flags_position_is_a_gap(tmp_path: Path, body: str):
    # Libraries read the flag by its truth, so the value may be the flag in the release that has it
    # there, and a parameter of another kind in another: it is not known to be no flag.
    found, gaps = _loader_scan(tmp_path, body + "\n")
    assert found == {"org/model": None}
    assert [gap.split(": ", 2)[-1] for gap in gaps] == [REMOTE]


@pytest.mark.parametrize("plain", ["{1}", "(1, 2)", "f'{x}'", "lambda: 0", "{'a': 1}", "[1]"])
def test_a_set_a_tuple_a_text_template_or_a_lambda_at_a_flags_position_is_a_gap(
    tmp_path: Path, plain: str
):
    found, gaps = _loader_scan(
        tmp_path,
        f"x = 1\nSentenceTransformer('org/model', None, None, None, None, None, {plain}, {plain})\n",
    )
    assert found == {"org/model": None}
    assert [gap.split(": ", 2)[-1] for gap in gaps] == [REMOTE]


def test_a_flag_by_name_is_the_only_one_read_when_the_other_position_holds_another_argument(
    tmp_path: Path,
):
    # ``cache_folder`` is 7th for sentence-transformers 3 and later: a name there is not the flag.
    found, gaps = _loader_scan(
        tmp_path,
        "cache = '.'\nSentenceTransformer('org/model', None, None, None, None, None, cache, "
        "trust_remote_code=False)\n",
    )
    assert found == {"org/model": None}
    assert gaps == []


def test_the_positions_of_a_constructor_are_not_read_from_a_method_of_what_it_made(
    tmp_path: Path,
):
    found, gaps = _loader_scan(
        tmp_path,
        "SentenceTransformer('org/model').encode('x', None, None, None, None, None, True, "
        "model='org/other')\n",
    )
    assert found == {"org/model": None, "org/other": None}
    assert gaps == []


@pytest.mark.parametrize(
    ("body", "gap"),
    [
        ("class Loop(Loop): ...\nLoop('org/model', trust_remote_code=True)", False),
        ("class A(B): ...\nclass B(A): ...\nA('org/model', trust_remote_code=True)", False),
        (
            "class Loop(Loop, SentenceTransformer): ...\nLoop('org/model', trust_remote_code=True)",
            True,
        ),
    ],
)
def test_cyclic_class_inheritance_does_not_recurse_unboundedly(
    tmp_path: Path, body: str, gap: bool
):
    # A class that extends a loader and itself is a class of the project that the reader does not
    # follow; one that extends no loader is no call of one.
    found, gaps = _loader_scan(tmp_path, body + "\n")
    assert found == {}
    assert gaps == ([given("app.py", _ends_at(body + "\n"))] if gap else [])


def test_diamond_inheritance_of_plain_mixin_still_reads_loader(tmp_path: Path):
    found, gaps = _loader_scan(
        tmp_path,
        "class Mix: ...\nclass Left(Mix): ...\nclass Right(Mix, SentenceTransformer): ...\n"
        "class Mine(Left, Right): ...\nMine('org/model', trust_remote_code=True)\n",
    )
    assert found == {"org/model": True} and gaps == []


# Forms of a class of the project that #484 left silent (#496, rows 1, 3 to 7): each is read as the
# class it is, or is a gap when the reader cannot say what it makes.
SCOPES = {
    "an alias": "class Mine(SentenceTransformer): ...\nM2 = Mine\n",
    "an alias of an alias": "class Mine(SentenceTransformer): ...\nM1 = Mine\nM2 = M1\n",
    "an annotated alias": "class Mine(SentenceTransformer): ...\nM2: type = Mine\n",
    "a class bound twice, the same": (
        "if cond():\n    class M2(SentenceTransformer): ...\n"
        "else:\n    class M2(SentenceTransformer): ...\n"
    ),
    "a class bound twice, as one and its alias": (
        "class Mine(SentenceTransformer): ...\nif cond():\n    class M2(SentenceTransformer): ...\n"
        "else:\n    M2 = Mine\n"
    ),
    "type() with no namespace": "M2 = type('M2', (SentenceTransformer,), {})\n",
    "type() with a namespace that adds nothing": (
        "M2 = type('M2', (SentenceTransformer,), {'__doc__': 'x', 'size': 3})\n"
    ),
    "type() with a list of bases": "M2 = type('M2', [SentenceTransformer], {})\n",
    "type() of a class of the project": (
        "class Mine(SentenceTransformer): ...\nM2 = type('M2', (Mine,), {})\n"
    ),
    "an alias of a class made by type()": ("M = type('M', (SentenceTransformer,), {})\nM2 = M\n"),
}


@pytest.mark.parametrize(
    "call",
    [
        "M2('org/model', trust_remote_code=True)",
        "M2(model_name_or_path='org/model', trust_remote_code=True)",
    ],
)
@pytest.mark.parametrize("program", SCOPES.values(), ids=list(SCOPES))
def test_a_class_reached_by_another_name_or_made_by_type_is_read_as_the_loader_it_extends(
    tmp_path: Path, program: str, call: str
):
    found, gaps = _loader_scan_all(tmp_path, program + call + "\n")
    assert found == {"org/model": True}
    assert len(gaps) == 1 and THROUGH in gaps[0]


@pytest.mark.parametrize("prefix", ["exec('0')\n", "from mixmod import *\n"])
def test_a_class_bound_twice_is_not_read_in_a_file_that_may_change_a_class(
    tmp_path: Path, prefix: str
):
    program = (
        prefix + "if cond():\n    class M2(SentenceTransformer): ...\n"
        "else:\n    class M2(SentenceTransformer): ...\nM2('org/model', trust_remote_code=True)\n"
    )
    found, gaps = _loader_scan_all(tmp_path, program)
    assert found == {}
    assert gaps == [given("app.py", _ends_at(program))]


@pytest.mark.parametrize("hops", [1, 3, 4, 7])
def test_simple_aliases_preserve_the_loader_across_inheritance_depth(tmp_path: Path, hops: int):
    aliases = "".join(f"M{n} = {'Mine' if n == 1 else f'M{n - 1}'}\n" for n in range(1, hops + 1))
    program = (
        "class Mine(SentenceTransformer): ...\n"
        + aliases
        + f"M{hops}('org/model', trust_remote_code=True)\n"
    )
    found, gaps = _loader_scan_all(tmp_path, program)
    assert found == {"org/model": True}
    assert len(gaps) == 1 and THROUGH in gaps[0]


def test_a_class_bound_over_and_over_and_called_over_and_over_ends_in_a_gap_of_the_file(
    tmp_path: Path,
):
    program = "if cond():\n    class M2(SentenceTransformer): ...\n" * 1000 + "M2('org/m')\n" * 1000
    found, gaps = _loader_scan_all(tmp_path, program)
    assert any(CUT in gap for gap in gaps)


def test_an_alias_a_function_binds_is_the_class_in_that_function(tmp_path: Path):
    program = (
        "class Mine(SentenceTransformer): ...\ndef make():\n    M2 = Mine\n"
        "    return M2('org/model', trust_remote_code=True)\n"
        "def other():\n    M2 = print\n    return M2('org/other', trust_remote_code=True)\n"
    )
    found, gaps = _loader_scan_all(tmp_path, program)
    assert found == {"org/model": True}
    assert len(gaps) == 1 and THROUGH in gaps[0]


DIFFERS = {
    "a class bound twice, to two loaders": (
        "if cond():\n    class M2(SentenceTransformer): ...\nelse:\n    class M2(CrossEncoder): ...\n"
    ),
    "a class bound twice, one that extends nothing": (
        "if cond():\n    class M2(SentenceTransformer): ...\nelse:\n    class M2: ...\n"
    ),
    "a class bound twice, one that extends another class": (
        "if cond():\n    class M2(SentenceTransformer): ...\nelse:\n    class M2(Other): ...\n"
    ),
    "a class bound twice, one that adds a constructor": (
        "if cond():\n    class M2(SentenceTransformer): ...\n"
        "else:\n    class M2(SentenceTransformer):\n        def __init__(self, n): ...\n"
    ),
    "a class bound twice, one that is no class": (
        "if cond():\n    class M2(SentenceTransformer): ...\nelse:\n    M2 = None\n"
    ),
    "a class bound twice, one by a loop": (
        "class M2(SentenceTransformer): ...\nfor M2 in classes:\n    pass\n"
    ),
    "an alias of a class that adds a constructor": (
        "class Mine(SentenceTransformer):\n    def __init__(self, n): ...\nM2 = Mine\n"
    ),
    "type() with a constructor": (
        "def ini(self, name): ...\nM2 = type('M2', (SentenceTransformer,), {'__init__': ini})\n"
    ),
    "type() with a hook": (
        "def hook(cls): ...\nM2 = type('M2', (SentenceTransformer,), {'__init_subclass__': hook})\n"
    ),
    "type() with a keyword": "M2 = type('M2', (SentenceTransformer,), {}, extra=1)\n",
    "type() with a loader method": (
        "def load(cls): ...\nM2 = type('M2', (SentenceTransformer,), {'from_pretrained': load})\n"
    ),
    "type() with a name that is no text": ("M2 = type('M2', (SentenceTransformer,), {name: 1})\n"),
    "type() with a namespace the reader cannot see": (
        "M2 = type('M2', (SentenceTransformer,), namespace)\n"
    ),
    "type() with a namespace of a call": (
        "M2 = type('M2', (SentenceTransformer,), dict(__init__=print))\n"
    ),
    "type() with starred bases": "M2 = type('M2', (*bases, SentenceTransformer), {})\n",
    "two bases of the project, the first adds a constructor": (
        "class Bad:\n    def __init__(self): ...\nclass Good: ...\n"
        "class M2(Bad, Good, SentenceTransformer): ...\n"
    ),
    "two bases of the project, the second adds a constructor": (
        "class Bad:\n    def __init__(self): ...\nclass Good: ...\n"
        "class M2(Good, Bad, SentenceTransformer): ...\n"
    ),
    "type() with a base that adds a constructor": (
        "class Mine(SentenceTransformer):\n    def __init__(self, n): ...\n"
        "M2 = type('M2', (Mine,), {})\n"
    ),
}


@pytest.mark.parametrize("program", DIFFERS.values(), ids=list(DIFFERS))
def test_a_class_the_reader_cannot_say_the_loader_of_is_a_gap_for_a_model_given_to_it(
    tmp_path: Path, program: str
):
    # A model written out and given by position, or by keyword, to a class that extends a loader
    # and may change how it is made is not read, and is not silent.
    for call in ("M2('org/model', trust_remote_code=True)", "M2(model_name_or_path='org/model')"):
        found, gaps = _loader_scan_all(tmp_path, program + call + "\n")
        assert found == {}
        assert gaps == [given("app.py", _ends_at(program + call + "\n"))]


NOT_THE_LOADER = {
    "an alias of a class that extends nothing": "class Cfg: ...\nM2 = Cfg\n",
    "an alias of a function": "def make(name): ...\nM2 = make\n",
    "an alias of an imported name": "from other import Thing\nM2 = Thing\n",
    "an alias of a class that extends a class that loads no weights": (
        "from langchain_core.tools import BaseTool\nclass Mine(BaseTool): ...\nM2 = Mine\n"
    ),
    "type() of a class that extends nothing": "M2 = type('M2', (object,), {})\n",
    "type() with bases the reader cannot see": "M2 = type('M2', bases, {})\n",
    "type() with one argument": "M2 = type(Cfg)\n",
    "type() rebound": "type = print\nM2 = type('M2', (SentenceTransformer,), {})\n",
    "an alias of what a rebound type() gave": (
        "type = print\nM1 = type('M1', (SentenceTransformer,), {})\nM2 = M1\n"
    ),
    "type() with four arguments": "M2 = type('M2', (SentenceTransformer,), {}, 4)\n",
    "type() with two arguments": "M2 = type('M2', (SentenceTransformer,))\n",
    "a class that extends a class with its own constructor": (
        "class Cfg:\n    def __init__(self, n): ...\nclass Mine(Cfg): ...\nM2 = Mine\n"
    ),
}


@pytest.mark.parametrize("program", NOT_THE_LOADER.values(), ids=list(NOT_THE_LOADER))
def test_a_class_that_extends_no_loader_is_no_call_of_one_by_any_name(tmp_path: Path, program: str):
    found, gaps = _loader_scan_all(tmp_path, program + "M2('org/model', trust_remote_code=True)\n")
    assert found == {}
    assert gaps == []


CLASS_METHOD_CALLS = {
    "a class method that builds the class": (
        "class M(SentenceTransformer):\n    @classmethod\n    def load(cls):\n"
        "        return cls('org/model', trust_remote_code=True)\nM.load()\n"
    ),
    "a class method of a subclass of the loader": (
        "class Base(SentenceTransformer): ...\nclass M(Base):\n    @classmethod\n"
        "    def load(cls):\n        return cls('org/model', trust_remote_code=True)\n"
    ),
    "a class method with the model by keyword": (
        "class M(SentenceTransformer):\n    @classmethod\n    def load(cls):\n"
        "        return cls(model_name_or_path='org/model', trust_remote_code=True)\n"
    ),
    "a class method in a comprehension": (
        "class M(SentenceTransformer):\n    @classmethod\n    def load(cls):\n"
        "        return [cls('org/model', trust_remote_code=True) for _ in range(2)]\n"
    ),
    "an async class method": (
        "class M(SentenceTransformer):\n    @classmethod\n    async def load(cls):\n"
        "        return cls('org/model', trust_remote_code=True)\n"
    ),
    "a class method of positional-only parameters": (
        "class M(SentenceTransformer):\n    @classmethod\n    def load(cls, /):\n"
        "        return cls('org/model', trust_remote_code=True)\n"
    ),
    "a class method that calls the loader of a parent class": (
        "class M(AutoModel):\n    @classmethod\n    def load(cls):\n"
        "        return cls.from_pretrained('org/model', trust_remote_code=True)\n"
    ),
}


@pytest.mark.parametrize("program", CLASS_METHOD_CALLS.values(), ids=list(CLASS_METHOD_CALLS))
def test_a_class_method_that_calls_its_class_is_a_call_of_the_loader_the_class_extends(
    tmp_path: Path, program: str
):
    found, gaps = _loader_scan_all(tmp_path, program)
    assert found == {"org/model": True}
    assert len(gaps) == 1 and THROUGH in gaps[0]


def test_a_loader_method_of_a_class_made_by_type_is_read_as_the_loader(tmp_path: Path):
    program = (
        "M = type('M', (AutoModel,), {})\nM.from_pretrained('org/model', trust_remote_code=True)\n"
    )
    found, gaps = _loader_scan_all(tmp_path, program)
    assert found == {"org/model": True}
    assert len(gaps) == 1 and THROUGH in gaps[0]


@pytest.mark.parametrize("also_imports_sdk", [False, True])
@pytest.mark.parametrize(
    "definition",
    [
        "class Loader(SentenceTransformer): pass",
        "class Meta(type): pass\nclass Loader(SentenceTransformer, metaclass=Meta): pass",
        "class Loader(SentenceTransformer): pass\nLoader.__init__ = adjust",
    ],
)
def test_a_star_imported_loader_is_never_a_clean_keyword_record(
    tmp_path: Path, also_imports_sdk: bool, definition: str
):
    result = scan(
        tmp_path,
        {
            "loaders.py": "from sentence_transformers import SentenceTransformer\n" + definition,
            "client.py": ("import openai\n" if also_imports_sdk else "") + "from loaders import *\n"
            "Loader(model_name_or_path='org/model')\n",
        },
    )
    assert not models(result)
    assert any(gap.startswith("client.py:") and GIVEN in gap for gap in result.surfaces_excluded)


@pytest.mark.parametrize(
    ("exports", "callee", "expect_gap"),
    [
        ("__all__ = []", "Loader", False),
        ("", "_Loader", False),
        ("__all__ = ['_Loader']", "_Loader", True),
    ],
)
def test_a_star_import_consults_the_defining_modules_exported_names(
    tmp_path: Path, exports: str, callee: str, expect_gap: bool
):
    result = scan(
        tmp_path,
        {
            "loaders.py": f"from sentence_transformers import SentenceTransformer\nclass {callee}(SentenceTransformer): pass\n{exports}\n",
            "client.py": f"from loaders import *\n{callee}('org/model')\n",
        },
    )
    assert not models(result)
    assert bool(result.surfaces_excluded) is expect_gap


def test_a_local_parameter_shadows_a_star_imported_class(tmp_path: Path):
    result = scan(
        tmp_path,
        {
            "loaders.py": "from transformers import AutoModel\nclass Loader(AutoModel): pass\n",
            "client.py": "from loaders import *\ndef display(Loader): return Loader('label')\n",
        },
    )
    assert not models(result)
    assert not result.surfaces_excluded


@pytest.mark.parametrize(
    "imported", ["from descriptors import Field as F", "import descriptors as fields"]
)
@pytest.mark.parametrize("hook", [True, False])
def test_a_descriptor_class_imported_into_a_loader_body_can_rewrite_its_owner(
    tmp_path: Path, imported: str, hook: bool
):
    receiver = "F" if imported.startswith("from ") else "fields.Field"
    result = scan(
        tmp_path,
        {
            "descriptors.py": "class Field:\n    "
            + ("def __set_name__(self, owner, name): pass" if hook else "pass"),
            "model.py": "from sentence_transformers import SentenceTransformer\n"
            + imported
            + f"\nclass Loader(SentenceTransformer):\n    field = {receiver}()\nLoader('org/model')\n",
        },
    )
    if hook:
        assert not models(result)
        assert any(GIVEN in gap for gap in result.surfaces_excluded)
    else:
        assert set(models(result)) == {"org/model"}
        assert all(GIVEN not in gap for gap in result.surfaces_excluded)


def test_issue_496_cross_module_subclass_and_cross_module_patching(tmp_path: Path):
    # Row 2: class defined in base.py and imported/called in app.py.
    res = scan(
        tmp_path / "cross_import",
        {
            "base.py": "from sentence_transformers import SentenceTransformer\nclass Base(SentenceTransformer): pass\n",
            "app.py": "from base import Base\nBase('org/model', trust_remote_code=True)\n",
        },
    )
    assert {name: comp.trust_remote_code for name, comp in models(res).items()} == {
        "org/model": True
    }

    # Row 22: class defined in app.py and patched in patcher.py.
    res2 = scan(
        tmp_path / "cross_patch",
        {
            "app.py": "from sentence_transformers import SentenceTransformer\nclass Mine(SentenceTransformer): pass\n",
            "patcher.py": "import app\napp.Mine.__init__ = lambda self, n: None\n",
        },
    )
    assert any(_ASSIGNED in gap for gap in res2.surfaces_excluded), res2.surfaces_excluded


def test_issue_496_sdk_mixin_before_weights_loader_is_not_read_as_plain(tmp_path: Path):
    # Row 14: an SDK mixin that is not a weights loader precedes AutoModel in the MRO.
    found, _ = _loader_scan(
        tmp_path,
        "from huggingface_hub import PyTorchModelHubMixin\n"
        "class M(PyTorchModelHubMixin, AutoModel): pass\n"
        "M.from_pretrained('org/model')\n",
    )
    assert found == {}


@pytest.mark.parametrize("consumer", ["a_client.py", "z_client.py"])
@pytest.mark.parametrize("direct_sdk", [True, False])
def test_an_imported_loader_export_is_resolved_independently_of_scan_order(
    tmp_path: Path, consumer: str, direct_sdk: bool
):
    files = {
        "pkg/__init__.py": "",
        "pkg/loaders.py": ("from transformers import AutoModel\nclass Loader(AutoModel): pass\n"),
        consumer: ("import openai\n" if direct_sdk else "")
        + "import pkg.loaders as backend\n"
        + "backend.Loader.from_pretrained('org/model', trust_remote_code=True)\n",
    }
    result = scan(tmp_path, files)
    assert {n: m.trust_remote_code for n, m in models(result).items()} == {"org/model": True}
    assert any("imported loader class" in gap for gap in result.surfaces_excluded)


def test_an_imported_class_with_its_own_loader_method_does_not_invent_a_model(tmp_path: Path):
    files = {
        "loaders.py": (
            "from transformers import AutoModel\nclass Loader(AutoModel):\n"
            "    @classmethod\n    def from_pretrained(cls, name): return None\n"
        ),
        "client.py": "from loaders import Loader as target\ntarget.from_pretrained('org/model')\n",
    }
    result = scan(tmp_path, files)
    assert not models(result)
    assert any("callee the project defines" in gap for gap in result.surfaces_excluded)


def test_a_shadowed_loader_import_does_not_turn_an_ordinary_call_into_a_model(tmp_path: Path):
    files = {
        "loaders.py": "from transformers import AutoModel\nclass Loader(AutoModel): pass\n",
        "client.py": (
            "from loaders import Loader\ndef metric(Loader):\n"
            "    return Loader.from_pretrained('metric/name')\n"
            "class Metrics: pass\nMetrics.__init__ = print\n"
        ),
    }
    result = scan(tmp_path, files)
    assert not models(result)
    assert not result.surfaces_excluded


def test_a_relative_package_export_is_followed(tmp_path: Path):
    files = {
        "pkg/__init__.py": (
            "from sentence_transformers import SentenceTransformer\n"
            "class Encoder(SentenceTransformer): pass\n"
        ),
        "pkg/client.py": "from . import Encoder\nEncoder('org/model', trust_remote_code=True)\n",
    }
    result = scan(tmp_path, files)
    assert {n: m.trust_remote_code for n, m in models(result).items()} == {"org/model": True}


def test_an_importing_file_over_the_syntax_limit_produces_a_coverage_gap(tmp_path: Path):
    files = {
        "loaders.py": "from transformers import AutoModel\nclass Loader(AutoModel): pass\n",
        "client.py": "from loaders import Loader\n" + "# comment\n" * 40,
    }
    with limits.applied(limits.resolve(["syntax-bytes=256"], {})):
        result = scan(tmp_path, files)
    assert not models(result)
    assert any("client.py" in gap and "syntax-bytes" in gap for gap in result.surfaces_excluded)


def test_a_class_is_worked_out_once_for_each_depth_it_is_reached_at(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    # A hierarchy of four levels in which each class extends every class of the level below is
    # read in the time of its size, not of its paths.
    worked = []
    original = source_python.PythonReader._extends

    def counted(self, module, owner, method, depth):
        worked.append((owner.name, depth))
        return original(self, module, owner, method, depth)

    monkeypatch.setattr(source_python.PythonReader, "_extends", counted)
    width = 12
    levels = [[f"L{level}_{index}" for index in range(width)] for level in range(4)]
    lines = [f"class {name}(SentenceTransformer): ..." for name in levels[3]]
    for level in (2, 1, 0):
        lines += [f"class {name}({', '.join(levels[level + 1])}): ..." for name in levels[level]]
    lines.append(f"{levels[0][0]}('org/model', trust_remote_code=True)")
    found, _ = _loader_scan_all(tmp_path, "\n".join(lines) + "\n")
    assert found == {"org/model": True}
    assert len(worked) == len(set(worked)) <= 4 * 4 * width


NOT_A_CLASS_CALL = {
    "a method that is no class method": (
        "class M(SentenceTransformer):\n    def load(cls):\n"
        "        return cls('org/model', trust_remote_code=True)\n"
    ),
    "a static method": (
        "class M(SentenceTransformer):\n    @staticmethod\n    def load(cls):\n"
        "        return cls('org/model', trust_remote_code=True)\n"
    ),
    "a class method that is given another name": (
        "class M(SentenceTransformer):\n    @classmethod\n    def load(klass):\n"
        "        return cls('org/model', trust_remote_code=True)\n"
    ),
    "a class method that binds the name again": (
        "class M(SentenceTransformer):\n    @classmethod\n    def load(cls):\n"
        "        cls = print\n        return cls('org/model', trust_remote_code=True)\n"
    ),
    "a function": ("def load(cls):\n    return cls('org/model', trust_remote_code=True)\n"),
    "a class method of a class that extends nothing": (
        "class M:\n    @classmethod\n    def load(cls):\n"
        "        return cls('org/model', trust_remote_code=True)\n"
    ),
    "a class method of a class that extends an SDK class that loads no weights": (
        "from langchain_core.tools import BaseTool\nclass M(BaseTool):\n    @classmethod\n"
        "    def load(cls):\n        return cls('org/model', trust_remote_code=True)\n"
    ),
    "a name the class method does not take as its class": (
        "class M(SentenceTransformer):\n    @classmethod\n    def load(cls, other):\n"
        "        return other('org/model', trust_remote_code=True)\n"
    ),
}


@pytest.mark.parametrize("program", NOT_A_CLASS_CALL.values(), ids=list(NOT_A_CLASS_CALL))
def test_a_name_that_is_not_the_class_of_a_class_method_is_not_read_as_the_class(
    tmp_path: Path, program: str
):
    found, gaps = _loader_scan_all(tmp_path, program)
    assert found == {}
    assert gaps == []


@pytest.mark.parametrize(
    ("binding", "body"),
    [
        ("classmethod", "return cls('org/model', trust_remote_code=True)"),
        ("classmethod", "return (lambda: cls('org/model', trust_remote_code=True))()"),
        (
            "alias",
            "def make(): return cls('org/model', trust_remote_code=True)\n        return make()",
        ),
    ],
)
def test_a_bound_class_receiver_keeps_its_identity_across_annotations_and_closures(
    tmp_path: Path, binding: str, body: str
):
    found, gaps = _loader_scan_all(
        tmp_path,
        f"alias = classmethod\nclass Model(SentenceTransformer):\n    @{binding}\n"
        f"    def make(cls: type):\n        {body}\n",
    )
    assert found == {"org/model": True}
    assert len(gaps) == 1 and THROUGH in gaps[0]


@pytest.mark.parametrize(
    "program",
    [
        "class Model(SentenceTransformer):\n    @wrap\n    @classmethod\n"
        + "    def make(cls: type): return cls('org/model')\n",
        "class Model(SentenceTransformer):\n    @classmethod\n"
        + "    def make(cls: type): return cls('org/model')\nModel.__init__ = build\n",
        "class Other(SentenceTransformer): ...\nclass Helper(SentenceTransformer):\n"
        + "    @staticmethod\n    def run(instance): super(Other, instance).__init__('org/model')\n",
        "MODEL = 'org/model'\nclass Model(SentenceTransformer):\n"
        + "    def __init__(self, n): ...\nModel(MODEL)\n",
    ],
)
def test_a_loader_with_an_unread_implementation_has_no_model_record(tmp_path: Path, program: str):
    found, gaps = _loader_scan_all(tmp_path, program)
    assert found == {}
    assert any(GIVEN in gap for gap in gaps)


@pytest.mark.parametrize(
    ("argument", "expect_gap"),
    [("**options", True), ("**{}", False), ("**{'batch_size': 8}", False)],
)
def test_an_overridden_loader_reports_an_opaque_keyword_pack(
    tmp_path: Path, argument: str, expect_gap: bool
):
    found, gaps = _loader_scan_all(
        tmp_path,
        "class Model(AutoModel):\n    @classmethod\n"
        "    def from_pretrained(cls, **opts): ...\n"
        f"options = read_options()\nModel.from_pretrained({argument})\n",
    )
    assert found == {}
    assert bool(gaps) is expect_gap
    assert all(UNREAD in gap for gap in gaps)


def test_a_nested_parameter_shadows_the_bound_class_receiver(tmp_path: Path):
    found, gaps = _loader_scan_all(
        tmp_path,
        "class Model(SentenceTransformer):\n    @classmethod\n"
        "    def make(cls: type): return (lambda cls: cls('label'))(str)\n",
    )
    assert found == {} and gaps == []


def test_many_calls_of_a_name_bound_to_ordinary_factory_results_stay_within_budget(tmp_path: Path):
    program = "fn = make()\n" * 800 + "fn()\n" * 800
    found, gaps = _loader_scan_all(tmp_path, program)
    assert found == {} and gaps == []


def test_a_class_method_of_a_class_that_changes_how_its_loader_is_built_is_a_gap(tmp_path: Path):
    program = (
        "class M(SentenceTransformer):\n    def __init__(self, n): ...\n    @classmethod\n"
        "    def load(cls):\n        return cls('org/model', trust_remote_code=True)\n"
    )
    found, gaps = _loader_scan_all(tmp_path, program)
    assert found == {}
    assert gaps == [given("app.py", 9)]


SUPER_CALLS = {
    "super().__init__ with the model written out": (
        "class W(SentenceTransformer):\n    def __init__(self):\n"
        "        super().__init__('org/model', trust_remote_code=True)\n"
    ),
    "super().__init__ in a nested comprehension": (
        "class W(SentenceTransformer):\n    def __init__(self):\n"
        "        [super().__init__('org/model', trust_remote_code=True) for _ in (1,)]\n"
    ),
    "the loader's __init__ called with self": (
        "class W(SentenceTransformer):\n    def __init__(self):\n"
        "        SentenceTransformer.__init__(self, 'org/model', trust_remote_code=True)\n"
    ),
    "the loader's __init__ called with self, outside a class": (
        "def build(self):\n"
        "    SentenceTransformer.__init__(self, 'org/model', trust_remote_code=True)\n"
    ),
    "super().__init__ with the model by keyword": (
        "class W(SentenceTransformer):\n    def __init__(self):\n"
        "        super().__init__(model_name_or_path='org/model', trust_remote_code=True)\n"
    ),
    "super().from_pretrained in an async class method": (
        "class W(AutoModel):\n    @classmethod\n    async def from_pretrained(cls, *args, **kwargs):\n"
        "        return super().from_pretrained('org/model', trust_remote_code=True)\n"
    ),
    "super().from_pretrained with the model written out": (
        "class W(AutoModel):\n    @classmethod\n    def from_pretrained(cls, *args, **kwargs):\n"
        "        return super().from_pretrained('org/model', trust_remote_code=True)\n"
    ),
    "super().__init__ with a base that is generic": (
        "from typing import Generic, TypeVar\nT = TypeVar('T')\n"
        "class W(SentenceTransformer, Generic[T]):\n    def __init__(self):\n"
        "        super().__init__('org/model', trust_remote_code=True)\n"
    ),
}


@pytest.mark.parametrize("program", SUPER_CALLS.values(), ids=list(SUPER_CALLS))
def test_a_constructor_that_calls_the_loader_it_extends_is_a_call_of_it(
    tmp_path: Path, program: str
):
    # A record, and the gap of a class read in its file only: another module may rebase it.
    found, gaps = _loader_scan_all(tmp_path, program)
    assert found == {"org/model": True}
    if "super(" in program:
        assert len(gaps) == 1 and THROUGH in gaps[0]
    else:
        assert gaps == []  # the SDK's own class, called by name: no class of the project


@pytest.mark.parametrize(
    "base",
    [
        "class Base(SentenceTransformer):\n    def __init__(self, n): ...\n",
        "class Meta(type): ...\nclass Base(SentenceTransformer, metaclass=Meta): ...\n",
        "def deco(c): return c\n@deco\nclass Base(SentenceTransformer): ...\n",
        "from mixmod import Mix\nclass Base(Mix, SentenceTransformer): ...\n",
    ],
)
def test_a_constructor_that_calls_a_loader_through_a_class_that_changes_it_is_a_gap(
    tmp_path: Path, base: str
):
    # What the project's own constructor does with the model is not read: the model written out
    # is given to a callee the project defines.
    program = (
        base + "class W(Base):\n    def __init__(self):\n"
        "        super().__init__('org/model', trust_remote_code=True)\n"
    )
    found, gaps = _loader_scan_all(tmp_path, program)
    assert found == {}
    assert gaps == [given("app.py", _ends_at(program))]


@pytest.mark.parametrize(
    "call",
    [
        "SentenceTransformer.__init__(*args)",
        "SentenceTransformer.__init__(*args, 'org/model')",
        "SentenceTransformer.__init__(*args, trust_remote_code=True)",
    ],
)
def test_the_parent_call_of_a_loader_with_a_starred_first_argument_is_a_gap(
    tmp_path: Path, call: str
):
    # Which argument is ``self`` and which the model is not known: the model is not read.
    found, gaps = _loader_scan_all(tmp_path, f"def build(args):\n    {call}\n")
    assert found == {}
    assert gaps == [unread("app.py", 6)]


@pytest.mark.parametrize(
    "base",
    [
        "from myhub import AutoModel as Base",
        "from myhub import SentenceTransformer as Base",
        "import myhub\nBase = myhub.CrossEncoder",
    ],
)
def test_the_parent_call_of_a_class_that_is_no_sdks_is_not_read_as_a_loader(
    tmp_path: Path, base: str
):
    # A class named like a loader, of a library that is no SDK, is no loader.
    program = (
        base + "\ndef build(self):\n    Base.__init__(self, 'org/model', trust_remote_code=True)\n"
    )
    found, gaps = _loader_scan_all(tmp_path, program)
    assert found == {}
    assert gaps == []


@pytest.mark.parametrize(
    "bases",
    [
        "Base",
        "Mix, SentenceTransformer",
        "SentenceTransformer, Mix",
        "Base[int]",
    ],
)
def test_a_constructor_that_calls_a_loader_through_a_class_of_the_project_is_read_through_it(
    tmp_path: Path, bases: str
):
    program = (
        "from typing import Generic, TypeVar\nT = TypeVar('T')\n"
        "class Mix: ...\nclass Base(SentenceTransformer, Generic[T]): ...\n"
        f"class W({bases}):\n    def __init__(self):\n"
        "        super().__init__('org/model', trust_remote_code=True)\n"
    )
    found, gaps = _loader_scan_all(tmp_path, program)
    assert found == {"org/model": True}
    assert len(gaps) == 1 and THROUGH in gaps[0]


INLINE_TYPED = {
    "a call of the class": "type('M', (SentenceTransformer,), {})('org/model', trust_remote_code=True)",
    "a call by keyword": (
        "type('M', [SentenceTransformer], {})(model_name_or_path='org/model', trust_remote_code=True)"
    ),
    "a loader method": "type('M', (AutoModel,), {}).from_pretrained('org/model', trust_remote_code=True)",
}


@pytest.mark.parametrize("program", INLINE_TYPED.values(), ids=list(INLINE_TYPED))
def test_a_class_made_by_type_where_it_is_called_is_read_as_the_loader_it_extends(
    tmp_path: Path, program: str
):
    found, gaps = _loader_scan_all(tmp_path, program + "\n")
    assert found == {"org/model": True}
    assert len(gaps) == 1 and THROUGH in gaps[0]


@pytest.mark.parametrize(
    "program",
    [
        "type('M', (SentenceTransformer,), {'__init__': print})('org/model')",
        "type('M', (SentenceTransformer,), ns)('org/model')",
        "type('M', (SentenceTransformer,), {}, extra=1)('org/model')",
        "type('M', (AutoModel,), {'from_pretrained': print}).from_pretrained('org/model')",
    ],
)
def test_a_class_made_by_type_that_changes_its_loader_is_a_gap_where_it_is_called(
    tmp_path: Path, program: str
):
    found, gaps = _loader_scan_all(tmp_path, program + "\n")
    assert found == {}
    assert gaps == [given("app.py", _ends_at(program + "\n"))]


@pytest.mark.parametrize(
    "body",
    [
        "Thread(target=type('M', (SentenceTransformer,), {}), args=('org/model',))",
        "list(map(type('M', (SentenceTransformer,), {}), ['org/model']))",
    ],
)
def test_a_class_made_by_type_given_to_a_runner_is_a_gap(tmp_path: Path, body: str):
    found, gaps = _loader_scan(tmp_path, MORE + body + "\n")
    assert found == {}
    assert len(gaps) == 1 and _PASSED in gaps[0]


@pytest.mark.parametrize(
    "program",
    [
        "type('M', (object,), {})('org/model', trust_remote_code=True)",
        "type('M', (SentenceTransformer,))('org/model')",
        "type('M', bases, {})('org/model')",
        "type(x)('org/model')",
        "def make(a, b, c): ...\nmake('M', (SentenceTransformer,), {})('org/model')",
        "make = print\nmake('M', (AutoModel,), {}).from_pretrained('org/model')",
    ],
)
def test_a_call_of_what_type_made_that_extends_no_loader_is_no_read(tmp_path: Path, program: str):
    found, gaps = _loader_scan_all(tmp_path, program + "\n")
    assert found == {} and gaps == []


EXPLICIT_PARENT = {
    "a class of the project": (
        "class Base(SentenceTransformer): ...\nclass Sub(Base):\n    def __init__(self):\n"
        "        Base.__init__(self, 'org/model', trust_remote_code=True)\n"
    ),
    "cls in a class method": (
        "class M(SentenceTransformer):\n    @classmethod\n    def make(cls, obj):\n"
        "        cls.__init__(obj, 'org/model', trust_remote_code=True)\n"
    ),
    "a class made by type()": (
        "def build(self):\n    type('M', (SentenceTransformer,), {}).__init__(self, 'org/model', "
        "trust_remote_code=True)\n"
    ),
}


@pytest.mark.parametrize("program", EXPLICIT_PARENT.values(), ids=list(EXPLICIT_PARENT))
def test_the_parent_call_of_a_class_of_the_project_is_the_call_of_the_loader_it_extends(
    tmp_path: Path, program: str
):
    found, gaps = _loader_scan_all(tmp_path, program)
    assert found == {"org/model": True}
    assert len(gaps) == 1 and THROUGH in gaps[0]


@pytest.mark.parametrize(
    "program",
    [
        "class Base(SentenceTransformer):\n    def __init__(self, n): ...\nclass Sub(Base):\n"
        "    def __init__(self):\n        Base.__init__(self, 'org/model')\n",
        "class Meta(type): ...\nclass Base(SentenceTransformer, metaclass=Meta): ...\n"
        "def build(self):\n    Base.__init__(self, 'org/model')\n",
    ],
)
def test_the_parent_call_of_a_class_that_changes_its_loader_is_a_gap(tmp_path: Path, program: str):
    found, gaps = _loader_scan_all(tmp_path, program)
    assert found == {}
    assert gaps == [given("app.py", _ends_at(program))]


@pytest.mark.parametrize(
    "program",
    [
        "class Base:\n    def __init__(self, n): ...\ndef build(self):\n    Base.__init__(self, 'org/model')\n",
        "class Base(SentenceTransformer): ...\ndef build():\n    Base.__init__()\n",
        "class Base(SentenceTransformer): ...\ndef build(self, args):\n    Base.other(self, 'org/model')\n",
    ],
)
def test_the_parent_call_of_a_class_that_extends_no_loader_is_no_read(tmp_path: Path, program: str):
    found, gaps = _loader_scan_all(tmp_path, program)
    assert found == {} and gaps == []


def test_the_parent_call_of_a_class_of_the_project_with_a_starred_first_argument_is_a_gap(
    tmp_path: Path,
):
    program = "class Base(SentenceTransformer): ...\ndef build(args):\n    Base.__init__(*args, 'org/model')\n"
    found, gaps = _loader_scan_all(tmp_path, program)
    assert found == {}
    assert gaps == [unread("app.py", 7)]


REBASED = {
    "__bases__ stored with setattr": "setattr(W, '__bases__', (Evil,))\n",
    "__bases__ stored": "W.__bases__ = (Evil,)\n",
    "exec": "exec('W.__bases__ = (Evil,)')\n",
    "a name the file also imports": "from mixmod import W\n",
}


@pytest.mark.parametrize("rewrite", REBASED.values(), ids=list(REBASED))
@pytest.mark.parametrize(
    "call",
    [
        "super().__init__('org/model')",
        "super().__init__('org/model', trust_remote_code=True)",
    ],
)
def test_a_parent_call_is_not_read_in_a_file_that_may_change_the_bases_of_its_class(
    tmp_path: Path, rewrite: str, call: str
):
    # The class may have other bases when it runs: what its constructor calls is not the
    # loader's, so it is no record, and the model written out is given to a callee not followed.
    program = (
        rewrite + "class W(SentenceTransformer):\n    def __init__(self):\n        " + call + "\n"
    )
    found, gaps = _loader_scan_all(tmp_path, program)
    assert found == {}
    assert gaps == [given("app.py", _ends_at(program))]


def test_a_parent_loader_method_is_not_read_in_a_file_that_may_change_the_bases_of_its_class(
    tmp_path: Path,
):
    program = (
        "exec('W.__bases__ = (Evil,)')\nclass W(AutoModel):\n    @classmethod\n"
        "    def from_pretrained(cls, *a, **k):\n        return super().from_pretrained('org/model')\n"
    )
    found, gaps = _loader_scan_all(tmp_path, program)
    assert found == {}
    assert gaps == [given("app.py", _ends_at(program))]


def test_a_parent_call_in_a_static_method_is_no_read(tmp_path: Path):
    program = (
        "class W(SentenceTransformer):\n    @staticmethod\n    def make():\n"
        "        super().__init__('org/model', trust_remote_code=True)\n"
    )
    found, gaps = _loader_scan_all(tmp_path, program)
    assert found == {} and gaps == []


@pytest.mark.parametrize(
    "program",
    [
        "class Mixin:\n    def __init__(self, *a, **k): ...\nclass M(Mixin, SentenceTransformer):\n"
        "    def __init__(self, **kw):\n        super().__init__(**kw)\n",
        "exec('pass')\nclass M(SentenceTransformer):\n    def __init__(self, **kw):\n"
        "        super().__init__(**kw)\n",
        "exec('pass')\nclass M(AutoModel):\n    @classmethod\n    def from_pretrained(cls, **kw):\n"
        "        return super().from_pretrained(**kw)\n",
        "class M(SentenceTransformer):\n    def __init__(self, held):\n        opts = {'a': 1}\n"
        "        exec('pass')\n        super().__init__(**opts)\n",
    ],
)
def test_a_dict_spread_in_the_parent_call_of_an_unfollowed_class_is_still_a_gap(
    tmp_path: Path, program: str
):
    # What a dict may hold is the model: ``main`` gave the gap, and a class not read keeps it.
    found, gaps = _loader_scan(tmp_path, program)
    assert found == {}
    assert gaps and all(UNREAD in gap for gap in gaps)


@pytest.mark.parametrize(
    ("base", "gap"),
    [
        ("LLM", True),
        ("SentenceTransformer", True),
        ("TrainerCallback", False),
        ("PushToHubMixin", False),
    ],
)
def test_the_spread_gap_of_an_unfollowed_parent_call_is_for_a_class_that_takes_a_model_name(
    tmp_path: Path, base: str, gap: bool
):
    # A trainer callback or a mixin of transformers takes no model identifier: no gap for it.
    program = (
        "from transformers import TrainerCallback\nfrom transformers.utils import PushToHubMixin\n"
        f"exec('pass')\nclass M({base}):\n    def __init__(self, **kw):\n"
        "        super().__init__(**kw)\n"
    )
    found, gaps = _loader_scan(tmp_path, program)
    assert found == {}
    assert (len(gaps) == 1 and UNREAD in gaps[0]) if gap else gaps == []


def test_the_explicit_form_of_super_in_a_static_method_is_a_call(tmp_path: Path):
    program = (
        "class M(SentenceTransformer):\n    @staticmethod\n    def make(self):\n"
        "        super(M, self).__init__('org/model', trust_remote_code=True)\n"
    )
    found, gaps = _loader_scan_all(tmp_path, program)
    assert found == {"org/model": True}
    assert len(gaps) == 1 and THROUGH in gaps[0]


NOT_THE_SUPER_CALL = {
    "a class that extends nothing": (
        "class W:\n    def __init__(self):\n        super().__init__('org/model')\n"
    ),
    "a class that extends a class of the project that extends nothing": (
        "class A:\n    def __init__(self): ...\nclass B(A):\n    def __init__(self):\n"
        "        super().__init__('org/model', trust_remote_code=True)\n"
    ),
    "a function outside a class": (
        "def build():\n    super().__init__('org/model', trust_remote_code=True)\n"
    ),
    "a class that extends an SDK class that loads no weights": (
        "from langchain_core.tools import BaseTool\nclass W(BaseTool):\n"
        "    def __init__(self):\n        super().__init__('org/model', trust_remote_code=True)\n"
    ),
    "a function nested in a function": (
        "def a():\n    def b():\n        super().__init__('org/model', trust_remote_code=True)\n"
    ),
    "a function nested in a method": (
        "class W(SentenceTransformer):\n    def m(self):\n        def inner():\n"
        "            super().__init__('org/model', trust_remote_code=True)\n"
    ),
    "a lambda in a method": (
        "class W(SentenceTransformer):\n    def m(self):\n"
        "        return lambda: super().__init__('org/model', trust_remote_code=True)\n"
    ),
    "the loader's __init__ with no argument": (
        "def build():\n    SentenceTransformer.__init__()\n"
    ),
    "the __init__ of a class that extends nothing": (
        "class Cfg: ...\ndef build(self):\n    Cfg.__init__(self, 'org/model')\n"
    ),
    "the __init__ of an SDK class that loads no weights": (
        "from langchain_core.tools import BaseTool\n"
        "def build(self):\n    BaseTool.__init__(self, 'org/model', trust_remote_code=True)\n"
    ),
    "super() of another name": (
        "class W(SentenceTransformer):\n    def __init__(self):\n"
        "        sup = print\n        sup().__init__('org/model', trust_remote_code=True)\n"
    ),
}


@pytest.mark.parametrize("program", NOT_THE_SUPER_CALL.values(), ids=list(NOT_THE_SUPER_CALL))
def test_a_call_of_the_parent_that_is_no_loader_is_not_read_as_one(tmp_path: Path, program: str):
    found, gaps = _loader_scan_all(tmp_path, program)
    assert found == {}
    assert gaps == []


OWN_LOADERS = {
    "a constructor that passes on a parameter": (
        "class W(SentenceTransformer):\n    def __init__(self, n):\n"
        "        super().__init__(n, trust_remote_code=True)\nW('org/model')\n",
        7,
    ),
    "a loader method that passes on a parameter": (
        "class W(AutoModel):\n    @classmethod\n    def from_pretrained(cls, name):\n"
        "        return super().from_pretrained(name, trust_remote_code=True)\n"
        "W.from_pretrained('org/model')\n",
        8,
    ),
    "a metaclass": (
        "class Meta(type): ...\nclass W(SentenceTransformer, metaclass=Meta): ...\nW('org/model')\n",
        None,
    ),
    "a decorator": (
        "def deco(c): return c\n@deco\nclass W(SentenceTransformer): ...\nW('org/model')\n",
        None,
    ),
    "a mixin of another module": (
        "from mixmod import Mix\nclass W(Mix, SentenceTransformer): ...\nW('org/model')\n",
        None,
    ),
    "an alias of a class that adds a constructor": (
        "class Mine(SentenceTransformer):\n    def __init__(self, n): ...\nM2 = Mine\nM2('org/model')\n",
        None,
    ),
}


@pytest.mark.parametrize(("program", "line"), OWN_LOADERS.values(), ids=list(OWN_LOADERS))
def test_a_model_written_out_and_given_to_a_class_that_changes_its_loader_is_a_gap(
    tmp_path: Path, program: str, line: int | None
):
    # What the class passes on is a parameter where it calls the loader, and the model it is
    # given is written out: both are gaps, and neither is a record.
    found, gaps = _loader_scan(tmp_path, program)
    assert found == {}
    expected = [] if line is None else [unread("app.py", line)]
    assert gaps == [*expected, given("app.py", _ends_at(program))]


@pytest.mark.parametrize(
    "call",
    [
        "W(name)",
        "W(f'org/{name}')",
        "W(MODEL)",
        "W('')",
        "W(1)",
        "W(None)",
        "W(*args)",
        "W()",
    ],
)
def test_a_model_that_is_not_written_out_is_no_gap_for_a_class_that_changes_its_loader(
    tmp_path: Path, call: str
):
    # What a class passes on is not read, but only a text written out is a model given to it:
    # an argument that is no text, or is empty, is no model, and a name is not read.
    program = "class W(SentenceTransformer):\n    def __init__(self, n=None): ...\n" + call + "\n"
    found, gaps = _loader_scan_all(tmp_path, program)
    assert found == {}
    assert gaps == []


def test_a_model_by_keyword_is_the_one_gap_when_a_text_is_also_given_by_position(
    tmp_path: Path,
):
    program = (
        "class W(SentenceTransformer):\n    def __init__(self, a, **kw): ...\n"
        "W('text', model_name_or_path='org/model')\n"
    )
    found, gaps = _loader_scan_all(tmp_path, program)
    assert found == {}
    assert gaps == [given("app.py", 7)]


def test_the_scope_around_nested_comprehensions_is_worked_out_once(tmp_path: Path):
    class Counting(dict):
        gets = 0

        def get(self, key, default=None):
            type(self).gets += 1
            return super().get(key, default)

    reader = source_python.PythonReader(
        Declarations(ScanResult(scanner_name="source")), frozenset({"a.py"})
    )
    module = reader._load("a.py", "[[[y for y in x] for x in w] for w in v]\n")
    assert module is not None
    (inner,) = (
        node
        for node in ast.walk(module.tree)
        if isinstance(node, ast.ListComp)
        and not any(
            isinstance(other, ast.ListComp) for other in ast.walk(node) if other is not node
        )
    )
    module.scopes = Counting(module.scopes)
    assert reader._outside(module, inner) is None
    Counting.gets = 0
    assert reader._outside(module, inner) is None
    assert Counting.gets == 0


def test_a_class_that_changes_its_loader_is_still_a_gap_for_a_model_by_keyword_as_on_main(
    tmp_path: Path,
):
    program = (
        "class W(SentenceTransformer):\n    def __init__(self, n): ...\n"
        "W(model_name_or_path='org/model')\n"
    )
    found, gaps = _loader_scan_all(tmp_path, program)
    assert found == {}
    assert gaps == [given("app.py", 7)]


@pytest.mark.parametrize(
    "call",
    [
        "registry['m'].from_pretrained('org/model', trust_remote_code=True)",
        "self.model.from_pretrained('org/model', trust_remote_code=True)",
        "make().from_pretrained('org/model', trust_remote_code=True)",
        "registry['m'](model_name_or_path='org/model')",
        "super().from_pretrained('org/model')",
        "super(Mine, cls).__init__('org/model')",
        "getattr(Mine, 'x').__init__(self, 'org/model')",
    ],
)
def test_a_loader_method_called_on_what_is_no_name_is_not_read_as_a_class(
    tmp_path: Path, call: str
):
    # The receiver is an item, an attribute or a call, so no class of the file is named by it.
    found, gaps = _loader_scan_all(tmp_path, "class Mine(SentenceTransformer): ...\n" + call + "\n")
    assert found == {}
    assert all(UNREAD in gap or GIVEN in gap or _UNRESOLVED in gap for gap in gaps)


def test_an_imported_name_is_not_read_as_a_class_the_file_does_not_define(tmp_path: Path):
    found, gaps = _loader_scan_all(tmp_path, "from other import Thing\nThing('org/model')\n")
    assert found == {} and gaps == []


# The second review of #484: a class read as the loader it extends must not turn what ``main``
# gave a gap into a clean record, when the file changes the class in a way the reader does not
# follow, and a flag by position, or a getattr, must not stop the scan or read as no flag.
INJECT = "def inject(self, *args, **kwargs): ...\n"
KEYWORD_CALL = "Mine(model_name_or_path='org/model')\n"
POSITIONAL_CALL = "Mine('org/model')\n"
LOUD = {
    "a hook of a base, __init_subclass__": (
        "class Base(SentenceTransformer):\n    def __init_subclass__(cls, **kwargs): ...\n"
        "class Mine(Base): ...\n"
    ),
    "an async hook": (
        "class Base(SentenceTransformer):\n    async def __init_subclass__(cls): ...\n"
        "class Mine(Base): ...\n"
    ),
    "a descriptor's __set_name__": (
        "class D:\n    def __set_name__(self, owner, name): ...\n"
        "class Mine(SentenceTransformer):\n    x = D()\n"
    ),
    "a subscripted base's __class_getitem__": (
        "class Base(SentenceTransformer):\n    def __class_getitem__(cls, item): ...\n"
        "class Mine(Base[int]): ...\n"
    ),
    "a metaclass's __prepare__": (
        "class Meta(type):\n    def __prepare__(mcs, name, bases): ...\n"
        "class Mine(SentenceTransformer): ...\n"
    ),
    "an __mro_entries__": (
        "class Other:\n    def __mro_entries__(self, bases): ...\n"
        "class Mine(SentenceTransformer): ...\n"
    ),
    "__init_subclass__ assigned to a base": (
        INJECT
        + "class Base(SentenceTransformer): ...\nBase.__init_subclass__ = classmethod(inject)\n"
        "class Mine(Base): ...\n"
    ),
    "__set_name__ assigned to a descriptor's class": (
        INJECT
        + "class D: ...\nD.__set_name__ = inject\nclass Mine(SentenceTransformer):\n    x = D()\n"
    ),
    "__class_getitem__ assigned": (
        INJECT
        + "class Base(SentenceTransformer): ...\nBase.__class_getitem__ = classmethod(inject)\n"
        "class Mine(Base[int]): ...\n"
    ),
    "setattr of a hook": (
        INJECT + "class Base(SentenceTransformer): ...\n"
        "setattr(Base, '__init_subclass__', classmethod(inject))\nclass Mine(Base): ...\n"
    ),
    "the defaults of a constructor changed": (
        "class Mine(SentenceTransformer): ...\nMine.__init__.__defaults__ = (None,)\n"
    ),
    "the code of a loader replaced": (
        INJECT + "class Mine(SentenceTransformer): ...\n"
        "Mine.from_pretrained.__func__.__code__ = inject.__code__\n"
    ),
    "setattr on an attribute of a constructor": (
        "class Mine(SentenceTransformer): ...\nsetattr(Mine.__init__, '__defaults__', ())\n"
    ),
    "the constructor of an instance's class": (
        "class Mine(SentenceTransformer):\n    def swap(self):\n"
        "        self.__class__.__init__ = None\n"
    ),
    "the name rebound by an attribute of a module": (
        "import sys\nclass Other: ...\nclass Mine(SentenceTransformer): ...\n"
        "sys.modules[__name__].Mine = Other\n"
    ),
    "the name rebound by setattr on a module": (
        "import sys\nclass Other: ...\nclass Mine(SentenceTransformer): ...\n"
        "setattr(sys.modules[__name__], 'Mine', Other)\n"
    ),
    "the name deleted from a module": (
        "import sys\nclass Mine(SentenceTransformer): ...\ndelattr(sys.modules[__name__], 'Mine')\n"
    ),
    "the name deleted from a module by del": (
        "import sys\nclass Mine(SentenceTransformer): ...\ndel sys.modules[__name__].Mine\n"
    ),
    "type.__delattr__": (
        "class Mine(SentenceTransformer): ...\ntype.__delattr__(Mine, '__init__')\n"
    ),
    "the name of a base rebound by an attribute of a module": (
        "import sys\nclass Other: ...\nclass Base(SentenceTransformer): ...\nclass Mine(Base): ...\n"
        "sys.modules[__name__].Base = Other\n"
    ),
    "setattr of a harmless name on any object": (
        "class Mine(SentenceTransformer): ...\nconfig = object()\nsetattr(config, 'x', 1)\n"
    ),
    "setattr of an instance": (
        "class Mine(SentenceTransformer):\n    def put(self):\n        setattr(self, 'x', 1)\n"
    ),
    "globals() read": "class Mine(SentenceTransformer): ...\nnames = globals().get('x')\n",
    "vars() read": "class Mine(SentenceTransformer): ...\nother = vars(Mine)\n",
    "locals() read": "class Mine(SentenceTransformer): ...\nlocal = locals()['x']\n",
    "object.__setattr__ of an instance": (
        "class Mine(SentenceTransformer):\n    def put(self, name, value):\n"
        "        object.__setattr__(self, name, value)\n"
    ),
    "type.__setattr__ of a harmless name": (
        "class Mine(SentenceTransformer): ...\ntype.__setattr__(Mine, 'registry', {})\n"
    ),
    "the __dict__ of any object": "class Mine(SentenceTransformer): ...\nnames = Mine.__dict__\n",
    "__setitem__ called": "class Mine(SentenceTransformer): ...\ntable = {}\ntable.__setitem__('x', 1)\n",
    "an import of the file itself": "import app\nclass Mine(SentenceTransformer): ...\n",
    "an import from the file itself": "from app import other\nclass Mine(SentenceTransformer): ...\n",
    "builtins imported": "import builtins\nclass Mine(SentenceTransformer): ...\n",
    "builtins imported from a package": "from builtins import print\nclass Mine(SentenceTransformer): ...\n",
    "importlib imported": "import importlib\nclass Mine(SentenceTransformer): ...\n",
    "import_module imported": (
        "from importlib import import_module\nclass Mine(SentenceTransformer): ...\n"
    ),
    "__build_class__ replaced": (
        "import builtins\nclass Mine(SentenceTransformer): ...\nbuiltins.__build_class__ = None\n"
    ),
    "__build_class__ as a name": "class Mine(SentenceTransformer): ...\nhook = __build_class__\n",
    "builtins as a name": "class Mine(SentenceTransformer): ...\nnames = builtins\n",
    "importlib as a name": "class Mine(SentenceTransformer): ...\nnames = importlib\n",
    "delattr as a name": "class Mine(SentenceTransformer): ...\nremove = delattr\n",
    "eval as a name": "class Mine(SentenceTransformer): ...\nrun = eval\n",
    "exec as a name": "class Mine(SentenceTransformer): ...\nrun = exec\n",
    "a submodule of builtins imported": "import builtins.x\nclass Mine(SentenceTransformer): ...\n",
    "a submodule of the file imported": "import app.x\nclass Mine(SentenceTransformer): ...\n",
    "__build_class__ stored through sys.modules": (
        "import sys\nclass Mine(SentenceTransformer): ...\n"
        "sys.modules['builtins'].__build_class__ = None\n"
    ),
    "a submodule of importlib imported from": (
        "from importlib.machinery import ModuleSpec\nclass Mine(SentenceTransformer): ...\n"
    ),
    "a submodule of builtins imported from": (
        "from builtins.x import y\nclass Mine(SentenceTransformer): ...\n"
    ),
    "__import__ called": "class Mine(SentenceTransformer): ...\n__import__('os')\n",
    "compile called": "class Mine(SentenceTransformer): ...\ncompile('1', 'f', 'eval')\n",
    "__builtins__ read": "class Mine(SentenceTransformer): ...\nnames = __builtins__\n",
    "a base rebound by globals().__setitem__": (
        "class Evil: ...\nclass Base(SentenceTransformer): ...\n"
        "globals().__setitem__('Base', Evil)\nclass Mine(Base): ...\n"
    ),
    "a base rebound by operator.setitem": (
        "import operator\nclass Evil: ...\nclass Base(SentenceTransformer): ...\n"
        "operator.setitem(globals(), 'Base', Evil)\nclass Mine(Base): ...\n"
    ),
    "a base rebound by dict.__setitem__": (
        "class Evil: ...\nclass Base(SentenceTransformer): ...\n"
        "dict.__setitem__(globals(), 'Base', Evil)\nclass Mine(Base): ...\n"
    ),
    "setattr given as a value": (
        INJECT + "import functools\nclass Mine(SentenceTransformer): ...\n"
        "functools.partial(setattr, Mine, '__init__')(inject)\n"
    ),
    "a base rebound through importlib": (
        "import importlib\nclass Evil: ...\nclass Base(SentenceTransformer): ...\n"
        "importlib.import_module(__name__).Base = Evil\nclass Mine(Base): ...\n"
    ),
    "a base rebound through its own module": (
        "import app\nclass Evil: ...\nclass Base(SentenceTransformer): ...\n"
        "app.Base = Evil\nclass Mine(Base): ...\n"
    ),
    "__init__ assigned after the class": (
        INJECT + "class Mine(SentenceTransformer): ...\nMine.__init__ = inject\n"
    ),
    "__new__ assigned after the class": (
        INJECT + "class Mine(SentenceTransformer): ...\nMine.__new__ = staticmethod(inject)\n"
    ),
    "__bases__ assigned": (
        "class Other: ...\nclass Mine(SentenceTransformer): ...\nMine.__bases__ = (Other,)\n"
    ),
    "__class__ assigned": (
        "class Meta(type): ...\nclass Mine(SentenceTransformer): ...\nMine.__class__ = Meta\n"
    ),
    "from_pretrained assigned": (
        INJECT
        + "class Mine(SentenceTransformer): ...\nMine.from_pretrained = classmethod(inject)\n"
    ),
    "an annotated assignment": (
        INJECT + "class Mine(SentenceTransformer): ...\nMine.__init__: object = inject\n"
    ),
    "an augmented assignment": (
        INJECT + "class Mine(SentenceTransformer): ...\nMine.__init__ |= inject\n"
    ),
    "a loop target": (
        INJECT + "class Mine(SentenceTransformer): ...\nfor Mine.__init__ in [inject]: ...\n"
    ),
    "a with target": (
        "class Mine(SentenceTransformer): ...\nwith open('f') as Mine.__init__: ...\n"
    ),
    "a tuple target": (
        INJECT + "class Mine(SentenceTransformer): ...\n(Mine.__init__, other) = (inject, 1)\n"
    ),
    "a comprehension target": (
        INJECT + "class Mine(SentenceTransformer): ...\n[0 for Mine.__init__ in [inject]]\n"
    ),
    "a deleted constructor": "class Mine(SentenceTransformer): ...\ndel Mine.__init__\n",
    "an assignment in a function never called": (
        INJECT + "class Mine(SentenceTransformer): ...\ndef patch():\n    Mine.__init__ = inject\n"
    ),
    "an assignment on cls": (
        INJECT + "class Mine(SentenceTransformer):\n    @classmethod\n    def patch(cls):\n"
        "        cls.__init__ = inject\n"
    ),
    "setattr with a constructor's name": (
        INJECT + "class Mine(SentenceTransformer): ...\nsetattr(Mine, '__init__', inject)\n"
    ),
    "setattr with a name the reader cannot read": (
        INJECT + "class Mine(SentenceTransformer): ...\nname = '__in' + 'it__'\n"
        "setattr(Mine, name, inject)\n"
    ),
    "delattr": "class Mine(SentenceTransformer): ...\ndelattr(Mine, '__init__')\n",
    "type.__setattr__": (
        INJECT
        + "class Mine(SentenceTransformer): ...\ntype.__setattr__(Mine, '__init__', inject)\n"
    ),
    "object.__setattr__ on a class": (
        INJECT
        + "class Mine(SentenceTransformer): ...\nobject.__setattr__(Mine, '__init__', inject)\n"
    ),
    "__setattr__ called on the class": (
        INJECT + "class Mine(SentenceTransformer): ...\nMine.__setattr__('__init__', inject)\n"
    ),
    "a name bound through globals()": (
        "class Other: ...\nclass Mine(SentenceTransformer): ...\nglobals()['Mine'] = Other\n"
    ),
    "globals().update": (
        "class Other: ...\nclass Mine(SentenceTransformer): ...\nglobals().update(Mine=Other)\n"
    ),
    "a name deleted through globals()": (
        "class Mine(SentenceTransformer): ...\ndel globals()['Mine']\n"
    ),
    "a name bound through vars()": (
        "class Other: ...\nclass Mine(SentenceTransformer): ...\nvars()['Mine'] = Other\n"
    ),
    "globals().setdefault": (
        "class Other: ...\nclass Mine(SentenceTransformer): ...\n"
        "globals().setdefault('Mine', Other)\n"
    ),
    "globals().pop": "class Mine(SentenceTransformer): ...\nglobals().pop('Mine')\n",
    "globals().popitem": "class Mine(SentenceTransformer): ...\nglobals().popitem()\n",
    "globals().clear": "class Mine(SentenceTransformer): ...\nglobals().clear()\n",
    "locals().update": (
        "class Other: ...\nclass Mine(SentenceTransformer): ...\nlocals().update(Mine=Other)\n"
    ),
    "a __dict__ written": (
        INJECT + "class Mine(SentenceTransformer): ...\nMine.__dict__['__init__'] = inject\n"
    ),
    "the namespace of a module written": (
        "import sys\nclass Other: ...\nclass Mine(SentenceTransformer): ...\n"
        "sys.modules[__name__].__dict__['Mine'] = Other\n"
    ),
    "exec": "class Mine(SentenceTransformer): ...\nexec('Mine.__init__ = None')\n",
    "eval": "class Mine(SentenceTransformer): ...\neval('0')\n",
    "a walrus in a method's default": (
        INJECT + "class Mine(SentenceTransformer):\n    def m(self, x=(__init__ := inject)): ...\n"
    ),
    "a walrus in an async method's default": (
        INJECT
        + "class Mine(SentenceTransformer):\n    async def m(self, x=(__init__ := inject)): ...\n"
    ),
    "a walrus in a decorator": (
        INJECT + "class Mine(SentenceTransformer):\n    @(__init__ := staticmethod(inject))\n"
        "    def m(self): ...\n"
    ),
    "a walrus in an annotation": (
        INJECT
        + "class Mine(SentenceTransformer):\n    def m(self, x: (__init__ := inject) = 0): ...\n"
    ),
    "a walrus in a return annotation": (
        INJECT + "class Mine(SentenceTransformer):\n    def m(self) -> (__init__ := inject): ...\n"
    ),
    "a walrus in a lambda's default": (
        INJECT + "class Mine(SentenceTransformer):\n    f = lambda x=(__init__ := inject): x\n"
    ),
    "a walrus in a nested class's base": (
        INJECT + "class Mine(SentenceTransformer):\n    class Inner((__init__ := inject)): ...\n"
    ),
    "a walrus in a nested class's keyword": (
        INJECT
        + "class Mine(SentenceTransformer):\n    class Inner(metaclass=(__init__ := inject)): ...\n"
    ),
}
QUIET = {
    "a plain subclass": "class Mine(SentenceTransformer): ...\n",
    "a walrus in a nested class's own body": (
        INJECT + "class Mine(SentenceTransformer):\n    class Inner:\n"
        "        @(__init__ := inject)\n        def m(self): ...\n"
        "        def n(self, x=(__init__ := inject)): ...\n"
    ),
    "a walrus in a method's body": (
        INJECT
        + "class Mine(SentenceTransformer):\n    def m(self):\n        return (__init__ := inject)\n"
    ),
    "an instance's class swapped": (
        "class Mine(SentenceTransformer):\n    def swap(self):\n        self.__class__ = object\n"
    ),
    "eval as a method": "class Mine(SentenceTransformer): ...\nMine.eval()\nMine.exec()\n",
    "compile as a method": "import re\nclass Mine(SentenceTransformer): ...\nre.compile('x')\n",
    "a function's name and docstring set": (
        "class Mine(SentenceTransformer): ...\ndef wrap(f):\n    def w(): ...\n"
        "    w.__name__ = f.__name__\n    w.__doc__ = f.__doc__\n    return w\n"
    ),
    "an instance's dict updated": (
        "class Mine(SentenceTransformer):\n    def put(self, other):\n"
        "        self.__dict__.update(other)\n"
    ),
    "another name stored on a module": (
        "import sys\nclass Mine(SentenceTransformer): ...\nsys.modules[__name__].Other = 1\n"
    ),
    "an instance attribute named like the class": (
        "class Mine(SentenceTransformer):\n    def put(self):\n        self.Mine = 1\n"
    ),
    "a chain of attributes that change no class": (
        "class Mine(SentenceTransformer): ...\nMine.registry.items = {}\n"
    ),
    "__call__ assigned: instances, not construction": (
        "class Mine(SentenceTransformer): ...\nMine.__call__ = lambda self: None\n"
    ),
    "an attribute of a class that is no constructor": (
        "class Mine(SentenceTransformer): ...\nMine.registry = {}\n"
    ),
    "__setattr__ of super()": (
        "class Mine(SentenceTransformer):\n    def put(self, name, value):\n"
        "        super().__setattr__(name, value)\n"
    ),
    "a hook that is no class hook": (
        "class Mine(SentenceTransformer):\n    def __init_subclassx__(cls): ...\n"
    ),
    "a relative import of a sibling named like the file": (
        "from .app import other\nclass Mine(SentenceTransformer): ...\n"
    ),
    "an import of a module that is not the file": "import utils\nclass Mine(SentenceTransformer): ...\n",
}


def _program(tmp_path: Path, program: str, call: str) -> tuple[dict[str, bool | None], list[str]]:
    return _loader_scan_all(tmp_path, program + call)


@pytest.mark.parametrize("program", LOUD.values(), ids=list(LOUD))
def test_a_file_that_changes_a_class_in_a_way_the_reader_does_not_follow_reads_no_class_by_its_bases(
    tmp_path: Path, program: str
):
    # A model given to a class of the project that the reader does not follow is a gap, by
    # keyword as on ``main`` and by position, written out: neither is a clean record of the class.
    for call in (KEYWORD_CALL, POSITIONAL_CALL):
        found, gaps = _program(tmp_path, program, call)
        assert "org/model" not in found
        assert any(GIVEN in gap for gap in gaps)


@pytest.mark.parametrize("program", QUIET.values(), ids=list(QUIET))
def test_ordinary_code_that_stores_or_reads_an_attribute_leaves_a_class_read_as_the_loader(
    tmp_path: Path, program: str
):
    # Recorded as read, by keyword or by position, with the gap ``main`` has for a callee the
    # project defines: another module may change the class, which the collector does not follow.
    for call in (POSITIONAL_CALL, KEYWORD_CALL):
        found, gaps = _program(tmp_path, program, call)
        assert found == {"org/model": None}
        assert any(THROUGH in gap for gap in gaps)
        assert not any(GIVEN in gap for gap in gaps)


@pytest.mark.parametrize(
    ("call", "gap"),
    [
        ("Mine('org/model', trust_remote_code=True)", True),
        ("Mine(model_name_or_path='org/model', trust_remote_code=True)", True),
        ("Mine.from_pretrained('org/model', trust_remote_code=True)", True),
        ("Mine.from_pretrained(pretrained_model_name_or_path='org/model')", True),
        ("SentenceTransformer(model_name_or_path='org/model', trust_remote_code=True)", False),
        ("SentenceTransformer('org/model', trust_remote_code=True)", False),
    ],
)
def test_a_model_given_to_a_class_read_through_its_bases_is_recorded_and_a_gap(
    tmp_path: Path, call: str, gap: bool
):
    # The bases a file names are read in that file only: another module of the project, or the data
    # of a program, may change the class, so the model is recorded as the bases give it and the
    # gap of ``main`` for a callee the project defines is there by keyword and by position.
    found, gaps = _loader_scan_all(
        tmp_path,
        f"class Mine(SentenceTransformer): ...\nfrom transformers import AutoModel\n{call}\n",
    )
    assert any(THROUGH in each for each in gaps) is gap
    assert not any(GIVEN in each for each in gaps)
    assert found["org/model"] is (True if "trust_remote_code" in call else None)
    assert list(found) == ["org/model"]


def test_a_loud_file_still_reads_a_call_of_the_sdk_class_itself(tmp_path: Path):
    found, gaps = _loader_scan(
        tmp_path,
        "class Other: ...\nOther.__init__ = None\nSentenceTransformer('org/model', trust_remote_code=True)\n",
    )
    assert found == {"org/model": True}
    assert gaps == []


def test_a_class_body_is_walked_once_for_each_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    walked: list[str] = []
    original = source_python._bound

    def counting(owner: ast.ClassDef) -> frozenset[str]:
        walked.append(owner.name)
        return original(owner)

    monkeypatch.setattr(source_python, "_bound", counting)
    levels = "class C0(SentenceTransformer): ...\n"
    for level in range(1, 4):
        levels += f"class C{level}(" + ", ".join(f"C{level - 1}" for _ in range(8)) + "): ...\n"
    found, gaps = _loader_scan(
        tmp_path,
        levels + "C3('org/model', None, None, None, None, None, None, True)\n"
        "C3.from_pretrained('org/other', trust_remote_code=True)\n",
    )
    assert found == {"org/model": True, "org/other": True}
    assert sorted(walked) == sorted(set(walked))
    assert gaps == []


@pytest.mark.parametrize("name", ["0", "None", "1.5", "b'x'", "True"])
def test_a_name_that_is_no_string_is_no_reflection_and_does_not_stop_the_scan(
    tmp_path: Path, name: str
):
    found, gaps = _loader_scan(
        tmp_path, f"getattr(AutoModel, {name})\nSentenceTransformer('org/model')\n"
    )
    assert found == {"org/model": None}
    assert gaps == []


def test_a_long_integer_given_to_getattr_does_not_stop_the_scan_of_the_other_files(tmp_path: Path):
    digits = "f" * 5000
    result = scan(
        tmp_path,
        {
            "bad.py": f"from transformers import AutoModel\ngetattr(AutoModel, 0x{digits})\n",
            "good.py": LOADERS + "SentenceTransformer('org/good', trust_remote_code=True)\n",
        },
    )
    assert {name: m.trust_remote_code for name, m in models(result).items()} == {"org/good": True}
    assert not result.scan_failures


def test_a_pipeline_given_a_starred_argument_before_its_flag_is_a_gap(tmp_path: Path):
    found, gaps = _loader_scan(
        tmp_path, "args = []\npipeline('text-generation', 'org/model', *args)\n"
    )
    assert found == {"org/model": None}
    assert [gap.split(": ", 2)[-1] for gap in gaps] == [REMOTE]


def test_an_attribute_assigned_to_a_class_that_loads_no_weights_is_no_gap(tmp_path: Path):
    result = scan(
        tmp_path,
        {
            "app.py": "from langchain_openai import ChatOpenAI\n"
            "ChatOpenAI.invoke = lambda *args: None\nChatOpenAI(model='gpt-4o')\n"
        },
    )
    assert not any(_ASSIGNED in gap for gap in [*result.surfaces_excluded, *result.scan_failures])
    assert "gpt-4o" in models(result)


def test_an_attribute_assigned_to_a_weights_loader_is_a_gap(tmp_path: Path):
    found, gaps = _loader_scan(tmp_path, "SentenceTransformer.__new__ = staticmethod(print)\n")
    assert found == {}
    assert any(_ASSIGNED in gap for gap in gaps)


def _nones(count: int) -> str:
    return "None, " * count


FLAGGED = "{'trust_remote_code': True}"
UNFLAGGED = "{'trust_remote_code': False}"
OTHER = "{'torch_dtype': 'auto'}"


@pytest.mark.parametrize(
    ("body", "remote", "gap"),
    [
        # Options given as a dict by position, where each release's signature has them.
        (f"pipeline('text-generation', 'org/model', {_nones(12)}{FLAGGED})", True, False),
        (f"pipeline('text-generation', 'org/model', {_nones(13)}{FLAGGED})", True, False),
        (f"SentenceTransformer('org/model', {_nones(12)}{FLAGGED})", True, False),
        (f"SentenceTransformer('org/model', {_nones(13)}{FLAGGED})", True, False),
        (f"SentenceTransformer('org/model', {_nones(14)}{FLAGGED})", True, False),
        (f"CrossEncoder('org/model', {_nones(3)}{FLAGGED})", True, False),
        (f"CrossEncoder('org/model', {_nones(4)}{FLAGGED})", True, False),
        (f"CrossEncoder('org/model', {_nones(5)}{FLAGGED})", True, False),
        (f"CrossEncoder('org/model', {_nones(9)}{FLAGGED})", True, False),
        (f"CrossEncoder('org/model', {_nones(10)}{FLAGGED})", True, False),
        (f"CrossEncoder('org/model', {_nones(11)}{FLAGGED})", True, False),
        # What they hold is read as the keyword's: a false flag or another option is no flag.
        (f"pipeline('text-generation', 'org/model', {_nones(13)}{UNFLAGGED})", None, False),
        (f"SentenceTransformer('org/model', {_nones(12)}{OTHER})", None, False),
        (f"CrossEncoder('org/model', {_nones(9)}{OTHER})", None, False),
        # A literal of another kind at those places is no options: no flag and no gap.
        (f"SentenceTransformer('org/model', {_nones(12)}'x')", None, False),
        (f"SentenceTransformer('org/model', {_nones(12)}[1])", None, False),
        (f"SentenceTransformer('org/model', {_nones(12)}(1, 2))", None, False),
        (f"SentenceTransformer('org/model', {_nones(12)}{{1}})", None, False),
        (f"SentenceTransformer('org/model', {_nones(12)}f'{{args}}')", None, False),
        (f"SentenceTransformer('org/model', {_nones(12)}lambda: 0)", None, False),
        (f"SentenceTransformer('org/model', {_nones(12)}1.5)", None, False),
        # Options the reader cannot read are a gap.
        (f"def load(opts): SentenceTransformer('org/model', {_nones(12)}opts)", None, True),
        (f"SentenceTransformer('org/model', {_nones(12)}build())", None, True),
        (f"pipeline('text-generation', 'org/model', {_nones(13)}opts())", None, True),
        # A starred argument before them may shift the places.
        (f"SentenceTransformer('org/model', *args, {_nones(10)}{FLAGGED})", None, True),
        # An expansion before a place where options go may shift them there.
        (f"SentenceTransformer('org/model', {_nones(8)}*args, {FLAGGED})", None, True),
        (f"SentenceTransformer('org/model', {_nones(14)}*args)", None, True),
        # The same by name, as before.
        (f"SentenceTransformer('org/model', model_kwargs={FLAGGED})", True, False),
        # A subclass of the loader is the loader.
        (
            f"class Mine(SentenceTransformer): ...\nMine('org/model', {_nones(12)}{FLAGGED})",
            True,
            False,
        ),
        (
            f"class Mine(SentenceTransformer): ...\nMine('org/model', {_nones(12)}opts())",
            None,
            True,
        ),
    ],
)
def test_a_dict_of_options_given_by_position_is_read_as_the_keyword_is(
    tmp_path: Path, body: str, remote: bool | None, gap: bool
):
    found, gaps = _loader_scan(tmp_path, "args = []\n" + body + "\n")
    assert found == {"org/model": remote}
    assert [gap.split(": ", 2)[-1] for gap in gaps] == ([REMOTE] if gap else [])


# Forms that load a model, or change what loads it, and were silent (issue #496, rows 8 to 11 and
# 17 to 21 and 23). Each gap case fails on the collector before the change and passes after it,
# and each quiet case is what ordinary code does and gives no gap.
_PASSED = (
    "a model loader of an SDK, or of a class of the project that extends one, is given to a call "
    "that runs it later"
)
_UNRESOLVED = "a model is loaded by a loader method of an object the collector cannot resolve"
MORE = (
    "from sentence_transformers import MultiVectorEncoder, SparseEncoder\n"
    "from threading import Thread\n"
    "import operator\n"
)


@pytest.mark.parametrize(
    "body",
    [
        "Thread(target=AutoModel.from_pretrained, args=('org/model',),"
        " kwargs={'trust_remote_code': True}).start()",
        "list(map(AutoModel.from_pretrained, ['org/model']))",
        "load = AutoModel.from_pretrained\nThread(target=load, args=('org/model',)).start()",
        "import concurrent.futures as cf\ncf.ThreadPoolExecutor().map(AutoModel.from_pretrained, [])",
        "import multiprocessing\nmultiprocessing.Pool().apply_async(AutoModel.from_pretrained, ())",
        "async def go(loop):\n    await loop.run_in_executor(None, AutoModel.from_pretrained, 'm')",
        "Thread(target=SentenceTransformer, args=('org/model',)).start()",
        "list(map(SentenceTransformer, ['org/model']))",
        "import itertools\nlist(itertools.starmap(SentenceTransformer, [('org/model',)]))",
        "import multiprocessing\nmultiprocessing.Process(target=SentenceTransformer, args=('m',))",
        "import threading\nthreading.Timer(1, SentenceTransformer, args=('org/model',))",
        "import concurrent.futures as cf\ncf.ThreadPoolExecutor().map(SentenceTransformer, ['m'])",
        "import multiprocessing\nmultiprocessing.Pool().apply_async(SentenceTransformer, ('m',))",
        "async def go(loop):\n    await loop.run_in_executor(None, SentenceTransformer, 'm')",
        # A loader method is given on to any call, a class only to one that runs it.
        "registry = []\nregistry.append(AutoModel.from_pretrained)",
        "dispatch(AutoModel.from_pretrained)",
        "table = dict(load=AutoModel.from_pretrained)",
    ],
)
def test_a_model_loader_given_to_a_call_that_runs_it_later_is_a_gap(tmp_path: Path, body: str):
    found, gaps = _loader_scan(tmp_path, MORE + body + "\n")
    assert found == {}
    assert len(gaps) == 1 and _PASSED in gaps[0]


@pytest.mark.parametrize(
    "call",
    [
        "threading.Thread(target=SentenceTransformer)",
        "threading.Timer(1, SentenceTransformer)",
        "multiprocessing.Process(target=SentenceTransformer)",
        "list(map(SentenceTransformer, []))",
        "itertools.starmap(SentenceTransformer, [])",
        "starmap(SentenceTransformer, [])",
        *(
            f"pool.{name}(SentenceTransformer, [])"
            for name in (
                "apply",
                "apply_async",
                "imap",
                "imap_unordered",
                "map",
                "map_async",
                "run_in_executor",
                "starmap",
                "starmap_async",
                "submit",
            )
        ),
    ],
)
def test_each_call_that_runs_what_it_is_given_makes_a_loader_class_given_to_it_a_gap(
    tmp_path: Path, call: str
):
    found, gaps = _loader_scan(
        tmp_path,
        f"import itertools, multiprocessing, threading\nfrom itertools import starmap\n{call}\n",
    )
    assert found == {}
    assert len(gaps) == 1 and _PASSED in gaps[0]


@pytest.mark.parametrize(
    "body",
    [
        "print(AutoModel.from_pretrained)",
        "hasattr(AutoModel, 'from_pretrained')",
        "isinstance(object(), AutoModel)",
        "Thread(target=print, args=('x',)).start()",
        "list(map(str, [1]))",
        "register(AutoModel)",
        "register(SentenceTransformer)",
        "class CrossEncoder: ...\nlist(map(CrossEncoder, [1]))",
        "from openai import OpenAI\nlist(map(OpenAI, ['key']))",
        "class Mine:\n    @classmethod\n    def from_pretrained(cls, n): ...\nlist(map(Mine.from_pretrained, ['m']))",
        "import typing\nx = typing.cast('object', AutoModel.from_pretrained)",
        # A class of that name in a library that is no AI SDK is no weights loader.
        "from myhub import AutoModel as Hub\nThread(target=Hub.from_pretrained, args=('m',))",
        "from myhub import SentenceTransformer as Hub\nlist(map(Hub, ['m']))",
        # A resolved receiver is no object the reader cannot resolve.
        "from myhub import AutoModel as Hub\nHub.from_pretrained('org/model', trust_remote_code=True)",
        "import foo\nfoo.bar.baz.from_pretrained('org/model', trust_remote_code=True)",
    ],
)
def test_a_loader_given_where_nothing_runs_it_later_is_no_gap(tmp_path: Path, body: str):
    assert _loader_scan(tmp_path, MORE + body + "\n") == ({}, [])


PROJECT_LOADERS = {
    "a class mapped": "class Mine(SentenceTransformer): ...\nlist(map(Mine, ['org/model']))",
    "a class as a thread target": (
        "class Mine(SentenceTransformer): ...\nThread(target=Mine, args=('org/model',)).start()"
    ),
    "a loader method as a thread target": (
        "class Mine(AutoModel): ...\nThread(target=Mine.from_pretrained, args=('org/model',))"
    ),
    "a loader method given to any call": (
        "class Mine(AutoModel): ...\ndispatch(Mine.from_pretrained)"
    ),
    "a class with a constructor of its own, mapped": (
        "class Mine(SentenceTransformer):\n    def __init__(self, n): ...\nlist(map(Mine, ['m']))"
    ),
    "an alias of a class, mapped": (
        "class Mine(SentenceTransformer): ...\nM2 = Mine\nlist(map(M2, ['org/model']))"
    ),
    "a class made by type(), mapped": (
        "M = type('M', (SentenceTransformer,), {})\nlist(map(M, ['org/model']))"
    ),
    "a class of a class, in a keyword": (
        "class A(SentenceTransformer): ...\nclass B(A): ...\nThread(target=B, args=('m',))"
    ),
    "a class given to a pool": (
        "class Mine(SentenceTransformer): ...\npool.starmap(Mine, [('org/model',)])"
    ),
}


@pytest.mark.parametrize("body", PROJECT_LOADERS.values(), ids=list(PROJECT_LOADERS))
def test_a_class_of_the_project_that_extends_a_loader_given_to_a_call_that_runs_it_is_a_gap(
    tmp_path: Path, body: str
):
    found, gaps = _loader_scan(tmp_path, MORE + body + "\n")
    assert found == {}
    assert len(gaps) == 1 and _PASSED in gaps[0]


@pytest.mark.parametrize(
    "body",
    [
        "class Mine(SentenceTransformer): ...\nprint(Mine)\nisinstance(object(), Mine)\nregister(Mine)",
        "class Mine(SentenceTransformer): ...\ndispatch(Mine)",
        "class Mine(SentenceTransformer):\n    def encode(self, t): ...\nlist(map(Mine.encode, ['a']))",
        "class Cfg: ...\nlist(map(Cfg, ['org/model']))",
        "class Cfg:\n    @classmethod\n    def from_pretrained(cls, n): ...\ndispatch(Cfg.from_pretrained)",
        "def helper(n): ...\nThread(target=helper, args=('org/model',))",
        "from other import Mine\nlist(map(Mine, ['org/model']))",
        "class Mine(SentenceTransformer): ...\nThread(target=Mine.other, args=(1,))",
        "class Mine(SentenceTransformer): ...\nThread(target=Mine().encode, args=('t',))",
    ],
)
def test_a_class_of_the_project_given_where_nothing_loads_it_later_is_no_gap(
    tmp_path: Path, body: str
):
    found, gaps = _loader_scan(tmp_path, MORE + body + "\n")
    assert found == {}
    assert gaps == []


@pytest.mark.parametrize(
    "call",
    [
        "loaders['m']('org/model', trust_remote_code=True)",
        "loaders['m'](trust_remote_code=True)",
        "loaders['m'](model_name_or_path='org/model', trust_remote_code=True)",
        "factory()('org/model', trust_remote_code=True)",
        "loaders.get('m')('org/model', trust_remote_code=True)",
        "loaders['a']['b']('org/model', None, None, None, None, None, None, True, trust_remote_code=True)",
    ],
)
def test_an_object_the_reader_cannot_resolve_called_with_the_flag_is_a_gap(
    tmp_path: Path, call: str
):
    found, gaps = _loader_scan(tmp_path, MORE + f"def go(loaders, factory):\n    return {call}\n")
    assert found == {}
    assert len(gaps) == 1 and _UNRESOLVED in gaps[0]


@pytest.mark.parametrize(
    "call",
    [
        "loaders['m']('org/model')",
        "loaders['m']('org/model', trust_remote_code=False)",
        "loaders['m']('org/model', trust_remote_code=flag)",
        "loaders['m']('org/model', trust_remote_code=None)",
        "loaders['m']('text', 3, [4])",
        "loaders['m'].encode('org/model', trust_remote_code=True)",
    ],
)
def test_an_object_the_reader_cannot_resolve_called_without_the_flag_is_no_gap(
    tmp_path: Path, call: str
):
    found, gaps = _loader_scan(tmp_path, MORE + f"def go(loaders, flag):\n    return {call}\n")
    assert found == {}
    assert gaps == []


def test_an_object_the_reader_cannot_resolve_called_with_the_flag_in_a_file_with_no_loader_is_no_gap(
    tmp_path: Path,
):
    result = scan(
        tmp_path,
        {
            "app.py": "from openai import OpenAI\ndef go(loaders):\n    return loaders['m'](trust_remote_code=True)\n"
        },
    )
    assert [*result.surfaces_excluded, *result.scan_failures] == []


def test_a_loader_given_to_an_executor_that_submits_it_is_read_as_a_call(tmp_path: Path):
    found, gaps = _loader_scan(
        tmp_path,
        "import concurrent.futures as cf\n"
        "cf.ThreadPoolExecutor().submit(AutoModel.from_pretrained, 'org/model')\n",
    )
    assert found == {"org/model": None}
    assert gaps == []


@pytest.mark.parametrize(
    "body",
    [
        "list(map(partial(AutoModel.from_pretrained, trust_remote_code=True), ['org/model']))",
        "load = partial(SentenceTransformer, trust_remote_code=True)\nload('org/model')",
    ],
)
def test_a_partial_that_sets_the_flag_and_names_no_model_is_a_gap(tmp_path: Path, body: str):
    _, gaps = _loader_scan(tmp_path, body + "\n")
    assert sum(_PARTIAL in gap for gap in gaps) == 1


def test_a_partial_that_names_the_model_and_the_flag_is_read(tmp_path: Path):
    found, gaps = _loader_scan(
        tmp_path, "partial(AutoModel.from_pretrained, 'org/model', trust_remote_code=True)\n"
    )
    assert found == {"org/model": True}
    assert gaps == []


@pytest.mark.parametrize(
    "body",
    [
        "def cls():\n    return AutoModel\ncls().from_pretrained('org/model', trust_remote_code=True)",
        "reg = {'m': AutoModel}\nreg['m'].from_pretrained('org/model')",
        "class K:\n    def __init__(self):\n        self.kind = AutoModel\n    def load(self):\n"
        "        return self.kind.from_pretrained(pretrained_model_name_or_path='org/model')",
        "def load(factory):\n    return factory().from_pretrained(trust_remote_code=True)",
    ],
)
def test_a_loader_method_called_on_an_object_the_reader_cannot_resolve_is_a_gap(
    tmp_path: Path, body: str
):
    found, gaps = _loader_scan(tmp_path, body + "\n")
    assert found == {}
    assert len(gaps) == 1 and _UNRESOLVED in gaps[0]


@pytest.mark.parametrize(
    "body",
    [
        "def load(tok, path):\n    return tok.from_pretrained(path)",
        "def load(factory, name):\n    return factory().from_pretrained(name)",
        "def load(factory):\n    return factory().from_pretrained('')",
        "def load(factory):\n    return factory().from_pretrained(trust_remote_code=False)",
        "def load(factory, flag):\n    return factory().from_pretrained(trust_remote_code=flag)",
        "def load(factory, path, flag):\n    return factory().from_pretrained(path, trust_remote_code=flag)",
        "reg = {}\nreg['m'].from_defaults(None)",
        "class Mine:\n    @classmethod\n    def from_pretrained(cls, name): ...\nMine.from_pretrained('m')",
    ],
)
def test_a_loader_method_on_an_unresolved_object_without_a_model_is_no_gap(
    tmp_path: Path, body: str
):
    assert _loader_scan(tmp_path, body + "\n") == ({}, [])


def test_a_loader_method_on_an_unresolved_object_in_a_file_with_no_weights_loader_is_no_gap(
    tmp_path: Path,
):
    result = scan(
        tmp_path, {"app.py": "from openai import OpenAI\nreg = {}\nreg['m'].from_pretrained('x')\n"}
    )
    assert [*result.surfaces_excluded, *result.scan_failures] == []


@pytest.mark.parametrize(
    "body",
    [
        "getattr(*(AutoModel, 'from_pretrained'))('org/model', trust_remote_code=True)",
        "getattr(*pair)",
        "getattr(AutoModel, *names)",
        "operator.attrgetter('from_pretrained')(AutoModel)('org/model')",
        "get = operator.attrgetter('from_pretrained')\nget(AutoModel)('org/model')",
        "operator.methodcaller('from_pretrained', 'org/model', trust_remote_code=True)(AutoModel)",
        "vars(AutoModel)['from_pretrained']('org/model')",
        "AutoModel.__dict__['from_pretrained'].__func__(AutoModel, 'org/model')",
        "type.__setattr__(AutoModel, 'from_pretrained', print)",
        "object.__setattr__(SentenceTransformer, '__init__', print)",
        "type.__delattr__(AutoModel, 'from_pretrained')",
        "object.__delattr__(AutoModel, 'from_pretrained')",
        "delattr(AutoModel, 'from_pretrained')",
        "setattr(SentenceTransformer, '__new__', print)",
        "setattr(SentenceTransformer.__init__, '__defaults__', (None,) * 7)",
    ],
)
def test_reaching_or_changing_an_sdk_loader_by_name_in_any_way_is_a_gap(tmp_path: Path, body: str):
    found, gaps = _loader_scan(tmp_path, MORE + body + "\n")
    assert found == {}
    assert len(gaps) == 1 and _NOT_NAMED in gaps[0]


@pytest.mark.parametrize(
    "body",
    [
        "getattr(AutoModel, 'config_class', None)",
        "setattr(SentenceTransformer, 'note', 1)",
        "getattr(SentenceTransformer.__init__, '__doc__')",
        "operator.attrgetter('a.b')(object())",
        "vars(object())['x'] if False else None",
        "vars(object())['x']()",
        "class Plain:\n    def m(self): ...\nvars(Plain)['m'](Plain())\nPlain.__dict__['m'](Plain())",
        "class Plain: ...\ntype.__setattr__(Plain, 'x', 1)",
        "getattr()\nsetattr()\ndelattr()",
    ],
)
def test_reaching_what_is_no_loader_is_no_gap_and_a_call_without_arguments_is_no_failure(
    tmp_path: Path, body: str
):
    assert _loader_scan(tmp_path, MORE + body + "\n") == ({}, [])


@pytest.mark.parametrize(
    "body",
    [
        "for AutoModel.from_pretrained in [print]:\n    pass",
        "import contextlib\nwith contextlib.nullcontext(print) as AutoModel.from_pretrained:\n    pass",
        "[0 for AutoModel.from_pretrained in [print]]",
        "del AutoModel.from_pretrained",
        "AutoModel.from_pretrained += 1",
        "SentenceTransformer.__init__.__defaults__ = (None, None, None, None, None, None, True)",
        "SentenceTransformer.__init__.__kwdefaults__ = {'trust_remote_code': True}",
        "SentenceTransformer.__init__.__code__ = (lambda *a: 0).__code__",
        "AutoModel.from_pretrained.__func__.__defaults__ = (True,)",
        "async def go(ctx):\n    async with ctx as AutoModel.from_pretrained:\n        pass",
    ],
)
def test_storing_on_a_weights_loader_or_its_method_in_any_position_is_a_gap(
    tmp_path: Path, body: str
):
    found, gaps = _loader_scan(tmp_path, body + "\n")
    assert found == {}
    assert len(gaps) == 1 and _ASSIGNED in gaps[0]


@pytest.mark.parametrize(
    ("body", "remote"),
    [
        ("SparseEncoder('org/model')", None),
        (f"SparseEncoder('org/model', {_nones(6)}True)", True),
        (f"SparseEncoder('org/model', {_nones(6)}False)", None),
        *(
            case
            for places in (11, 12, 13)
            for case in (
                (f"SparseEncoder('org/model', {_nones(places)}{FLAGGED})", True),
                (f"SparseEncoder('org/model', {_nones(places)}{UNFLAGGED})", None),
            )
        ),
        ("SparseEncoder(model_name_or_path='org/model', trust_remote_code=True)", True),
        ("MultiVectorEncoder('org/model')", None),
        ("MultiVectorEncoder('org/model', trust_remote_code=True)", True),
        (f"class Mine(SparseEncoder): ...\nMine('org/model', {_nones(6)}True)", True),
    ],
)
def test_the_sparse_and_multi_vector_encoders_are_read_by_position(
    tmp_path: Path, body: str, remote: bool | None
):
    found, gaps = _loader_scan(tmp_path, MORE + body + "\n")
    assert found == {"org/model": remote}
    assert gaps == []


def test_a_sparse_encoder_given_another_parameter_at_the_flag_place_is_a_gap(tmp_path: Path):
    found, gaps = _loader_scan(tmp_path, MORE + f"SparseEncoder('org/model', {_nones(6)}'cuda')\n")
    assert found == {"org/model": None}
    assert [gap.split(": ", 2)[-1] for gap in gaps] == [REMOTE]


@pytest.mark.parametrize("encoder", ["MultiVectorEncoder", "SparseEncoder"])
@pytest.mark.parametrize("options", ["{'trust_remote_code': True}", "read_options()"])
def test_encoder_processor_options_held_by_name_are_checked(
    tmp_path: Path, encoder: str, options: str
) -> None:
    found, gaps = _loader_scan(
        tmp_path, MORE + f"options = {options}\n{encoder}('org/model', processor_kwargs=options)\n"
    )
    if options == "read_options()":
        assert found == {"org/model": None}
        assert [gap.split(": ", 2)[-1] for gap in gaps] == [REMOTE]
    else:
        assert found == {"org/model": True}
        assert gaps == []


@pytest.mark.parametrize("method", ["__init__", "__new__", "from_pretrained"])
def test_the_body_of_an_async_method_binds_nothing_in_its_class(tmp_path: Path, method: str):
    found, gaps = _loader_scan_all(
        tmp_path,
        "class Mine(SentenceTransformer):\n"
        f"    async def go(self):\n        {method} = 1\n"
        "Mine(model_name_or_path='org/model')\n",
    )
    assert found == {"org/model": None}
    assert len(gaps) == 1 and THROUGH in gaps[0]


def test_a_call_with_two_model_arguments_through_its_bases_counts_both(tmp_path: Path):
    found, gaps = _loader_scan_all(
        tmp_path,
        "class Mine(SentenceTransformer): ...\nMine(model='a/b', model_name_or_path='c/d')\n",
    )
    assert set(found) == {"a/b", "c/d"}
    assert [gap.split(": ", 2)[-1] for gap in gaps] == [
        f"2 model arguments are {THROUGH}; not inventoried"
    ]


def test_the_names_that_are_given_only_to_sdk_calls_are_worked_out_again_in_each_file(
    tmp_path: Path,
):
    # ``opts`` goes only to an SDK call in a.py. In b.py it is also given to another call as
    # options, which may change it, so its dict is not read and the flag it holds is not taken:
    # what an earlier file found out about a name must not carry over to a file that uses the
    # name again.
    head = "from sentence_transformers import SentenceTransformer\n"
    result = scan(
        tmp_path,
        {
            "a.py": head + "opts = {'device': 'cpu'}\nSentenceTransformer('org/a', **opts)\n",
            "b.py": head
            + "opts = {'trust_remote_code': True}\nother(model_kwargs=opts)\n"
            + "SentenceTransformer('org/b', **opts)\n",
        },
    )
    assert {name: model.trust_remote_code for name, model in models(result).items()} == {
        "org/a": None,
        "org/b": None,
    }
    assert [gap.split(": ", 2)[:2] for gap in result.surfaces_excluded] == [
        ["a.py:3", REMOTE],
        ["b.py:4", REMOTE],
    ]


R1_MIX = (
    "class Mix:\n"
    "    def __init__(self, **kw):\n"
    "        super().__init__(**kw, trust_remote_code=True)\n"
)


@pytest.mark.parametrize("name", ["_W", "W", "_w", "w"])
def test_a_constructor_of_a_class_that_extends_an_unread_loader_gaps_whatever_its_name(
    tmp_path: Path, name: str
):
    # ``super().__init__`` of a class whose base is not read is a call the project defines
    # and does not follow, whether or not the class is named in CapWords.
    app = (
        "from sentence_transformers import SentenceTransformer\n"
        "from mixmod import Mix\n"
        "class Base(Mix, SentenceTransformer): ...\n"
        f"class {name}(Base):\n"
        "    def __init__(self):\n"
        '        super().__init__(model_name_or_path="org/model")\n'
    )
    result = scan(tmp_path, {"mixmod.py": R1_MIX, "app.py": app})
    assert models(result) == {}
    assert list(result.surfaces_excluded) == [given("app.py", 6)]


@pytest.mark.parametrize("alias", ["m2", "_Mine", "_m"])
def test_an_alias_of_a_class_that_overrides_from_pretrained_gaps_whatever_its_name(
    tmp_path: Path, alias: str
):
    app = (
        "from transformers import AutoModel\n"
        "class Mine(AutoModel):\n"
        "    @classmethod\n"
        "    def from_pretrained(cls, **kw): ...\n"
        f"{alias} = Mine\n"
        f'{alias}.from_pretrained(pretrained_model_name_or_path="org/model", '
        "trust_remote_code=True)\n"
    )
    result = scan(tmp_path, {"app.py": app})
    assert models(result) == {}
    assert list(result.surfaces_excluded) == [given("app.py", 6)]


@pytest.mark.parametrize(
    "body",
    [
        "bases = (SentenceTransformer,)\nM = type('M', bases, {})\nM('org/model')",
        "bases = (SentenceTransformer,)\nM = type('M', (*bases,), {})\nM('org/model')",
        "class Outer:\n    class Mine(SentenceTransformer): pass\nOuter.Mine('org/model')",
        "class Outer:\n    class Mine(AutoModel): pass\nOuter.Mine.from_pretrained('org/model')",
        "class Mine(SentenceTransformer): pass\nreg = [Mine]\nreg[0]('org/model')",
        "class Mine(AutoModel): pass\nreg = {'m': Mine}\nreg['m'].from_pretrained('org/model')",
        "class Mine(SentenceTransformer):\n    @classmethod\n    def run(cls): return list(map(cls, ['org/model']))",
        "from threading import Thread\nclass Mine(SentenceTransformer):\n    @classmethod\n    def run(cls): return Thread(target=cls, args=('org/model',))",
        "class Mine(SentenceTransformer):\n    @classmethod\n    def run(cls): return [cls][0]('org/model')",
    ],
)
def test_indirect_local_loader_forms_report_a_gap(tmp_path: Path, body: str):
    found, gaps = _loader_scan_all(tmp_path, body + "\n")
    assert not found
    assert len(gaps) == 1
    assert "not inventoried" in gaps[0]


@pytest.mark.parametrize(
    "body",
    [
        "class Outer:\n    class Plain: pass\nOuter.Plain('org/model')",
        "class Plain: pass\nreg = [Plain]\nreg[0]('org/model')",
        "class Mine(SentenceTransformer): pass\nreg = (Mine, str)\nreg[1]('org/model')",
        "class Mine(SentenceTransformer): pass\nreg = {'m': Mine, 'other': str}\nreg['other']('org/model')",
        "class Plain:\n    @classmethod\n    def run(cls): return list(map(cls, ['org/model']))",
        "B = (object,)\nM = type('M', B, {})\nM('org/model')",
    ],
)
def test_unrelated_local_selections_remain_complete(tmp_path: Path, body: str):
    found, gaps = _loader_scan_all(tmp_path, body + "\n")
    assert not found and not gaps
