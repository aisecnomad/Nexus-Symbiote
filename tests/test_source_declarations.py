"""Static cross-language model declarations and gaps in unsupported expressions."""

from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path

import pytest

from nexus_symbiote import limits
from nexus_symbiote.cli import main
from nexus_symbiote.core.enums import AssuranceLevel
from nexus_symbiote.core.models import ModelComponent, RegistryEntryComponent
from nexus_symbiote.scanners import source_declarations
from nexus_symbiote.scanners.source import SourceScanner


def _scan(root: Path, **sources: str):
    for name, contents in sources.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(contents, encoding="utf-8")
    return SourceScanner().scan(root)


def _models(result):
    return {c.name: c for c in result.components if isinstance(c, ModelComponent)}


def test_declarations_are_scoped_to_the_import_and_an_sdk_call(tmp_path):
    result = _scan(
        tmp_path,
        **{
            "app.ts": """import {openai as use} from "@ai-sdk/openai";
import {Agent as Assistant} from "@openai/agents";
import {google} from "@ai-sdk/google";
import type {anthropic} from "@ai-sdk/anthropic";
use("chat-1");
const vector = use.embedding("vector-1");
new Assistant({name: "assistant", model: "chat-2"});
google(`chat-3`);
// use("comment")
const decoy = 'google("example")';
function shadow(use: unknown) { use("local") }
anthropic("type-only");
const opts = {model: "unrelated"};
""",
            "app.test.ts": 'import {openai} from "@ai-sdk/openai"; openai("test-only");',
            "foo.d.ts": 'import {openai} from "@ai-sdk/openai"; openai("types");',
            "index.js": 'import {openai} from "./custom"; openai("unrelated");',
        },
    )
    models = _models(result)
    assert set(models) == {"chat-1", "vector-1", "chat-2", "chat-3"}
    assert models["vector-1"].model_type == "embedding"
    assert models["chat-1"].claims["source_reference"].locator == "app.ts:5"
    assert all(c.assurance_level == AssuranceLevel.DECLARED for c in result.components)
    assert not result.surfaces_excluded and not result.scan_failures


@pytest.mark.parametrize(
    ("module", "name", "method"),
    [
        ("openai", "OpenAI", "chat.completions.create"),
        ("openai", "OpenAI", "responses.create"),
        ("@mistralai/mistralai", "Mistral", "chat.complete"),
        ("@mistralai/mistralai", "MistralClient", "chat"),
        ("@anthropic-ai/sdk", "Anthropic", "messages.create"),
    ],
)
def test_constructor_and_bound_client(tmp_path, module, name, method):
    code = f"""import {{ {name} as Client }} from "{module}";
const client = new Client(options);
client.{method}({{model: "alpha-1"}});
new Client(options).{method}({{model: "alpha-2"}});
function f(client) {{ client.{method}({{model: "decoy"}}) }}
"""
    result = _scan(tmp_path, **{"src/index.js": code})
    assert set(_models(result)) == {"alpha-1", "alpha-2"}
    assert not result.surfaces_excluded


def test_canonical_method_tracks_first_location_even_across_languages(tmp_path):
    result = _scan(
        tmp_path,
        **{
            "a.ts": 'import OpenAI from "openai"; const o = new OpenAI(); o.responses.create({model:"chat-1"});',
            "z.py": 'from openai import OpenAI\nOpenAI().responses.create(model="chat-1")\n',
        },
    )
    assert len(result.components) == 1
    model = _models(result)["chat-1"]
    assert model.properties["method"] == "typescript-ast"
    claim = model.claims["source_reference"]
    assert (claim.locator, claim.method) == ("a.ts:1", "typescript-ast")
    assert claim.evidence_refs == ["a.ts:1", "z.py:2"]


@pytest.mark.parametrize(
    "code",
    [
        'import {openai} from "@ai-sdk/openai"; openai(name);',
        'import {Agent} from "@openai/agents"; new Agent({model:"early", ...opts})',
        'import {Agent} from "@openai/agents"; new Agent({model:"early", [key]: "later"})',
        'import {Agent} from "@openai/agents"; new Agent({model:"early", model: late})',
        'import {openai} from "@ai-sdk/openai"; openai(`prefix-${model}`)',
        'import * as sdk from "@ai-sdk/openai"; sdk.openai("name");',
        'const sdk = require("openai");',
        'import {openai} from "@ai-sdk/openai"; openai(',
    ],
)
def test_dynamic_or_invalid_sdk_use_records_a_gap(tmp_path, code):
    result = _scan(tmp_path, **{"app.ts": code})
    assert not result.components
    assert result.surfaces_excluded


def test_named_class_expression_shadows_the_sdk_only_in_its_body(tmp_path):
    code = """import {openai} from "@ai-sdk/openai";
const Factory = class openai {
  static chat(name) { return name; }
  run() { openai.chat("local-method"); }
};
openai.chat("real-sdk");
"""
    result = _scan(tmp_path, **{"app.ts": code})
    assert set(_models(result)) == {"real-sdk"}
    assert not result.surfaces_excluded


@pytest.mark.parametrize(
    "write",
    [
        "openai.chat = custom;",
        "openai[key] ||= custom;",
        "delete openai.chat;",
        "({chat: openai.chat} = custom);",
    ],
)
def test_writes_to_one_import_leave_other_imports_intact(tmp_path, write):
    code = f"""import {{openai, openai as alias}} from "@ai-sdk/openai";
import {{google}} from "@ai-sdk/google";
{write}
openai.chat("uncertain");
alias.chat("also-uncertain");
google("unmodified");
"""
    result = _scan(tmp_path, **{"app.js": code})
    assert set(_models(result)) == {"unmodified"}
    assert result.surfaces_excluded == ["app.js:3: SDK binding or member modified"]


def test_client_method_replacement_is_scoped_to_one_receiver(tmp_path):
    code = """import OpenAI from "openai";
const client = new OpenAI(), other = new OpenAI();
client.responses.create = custom;
function override(other) { other.responses = custom; }
client.responses.create({model: "uncertain"});
other.responses.create({model: "unmodified"});
"""
    result = _scan(tmp_path, **{"index.ts": code})
    assert set(_models(result)) == {"unmodified"}
    assert result.surfaces_excluded == ["index.ts:3: SDK binding or member modified"]


GO = 'package p\nimport (\n sdk "github.com/sashabaranov/go-openai"\n)\n'


def test_qualified_go_struct_and_direct_model_field_only(tmp_path):
    code = (
        GO
        + """
var req = sdk.ChatCompletionRequest{
    Messages: []Message{{Model: "nested"}},
    Model: "chat-1",
}
var emb = sdk.EmbeddingRequest{Model: `vec-2`}
var other = other.ChatCompletionRequest{Model: "other"}
// sdk.ChatCompletionRequest{Model: "comment"}
var docs = `sdk.ChatCompletionRequest{Model: "example"}`
"""
    )
    result = _scan(
        tmp_path,
        **{
            "main.go": code,
            "app_test.go": code.replace("chat-1", "tests-only"),
            "api.go": 'package p\nimport "github.com/openai/openai-go/v2"\n'
            'var req = openai.ChatCompletionNewParams{Model: "new-version"}',
        },
    )
    assert set(_models(result)) == {"chat-1", "vec-2", "new-version"}
    assert _models(result)["vec-2"].model_type == "embedding"
    assert _models(result)["chat-1"].claims["source_reference"].locator == "main.go:8"
    assert not result.surfaces_excluded


@pytest.mark.parametrize(
    "extra",
    [
        "var x = sdk.ChatCompletionRequest{Model: dynamic}",
        'var x = sdk.ChatCompletionRequest{Model: "alpha" + suffix}',
        'var x = sdk.ChatCompletionRequest{Model: "early", Model: "later"}',
        'var x = sdk.ChatCompletionRequest{Model: "name"',
        'func foo() { sdk := local(); sdk.ChatCompletionRequest{Model:"local"} }',
        'import sdk "local/package"\nvar x = sdk.ChatCompletionRequest{Model:"local"}',
        'var x = owner.sdk.ChatCompletionRequest{Model:"local"}',
        "var req sdk.ChatCompletionRequest",
    ],
)
def test_unresolved_go_or_conflicting_binding_is_a_gap(tmp_path, extra):
    result = _scan(tmp_path, **{"file.go": GO + extra})
    assert not result.components and result.surfaces_excluded


def test_terraform_only_direct_declarations_with_bedrock_context(tmp_path):
    text = """# model_id = "ignored"
resource "aws_bedrockagent_agent" "example" {
  foundation_model = "example.chat-v2:1"
  tags = { model_id = "tag" }
}
locals {
  model_id = "example.chat-v1:0"
}
"""
    result = _scan(
        tmp_path,
        **{
            "infra/agent.tf": text,
            "unrelated.tf": 'locals {model_id = "unrelated"}\n// resource "aws_bedrock" "unused" {}',
        },
    )
    assert set(_models(result)) == {"example.chat-v2:1", "example.chat-v1:0"}
    assert _models(result)["example.chat-v1:0"].properties["declaration_line"] == 7
    assert _models(result)["example.chat-v1:0"].properties["method"] == "terraform-local"
    assert _models(result)["example.chat-v2:1"].properties["method"] == "bedrock-hcl"
    assert not result.surfaces_excluded


@pytest.mark.parametrize("ending", ["", "}}", "}\nlocals { model_id = ", "/* unfinished", "<<EOF"])
def test_incomplete_bedrock_blocks_never_publish_partial_evidence(tmp_path, ending):
    block = 'resource "aws_bedrockagent_agent" "one" {\n  foundation_model = "chat-1"\n'
    result = _scan(tmp_path, **{"agent.tf": block + ending})
    assert not result.components
    assert result.surfaces_excluded == [
        "agent.tf:1: source declaration syntax or binding unsupported"
    ]


def test_bedrock_token_limit_precedes_recording_any_models(tmp_path):
    # A valid literal precedes a large array. The whole file must fit the token budget.
    text = (
        'data "aws_bedrock_foundation_model" "one" { model_id = "large-chat" }\n'
        + "locals { values = ["
        + "0," * 50_000
        + "] }\n"
    )
    result = _scan(tmp_path, **{"agent.tf": text})
    assert not result.components
    assert result.surfaces_excluded == [
        "agent.tf:1: source declaration syntax or binding unsupported"
    ]


POD = """apiVersion: v1
kind: Pod
spec:
  containers:
    - image: busybox:latest
      args: [--model, ignored]
    - image: vllm/vllm-openai@sha256:DIGEST
      args: [--model, org/chat-7b]
""".replace("DIGEST", "a" * 64)


def test_manifest_model_and_image_are_separate_declarations(tmp_path):
    result = _scan(
        tmp_path,
        **{"k8s/manifest.yml": POD, "deploy/pod.yaml": POD.replace("--model, ", "--model=")},
    )
    model = _models(result)["org/chat-7b"]
    assert model.claims["source_reference"].evidence_refs == [
        "deploy/pod.yaml:8",
        "k8s/manifest.yml:8",
    ]
    images = [c for c in result.components if isinstance(c, RegistryEntryComponent)]
    assert len(images) == 1 and images[0].package_url.startswith("pkg:oci/vllm-openai@sha256")
    assert images[0].properties["source_paths"] == ["deploy/pod.yaml", "k8s/manifest.yml"]
    assert not result.surfaces_excluded


def test_cronjob_uses_only_known_server_arguments_and_locates_bad_images(tmp_path):
    manifest = """apiVersion: batch/v1
kind: CronJob
spec:
  jobTemplate:
    spec:
      template:
        spec:
          containers:
            - image: "$(IMAGE)"
              args: [--model, unknown-image]
            - image: pytorch/pytorch:latest
              args: [--model, framework-only]
            - image: vllm/vllm-openai:latest
              args: [--model-id, served-chat]
"""
    result = _scan(tmp_path, **{"deploy/jobs.yaml": manifest})
    assert set(_models(result)) == {"served-chat"}
    claim = _models(result)["served-chat"].claims["source_reference"]
    assert claim.locator == "deploy/jobs.yaml:14"
    assert len([c for c in result.components if isinstance(c, RegistryEntryComponent)]) == 2
    assert result.surfaces_excluded == ["deploy/jobs.yaml:9: Kubernetes image unresolved"]


def test_image_limit_keeps_existing_origins_but_refuses_new_images(tmp_path, monkeypatch):
    monkeypatch.setattr(source_declarations, "MAX_RECORDS", 1)
    result = _scan(
        tmp_path,
        **{
            "k8s/a.yaml": POD,
            "k8s/b.yaml": POD.replace("vllm/vllm-openai", "other/vllm-openai").replace(
                "org/chat-7b", "org/unadmitted"
            ),
            "k8s/c.yaml": POD,
        },
    )
    assert set(_models(result)) == {"org/chat-7b"}
    [image] = [c for c in result.components if isinstance(c, RegistryEntryComponent)]
    assert image.properties["source_paths"] == ["k8s/a.yaml", "k8s/c.yaml"]
    assert result.surfaces_excluded == [
        "k8s/b.yaml:1: source declaration syntax or binding unsupported"
    ]


def test_yaml_token_budget_is_applied_per_document_before_composition(tmp_path, monkeypatch):
    monkeypatch.setattr(source_declarations, "YAML_TOKEN_LIMIT", 20)
    result = _scan(
        tmp_path,
        **{
            "a/mlflow.yaml": "registered_model: ignored-chat\nnotes: [" + "foo," * 20 + "]\n",
            "b/mlflow.yaml": "registered_model: recorded-chat\n",
        },
    )
    assert set(_models(result)) == {"recorded-chat"}
    assert result.surfaces_excluded == [
        "a/mlflow.yaml:1: source declaration syntax or binding unsupported"
    ]


def test_repeated_arguments_keep_their_container_positions(tmp_path):
    manifest = """apiVersion: v1
kind: Pod
metadata: {name: chatbot}
spec:
  containers:
    - image: vllm/vllm-openai:latest
      args: [--model, chatbot]
  initContainers:
    - image: vllm/vllm-openai:latest
      command: [vllm, --model=chatbot]
"""
    result = _scan(tmp_path, **{"pod.yaml": manifest})
    assert _models(result)["chatbot"].claims["source_reference"].evidence_refs == [
        "pod.yaml:7",
        "pod.yaml:10",
    ]
    assert not result.surfaces_excluded


def test_equal_values_in_other_fields_do_not_move_model_evidence(tmp_path):
    result = _scan(
        tmp_path,
        **{
            "mlflow.yaml": "label: shared-v1\nregistered_model: shared-v1\n",
            "assistant.json": """{
"object": "assistant",
"name": "shared-v1",
"model": "shared-v1"
}""",
            "assistants/list.json": """{"object":"list","data":[
{"object":"assistant","model":"shared-v1"},
{"object":"assistant","model":"shared-v1"}
]}""",
            "n8n/weekly.json": """{"nodes":[
{"type":"@n8n/n8n-nodes-langchain.lmChatOpenAi","name":"shared-v1",
"parameters":{"model":{"value":"shared-v1"}}}
]}""",
        },
    )
    claim = _models(result)["shared-v1"].claims["source_reference"]
    assert claim.locator == "assistant.json:4"
    assert claim.evidence_refs == [
        "assistant.json:4",
        "assistants/list.json:2",
        "assistants/list.json:3",
        "mlflow.yaml:2",
        "n8n/weekly.json:3",
    ]
    assert not result.surfaces_excluded


def test_configuration_is_qualified_by_kind_and_path(tmp_path):
    result = _scan(
        tmp_path,
        **{
            "configs/mlflow.yaml": "registered_model: churn-2\n",
            "assistant.json": '{"object":"assistant","model":"o3-mini"}',
            "assistants/list.json": '{"object":"list","data":[{"object":"assistant","model":"chat-2"}]}',
            "n8n/weekly.json": json.dumps(
                {
                    "nodes": [
                        {
                            "type": "@n8n/n8n-nodes-langchain.lmChatOpenAi",
                            "parameters": {"model": {"value": "chat-4"}},
                        },
                        {"type": "other", "parameters": {"model": "ignore-this"}},
                    ]
                }
            ),
            "misc.json": '{"object":"assistant","model":"irrelevant"}',
            "app.yaml": "registered_model: ordinary-key\n",
        },
    )
    assert set(_models(result)) == {"churn-2", "o3-mini", "chat-2", "chat-4"}
    assert not result.surfaces_excluded


def test_recognized_files_without_the_declaration_context_stay_quiet(tmp_path):
    result = _scan(
        tmp_path,
        **{
            "main.go": 'package main\nvar request = local.ChatCompletionRequest{Model: "decoy"}',
            "project.tf": 'locals { model_id = "unrelated" }',
            "tags.tf": 'resource "aws_s3_bucket" "aws_bedrock" { model_id = "metadata" }',
            "k8s/map.yaml": POD.replace("kind: Pod", "kind: ConfigMap"),
            "deploy/settings.yml": "registered_model: example",
            "assistant.json": '{"object":"user", "model":"placeholder"}',
            "assistants/all.json": '{"object":"list","data":[{"object":"user","model":"ignore"}]}',
            "n8n/metadata.json": '{"name":"workflow", "model":"unrelated"}',
            "promptfooconfig.yml": "tests: [{providers: [openai:decoy]}]",
        },
    )
    assert not result.components
    assert not result.surfaces_excluded and not result.scan_failures


@pytest.mark.parametrize(
    ("name", "text"),
    [
        ("k8s/app.yaml", POD.replace("org/chat-7b", "$(MODEL)")),
        ("k8s/app.yaml", POD.replace("org/chat-7b", "chat-7b, --model, chat-8b")),
        ("k8s/app.yaml", POD.replace("args: [--model, org/chat-7b]", "args: [--model]")),
        ("k8s/app.yaml", POD + "\n---\n" + POD),
        ("k8s/app.yaml", POD.replace("image: busybox:latest", "image: &img busybox:latest")),
        ("k8s/app.yaml", POD.replace("containers:", "other:")),
        ("k8s/app.yaml", POD.replace("args: [--model, org/chat-7b]", "args: --model chat-7b")),
        ("k8s/app.yaml", POD.replace("org/chat-7b", "{name: dynamic}")),
        ("k8s/app.yaml", "apiVersion: apps/v1\nkind: Deployment\nspec: {}"),
        ("bedrock.tf", 'data "aws_bedrock_foundation_model" "candidate" {model_id = var.option}'),
        (
            "bedrock.tf",
            'data "aws_bedrock_foundation_model" "candidate" {model_id = "name-${suffix}"}',
        ),
        ("assistant.json", '{"object":"assistant","model":"first","model":"second"}'),
        ("n8n/input.json", '{"nodes":[{"type":"@n8n/n8n-nodes-langchain.lmChatOpenAi"}]}'),
        ("mlflow.yml", "registered_model: [one, two]"),
    ],
)
def test_incomplete_configuration_remains_visible(tmp_path, name, text):
    result = _scan(tmp_path, **{name: text})
    assert not _models(result) and result.surfaces_excluded


def test_unrecordable_model_values_are_not_returned(tmp_path):
    marker = "sk-proj-" + "As3" * 18
    result = _scan(
        tmp_path,
        **{
            "main.go": GO + 'var r = sdk.ChatCompletionRequest{Model: "' + marker + '"}',
            "main.ts": 'import {openai} from "@ai-sdk/openai"; openai("' + marker + '")',
            "mlflow.yaml": "registered_model: " + marker,
        },
    )
    assert not result.components
    assert len(result.surfaces_excluded) == 3
    assert marker not in str(result.surfaces_excluded)


def test_syntax_and_source_budgets_apply_across_languages(tmp_path):
    js = 'import {openai} from "@ai-sdk/openai"; openai("alpha")'
    with limits.applied(replace(limits.DEFAULTS, syntax_bytes=12)):
        skipped = _scan(tmp_path, **{"app.ts": js})
    assert not skipped.components and "syntax-bytes" in skipped.surfaces_excluded[0]
    with limits.applied(replace(limits.DEFAULTS, source_scan_bytes=len(js) + 2)):
        budgeted = _scan(tmp_path, **{"zzz.go": GO})
    assert set(_models(budgeted)) == {"alpha"}
    assert any("source-scan-bytes" in error for error in budgeted.scan_failures)
    with limits.applied(replace(limits.DEFAULTS, ts_nodes=3)):
        limited = SourceScanner().scan(tmp_path)
    assert not limited.components and limited.surfaces_excluded


@pytest.mark.parametrize(
    ("setup", "alias", "call"),
    [
        ('import {openai} from "@ai-sdk/openai";', "openai", 'openai.chat("local-chat")'),
        (
            'import OpenAI from "openai"; const client = new OpenAI();',
            "client.responses",
            'client.responses.create({model: "local-chat"})',
        ),
    ],
)
def test_member_write_through_constant_alias_withholds_affected_calls(tmp_path, setup, alias, call):
    method = "chat" if alias == "openai" else "create"
    code = f"{setup}\nconst original = {alias}; const local = original;\nlocal.{method} = custom;\n{call};"
    result = _scan(tmp_path, **{"client.ts": code})
    assert not _models(result)
    assert "client.ts:3: SDK binding or member modified" in result.surfaces_excluded


@pytest.mark.parametrize(
    "alias",
    ["const {responses: alt} = client;", "const {responses} = client; const alt = responses;"],
)
def test_destructured_sdk_write_does_not_invalidate_an_unrelated_receiver(tmp_path, alias):
    source = f"""import OpenAI from "openai";
const client = new OpenAI();
const clean = new OpenAI();
{alias}
alt.create = local;
client.responses.create({{model: "local-only"}});
clean.responses.create({{model: "unchanged"}});
"""
    result = _scan(tmp_path, **{"app.ts": source})
    assert set(_models(result)) == {"unchanged"}
    assert result.surfaces_excluded == ["app.ts:5: SDK binding or member modified"]


def test_go_package_clause_does_not_shadow_an_sdk_import(tmp_path):
    code = (
        GO.replace("package p", "package sdk")
        + 'var req = sdk.ChatCompletionRequest{Model:"chat-4"}'
    )
    result = _scan(tmp_path, **{"models.go": code})
    assert set(_models(result)) == {"chat-4"}
    assert not result.surfaces_excluded


def test_only_the_first_modelfile_instruction_can_declare_a_base(tmp_path):
    source = (
        '# FROM commented\n\nfrom "llama3.2:3b" # local inference\n'
        'SYSTEM """Follow these instructions\nFROM ignored\n"""\n'
        'MESSAGE user """Hello\nFROM ignored\n"""\n'
        'TEMPLATE "FROM not-a-model" # template\n'
        "PARAMETER temperature 0.2\n"
    )
    result = _scan(
        tmp_path,
        **{"models/Modelfile": source, "Dockerfile": "FROM ignored", "docs/Modelfile": source},
    )
    (base,) = result.components
    assert base.name == "llama3.2:3b"
    assert base.claims["source_reference"].locator == "models/Modelfile:3"
    assert not result.surfaces_excluded


@pytest.mark.parametrize(
    "text",
    [
        "FROM",
        "FROM ./weights.gguf",
        "FROM models/../local-weights",
        "FROM models/./local-weights",
        "FROM llama3.2:",
        'FROM "llama3.2: "',
        'FROM " ../local"',
        "FROM name::tag",
        "FROM /home/user/model",
        "FROM user/file.safetensors",
        "FROM $MODEL",
        "FROM one\nFROM two",
        "FROM one two",
        "FROM chat-1#ambiguous",
        'FROM chat-1\nSYSTEM "text" FROM other',
        'FROM chat-1\nTEMPLATE """content""" unexpected',
        'FROM chat-1\nTEMPLATE """text\n""" FROM other',
        'FROM llama\nSYSTEM """unterminated\n',
        'SYSTEM """first\nFROM ignored\n"""',
    ],
)
def test_unresolved_modelfile_is_a_gap(tmp_path, text):
    result = _scan(tmp_path, Modelfile=text)
    assert not result.components and result.surfaces_excluded


def test_promptfoo_only_declares_typed_root_providers(tmp_path):
    source = """# providers: [openai:decoy]
providers:
  - anthropic:messages:shared-1
  - openai:chat:shared-1
  - id: openai:chat:shared-1
    label: anthropic:ignored
  - ollama:chat:llama3.2:3b
  - openai:embedding:vector-1
  - echo
  - http://example.com
  - exec:script.py
prompts: [openai:chat:shared-1]
tests:
  - providers: [openai:ignored]
"""
    result = _scan(tmp_path, **{"evals/promptfooconfig.yaml": source})
    models = {(m.provider, m.name): m for m in result.components}
    assert set(models) == {
        ("anthropic", "shared-1"),
        ("openai", "shared-1"),
        ("ollama", "llama3.2:3b"),
        ("openai", "vector-1"),
    }
    assert models["openai", "vector-1"].model_type == "embedding"
    assert models["anthropic", "shared-1"].requested_alias == "anthropic:messages:shared-1"
    assert models["openai", "shared-1"].claims["source_reference"].evidence_refs == [
        "evals/promptfooconfig.yaml:4",
        "evals/promptfooconfig.yaml:5",
    ]
    assert not result.surfaces_excluded


def test_promptfoo_short_ids_in_json_and_yaml(tmp_path):
    result = _scan(
        tmp_path,
        **{
            "promptfooconfig.json": '{\n\t"providers": [\n\t\t"openai:gpt-4o-mini"\n\t]\n}\n',
            "tmp/promptfooconfig.yml": "providers: anthropic:claude-3",
            "other.yaml": "providers: anthropic:ignored",
        },
    )
    models = _models(result)
    assert set(models) == {"gpt-4o-mini", "claude-3"}
    assert models["gpt-4o-mini"].properties["declaration_line"] == 3
    assert not result.surfaces_excluded


@pytest.mark.parametrize(
    "source",
    [
        "providers: [openai]",
        "providers: [openai:chat]",
        "providers: [openai:assistant:asst_id]",
        "providers: ['openai:chat:{{ model }}']",
        "providers: [ollama:./local]",
        "providers: [ollama:models/../local]",
        "providers: [openai:chat:models/../local]",
        "providers: [ollama:llama3.2:]",
        "providers: [ollama:name::tag]",
        "providers: [ollama:chat:llama3.2:]",
        'providers: ["ollama:chat:llama3.2: "]',
        "providers: [anthropic:messages:good]\nproviders: [openai:other]",
        "providers: [openai:bad",
        "providers: [openai:chat:good, &alias openai:bad]",
    ],
)
def test_promptfoo_declares_uncertainty(tmp_path, source):
    result = _scan(tmp_path, **{"promptfooconfig.yaml": source})
    assert not result.components and result.surfaces_excluded


def test_promptfoo_json_omits_empty_tags_but_keeps_valid_neighbors(tmp_path, runner):
    root = tmp_path / "project"
    root.mkdir()
    (root / "promptfooconfig.json").write_text(
        '{"providers": [\n"ollama:chat:llama3.2: ",\n"ollama:chat:llama3.2:3b"\n]}',
        encoding="utf-8",
    )
    output = tmp_path / "inventory.json"
    result = runner.invoke(
        main, ["scan", str(root), "--no-project-policy", "--report-only", "-o", str(output)]
    )
    assert result.exit_code == 0, result.output
    bom = json.loads(output.read_text(encoding="utf-8"))
    gaps = bom["metadata"]["completeness"]["surfaces_excluded"]
    assert "promptfooconfig.json:2: Promptfoo model provider unresolved" in gaps
    [model] = [item for item in bom["components"] if item["component_type"] == "model"]
    assert model["name"] == "llama3.2:3b"
    assert model["claims"]["source_reference"]["locator"] == "promptfooconfig.json:3"


def test_promptfoo_respects_excluded_paths_and_link_targets(tmp_path):
    (tmp_path / "promptfooconfig.yml").symlink_to(".env")
    result = _scan(
        tmp_path, **{".env": "providers: openai:ignore", ".aws/promptfooconfig.json": "{}"}
    )
    assert not result.components and len(result.surfaces_excluded) == 2


def test_reassigned_alias_member_mutation_withholds_sdk_call_without_false_positive(tmp_path):
    mutated = """import OpenAI from "openai";
const client = new OpenAI();
let alias;
alias = client.responses;
alias.create = custom;
client.responses.create({model: "spoofed-model"});
"""
    mutated_result = _scan(tmp_path / "mutated", **{"mutated.ts": mutated})
    assert not _models(mutated_result)
    assert "mutated.ts:5: SDK binding or member modified" in mutated_result.surfaces_excluded

    unmutated = """import OpenAI from "openai";
const client = new OpenAI();
let alias;
alias = client.responses;
client.responses.create({model: "unchanged-model"});
"""
    clean_result = _scan(tmp_path / "clean", **{"clean.ts": unmutated})
    assert set(_models(clean_result)) == {"unchanged-model"}
    assert not clean_result.surfaces_excluded


def test_typescript_import_require_reports_dynamic_import_gap(tmp_path):
    code = """import OpenAI = require("openai");
const client = new OpenAI();
client.responses.create({model: "gpt-4o"});
"""
    result = _scan(tmp_path, **{"legacy.ts": code})
    assert not _models(result)
    assert "legacy.ts:1: dynamic SDK import not followed" in result.surfaces_excluded


@pytest.mark.parametrize(("newline", "line"), [("\n", 3), ("\r\n", 3), ("\r", 3), ("\r\n\r\n", 5)])
def test_tab_indented_json_assistant_parses_with_exact_line(tmp_path, newline, line):
    tabbed = newline.join(["{", '\t"object": "assistant",', '\t"model": "gpt-4o-mini"', "}"])
    result = _scan(tmp_path, **{"assistant.json": tabbed})
    models = _models(result)
    assert set(models) == {"gpt-4o-mini"}
    assert models["gpt-4o-mini"].properties["declaration_line"] == line
    assert models["gpt-4o-mini"].claims["source_reference"].locator == f"assistant.json:{line}"
    assert not result.surfaces_excluded


def test_json_index_budget_is_per_document_and_ignores_whitespace(tmp_path, monkeypatch):
    # A two-field object takes nine tokens. Check the entire file before making any claim.
    monkeypatch.setattr(source_declarations, "YAML_TOKEN_LIMIT", 9)
    result = _scan(
        tmp_path,
        **{
            "a/assistant.json": '{"object":"assistant","model":"ignored-chat","notes":[]}',
            "b/assistant.json": '{\n "object": "assistant",\n "model": "recorded-chat"\n}',
        },
    )
    assert set(_models(result)) == {"recorded-chat"}
    assert result.surfaces_excluded == [
        "a/assistant.json:1: source declaration syntax or binding unsupported"
    ]


def test_bedrock_equality_expression_does_not_emit_false_gap(tmp_path):
    tf = """resource "aws_bedrock_custom_model" "m" {
  base_model_identifier = "anthropic.claude-3-sonnet-20240229-v1:0"
}
locals {
  is_claude = var.model_id == "anthropic.claude-3"
}
"""
    result = _scan(tmp_path, **{"bedrock.tf": tf})
    assert set(_models(result)) == {"anthropic.claude-3-sonnet-20240229-v1:0"}
    assert not result.surfaces_excluded


def test_kubernetes_null_command_and_args_with_image_line_gap(tmp_path):
    manifest = """apiVersion: v1
kind: Pod
spec:
  containers:
    - name: serve
      image: vllm/vllm-openai:v0.6.3
      command: null
      args: null
"""
    result = _scan(tmp_path, **{"k8s/pod.yaml": manifest})
    assert not _models(result)
    assert "k8s/pod.yaml:6: Kubernetes model argument unresolved" in result.surfaces_excluded


def test_go_non_sdk_major_version_import_collision_is_ambiguous(tmp_path):
    code = """package p
import (
    "example.com/pkg/openai/v2"
    "github.com/sashabaranov/go-openai"
)
var req = openai.ChatCompletionRequest{Model: "chat-4"}
"""
    result = _scan(tmp_path, **{"models.go": code})
    assert not _models(result)
    assert (
        "models.go:1: source declaration syntax or binding unsupported" in result.surfaces_excluded
    )
