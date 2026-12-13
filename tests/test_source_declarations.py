"""Static cross-language model declarations and gaps in unsupported expressions."""

from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path

import pytest

from nexus_symbiote import limits
from nexus_symbiote.core.enums import AssuranceLevel
from nexus_symbiote.core.models import ModelComponent, RegistryEntryComponent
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
    assert not result.surfaces_excluded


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


@pytest.mark.parametrize(
    ("name", "text"),
    [
        ("k8s/app.yaml", POD.replace("org/chat-7b", "$(MODEL)")),
        ("k8s/app.yaml", POD.replace("org/chat-7b", "chat-7b, --model, chat-8b")),
        ("k8s/app.yaml", POD.replace("args: [--model, org/chat-7b]", "args: [--model]")),
        ("k8s/app.yaml", POD + "\n---\n" + POD),
        ("k8s/app.yaml", POD.replace("image: busybox:latest", "image: &img busybox:latest")),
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
