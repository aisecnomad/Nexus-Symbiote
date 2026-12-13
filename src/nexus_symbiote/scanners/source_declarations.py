"""Additional static model declarations, read from the source collector's snapshots."""

from __future__ import annotations

import json
import re
from pathlib import Path, PurePosixPath
from typing import Any

import yaml

from nexus_symbiote import limits
from nexus_symbiote.core.hashing import parse_json_strict
from nexus_symbiote.policy import bounded_flow_loader, parse_yaml_mapping
from nexus_symbiote.scanners.base import YAML_TOKEN_LIMIT
from nexus_symbiote.scanners.registry import RegistryScanner, is_ai_image, parse_image_reference
from nexus_symbiote.scanners.source_go import read_go
from nexus_symbiote.scanners.source_references import MAX_RECORDS, Declarations
from nexus_symbiote.scanners.source_typescript import read_typescript
from nexus_symbiote.scanners.ts_tools import SCRIPT_SUFFIXES

_KUBE_DIRS = {"k8s", "kubernetes", "deploy", "deployments", "manifests"}
_WORKLOADS = {"Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "Job", "CronJob", "Pod"}
_SERVERS = {
    "vllm-openai",
    "vllm",
    "text-generation-inference",
    "text-embeddings-inference",
    "sglang",
}
_VALUE_KEYS = {"model_id", "foundation_model", "model_identifier", "base_model_identifier"}
_HCL_TOKEN = re.compile(
    r'\s+|//[^\n]*|\#[^\n]*|/\*.*?\*/|"(?:[^"\\\n]|\\[^\n])*"|[\w-]+|<<|/\*|.', re.S
)
_JSON_TOKEN = re.compile(r'[ \t\r\n]+|"(?:[^"\\]|\\.)*"|[{}\[\]:,]|[^\s{}\[\]:,"]+')


def additional_source(path: PurePosixPath) -> bool:
    suffix = path.suffix.lower()
    if suffix in SCRIPT_SUFFIXES or suffix in {".go", ".tf"}:
        return True
    stem = path.stem.lower()
    if suffix in {".yaml", ".yml"}:
        return stem in {"mlflow", "k8s", "kubernetes", "deployment", "pod", "vllm"} or bool(
            _KUBE_DIRS.intersection(path.parts[:-1])
        )
    return suffix == ".json" and (
        stem in {"assistant", "assistants"}
        or bool({"assistants", "n8n"}.intersection(path.parts[:-1]))
    )


def _bedrock(path: str, text: str, found: Declarations) -> None:
    """Read direct Bedrock blocks and locals alongside them, never a template's contents."""
    if "aws_bedrock" not in text:
        return
    parts: list[tuple[str, int]] = []
    line = 1
    for match in _HCL_TOKEN.finditer(text):
        token = match[0]
        if token in {'"', "/*", "<<"} or (
            token.startswith('"') and ("${" in token or "%{" in token)
        ):
            raise ValueError("unsupported HCL template or literal")
        if not token.isspace() and not token.startswith(("//", "#", "/*")):
            parts.append((token, line))
            if len(parts) > 100_000:
                raise ValueError("HCL token limit")
        line += token.count("\n")
    depth = 0
    blocks: list[tuple[int, bool]] = []
    for i, (part, _) in enumerate(parts):
        if part == "{":
            if depth == 0:
                if (
                    i >= 3
                    and parts[i - 3][0] in {"resource", "data"}
                    and parts[i - 2][0].startswith(('"aws_bedrock_', '"aws_bedrockagent_'))
                ):
                    blocks.append((i, True))
                elif i and parts[i - 1][0] == "locals":
                    blocks.append((i, False))
            depth += 1
        elif part == "}":
            depth -= 1
            if depth < 0:
                raise ValueError("unbalanced HCL")
    if depth:
        raise ValueError("unbalanced HCL")
    if not any(is_bedrock for _, is_bedrock in blocks):
        return
    for start, is_bedrock in blocks:
        method = "bedrock-hcl" if is_bedrock else "terraform-local"
        depth = 1
        for j in range(start + 1, len(parts)):
            key, line = parts[j]
            if key == "{":
                depth += 1
            elif key == "}":
                depth -= 1
                if not depth:
                    break
            elif (
                depth == 1
                and key in _VALUE_KEYS
                and (j == start + 1 or parts[j - 1][1] < line)
                and j + 2 < len(parts)
                and parts[j + 1][0] == "="
                and parts[j + 2][0] != "="
            ):
                literal, at = parts[j + 2]
                if (
                    literal.startswith('"')
                    and j + 3 < len(parts)
                    and (parts[j + 3][0] == "}" or parts[j + 3][1] > at)
                    and found.model(literal[1:-1], path, at, method=method)
                ):
                    continue
                found.gap(path, line, "Bedrock model identifier unresolved")


def _at(document: object, *keys: str) -> Any:
    for key in keys:
        if not isinstance(document, dict):
            return None
        document = document.get(key)
    return document


def _check_tokens(text: str) -> None:
    """Apply token and graph bounds before composing nodes for source positions."""
    for i, token in enumerate(yaml.scan(text, Loader=bounded_flow_loader())):
        if i >= YAML_TOKEN_LIMIT or isinstance(
            token, (yaml.AnchorToken, yaml.AliasToken, yaml.TagToken)
        ):
            raise ValueError("unsupported graph or token limit")


def _index_json(
    doc: object,
    tokens: list[tuple[str, int]],
    pos: int,
    lines: dict[tuple[int, str | int], int],
) -> int:
    if isinstance(doc, dict):
        if tokens[pos][0] != "{":
            raise ValueError("expected JSON object")
        pos += 1
        if tokens[pos][0] == "}":
            return pos + 1
        while True:
            key = json.loads(tokens[pos][0])
            if not isinstance(key, str) or tokens[pos + 1][0] != ":":
                raise ValueError("expected JSON object entry")
            pos += 2
            lines[id(doc), key] = tokens[pos][1]
            pos = _index_json(doc[key], tokens, pos, lines)
            if tokens[pos][0] == ",":
                pos += 1
            elif tokens[pos][0] == "}":
                return pos + 1
            else:
                raise ValueError("expected JSON object delimiter")
    if isinstance(doc, list):
        if tokens[pos][0] != "[":
            raise ValueError("expected JSON array")
        pos += 1
        if tokens[pos][0] == "]":
            return pos + 1
        idx = 0
        while True:
            lines[id(doc), idx] = tokens[pos][1]
            pos = _index_json(doc[idx], tokens, pos, lines)
            idx += 1
            if tokens[pos][0] == ",":
                pos += 1
            elif tokens[pos][0] == "]":
                return pos + 1
            else:
                raise ValueError("expected JSON array delimiter")
    return pos + 1


class _Lines:
    """Index each field and list item in the validated document, including equal values."""

    def __init__(self, doc: object, text: str, *, is_json: bool = False) -> None:
        self._lines: dict[tuple[int, str | int], int] = {}
        if is_json:
            tokens: list[tuple[str, int]] = []
            line = 1
            for match in _JSON_TOKEN.finditer(text):
                tok = match[0]
                if tok[0].isspace():
                    # Only whitespace can contain physical newlines in validated JSON.
                    line += tok.count("\n") + tok.count("\r") - tok.count("\r\n")
                    continue
                # Retain the per-document bound used by the YAML position index.
                if len(tokens) >= YAML_TOKEN_LIMIT:
                    raise ValueError("JSON position index exceeds token limit")
                tokens.append((tok, line))
            if tokens:
                _index_json(doc, tokens, 0, self._lines)
            return
        pending = [(doc, yaml.compose(text, Loader=bounded_flow_loader()))]
        while pending:
            parent, node = pending.pop()
            if isinstance(parent, dict) and isinstance(node, yaml.MappingNode):
                for key, value in node.value:
                    if key.value in parent:
                        self._lines[id(parent), key.value] = value.start_mark.line + 1
                        pending.append((parent[key.value], value))
            elif isinstance(parent, list) and isinstance(node, yaml.SequenceNode):
                for i, item in enumerate(node.value):
                    self._lines[id(parent), i] = item.start_mark.line + 1
                    pending.append((parent[i], item))

    def at(self, parent: object, key: str | int) -> int:
        return self._lines.get((id(parent), key), 1)


class OtherSources:
    """Accumulate declarations alongside the Python reader, preserving distinct image origins."""

    def __init__(self, found: Declarations) -> None:
        self.found = found
        self.images: dict[str, set[str]] = {}

    def add(self, path: Path, raw: bytes) -> None:
        location = path.as_posix()
        suffix = path.suffix.lower()
        if len(raw) > limits.current().syntax_bytes:
            self.found.gap(location, 1, "source declaration file exceeds syntax-bytes limit")
            return
        try:
            if suffix in SCRIPT_SUFFIXES:
                read_typescript(location, suffix, raw, self.found)
                return
            text = raw.decode("utf-8")
            if suffix == ".go":
                if any(item in text for item in ("go-openai", "openai-go", "anthropic-sdk-go")):
                    read_go(location, text, self.found)
            elif suffix == ".tf":
                _bedrock(location, text, self.found)
            elif suffix == ".json":
                document = parse_json_strict(raw)
                self._exports(location, document, _Lines(document, text, is_json=True))
            elif path.stem.lower() == "mlflow" or "apiVersion" in text:
                _check_tokens(text)
                doc = parse_yaml_mapping(text, max_nodes=YAML_TOKEN_LIMIT)
                lines = _Lines(doc, text)
                if path.stem.lower() == "mlflow" and "registered_model" in doc:
                    self._model(
                        location,
                        doc["registered_model"],
                        lines.at(doc, "registered_model"),
                        "mlflow-config",
                    )
                if "apiVersion" in doc:
                    self._workload(location, doc, lines)
        except (ImportError, ValueError, yaml.YAMLError, RecursionError, OverflowError, IndexError):
            self.found.gap(location, 1, "source declaration syntax or binding unsupported")

    def _model(self, path: str, value: object, line: int, method: str) -> None:
        if self.found.model(value, path, line, method=method) is None:
            self.found.gap(path, line, "model declaration unresolved")

    def _exports(self, path: str, doc: object, lines: _Lines) -> None:
        if _at(doc, "object") == "assistant":
            self._model(path, _at(doc, "model"), lines.at(doc, "model"), "openai-assistant")
        elif _at(doc, "object") == "list" and isinstance(items := _at(doc, "data"), list):
            for assistant in items:
                if _at(assistant, "object") == "assistant":
                    self._model(
                        path,
                        _at(assistant, "model"),
                        lines.at(assistant, "model"),
                        "openai-assistant",
                    )
        elif "n8n" in PurePosixPath(path).parts:
            nodes = _at(doc, "nodes")
            if not isinstance(nodes, list):
                return
            for node in nodes:
                kind = _at(node, "type")
                if not isinstance(kind, str) or not kind.startswith(
                    "@n8n/n8n-nodes-langchain.lmChat"
                ):
                    continue
                owner = _at(node, "parameters")
                key = "model"
                if isinstance(model := _at(owner, key), dict):
                    owner, key = model, "value"
                self._model(path, _at(owner, key), lines.at(owner, key), "n8n-chat")

    def _workload(self, path: str, doc: dict[str, Any], lines: _Lines) -> None:
        kind = doc.get("kind")
        if not isinstance(kind, str) or kind not in _WORKLOADS:
            return
        spec = doc.get("spec")
        if kind == "CronJob":
            spec = _at(spec, "jobTemplate", "spec")
        if kind != "Pod":
            spec = _at(spec, "template", "spec")
        for field in ("containers", "initContainers"):
            containers = _at(spec, field)
            if containers is None and field == "initContainers":
                continue
            if not isinstance(containers, list):
                raise ValueError("missing container list")
            for container in containers:
                image = _at(container, "image")
                parsed = parse_image_reference(image) if isinstance(image, str) else None
                if parsed is None:
                    self.found.gap(
                        path, lines.at(container, "image"), "Kubernetes image unresolved"
                    )
                    continue
                if not is_ai_image(image):
                    continue
                if len(self.images) >= MAX_RECORDS and image not in self.images:
                    raise ValueError("too many images")
                self.images.setdefault(image, set()).add(path)
                if parsed.path.rsplit("/", 1)[-1] in _SERVERS:
                    self._server(path, container, lines)

    def _server(self, path: str, container: dict[str, Any], lines: _Lines) -> None:
        args: list[tuple[str, int]] = []
        for key in ("command", "args"):
            words = container.get(key)
            if words is None:
                continue
            if not isinstance(words, list) or not all(isinstance(s, str) for s in words):
                raise ValueError("unsupported server arguments")
            args.extend((word, lines.at(words, i)) for i, word in enumerate(words))
        values = []
        for i, (arg, line) in enumerate(args):
            option, eq, value = arg.partition("=")
            if option in {"--model", "--model-id", "--model-path"}:
                values.append(
                    (value, line) if eq else args[i + 1] if i + 1 < len(args) else ("", line)
                )
        if len(values) == 1:
            value, line = values[0]
            self._model(path, value, line, "kubernetes-model-argument")
        else:
            self.found.gap(
                path, lines.at(container, "image"), "Kubernetes model argument unresolved"
            )

    def close(self) -> None:
        for image, paths in sorted(self.images.items()):
            component = RegistryScanner._image_component(image, sorted(paths), False)
            if component is not None:
                # The same image may already have an independent Dockerfile declaration.
                component.bom_ref = component.bom_ref.replace(
                    "registry:docker/", "registry:kubernetes/", 1
                )
                self.found.result.components.append(component)
