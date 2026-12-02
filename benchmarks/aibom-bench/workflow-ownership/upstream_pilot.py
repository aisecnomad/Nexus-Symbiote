"""Evaluate component detection and workflow ownership on pinned LangGraph sources."""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from replay import TOOL_RELATIONSHIPS, _scan, _subject, _workflow_edge, validated_graph

from nexus_symbiote.core.content_digest import inventory_content_digest
from nexus_symbiote.core.hashing import parse_json_strict

UPSTREAM = Path(__file__).with_name("upstream")


@dataclass(frozen=True)
class Application:
    module: str
    workflow: str
    workflow_lines: tuple[int, ...]
    tool: str
    tool_line: int
    helper: str
    helper_line: int


# Pinned upstream declarations used as the tool, workflow and helper labels.
APPLICATIONS = (
    Application("react", "ReAct Agent", (116,), "search", 17, "get_message_text", 8),
    Application("memory", "MemoryAgent", (113, 114), "upsert_memory", 10, "load_chat_model", 7),
)


def fixture(app: Application) -> tuple[dict[str, Any], dict[str, bytes]]:
    directory = UPSTREAM / (app.module + "-agent")
    source = parse_json_strict((directory / "source.json").read_bytes())
    if not isinstance(source, dict) or not isinstance(source.get("sha256"), dict):
        raise ValueError("Upstream fixture source.json must be an object with a sha256 mapping")
    sha256_map = source["sha256"]
    files = {"langgraph.json"} | {
        f"src/{app.module}_agent/{name}.py"
        for name in ("__init__", "context", "graph", "prompts", "state", "tools", "utils")
    }
    if set(sha256_map) != files:
        raise ValueError("Upstream fixture file set changed")
    inputs = {}
    for path in sorted(files):
        data = (directory / (path + ".fixture")).read_bytes()
        if hashlib.sha256(data).hexdigest() != sha256_map[path]:
            raise ValueError(f"Upstream fixture digest mismatch: {path}")
        inputs[path] = data
    return source, inputs


def _validated_completeness(document: dict[str, Any]) -> dict[str, Any]:
    metadata = document.get("metadata")
    if not isinstance(metadata, dict):
        raise ValueError("Native AgentBOM metadata must be a mapping")
    coverage = metadata.get("completeness")
    if not isinstance(coverage, dict):
        raise ValueError("Native AgentBOM metadata.completeness must be a mapping")
    scanner_status = coverage.get("scanner_status")
    scan_failures = coverage.get("scan_failures")
    surfaces_excluded = coverage.get("surfaces_excluded")
    exclusions = coverage.get("exclusions")
    if not isinstance(scanner_status, dict):
        raise ValueError("completeness.scanner_status must be a mapping")
    if not isinstance(scan_failures, list) or not isinstance(surfaces_excluded, list):
        raise ValueError("completeness.scan_failures and surfaces_excluded must be lists")
    if exclusions is not None and not isinstance(exclusions, list):
        raise ValueError("completeness.exclusions must be a list when present")
    return coverage


def score(app: Application, document: dict[str, Any]) -> dict[str, Any]:
    components, edges = validated_graph(document)
    coverage = _validated_completeness(document)
    scanner_status = coverage["scanner_status"]
    # Report observed matches even when a collector abstains. For this small source
    # slice, conservatively mark absences unknown if any surface has lost coverage.
    complete = (
        scanner_status.get("source") == "complete"
        and all(status == "complete" for status in scanner_status.values())
        and not coverage["scan_failures"]
        and not coverage["surfaces_excluded"]
        and not coverage.get("exclusions")
    )
    module = f"src/{app.module}_agent"
    labels = (
        ("workflow", "agent", app.workflow, "graph", set(app.workflow_lines)),
        ("registered_tool", "tool", app.tool, "tools", {app.tool_line}),
        ("helper_as_tool", "tool", app.helper, "utils", {app.helper_line}),
    )
    matches = {
        label: [
            row["bom_ref"]
            for row in components
            if not row["bom_ref"].startswith("agent:repository:")
            and _subject(row, kind, name, f"{module}/{file}.py", lines)
        ]
        for label, kind, name, file, lines in labels
    }

    def outcome(present: bool, positive: bool) -> str:
        if present:
            return "tp" if positive else "fp"
        if complete:
            return "fn" if positive else "tn"
        return "unknown_positive" if positive else "unknown_negative"

    component_counts = {
        label: outcome(bool(refs), label != "helper_as_tool") for label, refs in matches.items()
    }
    by_ref = {row["bom_ref"]: row for row in components}
    owned_tool_refs = set()
    if len(matches["workflow"]) == 1:
        owner = by_ref[matches["workflow"][0]]
        refs = owner.get("tool_refs", [])
        if not isinstance(refs, list) or any(
            not isinstance(ref, str)
            or ref not in by_ref
            or by_ref[ref]["component_type"] not in {"tool", "mcp-server"}
            for ref in refs
        ):
            raise ValueError("Workflow tool_refs must resolve to tool or MCP server components")
        owned_tool_refs.update(refs)
    edge_counts = {}
    for label in ("registered_tool", "helper_as_tool"):
        owners, targets = matches["workflow"], matches[label]
        if len(owners) > 1 or len(targets) > 1:
            edge_counts[label] = (
                "unknown_positive" if label == "registered_tool" else "unknown_negative"
            )
            continue
        owned = bool(owned_tool_refs.intersection(targets)) or any(
            edge["source_ref"] in owners
            and edge["target_ref"] in targets
            and edge.get("relationship") in TOOL_RELATIONSHIPS
            and _workflow_edge(edge)
            for edge in edges
        )
        edge_counts[label] = outcome(owned, label == "registered_tool")
    return {
        "components": component_counts,
        "workflow_tool_edges": edge_counts,
        "matching_refs": matches,
        "source_status": coverage["scanner_status"].get("source"),
        "surfaces_excluded": coverage["surfaces_excluded"],
        "scan_failures": coverage["scan_failures"],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--nexus", default="nexus-symbiote")
    args = parser.parse_args(argv)
    results = []
    try:
        for app in APPLICATIONS:
            source, inputs = fixture(app)
            document = parse_json_strict(_scan(args.nexus, inputs))
            if not isinstance(document, dict):
                raise ValueError("Native AgentBOM root must be an object")
            metadata = document.get("metadata")
            if not isinstance(metadata, dict):
                raise ValueError("Native AgentBOM metadata must be a mapping")
            tool_version = metadata.get("tool_version")
            if tool_version is not None and not isinstance(tool_version, str):
                raise ValueError("Native AgentBOM metadata.tool_version must be a string or null")
            labels = asdict(app)
            label_bytes = json.dumps(labels, sort_keys=True, separators=(",", ":")).encode()
            results.append(
                {
                    "source": source,
                    "labels": labels,
                    "labels_sha256": hashlib.sha256(label_bytes).hexdigest(),
                    "tool_version": tool_version,
                    "inventory_content_digest": inventory_content_digest(document),
                    **score(app, document),
                }
            )
    except (
        ValueError,
        OSError,
        KeyError,
        TypeError,
        RecursionError,
        subprocess.SubprocessError,
    ) as error:
        print(f"Upstream workflow evaluation failed: {error}", file=sys.stderr)
        return 2
    totals = {}
    for dimension in ("components", "workflow_tool_edges"):
        totals[dimension] = {
            outcome: sum(list(case[dimension].values()).count(outcome) for case in results)
            for outcome in ("tp", "fp", "tn", "fn", "unknown_positive", "unknown_negative")
        }
    print(
        json.dumps(
            {"evaluation_version": 2, "cases": results, "totals": totals},
            indent=2,
            sort_keys=True,
            allow_nan=False,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
