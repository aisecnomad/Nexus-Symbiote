"""Evaluate component detection and workflow ownership on pinned LangGraph sources."""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any

from replay import (
    TOOL_RELATIONSHIPS,
    _read_bom,
    _scan,
    _subject,
    _workflow_edge,
    validated_graph,
)

from nexus_symbiote.core.content_digest import inventory_content_digest
from nexus_symbiote.core.hashing import parse_json_strict

UPSTREAM = Path(__file__).with_name("upstream")
SOURCE_FILES = ("__init__", "context", "graph", "prompts", "state", "tools", "utils")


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


def fixture_paths(app: Application) -> set[str]:
    return {"langgraph.json"} | {f"src/{app.module}_agent/{name}.py" for name in SOURCE_FILES}


def label_spec(app: Application) -> dict[str, Any]:
    """Every label fact the score reads; the receipt binds exactly this mapping."""
    module = f"src/{app.module}_agent"

    def component(
        kind: str, name: str, file: str, lines: tuple[int, ...], positive: bool
    ) -> dict[str, Any]:
        return {
            "component_type": kind,
            "name": name,
            "path": f"{module}/{file}.py",
            "lines": list(lines),
            "positive": positive,
        }

    return {
        "components": {
            "workflow": component("agent", app.workflow, "graph", app.workflow_lines, True),
            "registered_tool": component("tool", app.tool, "tools", (app.tool_line,), True),
            "helper_as_tool": component("tool", app.helper, "utils", (app.helper_line,), False),
        },
        "workflow_tool_edges": {
            label: {"source": "workflow", "target": label, "positive": positive}
            for label, positive in (("registered_tool", True), ("helper_as_tool", False))
        },
    }


def fixture(app: Application) -> tuple[dict[str, Any], dict[str, bytes]]:
    directory = UPSTREAM / (app.module + "-agent")
    source = parse_json_strict((directory / "source.json").read_bytes())
    if not isinstance(source, dict) or not isinstance(source.get("sha256"), dict):
        raise ValueError("Upstream fixture source.json must be an object with a sha256 mapping")
    sha256_map = source["sha256"]
    files = fixture_paths(app)
    if set(sha256_map) != files:
        raise ValueError("Upstream fixture file set changed")
    inputs = {}
    for path in sorted(files):
        data = (directory / (path + ".fixture")).read_bytes()
        if hashlib.sha256(data).hexdigest() != sha256_map[path]:
            raise ValueError(f"Upstream fixture digest mismatch: {path}")
        inputs[path] = data
    return source, inputs


def fixture_exclusions(exclusions: list[str], paths: set[str]) -> list[str]:
    """The exclusions that could reach a staged file.

    A plain directory name such as ``node_modules`` or ``**/node_modules`` reaches a
    file only through a path component of that name, compared without case. Any other
    pattern is assumed to reach one.
    """
    parts = {part.casefold() for path in paths for part in PurePosixPath(path).parts}
    reaching = []
    for pattern in exclusions:
        name = pattern.removeprefix("**/")
        plain = name not in {"", ".", ".."} and not any(char in name for char in "/\\*?[")
        if not plain or name.casefold() in parts:
            reaching.append(pattern)
    return reaching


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
    if exclusions is not None and (
        not isinstance(exclusions, list) or not all(isinstance(item, str) for item in exclusions)
    ):
        raise ValueError("completeness.exclusions must be a list of strings when present")
    return coverage


def score(app: Application, document: dict[str, Any]) -> dict[str, Any]:
    components, edges = validated_graph(document)
    coverage = _validated_completeness(document)
    scanner_status = coverage["scanner_status"]
    spec = label_spec(app)
    # The default exclusion globs name directories the fixture does not have, so only an
    # exclusion that could reach a staged file, a lost surface or a failure leaves an
    # absence unknown. Observed matches are reported either way.
    reaching = fixture_exclusions(coverage.get("exclusions") or [], fixture_paths(app))
    complete = (
        scanner_status.get("source") == "complete"
        and all(status == "complete" for status in scanner_status.values())
        and not coverage["scan_failures"]
        and not coverage["surfaces_excluded"]
        and not reaching
    )
    matches = {
        label: [
            row["bom_ref"]
            for row in components
            if not row["bom_ref"].startswith("agent:repository:")
            and _subject(
                row, item["component_type"], item["name"], item["path"], set(item["lines"])
            )
        ]
        for label, item in spec["components"].items()
    }

    def outcome(present: bool, positive: bool) -> str:
        if present:
            return "tp" if positive else "fp"
        if complete:
            return "fn" if positive else "tn"
        return "unknown_positive" if positive else "unknown_negative"

    component_counts = {
        label: outcome(bool(matches[label]), item["positive"])
        for label, item in spec["components"].items()
    }
    by_ref = {row["bom_ref"]: row for row in components}
    tool_refs: dict[str, set[str]] = {}
    for label, refs in matches.items():
        listed = by_ref[refs[0]].get("tool_refs", []) if len(refs) == 1 else []
        if not isinstance(listed, list) or any(
            not isinstance(ref, str)
            or ref not in by_ref
            or by_ref[ref]["component_type"] not in {"tool", "mcp-server"}
            for ref in listed
        ):
            raise ValueError("Workflow tool_refs must resolve to tool or MCP server components")
        tool_refs[label] = set(listed)
    edge_counts = {}
    for label, edge in spec["workflow_tool_edges"].items():
        owners, targets = matches[edge["source"]], matches[edge["target"]]
        if len(owners) > 1 or len(targets) > 1:
            edge_counts[label] = "unknown_positive" if edge["positive"] else "unknown_negative"
            continue
        owned = bool(tool_refs[edge["source"]].intersection(targets)) or any(
            dependency["source_ref"] in owners
            and dependency["target_ref"] in targets
            and dependency.get("relationship") in TOOL_RELATIONSHIPS
            and _workflow_edge(dependency)
            for dependency in edges
        )
        edge_counts[label] = outcome(owned, edge["positive"])
    return {
        "components": component_counts,
        "workflow_tool_edges": edge_counts,
        "matching_refs": matches,
        "source_status": coverage["scanner_status"].get("source"),
        "surfaces_excluded": coverage["surfaces_excluded"],
        "scan_failures": coverage["scan_failures"],
        "fixture_exclusions": reaching,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    inputs_from = parser.add_mutually_exclusive_group()
    inputs_from.add_argument("--nexus", default="nexus-symbiote", help="scanner to run")
    inputs_from.add_argument(
        "--inventories", type=Path, help="score saved DIR/<module>-agent.json instead of scanning"
    )
    parser.add_argument(
        "--save-inventories", type=Path, help="also write each scanned inventory to this DIR"
    )
    args = parser.parse_args(argv)
    if args.inventories is not None and args.save_inventories is not None:
        parser.error("--save-inventories applies only to a scan")
    results = []
    try:
        for app in APPLICATIONS:
            source, inputs = fixture(app)
            name = f"{app.module}-agent.json"
            if args.inventories is not None:
                inventory = _read_bom(args.inventories / name)
            else:
                inventory = _scan(args.nexus, inputs)
                if args.save_inventories is not None:
                    args.save_inventories.mkdir(parents=True, exist_ok=True)
                    (args.save_inventories / name).write_bytes(inventory)
            document = parse_json_strict(inventory)
            if not isinstance(document, dict):
                raise ValueError("Native AgentBOM root must be an object")
            metadata = document.get("metadata")
            if not isinstance(metadata, dict):
                raise ValueError("Native AgentBOM metadata must be a mapping")
            tool_version = metadata.get("tool_version")
            if tool_version is not None and not isinstance(tool_version, str):
                raise ValueError("Native AgentBOM metadata.tool_version must be a string or null")
            labels = label_spec(app)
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
            {"evaluation_version": 3, "cases": results, "totals": totals},
            indent=2,
            sort_keys=True,
            allow_nan=False,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
