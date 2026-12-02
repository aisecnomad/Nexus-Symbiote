"""Source collection is bounded by the text read, not by how many files a project has."""

from __future__ import annotations

import itertools
import json
import re
from dataclasses import replace
from pathlib import Path

import pytest
from click.testing import CliRunner

from nexus_symbiote import limits
from nexus_symbiote.cli import main
from nexus_symbiote.scanners import a2a, mcp, rag
from nexus_symbiote.scanners.a2a import A2AScanner
from nexus_symbiote.scanners.base import ScanResult, SourceBudget
from nexus_symbiote.scanners.js_comments import without_js_comments
from nexus_symbiote.scanners.mcp import MCPScanner
from nexus_symbiote.scanners.rag import RAGScanner
from tests.support import scaling_ratio

_OLD_COMMENTS = re.compile(r"/\*.*?\*/|(?m:^\s*//[^\n]*$)", re.S)
_SPENT = "source-scan-bytes limit of 1 KiB exceeded; raise it with --limit source-scan-bytes=N"


def _write_many(directory: Path, suffix: str, count: int, body: str = "x = 1\n") -> None:
    directory.mkdir(parents=True, exist_ok=True)
    for index in range(count):
        (directory / f"module_{index:03d}{suffix}").write_text(body)


def test_ordinary_python_project_is_not_a_coverage_failure(tmp_path):
    _write_many(tmp_path / "app", ".py", 120)
    _write_many(tmp_path, ".py", 30)
    assert not MCPScanner().scan(tmp_path).scan_failures
    assert not A2AScanner().scan(tmp_path).scan_failures


def test_ordinary_typescript_project_is_not_a_coverage_failure(tmp_path):
    _write_many(tmp_path / "src", ".ts", 80, "export const x = 1;\n")
    _write_many(tmp_path, ".js", 15, "module.exports = 1;\n")
    assert not MCPScanner().scan(tmp_path).scan_failures


def test_scan_gate_passes_with_more_than_fifty_python_files(tmp_path):
    _write_many(tmp_path / "app", ".py", 60)
    (tmp_path / ".mcp.json").write_text(
        json.dumps({"mcpServers": {"files": {"command": "npx", "args": ["server@1.2.3"]}}})
    )
    output = tmp_path / "bom.json"
    result = CliRunner().invoke(
        main, ["scan", str(tmp_path), "--no-project-policy", "-o", str(output)]
    )
    assert result.exit_code == 0, result.output
    assert json.loads(output.read_text())["metadata"]["completeness"]["scan_failures"] == []


def test_sdk_reference_past_the_fiftieth_module_is_still_found(tmp_path):
    _write_many(tmp_path / "app", ".py", 70)
    (tmp_path / "app" / "zz_last.py").write_text("from mcp import ClientSession\n")
    result = MCPScanner().scan(tmp_path)
    assert not result.scan_failures
    [client] = [c for c in result.components if c.bom_ref == "mcp-client:sdk"]
    assert client.properties["source_paths"] == ["app/zz_last.py"]


def test_unrelated_binary_named_like_a_module_is_not_a_failure(tmp_path):
    (tmp_path / "pkg").mkdir()
    (tmp_path / "pkg" / "blob.py").write_bytes(b"\xff\xfe\x00data")
    assert not MCPScanner().scan(tmp_path).scan_failures


def test_exhausted_budget_is_one_named_gap(tmp_path, monkeypatch):
    _write_many(tmp_path / "app", ".py", 40, "import mcp\n" + "#" * 200 + "\n")
    monkeypatch.setattr(
        mcp, "SourceBudget", lambda label, result: SourceBudget(label, result, 1024)
    )
    failures = MCPScanner().scan(tmp_path).scan_failures
    assert failures == [
        "app/module_004.py: MCP source references exceed the combined size limit: the rest "
        f"were not read; {_SPENT}"
    ]


def test_exhausted_a2a_budget_is_one_named_gap(tmp_path, monkeypatch):
    _write_many(tmp_path, ".py", 40, "#" * 200 + "\n")
    monkeypatch.setattr(
        a2a, "SourceBudget", lambda label, result: SourceBudget(label, result, 1024)
    )
    failures = A2AScanner().scan(tmp_path).scan_failures
    assert failures == [
        "module_005.py: a2a code references exceed the combined size limit: the rest "
        f"were not read; {_SPENT}"
    ]


def test_exhausted_rag_budget_is_one_named_gap(tmp_path, monkeypatch):
    # The vector-store import heuristic reads under the same source budget, so it never
    # stops reading silently.
    _write_many(tmp_path, ".py", 40, "#" * 200 + "\n")
    monkeypatch.setattr(
        rag, "SourceBudget", lambda label, result: SourceBudget(label, result, 1024)
    )
    failures = RAGScanner().scan(tmp_path).scan_failures
    assert failures == [
        "module_005.py: rag vector-store imports exceed the combined size limit: the rest "
        f"were not read; {_SPENT}"
    ]


@pytest.mark.parametrize(
    ("scanner", "label"),
    [
        (MCPScanner, "MCP source references"),
        (A2AScanner, "a2a code references"),
        (RAGScanner, "rag vector-store imports"),
    ],
)
def test_every_source_budget_is_the_operator_limit(tmp_path, scanner, label):
    # One budget mechanism for every collector that searches source, set only by the
    # operator's source-scan-bytes limit.
    _write_many(tmp_path, ".py", 40, "import mcp\n" + "#" * 200 + "\n")
    assert not scanner().scan(tmp_path).scan_failures
    with limits.applied(replace(limits.DEFAULTS, source_scan_bytes=1024)):
        failures = scanner().scan(tmp_path).scan_failures
    assert len(failures) == 1
    assert failures[0].endswith(
        f"{label} exceed the combined size limit: the rest were not read; {_SPENT}"
    )


@pytest.mark.parametrize(
    ("scanner", "reference", "found"),
    [
        (MCPScanner, "from mcp import ClientSession\n", "mcp-client:sdk"),
        (A2AScanner, "from a2a.client import A2AClient\n", "a2a-client:code-detected"),
        (RAGScanner, "import chromadb\n", "rag:import-chroma"),
    ],
)
def test_the_source_budget_binds_before_the_collection_byte_limit(
    tmp_path, scanner, reference, found
):
    # Source text is charged to the collection as well, whose limit leaves room for
    # the whole source budget: total-bytes never cuts a source search short, even
    # where a collector keeps none of its reader's failures.
    _write_many(tmp_path, ".py", 8, "#" * 500 + "\n")
    (tmp_path / "zz_reference.py").write_text(reference + "#" * 600 + "\n")
    settings = replace(limits.DEFAULTS, total_bytes=1024, source_scan_bytes=8192)
    with limits.applied(settings):
        result = scanner().scan(tmp_path)
    assert result.scan_failures == []
    assert found in {component.bom_ref for component in result.components}


def test_budget_refuses_everything_after_the_first_overrun():
    result = ScanResult(scanner_name="x")
    budget = SourceBudget("sources", result, 10)
    assert budget.admit(6)
    assert not budget.admit(6)
    assert not budget.admit(1)
    assert len(result.scan_failures) == 1


def test_comment_stripper_matches_the_pattern_it_replaced():
    for length in range(7):
        for letters in itertools.product("/* \na\t", repeat=length):
            text = "".join(letters)
            assert without_js_comments(text) == _OLD_COMMENTS.sub("", text), repr(text)
    sample = "/* a */import x from 'y';\n  // note\ncode(); // trailing stays\n/* open"
    assert without_js_comments(sample) == _OLD_COMMENTS.sub("", sample)


def test_comment_stripping_is_linear_in_blank_lines(tmp_path):
    # The pattern rescanned the blank run from every line: about 80 seconds for
    # this file, which is within the syntax size limit.
    roots = {}
    for scale in (1, 4):
        roots[scale] = tmp_path / f"scale-{scale}"
        roots[scale].mkdir()
        (roots[scale] / "client.js").write_text("\n" * (65_500 * scale))
    assert scaling_ratio(lambda scale: MCPScanner().scan(roots[scale])) < 10
    assert not MCPScanner().scan(roots[4]).scan_failures


def test_commented_sdk_import_is_still_not_a_client(tmp_path):
    (tmp_path / "a.js").write_text(
        "/* import { Client } from '@modelcontextprotocol/sdk/client/index.js' */\n"
        "  // const sdk = require('@modelcontextprotocol/sdk')\n"
    )
    (tmp_path / "b.js").write_text("const sdk = require('@modelcontextprotocol/sdk/client')\n")
    [client] = [c for c in MCPScanner().scan(tmp_path).components if c.bom_ref == "mcp-client:sdk"]
    assert client.properties["source_paths"] == ["b.js"]
