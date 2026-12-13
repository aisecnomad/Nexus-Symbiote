"""Regression pins for the PR #452 review findings (M5-01 to M1-02)."""

from __future__ import annotations

import io
import json
import os
import sys
from pathlib import Path
from typing import Any

import pytest

from nexus_symbiote.advisories import AdvisoryReport
from nexus_symbiote.core.aibom import AIBOM, DependencyEdge
from nexus_symbiote.core.enums import RiskSeverity
from nexus_symbiote.core.hashing import hash_bytes, parse_json_strict
from nexus_symbiote.core.models import AgentComponent, RiskAssessment, ToolComponent
from nexus_symbiote.mcp_server import (
    MAX_REPLY_BYTES,
    REDACT_BUDGET,
    REDACT_WINDOW,
    OfflineMCPServer,
    _cap_reply_payload,
    _clean_text,
    run_mcp_server_streams,
)
from nexus_symbiote.modes import Mode, enforce
from nexus_symbiote.trifecta import FlowFinding, TrifectaReport
from nexus_symbiote.utils.secrets import redact_text
from nexus_symbiote.vex_decisions import load_advisory_report
from tests.support import scaling_ratio

_TOKEN = "ghp_" + "Ab12Cd34Ef56Gh78Ij90Kl12Mn34Op56Qr78"  # noqa: S105
_TOOLS = (
    ("inventory_summary", {}),
    ("list_components", {}),
    ("get_findings", {}),
    ("get_advisories", {}),
    ("blast_radius", {"component_ref": "tool:victim"}),
    ("trifecta_flows", {}),
    ("evidence_profile", {}),
    ("minimum_elements", {}),
    ("evidence_profile", {"component_ref": "tool:victim"}),
)


def _call(server: OfflineMCPServer, name: str, args: dict[str, Any]) -> dict[str, Any]:
    reply = server.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": name, "arguments": args},
        }
    )
    assert reply is not None
    return reply["result"]


def _host(i: int, total: int = 253) -> str:
    labels = [f"h{i:03d}" + "a" * 57, "b" * 61, "c" * 61, "e" * 61]
    rest = total - sum(len(x) + 1 for x in labels)
    labels.append("d" * (rest - 1) + "z")
    return ".".join(labels)


def _hostile_server() -> OfflineMCPServer:
    hostile = AgentComponent(
        bom_ref="agent:hostile",
        name="hostile",
        properties={
            "declared_egress_domains": [_host(i) for i in range(256)],
            "declared_delegates_to": [
                ("delegate-agent-" * 17)[:253] + f"{i:03d}" for i in range(256)
            ],
        },
    )
    edge = DependencyEdge(
        source_ref="agent:hostile", target_ref="tool:victim", relationship="invokes"
    )
    victim = ToolComponent(bom_ref="tool:victim", name="victim")
    return OfflineMCPServer(AIBOM(components=[hostile, victim], dependencies=[edge]))


def test_one_hostile_agent_cannot_make_blast_radius_unanswerable_at_every_limit() -> None:
    result = _call(_hostile_server(), "blast_radius", {"component_ref": "tool:victim", "limit": 1})
    assert result["isError"] is False, result["structuredContent"]


def test_limit_bounds_every_returned_list() -> None:
    args = {"component_ref": "tool:victim", "limit": 2}
    content = _call(_hostile_server(), "blast_radius", args)["structuredContent"]
    assert len(content["declared_egress_domains"]) <= 2
    assert len(content["declared_delegations"]) <= 2
    assert len(json.dumps(content)) < 20_000


def test_graph_error_does_not_echo_a_credential_cut_by_the_clip() -> None:
    ref = "r" * 159 + ":" + _TOKEN + "tail"
    assert _TOKEN[:12] not in _clean_text(ref)
    bom = AIBOM(
        components=[ToolComponent(bom_ref="tool:victim", name="victim")],
        dependencies=[
            DependencyEdge(source_ref="tool:victim", target_ref=ref, relationship="invokes")
        ],
    )
    result = _call(OfflineMCPServer(bom), "blast_radius", {"component_ref": "tool:victim"})
    text = json.dumps(result)
    assert result["isError"] is True
    assert "ghp_" not in text and "Ab12Cd34" not in text
    assert "1 issues" in text


def test_probe_reaches_the_quoted_value_horizon() -> None:
    words = " ".join(f"zz{i:02d}words" for i in range(12))
    head = "password=" + "A" * 700 + " " + "x " * 865
    raw = head + f'passphrase="{words}"'
    assert (len(head), len(raw)) == (2440, 2572)
    cleaned = _clean_text(raw)
    assert "passphrase=***" in cleaned
    assert not any(f"zz{i:02d}words" in cleaned for i in range(12))
    long_words = " ".join(f"qq{i:03d}word" for i in range(144))
    raw2 = "password=" + "A" * 700 + " " + "y " * 395 + f'secret="{long_words}"'
    assert "qq000word" not in _clean_text(raw2) and "qq143word" not in _clean_text(raw2)


def test_token_tail_stripping_scales_linearly() -> None:
    # Within the window and past the 2,048-character clip, the clipped head is a run of token
    # characters, a "!", and more of them. Each start in the first run reads up to the "!"
    # under a ``[...]+$`` pattern, so that run costs its square; ``rstrip`` stops at the "!".
    # The text's length is fixed, so linear work keeps a ratio near 1 (quadratic: 4.6 to 5).
    # Prepare both inputs outside the timed operation and sample each size three times.
    cases = {}
    for scale in (1, 4):
        run = 480 * scale
        prefix = "a" * run + "!"
        cases[scale] = (prefix + "b" * (2100 - run), prefix + "...")

    def strip(scale: int) -> None:
        text, expected = cases[scale]
        assert _clean_text(text).startswith(expected)

    assert scaling_ratio(strip, factor=4, repeats=3) < 2.5


def _loaded_server(
    tmp_path: Path,
    *,
    checked: int,
    errors: list[str],
    advisories: list[dict[str, Any]] | None = None,
) -> OfflineMCPServer:
    bom = AIBOM(components=[ToolComponent(bom_ref="tool:victim", name="victim")])
    digest = hash_bytes(bom.to_native_json().encode())
    report = AdvisoryReport(
        components_checked=checked,
        errors=errors,
        inventory_sha256=digest,
        advisories=advisories or [],
    ).to_dict()
    path = tmp_path / "advisories.json"
    path.write_text(json.dumps(report), encoding="utf-8")
    loaded = load_advisory_report(path, expected_inventory_sha256=digest, allow_partial=True)
    return OfflineMCPServer(bom, advisory_report=loaded)


@pytest.mark.parametrize(
    ("checked", "errors", "expected"),
    [(1, [], "complete"), (1, ["timeout"], "partial"), (0, [], "none"), (None, [], "not_loaded")],
)
def test_answers_carry_advisory_coverage(
    tmp_path: Path, checked: int | None, errors: list[str], expected: str
) -> None:
    if checked is None:
        server = OfflineMCPServer(
            AIBOM(components=[ToolComponent(bom_ref="tool:victim", name="v")])
        )
    else:
        server = _loaded_server(tmp_path, checked=checked, errors=errors)
    for name, args in (("blast_radius", {"component_ref": "tool:victim"}), ("list_components", {})):
        assert _call(server, name, args)["structuredContent"]["advisory_coverage"] == expected


def _frame(text: str) -> dict[str, Any]:
    out = io.BytesIO()
    run_mcp_server_streams(
        OfflineMCPServer(AIBOM()), client_in=io.BytesIO(text.encode() + b"\n"), client_out=out
    )
    return json.loads(out.getvalue())


@pytest.mark.parametrize(
    "extra",
    ['"x":9223372036854775807', '"x":1e999', '"x":NaN', '"x":"\\ud800"', '"x":1,"x":2'],
)
def test_unparseable_values_are_answered_with_the_request_id(extra: str) -> None:
    reply = _frame('{"jsonrpc":"2.0","id":7,"method":"ping",' + extra + "}")
    assert (reply["id"], reply["error"]["code"]) == (7, -32602)


@pytest.mark.parametrize(
    "text",
    ['{"id":7,', '{"id":{},"x":NaN}', '{"id":9223372036854775807,"x":NaN}', "[1e999]", '"\\ud800"'],
)
def test_unrecoverable_frames_stay_parse_errors_with_null_id(text: str) -> None:
    reply = _frame(text)
    assert (reply["id"], reply["error"]["code"]) == (None, -32700)


class _Writes:
    seen: list[str] = []
    active = False


def _guard(event: str, args: tuple[Any, ...]) -> None:
    if not _Writes.active:
        return
    write_flags = os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_APPEND | os.O_TRUNC
    if event == "open" and isinstance(args[2], int) and args[2] & write_flags:
        _Writes.seen.append(f"open {args[0]}")
    elif event in {"subprocess.Popen", "os.system", "socket.connect", "socket.bind"}:
        _Writes.seen.append(event)
    elif event.startswith(("os.exec", "os.spawn", "os.posix_spawn")):
        _Writes.seen.append(event)  # noqa: SIM114


sys.addaudithook(_guard)


@pytest.mark.parametrize(("name", "args"), _TOOLS)
def test_every_tool_is_offline_and_read_only(name: str, args: dict[str, Any]) -> None:
    # Entering offline mode first imports urllib3, which probes local IPv6 support.
    # Audit both server construction and the tool call under the active guard.
    with enforce(Mode.OFFLINE):
        _Writes.seen.clear()
        _Writes.active = True
        try:
            result = _call(_hostile_server(), name, args)
        finally:
            _Writes.active = False
    assert _Writes.seen == []
    assert result["isError"] is False


def test_evidence_profile_refuses_an_unknown_ref_on_an_empty_inventory() -> None:
    result = _call(OfflineMCPServer(AIBOM()), "evidence_profile", {"component_ref": "tool:none"})
    assert result["isError"] is True and "Unknown component_ref" in json.dumps(result)


def test_capper_refuses_a_reply_with_no_list_left() -> None:
    payload = {"dependent_components": [{"x": "A" * 1000}], "note": "y"}
    assert _cap_reply_payload(payload, 600)["reply_truncated"] is True
    assert "error" in _cap_reply_payload(payload, 600)


def test_wire_cap_fallback_without_structured_content() -> None:
    name = '"' * 2000
    comps = [ToolComponent(bom_ref=f"tool:{i:03d}", name=name) for i in range(200)]
    server = OfflineMCPServer(AIBOM(components=comps))
    init = {"jsonrpc": "2.0", "id": 0, "method": "initialize"}
    init["params"] = {"protocolVersion": "2024-11-05"}
    assert server.handle_message(init) is not None
    reply = server.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "list_components", "arguments": {"limit": 200}},
        }
    )
    assert reply is not None
    assert "structuredContent" not in reply["result"]
    wire = json.dumps(reply, separators=(",", ":"), sort_keys=True).encode("ascii")
    assert len(wire) <= MAX_REPLY_BYTES


def test_clean_text_masks_long_quoted_cookie_and_shrinking_prefix_secret() -> None:
    cookie_raw = 'Cookie: session="FIRST_WORD LEAKED_COOKIE_SECRET ' + "x " * 1500 + '"'
    assert "LEAKED_COOKIE_SECRET" not in _clean_text(cookie_raw)
    assert "Cookie: session=***" in _clean_text(cookie_raw)

    secret_words = " ".join(f"LEAKED_SECRET_{i:03d}" for i in range(60))
    shrinking_raw = "password=" + "A" * 2500 + f' secret="{secret_words}"'
    cleaned = _clean_text(shrinking_raw)
    assert "LEAKED_SECRET_000" not in cleaned
    assert "LEAKED_SECRET_001" not in cleaned
    assert "secret=***" in cleaned

    bom = AIBOM(
        components=[
            ToolComponent(
                bom_ref="tool:cookie",
                name="cookie",
                risks=[
                    RiskAssessment(
                        severity=RiskSeverity.HIGH,
                        category="long_cookie",
                        detail=cookie_raw,
                        recommendation=shrinking_raw,
                    )
                ],
            )
        ]
    )
    text = json.dumps(_call(OfflineMCPServer(bom), "get_findings", {}))
    assert "LEAKED_COOKIE_SECRET" not in text
    assert "LEAKED_SECRET_000" not in text


def test_request_id_recovery_rejects_lone_surrogates_and_duplicate_top_level_ids() -> None:
    for raw in (
        '{"jsonrpc":"2.0","id":"\\ud800","method":"ping"}',
        '{"jsonrpc":"2.0","id":1,"id":2,"method":"ping"}',
        '{"jsonrpc":"2.0","id":true,"x":NaN}',
    ):
        out = io.BytesIO()
        run_mcp_server_streams(
            OfflineMCPServer(AIBOM()), client_in=io.BytesIO(raw.encode() + b"\n"), client_out=out
        )
        reply = parse_json_strict(out.getvalue())
        assert (reply["id"], reply["error"]["code"]) == (None, -32700)

    # Nested duplicate "id" does not mask a unique top-level "id", and valid surrogate pairs work.
    nested = _frame('{"jsonrpc":"2.0","id":7,"method":"ping","params":{"id":1,"id":2}}')
    assert (nested["id"], nested["error"]["code"]) == (7, -32602)

    out_pair = io.BytesIO()
    run_mcp_server_streams(
        OfflineMCPServer(AIBOM()),
        client_in=io.BytesIO(b'{"jsonrpc":"2.0","id":"\\ud83d\\ude00","method":"ping","x":NaN}\n'),
        client_out=out_pair,
    )
    pair_reply = parse_json_strict(out_pair.getvalue())
    assert (pair_reply["id"], pair_reply["error"]["code"]) == ("\U0001f600", -32602)

    # Direct handle_message rejects lone surrogates and out-of-range I-JSON integers too.
    server = OfflineMCPServer(AIBOM())
    for bad_id in ("\ud800", 2**53, -(2**53)):
        err = server.handle_message({"jsonrpc": "2.0", "id": bad_id, "method": "ping"})
        assert err is not None
        assert (err["id"], err["error"]["code"]) == (None, -32600)
        assert parse_json_strict(json.dumps(err)) == err


def _count_redacted(monkeypatch: pytest.MonkeyPatch) -> list[int]:
    seen: list[int] = []

    def counting(text: str) -> str:
        seen.append(len(text))
        return redact_text(text)

    monkeypatch.setattr("nexus_symbiote.mcp_server.redact_text", counting)
    return seen


def _findings_bom(n: int, size: int, *, names: int = 0) -> AIBOM:
    big = "z" * size
    risks = [
        RiskAssessment(severity=RiskSeverity.HIGH, category=big, detail=big, recommendation=big)
        for _ in range(n)
    ]
    comps = [ToolComponent(bom_ref="tool:holder", name="holder", risks=risks)]
    comps += [ToolComponent(bom_ref=f"tool:n{i}", name=big) for i in range(names)]
    return AIBOM(components=comps)


def test_redaction_work_is_bounded_per_page_and_at_startup(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seen = _count_redacted(monkeypatch)
    server = OfflineMCPServer(_findings_bom(100, 1_000_000, names=200))
    assert sum(seen) <= (1 + 200 * 2) * REDACT_WINDOW
    seen.clear()
    _call(server, "get_findings", {"limit": 100})
    assert sum(seen) <= 100 * 3 * REDACT_WINDOW + 4 * REDACT_WINDOW


def test_window_boundary_is_shown_and_one_longer_is_withheld() -> None:
    exact = "w " * (REDACT_WINDOW // 2)
    shown = _clean_text(exact)
    assert len(exact) == REDACT_WINDOW and shown.startswith("w w w")
    assert _clean_text("token=" + "A" * 40 + " " + exact[: REDACT_WINDOW - 47]).startswith(
        "token=***"
    )
    over = exact + "x"
    assert _clean_text(over) == f"[withheld: {len(over)} characters exceed the display bound]"


def test_withheld_text_shows_no_content_in_any_tool_reply() -> None:
    marker = "SENTINEL_" + "Q" * 5000
    bom = AIBOM(
        components=[
            ToolComponent(
                bom_ref="tool:victim",
                name=marker,
                risks=[
                    RiskAssessment(
                        severity=RiskSeverity.HIGH,
                        category="c",
                        detail=marker,
                        recommendation=marker,
                    )
                ],
            )
        ]
    )
    server = OfflineMCPServer(bom)
    for name, args in (
        ("get_findings", {}),
        ("get_advisories", {}),
        ("blast_radius", {"component_ref": "tool:victim"}),
        ("list_components", {}),
    ):
        text = json.dumps(_call(server, name, args))
        assert "SENTINEL" not in text and "QQQQ" not in text
    assert "withheld" in json.dumps(_call(server, "get_findings", {}))


# Round 4: M-1 (redaction bounded per reply), F-1 (lone surrogates) and L-2 (cleaned fields).


def _alias(i: int) -> str:
    return (f"ALIAS{i:04d} {_TOKEN} " + "token=a " * 512)[:REDACT_WINDOW]


def _alias_server(field: str, count: int = 300) -> OfflineMCPServer:
    row = {"id": "CVE-2026-0001", "severity": "high", field: [_alias(i) for i in range(count)]}
    holder = ToolComponent(bom_ref="tool:victim", name="victim", properties={"advisories": [row]})
    return OfflineMCPServer(AIBOM(components=[holder]))


@pytest.mark.parametrize(
    ("field", "name", "args"),
    [
        ("aliases", "get_advisories", {"limit": 1}),
        ("fixed_versions", "get_advisories", {"limit": 1}),
        ("aliases", "blast_radius", {"component_ref": "tool:victim", "limit": 1}),
        ("fixed_versions", "blast_radius", {"component_ref": "tool:victim", "limit": 1}),
    ],
)
def test_one_tool_call_redacts_at_most_the_reply_budget(
    monkeypatch: pytest.MonkeyPatch, field: str, name: str, args: dict[str, Any]
) -> None:
    # 300 entries of 4,096 characters, each under the window: 1,228,800 characters that
    # round 3 redacted on every call, whatever the reply could show.
    server = _alias_server(field)
    seen = _count_redacted(monkeypatch)
    _call(server, name, args)
    assert REDACT_WINDOW < sum(seen) <= REDACT_BUDGET


# The advisory's id and component_ref ("CVE-2026-0001", "tool:victim") are redacted first.
_SIX_ALIASES = 6 * REDACT_WINDOW + 24
_WITHHELD = f"[withheld: {REDACT_WINDOW} characters exceed the display bound]"


def _shown_aliases(server: OfflineMCPServer) -> list[str]:
    content = _call(server, "get_advisories", {})["structuredContent"]
    (row,) = content["self_reported_advisories"]
    return [alias for alias in row["aliases"] if alias != _WITHHELD]


def test_text_past_the_budget_is_withheld_by_its_length_only(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("nexus_symbiote.mcp_server.REDACT_BUDGET", _SIX_ALIASES)
    server = _alias_server("aliases", count=40)
    seen = _count_redacted(monkeypatch)
    reply = _call(server, "get_advisories", {})
    # Only six entries were read; the other 34 show their length, no content and no hash.
    assert seen.count(REDACT_WINDOW) == 6
    (row,) = reply["structuredContent"]["self_reported_advisories"]
    assert [alias[:9] for alias in row["aliases"][:6]] == [f"ALIAS{i:04d}" for i in range(6)]
    assert row["aliases"][6:] == [_WITHHELD] * 34
    assert _TOKEN[4:16] not in json.dumps(reply) and "ALIAS0006" not in json.dumps(reply)


def test_each_tool_call_starts_a_fresh_budget_and_none_applies_outside_one(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("nexus_symbiote.mcp_server.REDACT_BUDGET", _SIX_ALIASES)
    hostile = _alias_server("aliases", count=40)
    assert [alias[:9] for alias in _shown_aliases(hostile)] == [f"ALIAS{i:04d}" for i in range(6)]
    # Outside a call nothing is spent: a text under the window is still read whole.
    assert _clean_text("w " * 2000).startswith("w w w")
    # A server built after a spent call still shows its names, and accepts string ids.
    after = OfflineMCPServer(AIBOM(components=[ToolComponent(bom_ref="tool:a", name="plain")]))
    listed = _call(after, "list_components", {})["structuredContent"]["components"]
    assert [item["name"] for item in listed] == ["plain"]
    reply = hostile.handle_message({"jsonrpc": "2.0", "id": "req-7", "method": "ping"})
    assert reply == {"jsonrpc": "2.0", "id": "req-7", "result": {}}
    # The next call on the same server gets the whole budget again.
    assert len(_shown_aliases(hostile)) == 6


def test_bound_advisories_are_redacted_before_inventory_text_in_blast_radius(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    bound = {"id": "CVE-2026-BOUND", "bom_ref": "tool:victim", "severity": "high"}
    bound["summary"] = "bound summary stays readable"
    server = _loaded_server(tmp_path, checked=1, errors=[], advisories=[bound])
    hostile = {
        "subject": "tool:victim",
        "limitations": [f"L{i:04d} " + "x " * 2040 for i in range(200)],
        "reachable_components": [],
    }
    monkeypatch.setattr("nexus_symbiote.mcp_server.compute_blast_radius", lambda *_: hostile)
    monkeypatch.setattr("nexus_symbiote.mcp_server.REDACT_BUDGET", 4 * REDACT_WINDOW)
    content = _call(server, "blast_radius", {"component_ref": "tool:victim"})
    assert content["isError"] is False
    (advisory,) = content["structuredContent"]["reachable_advisories"]
    assert advisory["summary"] == "bound summary stays readable"
    # The inventory's own text, read after the advisory, is what ran out of budget.
    assert content["structuredContent"]["limitations"][-1].startswith("[withheld:")


@pytest.mark.parametrize(("name", "args"), _TOOLS)
def test_a_lone_surrogate_in_the_inventory_leaves_every_reply_valid_i_json(
    name: str, args: dict[str, Any]
) -> None:
    lone = "half\ud800pair"
    victim = ToolComponent(
        bom_ref="tool:victim",
        name=lone,
        version=lone,
        risks=[RiskAssessment(severity=RiskSeverity.HIGH, category=lone, detail=lone)],
    )
    reply = OfflineMCPServer(AIBOM(components=[victim])).handle_message(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": name, "arguments": args},
        }
    )
    assert reply is not None and "error" not in reply
    assert parse_json_strict(json.dumps(reply)) == reply
    text = json.dumps(reply["result"]["structuredContent"])
    if name == "minimum_elements":
        # Its CycloneDX export refuses the value, and says so; it does not blame the request.
        assert reply["result"]["isError"] is True and "lone surrogate" in text
    else:
        assert reply["result"]["isError"] is False, reply
        if name in {"list_components", "get_findings", "evidence_profile"}:
            assert "half\\\\ud800pair" in text  # The escape text, not the surrogate.


def test_a_lone_surrogate_is_shown_as_its_escape_text() -> None:
    assert _clean_text("half\ud800pair") == "half\\ud800pair"
    assert _clean_text("\U0001f600 pair") == "\U0001f600 pair"


_DIRTY = f"x {_TOKEN} \x1b[31mred"


def _dirty_advisory_server(field: str) -> OfflineMCPServer:
    row: dict[str, Any] = {"id": "CVE-2026-0002", "severity": "high"}
    row[field] = [_DIRTY] if field == "aliases" else _DIRTY
    holder = ToolComponent(bom_ref="tool:victim", name="victim", properties={"advisories": [row]})
    return OfflineMCPServer(AIBOM(components=[holder]))


def _dirty_trifecta(monkeypatch: pytest.MonkeyPatch, field: str) -> OfflineMCPServer:
    texts = {"summary": "s", "recommendation": "r", field: _DIRTY}
    finding = FlowFinding(
        kind="lethal_trifecta",
        severity=RiskSeverity.HIGH,
        scope_ref="tool:victim",
        summary=texts["summary"],
        component_refs=("tool:victim",),
        evidence=(),
        recommendation=texts["recommendation"],
    )
    report = TrifectaReport(scopes_evaluated=1, findings=(finding,), shadowed_refs=())
    monkeypatch.setattr("nexus_symbiote.mcp_server.analyze_trifecta", lambda _bom: report)
    return OfflineMCPServer(AIBOM(components=[ToolComponent(bom_ref="tool:victim", name="v")]))


@pytest.mark.parametrize(
    ("field", "tool"),
    [
        ("aliases", "get_advisories"),
        ("package", "get_advisories"),
        ("version", "list_components"),
        ("category", "get_findings"),
        ("summary", "trifecta_flows"),
        ("recommendation", "trifecta_flows"),
    ],
)
def test_every_inventory_text_field_is_redacted_and_neutralized(
    monkeypatch: pytest.MonkeyPatch, field: str, tool: str
) -> None:
    if tool == "get_advisories":
        server = _dirty_advisory_server(field)
    elif tool == "trifecta_flows":
        server = _dirty_trifecta(monkeypatch, field)
    else:
        risk = RiskAssessment(severity=RiskSeverity.HIGH, category="c", detail="d")
        if field == "category":
            risk = RiskAssessment(severity=RiskSeverity.HIGH, category=_DIRTY, detail="d")
        victim = ToolComponent(
            bom_ref="tool:victim",
            name="victim",
            version=_DIRTY if field == "version" else "1.0",
            risks=[risk],
        )
        server = OfflineMCPServer(AIBOM(components=[victim]))
    text = json.dumps(_call(server, tool, {}))
    assert _TOKEN[4:16] not in text
    assert "\\u001b" not in text and "\x1b" not in text
    assert "red" in text  # The field was shown, not dropped.
