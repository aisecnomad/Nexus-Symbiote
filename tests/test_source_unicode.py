"""Mixed-script words and hidden characters in collected source, without the text."""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest
from click.testing import CliRunner

from nexus_symbiote import limits
from nexus_symbiote.cli import main
from nexus_symbiote.core.aibom import AIBOM
from nexus_symbiote.core.collection import IMPORTED_MODE
from nexus_symbiote.core.enums import RiskSeverity
from nexus_symbiote.core.models import (
    MCPServerComponent,
    RiskAssessment,
    SkillPackageComponent,
)
from nexus_symbiote.source_unicode import (
    MAX_FINDINGS,
    _ast_python_identifiers,
    _identifier_findings,
    apply_source_unicode_findings,
)

_HOMOGLYPH = "def s\u0435nd_email():\n    return None\n"
_BIDI = 'name = "fetch\u202e_url"\n'
_ZERO_WIDTH = 'note = "Fetch\u200b a URL"\n'
_EMOJI = "label = 'ship \U0001f468\u200d\U0001f4bb'\n"


def _server(path: str, bom_ref: str = "mcp:one") -> MCPServerComponent:
    return MCPServerComponent(bom_ref=bom_ref, name="srv", source_path=path)


def _categories(server: MCPServerComponent) -> set[str]:
    return {risk.category for risk in server.risks}


def test_a_homoglyph_a_bidi_override_and_a_zero_width_are_flagged(tmp_path: Path) -> None:
    (tmp_path / "agent.py").write_text(_HOMOGLYPH + _BIDI + _ZERO_WIDTH, encoding="utf-8")
    server = _server("agent.py")
    added = apply_source_unicode_findings(AIBOM(components=[server]), tmp_path)
    assert added == 3
    assert _categories(server) == {"identifier_characters", "bidi_override", "invisible_characters"}
    by_category = {risk.category: risk for risk in server.risks}
    assert by_category["identifier_characters"].severity == RiskSeverity.HIGH
    assert by_category["bidi_override"].severity == RiskSeverity.CRITICAL
    assert by_category["invisible_characters"].severity == RiskSeverity.HIGH
    rendered = " ".join(risk.detail for risk in server.risks)
    assert "\u0435" not in rendered
    assert "\u202e" not in rendered
    assert "\u200b" not in rendered
    assert "agent.py:1 mixes the Cyrillic, Latin scripts" in rendered
    assert "U+202E" in rendered
    assert "U+200B" in rendered
    assert "sha256:" not in rendered


def test_an_emoji_joiner_and_ascii_raise_nothing(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text(
        "def send_email():\n    return None\n" + _EMOJI, encoding="utf-8"
    )
    server = _server("app.py")
    assert apply_source_unicode_findings(AIBOM(components=[server]), tmp_path) == 0
    assert server.risks == []


def test_a_name_already_neutralized_is_not_reported_again(tmp_path: Path) -> None:
    line = "s\u0435nd_email"
    (tmp_path / "app.py").write_text(line + "\n", encoding="utf-8")
    server = MCPServerComponent(
        bom_ref="mcp:one",
        name=line,
        source_path="app.py",
        risks=[
            RiskAssessment(
                severity=RiskSeverity.HIGH,
                category="identifier_characters",
                detail="already recorded",
            )
        ],
    )
    assert apply_source_unicode_findings(AIBOM(components=[server]), tmp_path) == 0
    assert len(server.risks) == 1


def test_too_many_disguised_lines_fail_closed(tmp_path: Path) -> None:
    text = "".join(f"s\u0435nd_{i} = {i}\n" for i in range(MAX_FINDINGS + 1))
    (tmp_path / "app.py").write_text(text, encoding="utf-8")
    server = _server("app.py")
    failures: list[str] = []
    added = apply_source_unicode_findings(AIBOM(components=[server]), tmp_path, failures=failures)
    assert added == 0
    assert server.risks == []
    assert failures == [f"app.py: more than {MAX_FINDINGS} source Unicode findings; not collected"]
    assert "\u0435" not in " ".join(failures)


def test_repeated_hidden_characters_group_per_category_without_burning_budget(
    tmp_path: Path,
) -> None:
    text = ("# zero\u200bwidth\n" * 40) + ("# bidi\u202ehere\n" * 35)
    (tmp_path / "agent.py").write_text(text, encoding="utf-8")
    server = _server("agent.py")
    failures: list[str] = []
    added = apply_source_unicode_findings(AIBOM(components=[server]), tmp_path, failures=failures)
    assert added == 2
    assert failures == []
    by_category = {risk.category: risk for risk in server.risks}
    assert by_category["invisible_characters"].severity == RiskSeverity.HIGH
    assert "agent.py:1" in by_category["invisible_characters"].detail
    assert "x40" in by_category["invisible_characters"].detail
    assert by_category["bidi_override"].severity == RiskSeverity.CRITICAL
    assert "agent.py:41" in by_category["bidi_override"].detail
    assert "x35" in by_category["bidi_override"].detail


def test_an_instruction_file_is_not_read_here(tmp_path: Path) -> None:
    (tmp_path / "CLAUDE.md").write_text(_BIDI, encoding="utf-8")
    prompt_like = _server("CLAUDE.md")
    assert apply_source_unicode_findings(AIBOM(components=[prompt_like]), tmp_path) == 0


@pytest.mark.parametrize(
    ("filename", "source"),
    [
        ("agent.py", '# Measure Δt in μs.\n"""Scientific notes: σ_max and μs."""\nΔt = 5\n'),
        ("agent.ts", "// Measure Δt in μs.\nconst unit = `μs`;\nconst Δt = 5;\n"),
        ("agent.jsx", "/* Δt in μs */\nconst label = <div>μs</div>;\nconst Δt = 5;\n"),
    ],
)
def test_only_identifier_tokens_contribute_mixed_scripts(
    tmp_path: Path, filename: str, source: str
) -> None:
    (tmp_path / filename).write_text(source, encoding="utf-8")
    server = _server(filename)
    assert apply_source_unicode_findings(AIBOM(components=[server]), tmp_path) == 1
    assert server.risks[0].detail == f"{filename}:3 mixes the Greek, Latin scripts."


def test_source_parser_refusal_stays_visible_without_disclosing_source(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text('"""unfinished Δt', encoding="utf-8")
    failures: list[str] = []
    apply_source_unicode_findings(
        AIBOM(components=[_server("app.py")]), tmp_path, failures=failures
    )
    assert failures == ["app.py: source identifiers could not be read"]


def test_both_project_gates_corroborate_an_observed_identifier(tmp_path: Path) -> None:
    project = tmp_path / "project"
    project.mkdir()
    (project / "server.py").write_text(
        'from mcp.server.fastmcp import FastMCP\nserver = FastMCP("science")\nΔt = 1\n',
        encoding="utf-8",
    )
    target = tmp_path / "bom.json"
    runner = CliRunner()
    scan = runner.invoke(
        main, ["scan", "--report-only", "--no-project-policy", str(project), "-o", str(target)]
    )
    assert scan.exit_code == 0, scan.output
    assert any(
        risk.detail == "server.py:3 mixes the Greek, Latin scripts."
        for component in AIBOM.load(target).components
        for risk in component.risks
    )
    common = [str(target), "--project", str(project), "--no-project-policy", "--json-output"]
    for command in ("validate", "risk"):
        result = runner.invoke(main, [command, *common])
        assert json.loads(result.stdout)["assessment_basis"] == "project-reconciled", result.output

    # A new scientific variable on a different line makes the saved observation stale.
    with (project / "server.py").open("a", encoding="utf-8") as source:
        source.write("Δt_other = 2\n")
    for command in ("validate", "risk"):
        result = runner.invoke(main, [command, *common])
        report = json.loads(result.stdout)
        assert result.exit_code == 1, result.output
        assert report["assessment_basis"] == "project-reconciliation-failed", result.output


def test_an_imported_source_citation_does_not_select_files(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text("Δt = 1", encoding="utf-8")
    server = _server("app.py")
    server.properties["collection_mode"] = IMPORTED_MODE
    assert apply_source_unicode_findings(AIBOM(components=[server]), tmp_path) == 0


def test_identifier_analysis_uses_the_operator_syntax_budget(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text("Δt = 1", encoding="utf-8")
    failures: list[str] = []
    with limits.applied(limits.resolve(["syntax-bytes=4"], {})):
        assert (
            apply_source_unicode_findings(
                AIBOM(components=[_server("app.py")]), tmp_path, failures=failures
            )
            == 0
        )
    assert len(failures) == 1 and "syntax-bytes" in failures[0]


def test_ordinary_source_alias_is_collected(tmp_path: Path) -> None:
    (tmp_path / "impl.py").write_text("Δt = 1", encoding="utf-8")
    (tmp_path / "app.py").symlink_to("impl.py")
    server = _server("app.py")
    assert apply_source_unicode_findings(AIBOM(components=[server]), tmp_path) == 1
    assert server.risks[0].detail.startswith("app.py:1")


def test_credential_store_target_is_an_explicit_coverage_exclusion(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "secrets").mkdir()
    (tmp_path / "secrets" / "sample.txt").write_text("ordinary fixture text", encoding="utf-8")
    (tmp_path / "app.py").symlink_to("secrets/sample.txt")
    observed = (tmp_path / "secrets" / "sample.txt").stat()
    read = os.read

    def check_before_read(fd: int, length: int) -> bytes:
        opened = os.fstat(fd)
        assert (opened.st_dev, opened.st_ino) != (observed.st_dev, observed.st_ino)
        return read(fd, length)

    monkeypatch.setattr(os, "read", check_before_read)
    exclusions: list[str] = []
    server = _server("app.py")
    assert (
        apply_source_unicode_findings(AIBOM(components=[server]), tmp_path, exclusions=exclusions)
        == 0
    )
    assert len(exclusions) == 1 and "not read" in exclusions[0]
    assert not server.risks


def test_ascii_js_escape_is_interpreted_only_in_identifier_nodes(tmp_path: Path) -> None:
    (tmp_path / "agent.js").write_text(r'const comment = "x\u0435";' + "\n" + r"let x\u0435 = 1;")
    server = _server("agent.js")
    assert apply_source_unicode_findings(AIBOM(components=[server]), tmp_path) == 1
    assert server.risks[0].detail == "agent.js:2 mixes the Cyrillic, Latin scripts."


def test_repeated_rtl_marks_keep_their_count_and_other_findings(tmp_path: Path) -> None:
    (tmp_path / "agent.py").write_text(("# مرحبا\u200f\n" * 40) + _BIDI)
    server = _server("agent.py")
    failures: list[str] = []
    assert (
        apply_source_unicode_findings(AIBOM(components=[server]), tmp_path, failures=failures) == 2
    )
    assert failures == []
    assert _categories(server) == {"directional_marks", "bidi_override"}
    assert any(
        risk.severity == RiskSeverity.MEDIUM
        and "U+200F) x40" in risk.detail
        and "agent.py:1" in risk.detail
        for risk in server.risks
    )


def test_ordinary_persian_and_hindi_joiners_pass_while_non_contextual_joiners_fail(
    tmp_path: Path,
) -> None:
    project = tmp_path / "persian_hindi"
    project.mkdir()
    persian = "\n".join(f"# متن {i}: می\u200cخواهم" for i in range(40))
    hindi = "\n".join(f'label_{i} = "क्\u200dष खोज"' for i in range(10))
    (project / "server.py").write_text(
        'from mcp.server.fastmcp import FastMCP\nserver = FastMCP("i18n")\n'
        + persian
        + "\n"
        + hindi
        + "\n",
        encoding="utf-8",
    )
    target = tmp_path / "i18n-bom.json"
    runner = CliRunner()
    res = runner.invoke(main, ["scan", "--no-project-policy", str(project), "-o", str(target)])
    assert res.exit_code == 0, res.output
    check_res = runner.invoke(main, ["scan", "--check", "--no-project-policy", str(project)])
    assert check_res.exit_code == 0, check_res.output
    # Kill the mutant that disables _without_ordinary_joiners: assert zero risks directly.
    assert [r for comp in AIBOM.load(target).components for r in comp.risks] == []
    risk_res = runner.invoke(
        main, ["risk", "--no-project-policy", "--project", str(project), str(target)]
    )
    assert risk_res.exit_code == 0, risk_res.output

    # Non-contextual joiners, symbol+ZWJ (box drawing, Braille, emoji+box), and virama+ZWJ+Latin trigger HIGH.
    for bad in (
        "a\u200cb",
        "x\u061c\u200c\u061cy",
        "\u0915\u200d\u0915",
        "\u2500\u200d\u2500" * 8,
        "\u2801\u200d\u2803",
        "\U0001f468\u200d\u2500",
        "\u0d4d\u200da",
    ):
        (tmp_path / "bad.py").write_text(f'msg = "{bad}"\n', encoding="utf-8")
        srv = _server("bad.py")
        assert apply_source_unicode_findings(AIBOM(components=[srv]), tmp_path) >= 1
        assert any(
            r.category == "invisible_characters" and r.severity == RiskSeverity.HIGH
            for r in srv.risks
        )

    # Malayalam chillu (virama + ZWJ before punctuation) and Bengali ra+ya-phala stay silent.
    (tmp_path / "chillu.py").write_text(
        'text = "\u0d05\u0d35\u0d28\u0d4d\u200d."\nben = "\u09b0\u200d\u09cd\u09af"\n',
        encoding="utf-8",
    )
    chillu_srv = _server("chillu.py")
    assert apply_source_unicode_findings(AIBOM(components=[chillu_srv]), tmp_path) == 0
    assert chillu_srv.risks == []


def test_pep263_python_encoding_succeeds_and_non_utf8_records_exclusion(tmp_path: Path) -> None:
    project = tmp_path / "pep263"
    project.mkdir()
    (project / "server.py").write_bytes(
        (
            "# -*- coding: cp1251 -*-\n"
            "# Привет мир\n"
            'from mcp.server.fastmcp import FastMCP\nserver = FastMCP("ru")\n'
        ).encode("cp1251")
    )
    target = tmp_path / "cp1251.json"
    runner = CliRunner()
    res = runner.invoke(main, ["scan", "--no-project-policy", str(project), "-o", str(target)])
    assert res.exit_code == 0, res.output
    assert (
        runner.invoke(main, ["scan", "--check", "--no-project-policy", str(project)]).exit_code == 0
    )

    (tmp_path / "broken.sh").write_bytes(b"#!/bin/sh\necho \xff\xfe\xfd\n")
    exclusions: list[str] = []
    failures: list[str] = []
    added = apply_source_unicode_findings(
        AIBOM(components=[_server("broken.sh")]),
        tmp_path,
        failures=failures,
        exclusions=exclusions,
    )
    assert added == 0
    assert failures == []
    assert len(exclusions) == 1 and "not checked" in exclusions[0]


def test_long_single_line_python_scans_in_linear_time_and_detects_nfkc_compat(
    tmp_path: Path,
) -> None:
    from tests.support import scaling_ratio

    def run_scale(scale: int) -> None:
        long_comment = "# " + ("\u0435" + "a" * (32_000 * scale)) + "\n"
        (tmp_path / "huge.py").write_text(
            long_comment + "s\u0435nd_email = 1\n\uff45\uff56\uff41\uff4c = 2\n",
            encoding="utf-8",
        )
        srv = _server("huge.py")
        failures: list[str] = []
        added = apply_source_unicode_findings(AIBOM(components=[srv]), tmp_path, failures=failures)
        assert failures == []
        assert added == 2
        details = " | ".join(r.detail for r in srv.risks)
        assert "huge.py:2 mixes the Cyrillic, Latin scripts." in details
        assert "huge.py:3 uses compatibility Unicode characters" in details

    assert scaling_ratio(run_scale, factor=4) < 8.0


def test_exclude_paths_credential_shaped_source_and_unsafe_paths(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "excluded.py").write_text(_BIDI, encoding="utf-8")
    assert (
        apply_source_unicode_findings(
            AIBOM(components=[_server("excluded.py")]),
            tmp_path,
            exclude_paths=["excluded.py"],
        )
        == 0
    )

    # Regular credential-named MCP server sources are scanned cleanly (ASCII passes scan --check; U+202E is CRITICAL).
    cred_proj = tmp_path / "cred_srv"
    cred_proj.mkdir()
    (cred_proj / "credentials.py").write_text(
        'from mcp.server.fastmcp import FastMCP\nserver = FastMCP("creds")\n',
        encoding="utf-8",
    )
    runner = CliRunner()
    assert (
        runner.invoke(main, ["scan", "--check", "--no-project-policy", str(cred_proj)]).exit_code
        == 0
    )
    (cred_proj / "credentials.py").write_text(
        'from mcp.server.fastmcp import FastMCP\n# \u202e\nserver = FastMCP("creds")\n',
        encoding="utf-8",
    )
    cred_srv = _server("credentials.py", "mcp:creds")
    cred_excl: list[str] = []
    assert (
        apply_source_unicode_findings(AIBOM(components=[cred_srv]), cred_proj, exclusions=cred_excl)
        == 1
    )
    assert cred_excl == []
    assert cred_srv.risks[0].category == "bidi_override"
    assert cred_srv.risks[0].severity == RiskSeverity.CRITICAL

    # Symlinked credential target (`alias.py -> secrets/key.py`) must never be read and records a gap.
    (tmp_path / "secrets").mkdir()
    cred = tmp_path / "secrets" / "key.py"
    cred.write_text("# \u202e\nTOKEN = 'secret'\n", encoding="utf-8")
    (tmp_path / "alias.py").symlink_to("secrets/key.py")
    cred_inode = (cred.stat().st_dev, cred.stat().st_ino)
    orig_read = os.read

    def guard_read(fd: int, length: int) -> bytes:
        st = os.fstat(fd)
        assert (st.st_dev, st.st_ino) != cred_inode
        return orig_read(fd, length)

    monkeypatch.setattr(os, "read", guard_read)
    exclusions: list[str] = []
    added = apply_source_unicode_findings(
        AIBOM(
            components=[
                _server("alias.py", "mcp:sec"),
                _server("../escape.py", "mcp:rel"),
                _server("/abs.py", "mcp:abs"),
            ]
        ),
        tmp_path,
        exclusions=exclusions,
    )
    assert added == 0
    assert any("alias.py: a symlink leads to secrets/key.py" in msg for msg in exclusions)
    assert any("../escape.py" in msg for msg in exclusions)
    assert any("/abs.py" in msg for msg in exclusions)
    assert (
        apply_source_unicode_findings(
            AIBOM(components=[_server("https://example.com/tool.py", "mcp:url")]), tmp_path
        )
        == 0
    )


def test_cli_surfaces_source_unicode_failures_exclusions_and_ts_has_error(tmp_path: Path) -> None:
    (tmp_path / "bad.ts").write_text("const = \u202e\n", encoding="utf-8")
    failures: list[str] = []
    srv = _server("bad.ts")
    added = apply_source_unicode_findings(AIBOM(components=[srv]), tmp_path, failures=failures)
    assert added == 1
    assert srv.risks[0].category == "bidi_override"
    assert srv.risks[0].severity == RiskSeverity.CRITICAL
    assert failures == ["bad.ts: source identifiers could not be read"]

    project = tmp_path / "cli_proj"
    project.mkdir()
    (project / "server.py").write_text(
        'from mcp.server.fastmcp import FastMCP\nserver = FastMCP("s")\n'
        + "".join(f"s\u0435nd_{i} = {i}\n" for i in range(MAX_FINDINGS + 1)),
        encoding="utf-8",
    )
    bom_out = tmp_path / "cli-bom.json"
    runner = CliRunner()
    scan_res = runner.invoke(
        main, ["scan", "--report-only", "--no-project-policy", str(project), "-o", str(bom_out)]
    )
    assert scan_res.exit_code == 0, scan_res.output
    assert (
        runner.invoke(main, ["scan", "--check", "--no-project-policy", str(project)]).exit_code == 1
    )
    loaded = AIBOM.load(bom_out)
    assert loaded.metadata.completeness is not None
    assert (
        f"server.py: more than {MAX_FINDINGS} source Unicode findings; not collected"
        in loaded.metadata.completeness.scan_failures
    )

    # Non-UTF-8 skill/script asset records a CLI coverage exclusion (not a scan failure).
    excl_proj = tmp_path / "cli_excl"
    (excl_proj / ".claude/skills/demo/scripts").mkdir(parents=True)
    (excl_proj / ".claude/skills/demo/SKILL.md").write_text("# Demo skill\n", encoding="utf-8")
    (excl_proj / ".claude/skills/demo/scripts/helper.sh").write_bytes(
        b"#!/bin/sh\necho \xff\xfe\xfd\n"
    )
    excl_bom = tmp_path / "excl-bom.json"
    excl_scan = runner.invoke(
        main,
        ["scan", "--report-only", "--no-project-policy", str(excl_proj), "-o", str(excl_bom)],
    )
    assert excl_scan.exit_code == 0, excl_scan.output
    check_excl = runner.invoke(main, ["scan", "--check", "--no-project-policy", str(excl_proj)])
    assert check_excl.exit_code == 1
    assert "(from source_unicode)" in check_excl.output
    excl_loaded = AIBOM.load(excl_bom)
    assert excl_loaded.metadata.completeness is not None
    assert excl_loaded.metadata.completeness.scan_failures == []
    assert any(
        ".claude/skills/demo/scripts/helper.sh: source characters were not read" in msg
        for msg in excl_loaded.metadata.completeness.surfaces_excluded
    )

    # Exercise AST node kinds, line separators, and plane-14 tag grouping.
    (tmp_path / "ast_kinds.py").write_text(
        "# "
        + ("a" * 5000)
        + "\n"
        + "import os as os_\u0430lias\n"
        + "def fn_\u0430(p_\u0430):\n"
        + "    global g_\u0430\n"
        + "    obj.a_\u0430 = f(k_\u0430=p_\u0430)\n"
        + "    'sep\u2028tag\U000e0041'\n",
        encoding="utf-8",
    )
    ast_srv = _server("ast_kinds.py", "mcp:ast")
    assert apply_source_unicode_findings(AIBOM(components=[ast_srv]), tmp_path) == 6
    assert {r.category for r in ast_srv.risks} == {
        "identifier_characters",
        "line_separators",
        "tag_characters",
    }


def test_source_paths_and_existing_skill_bidi_deduplication(tmp_path: Path) -> None:
    (tmp_path / "helper.py").write_text("s\u0435nd = 1\n", encoding="utf-8")
    (tmp_path / "Dockerfile.agent").write_text(f"RUN echo '{_BIDI.strip()}'\n", encoding="utf-8")
    mcp = MCPServerComponent(
        bom_ref="mcp:multi",
        name="multi",
        source_path="helper.py",
        properties={"source_paths": ["helper.py", "Dockerfile.agent"]},
    )
    skill = SkillPackageComponent(
        bom_ref="skill:.claude/skills/s/scripts/run.sh",
        name="run.sh",
        skill_type="skill-resource",
        hashes={"sha256": "0" * 64},
        source_path=".claude/skills/s/scripts/run.sh",
        risks=[
            RiskAssessment(
                severity=RiskSeverity.CRITICAL,
                category="bidi_override",
                detail="'.claude/skills/s/scripts/run.sh' contains bidirectional override characters",
            )
        ],
    )
    (tmp_path / ".claude/skills/s/scripts").mkdir(parents=True)
    (tmp_path / ".claude/skills/s/scripts/run.sh").write_text(f"echo '{_BIDI.strip()}'\n")
    added = apply_source_unicode_findings(AIBOM(components=[mcp, skill]), tmp_path)
    assert added == 2
    assert len(skill.risks) == 1
    assert {r.category for r in mcp.risks} == {"identifier_characters", "bidi_override"}


def test_ast_fallback_linear_on_name_dense_line_and_parity_with_tokenize(
    tmp_path: Path,
) -> None:
    from tests.support import scaling_ratio

    # Name-dense single line: O(N) cached line encoding, no per-ast.Name re-encode.
    def run_dense(scale: int) -> None:
        raw = ("x = [s\u0435nd, " + ", ".join(["a"] * (16_000 * scale)) + "]\n").encode("utf-8")
        failures: list[str] = []
        id_lines, sci_lines, compat = _identifier_findings(
            raw.decode("utf-8"), raw, "dense.py", len(raw), failures
        )
        assert not failures and not sci_lines and not compat
        assert id_lines == {1: {"Cyrillic", "Latin"}}

    assert scaling_ratio(run_dense, factor=4) < 8.0

    # Full AST vs tokenize parity across constructs, NFKC compatibility, f-strings, and comments.
    snippet = "\n".join(
        [
            "from \uff4d\uff4f\uff44.\uff53\uff55\uff42 import \uff46\uff4f\uff4f as \uff42\uff41\uff52",
            "import s\u0435c as \uff41\uff4c",
            "async def \uff41\uff46\uff4e(\uff41\uff52\uff47=1):",
            "    class \uff43\uff4c\uff53:",
            "        pass",
            "    global \uff47\uff4c",
            "    def inner():",
            "        nonlocal \uff4e\uff4c",
            "        obj.\uff41\uff54\uff54\uff52 = call(\uff4b\uff57=1)",
            "    x = f'{s\u0435nd}' + 'non_ident \u0435'",
            "    try:",
            "        pass",
            "    except Exception as \uff45\uff58\uff43:",
            "        pass",
            "    match obj:",
            "        case P(\uff4b\uff57_p=v):",
            "            pass",
            "        case {'k': 1, **\uff52\uff45\uff53\uff54} as \uff4d\uff41\uff53:",
            "            pass",
            "    return obj  # comment \uff46\uff4f\uff4f",
        ]
    )
    long_snippet = snippet + "\n# " + ("a" * 5000) + "\n"
    f1: list[str] = []
    f2: list[str] = []
    res_tok = _identifier_findings(snippet, snippet.encode("utf-8"), "p.py", 1024, f1)
    res_ast = _identifier_findings(long_snippet, long_snippet.encode("utf-8"), "p.py", 8192, f2)
    assert f1 == [] and f2 == []
    assert res_tok == res_ast
    assert 16 in res_ast[2]  # P(ｋｗ_p=v) line detected on both
    assert 18 in res_ast[2]  # MatchMapping/MatchAs line detected on both
    assert 20 not in res_ast[2]  # comment-only compat never flagged
    # Direct check of _ast_python_identifiers yields ImportFrom.module & MatchClass.kwd_attrs.
    ast_items = {ident for _, ident in _ast_python_identifiers(snippet.encode("utf-8"))}
    assert {
        "\uff4d\uff4f\uff44",
        "\uff4b\uff57_p",
        "\uff52\uff45\uff53\uff54",
        "\uff4d\uff41\uff53",
    }.issubset(ast_items)


def test_tool_definition_dedup_scientific_grouping_and_completeness_tamper(tmp_path: Path) -> None:
    # 12-tool Hebrew RLM FastMCP server: no duplicate 13th directional_marks, gate exits 0.
    tools_src = "\n".join(
        f'@server.tool()\ndef tool_{i}(q: str) -> str:\n    """Hebrew doc \u200f"""\n    return q\n'
        for i in range(12)
    )
    hebrew_proj = tmp_path / "hebrew_srv"
    hebrew_proj.mkdir()
    (hebrew_proj / "server.py").write_text(
        'from mcp.server.fastmcp import FastMCP\nserver = FastMCP("heb")\n' + tools_src,
        encoding="utf-8",
    )
    runner = CliRunner()
    assert (
        runner.invoke(main, ["scan", "--check", "--no-project-policy", str(hebrew_proj)]).exit_code
        == 0
    )

    # 33 lines of non-lookalike scientific Greek/Latin identifiers group into 1 finding and pass gate.
    sci_proj = tmp_path / "sci_srv"
    sci_proj.mkdir()
    sci_vars = "\n".join(f"\u0394t_{i} = {i}\n\u03c3x_{i} = {i}" for i in range(20))
    (sci_proj / "server.py").write_text(
        'from mcp.server.fastmcp import FastMCP\nserver = FastMCP("sci")\n' + sci_vars + "\n",
        encoding="utf-8",
    )
    assert (
        runner.invoke(main, ["scan", "--check", "--no-project-policy", str(sci_proj)]).exit_code
        == 0
    )
    sci_srv = _server("server.py", "mcp:sci")
    sci_failures: list[str] = []
    assert (
        apply_source_unicode_findings(AIBOM(components=[sci_srv]), sci_proj, failures=sci_failures)
        == 1
    )
    assert sci_failures == []
    assert "(x40)" in sci_srv.risks[0].detail

    # Completeness tamper check: deleting source_unicode exclusion from stored BOM still fails risk --project.
    excl_proj = tmp_path / "tamper_proj"
    (excl_proj / ".claude/skills/demo/scripts").mkdir(parents=True)
    (excl_proj / ".claude/skills/demo/SKILL.md").write_text("# Demo\n", encoding="utf-8")
    (excl_proj / ".claude/skills/demo/scripts/helper.sh").write_bytes(b"#!/bin/sh\necho \xff\xfe\n")
    tamper_bom = tmp_path / "tamper.json"
    assert (
        runner.invoke(
            main,
            ["scan", "--report-only", "--no-project-policy", str(excl_proj), "-o", str(tamper_bom)],
        ).exit_code
        == 0
    )
    raw_doc = json.loads(tamper_bom.read_text(encoding="utf-8"))
    raw_doc["metadata"]["completeness"]["surfaces_excluded"] = [
        e for e in raw_doc["metadata"]["completeness"]["surfaces_excluded"] if "helper.sh" not in e
    ]
    tamper_bom.write_text(json.dumps(raw_doc), encoding="utf-8")
    risk_tamper = runner.invoke(
        main, ["risk", "--no-project-policy", "--project", str(excl_proj), str(tamper_bom)]
    )
    assert risk_tamper.exit_code == 1
    assert "helper.sh: source characters were not read" in risk_tamper.output
    assert "Project reconciliation failed." in risk_tamper.output
