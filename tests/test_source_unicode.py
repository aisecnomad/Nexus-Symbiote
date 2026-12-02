"""Mixed-script words and hidden characters in collected source, without the text."""

from __future__ import annotations

import json
import os
import sys
import warnings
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
    assert "'agent.py:1' mixes the Cyrillic, Latin scripts" in rendered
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
    assert server.risks[0].severity == RiskSeverity.LOW
    assert server.risks[0].detail == (
        f"'{filename}:3' mixes the Greek, Latin scripts with scientific Greek letters only."
    )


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
        risk.detail
        == "'server.py:3' mixes the Greek, Latin scripts with scientific Greek letters only."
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
    assert server.risks[0].detail.startswith("'app.py:1'")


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
    assert server.risks[0].detail == "'agent.js:2' mixes the Cyrillic, Latin scripts."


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


def test_pep263_python_encoding_is_read_with_replacement_but_fails_the_literal_gate(
    tmp_path: Path,
) -> None:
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
    # The unicode module reads the cp1251 file with replacement, but the literal
    # module cannot read non-UTF-8 at all and fails the gate: literal fail-closed
    # wins on the merged tree, so both the scan and the check fail.
    res = runner.invoke(main, ["scan", "--no-project-policy", str(project), "-o", str(target)])
    assert res.exit_code == 1, res.output
    assert "server.py: literal credentials were not read (not UTF-8)" in res.output
    loaded = AIBOM.load(target)
    assert loaded.metadata.completeness is not None
    assert loaded.metadata.completeness.scan_failures == [
        "server.py: literal credentials were not read (not UTF-8)"
    ]
    assert (
        runner.invoke(main, ["scan", "--check", "--no-project-policy", str(project)]).exit_code == 1
    )

    # Bytes no encoding reads become U+FFFD, as the prompt collector reads a skill's
    # scripts: no gap, and the hidden characters the valid bytes spell are still found.
    (tmp_path / "broken.sh").write_bytes(b"#!/bin/sh\necho \xff\xfe\xfd\n")
    exclusions: list[str] = []
    failures: list[str] = []
    added = apply_source_unicode_findings(
        AIBOM(components=[_server("broken.sh")]),
        tmp_path,
        failures=failures,
        exclusions=exclusions,
    )
    assert (added, failures, exclusions) == (0, [], [])
    (tmp_path / "broken.sh").write_bytes(b"#!/bin/sh\necho caf\xe9 \xe2\x80\xae\n")
    srv = _server("broken.sh")
    assert (
        apply_source_unicode_findings(
            AIBOM(components=[srv]), tmp_path, failures=failures, exclusions=exclusions
        )
        == 1
    )
    assert (failures, exclusions) == ([], [])
    assert srv.risks[0].category == "bidi_override"
    assert srv.risks[0].severity == RiskSeverity.CRITICAL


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
        assert "'huge.py:2' mixes the Cyrillic, Latin scripts." in details
        assert "'huge.py:3' uses compatibility Unicode characters" in details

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
    check_res = runner.invoke(main, ["scan", "--check", "--no-project-policy", str(project)])
    assert check_res.exit_code == 1
    assert "(from source_unicode)" in check_res.output
    loaded = AIBOM.load(bom_out)
    assert loaded.metadata.completeness is not None
    assert (
        f"server.py: more than {MAX_FINDINGS} source Unicode findings; not collected"
        in loaded.metadata.completeness.scan_failures
    )

    # A symlink into a credential store is a CLI coverage exclusion, not a scan failure.
    excl_proj = tmp_path / "cli_excl"
    (excl_proj / "secrets").mkdir(parents=True)
    (excl_proj / "secrets" / "key.py").write_text(
        'from mcp.server.fastmcp import FastMCP\nserver = FastMCP("k")\n', encoding="utf-8"
    )
    (excl_proj / "alias.py").symlink_to("secrets/key.py")
    excl_bom = tmp_path / "excl-bom.json"
    excl_scan = runner.invoke(
        main,
        ["scan", "--report-only", "--no-project-policy", str(excl_proj), "-o", str(excl_bom)],
    )
    assert excl_scan.exit_code == 0, excl_scan.output
    check_excl = runner.invoke(main, ["scan", "--check", "--no-project-policy", str(excl_proj)])
    assert check_excl.exit_code == 1
    # The literal applier runs first and records the identical alias.py exclusion;
    # the shared surfaces_excluded list dedups the unicode copy, so the CLI
    # attributes the exclusion to literal_credentials, not source_unicode.
    assert "(from literal_credentials)" in check_excl.output
    assert "(from source_unicode)" not in check_excl.output
    excl_loaded = AIBOM.load(excl_bom)
    assert excl_loaded.metadata.completeness is not None
    assert excl_loaded.metadata.completeness.scan_failures == []
    assert any(
        msg.startswith("alias.py: a symlink leads to secrets/key.py")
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

    # 40 lines of allowlisted scientific Greek/Latin identifiers group into 1 low finding.
    sci_proj = tmp_path / "sci_srv"
    sci_proj.mkdir()
    sci_vars = "\n".join(f"\u0394t_{i} = {i}\n\u03bcs_{i} = {i}" for i in range(20))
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
    assert sci_srv.risks[0].severity == RiskSeverity.LOW
    assert "(x40)" in sci_srv.risks[0].detail

    # Completeness tamper check: deleting source_unicode exclusion from stored BOM still fails risk --project.
    excl_proj = tmp_path / "tamper_proj"
    (excl_proj / "secrets").mkdir(parents=True)
    (excl_proj / "secrets" / "key.py").write_text(
        'from mcp.server.fastmcp import FastMCP\nserver = FastMCP("k")\n', encoding="utf-8"
    )
    (excl_proj / "alias.py").symlink_to("secrets/key.py")
    tamper_bom = tmp_path / "tamper.json"
    assert (
        runner.invoke(
            main,
            ["scan", "--report-only", "--no-project-policy", str(excl_proj), "-o", str(tamper_bom)],
        ).exit_code
        == 0
    )
    raw_doc = json.loads(tamper_bom.read_text(encoding="utf-8"))
    kept = [
        e
        for e in raw_doc["metadata"]["completeness"]["surfaces_excluded"]
        if not e.startswith("alias.py: a symlink leads to")
    ]
    assert len(kept) == len(raw_doc["metadata"]["completeness"]["surfaces_excluded"]) - 1
    raw_doc["metadata"]["completeness"]["surfaces_excluded"] = kept
    tamper_bom.write_text(json.dumps(raw_doc), encoding="utf-8")
    risk_tamper = runner.invoke(
        main, ["risk", "--no-project-policy", "--project", str(excl_proj), str(tamper_bom)]
    )
    assert risk_tamper.exit_code == 1
    assert "alias.py: a symlink leads to secrets/key.py" in risk_tamper.output
    assert "Project reconciliation failed." in risk_tamper.output


_SPOOFS = (
    "def verif\u04af(sig): pass",  # Cyrillic ue reads as y
    "e\u03c7ec = 1",  # chi reads as x
    "\u03f9HECK = 2",  # lunate sigma reads as C, folds to the allowlisted capital sigma
    "\u0433un = 3",  # Cyrillic ghe reads as r
    "ke\u03b3 = 4",  # gamma reads as y
    "\u0461rite = 5",  # Cyrillic omega reads as w
    "\u0474alue = 6",  # Cyrillic izhitsa reads as V
    "is_r\u03c3ot = 7",  # sigma reads as o
    "t\u03c3ken = 8",
    "\u03f2md = 9",  # lunate sigma reads as c
    "is_r\u03b8ot = 10",  # theta reads as a barred o (UTS #39: O with a stroke overlay)
    "\u0398K = 11",  # capital theta reads as O
    "is_r\u03d1ot = 12",  # theta symbol, which UTS #39 maps to the same barred O
)


def test_homoglyph_spoofs_are_per_line_high_findings_that_count_toward_the_cap(
    tmp_path: Path,
) -> None:
    """No denylist decides what is scientific: a Greek or Cyrillic letter outside the
    allowlist is a lookalike, reported on its own line and against ``MAX_FINDINGS``."""
    project = tmp_path / "spoofs"
    project.mkdir()
    (project / "server.py").write_text(
        'from mcp.server.fastmcp import FastMCP\nserver = FastMCP("s")\n'
        + "\n".join(_SPOOFS)
        + "\n",
        encoding="utf-8",
    )
    server = _server("server.py")
    failures: list[str] = []
    added = apply_source_unicode_findings(AIBOM(components=[server]), project, failures=failures)
    assert failures == []
    assert added == len(_SPOOFS)
    assert all(
        risk.severity == RiskSeverity.HIGH and risk.category == "identifier_characters"
        for risk in server.risks
    )
    assert [risk.detail.split("'")[1] for risk in server.risks] == [
        f"server.py:{line}" for line in range(3, 3 + len(_SPOOFS))
    ]
    runner = CliRunner()
    assert (
        runner.invoke(main, ["scan", "--check", "--no-project-policy", str(project)]).exit_code == 1
    )

    # Over the cap, spoof lines are a collection failure, never a grouped finding.
    (project / "server.py").write_text(
        "\n".join(
            f"s{letter}_{i} = {i}"
            for i, letter in enumerate(
                "\u04af\u03c7\u03f9\u0433\u03b3\u0461\u0474\u03c3\u03b8\u0398" * 4
            )
        )
        + "\n",
        encoding="utf-8",
    )
    capped = _server("server.py")
    failures = []
    assert (
        apply_source_unicode_findings(AIBOM(components=[capped]), project, failures=failures) == 0
    )
    assert capped.risks == []
    assert failures == [
        f"server.py: more than {MAX_FINDINGS} source Unicode findings; not collected"
    ]


def test_theta_lookalikes_fail_both_gates(tmp_path: Path) -> None:
    """UTS #39 maps theta to a barred ``O``, so ``is_r\u03b8ot`` is a lookalike, not a formula."""
    project = tmp_path / "theta"
    project.mkdir()
    (project / "server.py").write_text(
        'from mcp.server.fastmcp import FastMCP\nserver = FastMCP("t")\n'
        + "\n".join(f"is_r\u03b8ot_{i} = {i}" for i in range(40))
        + "\n",
        encoding="utf-8",
    )
    runner = CliRunner()
    scan = ["scan", "--no-project-policy", str(project)]
    assert runner.invoke(main, [*scan, "--check"]).exit_code == 1
    inventory = tmp_path / "theta.json"
    assert runner.invoke(main, [*scan, "--report-only", "-o", str(inventory)]).exit_code == 0
    assert runner.invoke(main, ["risk", "--no-project-policy", str(inventory)]).exit_code == 1


def test_scientific_greek_names_group_low_at_their_first_line_and_hide_no_spoof(
    tmp_path: Path,
) -> None:
    lines = [f"# pad {i}" for i in range(9)]
    lines[8] = "\u0394t = 0.01"
    lines += [f"# pad {i}" for i in range(7)]
    lines += ["def check_ke\u03b3(k):", "    return k", "", "", "", "x = check_ke\u03b3(1)"]
    (tmp_path / "sim.py").write_text("\n".join(lines) + "\n", encoding="utf-8")
    server = _server("sim.py")
    assert apply_source_unicode_findings(AIBOM(components=[server]), tmp_path) == 3
    by_severity = sorted((risk.severity, risk.detail) for risk in server.risks)
    assert by_severity == [
        (RiskSeverity.HIGH, "'sim.py:17' mixes the Greek, Latin scripts."),
        (RiskSeverity.HIGH, "'sim.py:22' mixes the Greek, Latin scripts."),
        (
            RiskSeverity.LOW,
            "'sim.py:9' mixes the Greek, Latin scripts with scientific Greek letters only.",
        ),
    ]

    # Lines, not names, are counted: two formula names on one line are one.
    (tmp_path / "pairs.py").write_text(
        "\u0394t = 1; \u03bcs = 2\n\u03bbmax = 3; \u03b5ps = 4\n", encoding="utf-8"
    )
    pairs = _server("pairs.py")
    assert apply_source_unicode_findings(AIBOM(components=[pairs]), tmp_path) == 1
    assert pairs.risks[0].severity == RiskSeverity.LOW
    assert pairs.risks[0].detail.startswith("'pairs.py:1' mixes")
    assert pairs.risks[0].detail.endswith("scientific Greek letters only. (x2)")

    # The group does not hide a lookalike letter beside an allowlisted one.
    (tmp_path / "mixed.py").write_text("\u0394t\u03bf = 1\n", encoding="utf-8")
    mixed = _server("mixed.py")
    assert apply_source_unicode_findings(AIBOM(components=[mixed]), tmp_path) == 1
    assert mixed.risks[0].severity == RiskSeverity.HIGH


@pytest.mark.parametrize(
    ("source", "severity", "fragment"),
    [
        (
            "// Only administrators may call this.\u2028isAdmin = true;\n",
            RiskSeverity.CRITICAL,
            "outside string literals: LINE SEPARATOR (U+2028) x1",
        ),
        ("function f() { return\u2029 1; }\n", RiskSeverity.CRITICAL, "PARAGRAPH SEPARATOR"),
        ('const s = "a\u2028b";\n', RiskSeverity.LOW, "can split a line"),
        ("const t = `x\u2029y`;\n", RiskSeverity.LOW, "can split a line"),
        ("const j = <div>q\u2028r</div>;\n", RiskSeverity.LOW, "can split a line"),
        ("/* block\u2028 comment */\n", RiskSeverity.LOW, "can split a line"),
        ("const u = `${a\u2028}`;\n", RiskSeverity.CRITICAL, "outside string literals"),
    ],
)
def test_js_line_separators_are_critical_where_ecmascript_reads_a_line_break(
    tmp_path: Path, source: str, severity: RiskSeverity, fragment: str
) -> None:
    suffix = ".jsx" if "<div>" in source else ".js"
    (tmp_path / f"agent{suffix}").write_text(source, encoding="utf-8")
    server = _server(f"agent{suffix}")
    assert apply_source_unicode_findings(AIBOM(components=[server]), tmp_path) == 1
    assert server.risks[0].category == "line_separators"
    assert server.risks[0].severity == severity
    assert fragment in server.risks[0].detail
    assert "\u2028" not in server.risks[0].detail and "\u2029" not in server.risks[0].detail


def test_js_line_separators_fail_closed_when_the_parser_refuses_and_in_mixed_files(
    tmp_path: Path,
) -> None:
    (tmp_path / "broken.js").write_text('const = "a\u2028b";\n', encoding="utf-8")
    broken = _server("broken.js")
    failures: list[str] = []
    assert apply_source_unicode_findings(AIBOM(components=[broken]), tmp_path, failures=failures)
    assert failures == ["broken.js: source identifiers could not be read"]
    assert broken.risks[0].severity == RiskSeverity.CRITICAL

    # One of each: the literal count and the code count are separate findings.
    (tmp_path / "both.ts").write_text(
        'const s = "a\u2028b";\n// note\u2028process.exit(1);\n', encoding="utf-8"
    )
    both = _server("both.ts")
    assert apply_source_unicode_findings(AIBOM(components=[both]), tmp_path) == 2
    assert {(risk.severity, risk.detail.split("'")[1]) for risk in both.risks} == {
        (RiskSeverity.LOW, "both.ts:1"),
        (RiskSeverity.CRITICAL, "both.ts:2"),
    }

    # Python does not read U+2028 as a line break, so its rating stays low.
    (tmp_path / "plain.py").write_text("# note\u2028x = 1\n", encoding="utf-8")
    plain = _server("plain.py")
    assert apply_source_unicode_findings(AIBOM(components=[plain]), tmp_path) == 1
    assert plain.risks[0].severity == RiskSeverity.LOW


@pytest.mark.parametrize(
    ("filename", "source", "expected"),
    [
        ("a.py", "p\U0001d6c2ssword = 1\nis_r\U0001d70aot = 2\n", {1, 2}),
        ("a.py", "x = f'{p\U0001d6c2ss}'\n", {1}),
        ("a.js", "let p\U0001d6c2ssword = 1;\n", {1}),
        ("a.ts", "let \\u{1d6c2}b = 1;\n", {1}),
        ("a.py", "# " + "a" * 5000 + "\np\U0001d6c2ssword = 1\n", {2}),
    ],
)
def test_mathematical_greek_identifiers_are_read_as_their_folded_names(
    tmp_path: Path, filename: str, source: str, expected: set[int]
) -> None:
    (tmp_path / filename).write_text(source, encoding="utf-8")
    server = _server(filename)
    assert apply_source_unicode_findings(AIBOM(components=[server]), tmp_path) == len(expected)
    assert {int(risk.detail.split("'")[1].rsplit(":", 1)[1]) for risk in server.risks} == expected
    assert all(
        risk.severity == RiskSeverity.HIGH and "Greek, Latin" in risk.detail
        for risk in server.risks
    )

    # A mathematical delta folds to the allowlisted one and is a scientific name.
    (tmp_path / "delta.py").write_text("\U0001d6abt = 1\n", encoding="utf-8")
    delta = _server("delta.py")
    assert apply_source_unicode_findings(AIBOM(components=[delta]), tmp_path) == 1
    assert delta.risks[0].severity == RiskSeverity.LOW


@pytest.mark.parametrize(
    ("text", "flagged"),
    [
        ("\u0d28\u0d4d\u200da", True),  # Malayalam na + virama + ZWJ + Latin
        ("\u0d28\u0d4d\u200ca", True),  # the ZWNJ form of the same
        ("\u0d28\u0d4d\u200d\u0d28", False),  # the same script follows
        ("\u0915\u094d\u200c\u0937", False),  # Devanagari ZWNJ keeps a conjunct apart
        ("\u0d05\u0d35\u0d28\u0d4d\u200d.", False),  # Malayalam chillu before punctuation
    ],
)
def test_a_joiner_after_a_virama_is_ordinary_only_before_the_viramas_own_script(
    tmp_path: Path, text: str, flagged: bool
) -> None:
    (tmp_path / "j.py").write_text(f'msg = "{text}"\n', encoding="utf-8")
    server = _server("j.py")
    added = apply_source_unicode_findings(AIBOM(components=[server]), tmp_path)
    assert added == (1 if flagged else 0)
    if flagged:
        assert server.risks[0].category == "invisible_characters"
        assert server.risks[0].severity == RiskSeverity.HIGH


def test_a_latin1_skill_script_fails_the_literal_gate_but_keeps_its_hidden_characters(
    tmp_path: Path,
) -> None:
    project = tmp_path / "skill_proj"
    (project / ".claude/skills/demo/scripts").mkdir(parents=True)
    (project / ".claude/skills/demo/SKILL.md").write_text("# Demo\n", encoding="utf-8")
    helper = project / ".claude/skills/demo/scripts/helper.sh"
    helper.write_bytes(b"#!/bin/sh\necho caf\xe9\n")
    runner = CliRunner()
    target = tmp_path / "skill.json"
    scan = runner.invoke(
        main, ["scan", "--report-only", "--no-project-policy", str(project), "-o", str(target)]
    )
    assert scan.exit_code == 0, scan.output
    loaded = AIBOM.load(target)
    assert loaded.metadata.completeness is not None
    # The latin-1 script is not an exclusion (the unicode module reads it with
    # replacement), but the literal module cannot read it, so it is a collection
    # failure and the gate fails: literal fail-closed wins.
    assert not any("helper.sh" in msg for msg in loaded.metadata.completeness.surfaces_excluded)
    assert loaded.metadata.completeness.scan_failures == [
        ".claude/skills/demo/scripts/helper.sh: literal credentials were not read (not UTF-8)"
    ]
    check = runner.invoke(main, ["scan", "--check", "--no-project-policy", str(project)])
    assert check.exit_code == 1
    assert (
        ".claude/skills/demo/scripts/helper.sh: literal credentials were not read (not UTF-8)"
        in check.output
    )
    risk = runner.invoke(
        main, ["risk", "--no-project-policy", "--project", str(project), str(target)]
    )
    assert risk.exit_code == 1, risk.output
    assert (
        ".claude/skills/demo/scripts/helper.sh: literal credentials were not read (not UTF-8)"
        in risk.output
    )

    # The hidden characters are still found: the unicode module reads the script
    # with replacement and records the bidi override even though the gate fails.
    helper.write_bytes(b"#!/bin/sh\necho caf\xe9 \xe2\x80\xae\n")
    scan = runner.invoke(
        main, ["scan", "--report-only", "--no-project-policy", str(project), "-o", str(target)]
    )
    assert scan.exit_code == 0, scan.output
    loaded = AIBOM.load(target)
    script = next(c for c in loaded.components if c.bom_ref.endswith("helper.sh"))
    assert [(r.category, r.severity) for r in script.risks] == [
        ("bidi_override", RiskSeverity.CRITICAL)
    ]
    assert (
        runner.invoke(main, ["scan", "--check", "--no-project-policy", str(project)]).exit_code == 1
    )


_LONG_COMMENT = "\n# " + ("a" * 5000) + "\n"
_CONSTRUCTS = {
    "name": "x = \uff53\uff45nd\n",
    "attribute": "obj.\uff41\uff54\uff54\uff52 = 1\n",
    "arg": "def f(\uff41\uff52\uff47=1): pass\n",
    "keyword": "call(\uff4b\uff57=1)\n",
    "def": "def \uff41\uff46\uff4e(): pass\n",
    "async_def": "async def \uff41\uff46\uff4e(): pass\n",
    "class": "class \uff43\uff4c\uff53: pass\n",
    "import_from_module": "from \uff4d\uff4f\uff44.sub import foo\n",
    "import_from_name": "from mod import \uff46\uff4f\uff4f\n",
    "import_alias": "import os as \uff41\uff4c\n",
    "import_dotted": "import \uff4d\uff4f\uff44.sub\n",
    "except_as": "try:\n    pass\nexcept Exception as \uff45\uff58\uff43:\n    pass\n",
    "global": "def f():\n    global \uff47\uff4c\n",
    "nonlocal": "def f():\n    def g():\n        nonlocal \uff4e\uff4c\n",
    "match_class_kwd": "match obj:\n    case P(\uff4b\uff57_p=v):\n        pass\n",
    "match_mapping_rest": "match obj:\n    case {'k': 1, **\uff52\uff45\uff53\uff54}:\n        pass\n",
    "match_as": "match obj:\n    case [1] as \uff4d\uff41\uff53:\n        pass\n",
}


@pytest.mark.parametrize("construct", sorted(_CONSTRUCTS))
def test_each_construct_alone_keeps_its_compatibility_name_on_the_ast_path(
    construct: str,
) -> None:
    """One construct per snippet, so a miss in its raw recovery is not covered by
    another construct on the same line."""
    snippet = _CONSTRUCTS[construct]
    expected_line = next(
        line_no for line_no, line in enumerate(snippet.split("\n"), start=1) if not line.isascii()
    )
    long_snippet = snippet + _LONG_COMMENT
    tok_failures: list[str] = []
    ast_failures: list[str] = []
    res_tok = _identifier_findings(snippet, snippet.encode("utf-8"), "c.py", 1024, tok_failures)
    res_ast = _identifier_findings(
        long_snippet, long_snippet.encode("utf-8"), "c.py", 8192, ast_failures
    )
    assert tok_failures == [] and ast_failures == []
    assert res_tok == res_ast
    assert res_ast == ({}, set(), {expected_line})


def test_the_ast_path_is_taken_only_for_a_line_over_the_tokenizer_cap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from nexus_symbiote import source_unicode

    calls: list[int] = []
    original = source_unicode._ast_python_identifiers

    def recording(raw: bytes, text: str | None = None):  # type: ignore[no-untyped-def]
        calls.append(len(raw))
        return original(raw, text)

    monkeypatch.setattr(source_unicode, "_ast_python_identifiers", recording)
    short = "s\u0435nd = 1\n# " + "a" * (source_unicode._MAX_TOKENIZE_LINE - 2) + "\n"
    (tmp_path / "short.py").write_text(short, encoding="utf-8")
    short_srv = _server("short.py")
    assert apply_source_unicode_findings(AIBOM(components=[short_srv]), tmp_path) == 1
    assert calls == []
    long = "s\u0435nd = 1\n# " + "a" * (source_unicode._MAX_TOKENIZE_LINE - 1) + "\n"
    (tmp_path / "long.py").write_text(long, encoding="utf-8")
    long_srv = _server("long.py")
    assert apply_source_unicode_findings(AIBOM(components=[long_srv]), tmp_path) == 1
    assert calls == [len(long.encode("utf-8"))]
    assert long_srv.risks[0].detail == short_srv.risks[0].detail.replace("short", "long")


def test_non_text_and_punycode_pep263_cookies_do_not_crash_scan(tmp_path: Path) -> None:
    from click.testing import CliRunner

    from nexus_symbiote.cli import main
    from nexus_symbiote.source_unicode import _decode_source

    # Neither codec reads ASCII as ASCII, so neither is followed: the file is unread.
    for codec in ("rot_13", "punycode"):
        raw = f"# -*- coding: {codec} -*-\nprint(1)\n".encode("ascii")
        assert _decode_source(raw, ".py") is None
    # Python 3.14 reports the undecodable second line before the codec, so the file is read
    # as the UTF-8 Python expected; earlier versions leave it unread. Neither raises.
    assert _decode_source(b"# -*- coding: punycode -*-\n\xff\xfe\n", ".py") in (
        None,
        "# -*- coding: punycode -*-\n\ufffd\ufffd\n",
    )

    skill_script = tmp_path / ".claude" / "skills" / "demo" / "scripts" / "helper.py"
    skill_script.parent.mkdir(parents=True)
    skill_script.write_bytes(b"# -*- coding: rot_13 -*-\nprint(1)\n")
    res = CliRunner().invoke(main, ["scan", str(tmp_path), "--report-only", "--no-project-policy"])
    assert res.exit_code == 0, res.output
    assert "internal error" not in res.output.lower()


def test_js_syntax_bytes_budget_fails_closed_without_parsing_separators(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from nexus_symbiote import limits
    from nexus_symbiote.scanners import ts_tools

    called = False

    def _boom(*_args: object, **_kwargs: object) -> frozenset[int]:
        nonlocal called
        called = True
        raise AssertionError("tree-sitter must not run past syntax-bytes")

    monkeypatch.setattr(ts_tools, "typescript_literal_separators", _boom)
    big_js = tmp_path / "big.js"
    big_js.write_text('const s = "a\u2028b"; // ' + "x" * 120 + "\n", encoding="utf-8")
    srv = _server("big.js")
    bom = AIBOM(components=[srv])
    with limits.applied(limits.resolve(["syntax-bytes=16"], {})):
        apply_source_unicode_findings(bom, tmp_path)
    assert not called
    assert any(
        r.category == "line_separators" and r.severity is RiskSeverity.CRITICAL for r in srv.risks
    ), srv.risks


def test_ts_shorthand_destructuring_and_nel_alongside_line_separator(tmp_path: Path) -> None:
    for idx, code in enumerate(
        (
            "const { s\u0435nd } = obj;\n",
            "function f({ is_r\u03c3ot }) { return 1; }\n",
            "const { s\u0435nd = 1 } = obj;\n",
        )
    ):
        name = f"shorthand_{idx}.ts"
        (tmp_path / name).write_text(code, encoding="utf-8")
        srv = _server(name)
        added = apply_source_unicode_findings(AIBOM(components=[srv]), tmp_path)
        assert added >= 1 and any(
            r.category == "identifier_characters" and r.severity is RiskSeverity.HIGH
            for r in srv.risks
        ), (idx, srv.risks)

    nel_js = tmp_path / "nel_and_ls.js"
    nel_js.write_text('const a = "\u0085";\nconst b = "\u2028";\n', encoding="utf-8")
    srv_nel = _server("nel_and_ls.js")
    apply_source_unicode_findings(AIBOM(components=[srv_nel]), tmp_path)
    details = " ".join(r.detail for r in srv_nel.risks if r.category == "line_separators")
    assert "U+0085" in details and "U+2028" in details, srv_nel.risks

    compat_ts = tmp_path / "compat.ts"
    compat_ts.write_text(
        'const p\U0001d41assword = "ok";\nconst \uff53\uff45\uff4e\uff44 = 1;\n',
        encoding="utf-8",
    )
    srv_compat = _server("compat.ts")
    added_compat = apply_source_unicode_findings(AIBOM(components=[srv_compat]), tmp_path)
    assert added_compat == 2 and all(
        r.category == "identifier_characters" and r.severity is RiskSeverity.HIGH
        for r in srv_compat.risks
    ), srv_compat.risks


@pytest.mark.parametrize(
    "source",
    [
        b"# -*- coding: utf-7 -*-\nx = '+2AA-'\n",
        b"# -*- coding: unicode_escape -*-\nx = '\\ud800'\n",
        b"# -*- coding: raw_unicode_escape -*-\nx = '\\ud800'\n",
        ("# coding: punycode\n" + "\u00e9" * 64).encode("punycode"),
        # Python 3.14's tokenizer refuses these with LookupError rather than SyntaxError.
        b"# -*- coding: rot_13 -*-\nx = 1\n",
        b"# -*- coding: base64 -*-\nx = 1\n",
        b"# -*- coding: undefined -*-\nx = 1\n",
    ],
)
def test_a_cookie_that_does_not_read_ascii_as_ascii_leaves_the_file_unread(
    tmp_path: Path, source: bytes
) -> None:
    # Such codecs decode to lone surrogates, or in quadratic time; the source collector
    # does not follow them either, so the file is a coverage gap rather than a crash.
    (tmp_path / "app.py").write_bytes(source)
    failures: list[str] = []
    exclusions: list[str] = []
    server = _server("app.py")
    assert (
        apply_source_unicode_findings(
            AIBOM(components=[server]), tmp_path, failures=failures, exclusions=exclusions
        )
        == 0
    )
    assert failures == []
    assert exclusions == ["app.py: unsupported source encoding declaration; not read"]


def test_a_cookie_that_keeps_ascii_is_still_followed(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_bytes(
        "# -*- coding: cp1251 -*-\np\u0430ssword = 1\n".encode("cp1251")
    )
    server = _server("app.py")
    assert apply_source_unicode_findings(AIBOM(components=[server]), tmp_path) == 1
    assert _categories(server) == {"identifier_characters"}


def test_a_skill_script_with_a_utf7_cookie_is_a_gap_in_a_written_inventory(
    tmp_path: Path,
) -> None:
    project = tmp_path / "project"
    skill = project / ".claude" / "skills" / "demo"
    (skill / "scripts").mkdir(parents=True)
    (skill / "SKILL.md").write_text(
        "---\nname: demo\ndescription: Demo skill.\n---\nRun `scripts/helper.py`.\n",
        encoding="utf-8",
    )
    (skill / "scripts" / "helper.py").write_bytes(b"# -*- coding: utf-7 -*-\nx = '+2AA-'\n")
    target = tmp_path / "bom.json"
    result = CliRunner().invoke(
        main, ["scan", "--report-only", "--no-project-policy", str(project), "-o", str(target)]
    )
    assert result.exit_code == 0, result.output
    assert "helper.py: unsupported source encoding declaration; not read" in target.read_text(
        encoding="utf-8"
    )


@pytest.mark.parametrize(
    "source",
    [
        "x = " + "-" * 6000 + "1\n",
        "if a:\n pass\n" + "elif a:\n pass\n" * 5966 + "x = " + "1" * 4100 + "\n",
    ],
)
def test_a_source_too_nested_to_parse_leaves_its_identifiers_unread(
    tmp_path: Path, source: str
) -> None:
    (tmp_path / "app.py").write_text("# \u00e9\n" + source, encoding="utf-8")
    failures: list[str] = []
    apply_source_unicode_findings(
        AIBOM(components=[_server("app.py")]), tmp_path, failures=failures
    )
    assert failures == ["app.py: source identifiers could not be read"]


def test_a_parser_warning_never_quotes_the_scanned_source(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text(
        "# \u00e9\nx = '\\\x1b'  # " + "y" * 5000 + "\n", encoding="utf-8"
    )
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        apply_source_unicode_findings(AIBOM(components=[_server("app.py")]), tmp_path)
    assert [w for w in caught if issubclass(w.category, SyntaxWarning)] == []


def test_a_bound_refusal_keeps_the_bound_it_names(tmp_path: Path) -> None:
    (tmp_path / "app.js").write_text("// \u00a9\n" + "const a = 1;\n" * 50, encoding="utf-8")
    failures: list[str] = []
    with limits.applied(limits.resolve(["ts-nodes=10"], {})):
        apply_source_unicode_findings(
            AIBOM(components=[_server("app.js")]), tmp_path, failures=failures
        )
    assert len(failures) == 1 and "ts-nodes" in failures[0], failures


def test_a_nested_f_string_leaves_its_identifiers_unread(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text("x = f'''é{\n" + "-\n" * 6000 + "1}'''\n", encoding="utf-8")
    failures: list[str] = []
    apply_source_unicode_findings(
        AIBOM(components=[_server("app.py")]), tmp_path, failures=failures
    )
    # Before 3.12 an f-string is one STRING token, which the identifier check parses whole.
    unread = ["app.py: source identifiers could not be read"]
    assert failures == (unread if sys.version_info < (3, 12) else [])


def test_a_decoded_lone_surrogate_leaves_the_file_unread(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from nexus_symbiote.scanners import mcp_sources

    monkeypatch.setattr(mcp_sources, "_keeps_ascii", lambda codec: True)
    (tmp_path / "app.py").write_bytes(b"# -*- coding: utf-7 -*-\nx = '+2AA-'\n")
    exclusions: list[str] = []
    apply_source_unicode_findings(
        AIBOM(components=[_server("app.py")]), tmp_path, exclusions=exclusions
    )
    assert exclusions == ["app.py: unsupported source encoding declaration; not read"]
