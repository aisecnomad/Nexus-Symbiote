"""Vendor-shaped literals in collected source are findings, and the value is not."""

from __future__ import annotations

import hashlib
import os
from pathlib import Path

import pytest

from nexus_symbiote.core.aibom import AIBOM
from nexus_symbiote.core.collection import IMPORTED_MODE
from nexus_symbiote.core.models import MCPServerComponent, PromptComponent
from nexus_symbiote.literal_credentials import MAX_LITERALS, apply_literal_credential_findings
from nexus_symbiote.scanners.mcp_credentials import normalize_credential

_TOKEN = "sk-proj-" + "a1b2c3d4e5f6g7h8i9j0"
_EXAMPLE = "sk-proj-" + ("example" * 4)


def _server(path: str, ref: str = "mcp:one") -> MCPServerComponent:
    return MCPServerComponent(bom_ref=ref, name="srv", source_path=path)


def test_a_vendor_shape_in_source_is_a_fingerprint_finding(tmp_path: Path) -> None:
    (tmp_path / "agent").mkdir()
    (tmp_path / "agent" / "app.py").write_text(
        f'client = OpenAI(api_key="{_TOKEN}")\n', encoding="utf-8"
    )
    server = _server("agent/app.py")
    added = apply_literal_credential_findings(AIBOM(components=[server]), tmp_path)
    assert added == 1
    [risk] = server.risks
    assert risk.category == "credential_exposure"
    assert risk.severity.value == "high"
    assert risk.detail.startswith(
        "agent/app.py:1: a vendor token shape is committed (value unbound)."
    )
    assert _TOKEN not in risk.detail
    assert _TOKEN not in (risk.recommendation or "")


def test_an_example_looking_vendor_shape_is_still_a_finding(tmp_path: Path) -> None:
    (tmp_path / "docs.md").write_text(f'key = "{_EXAMPLE}"\n', encoding="utf-8")
    docs = PromptComponent(bom_ref="prompt:docs", name="docs", source_path="docs.md")
    added = apply_literal_credential_findings(AIBOM(components=[docs]), tmp_path)
    assert added == 1
    assert _EXAMPLE not in docs.risks[0].detail
    assert "value unbound" in docs.risks[0].detail


@pytest.mark.parametrize(
    "text",
    [
        "set KEY=<YOUR_API_KEY>\n",
        "the docs say sk-...\n",
        "padding xxxx is not a token\n",
        "sk-short\n",
    ],
)
def test_a_pure_placeholder_that_is_not_a_token_stays_quiet(tmp_path: Path, text: str) -> None:
    (tmp_path / "docs.md").write_text(text, encoding="utf-8")
    docs = PromptComponent(bom_ref="prompt:docs", name="docs", source_path="docs.md")
    assert apply_literal_credential_findings(AIBOM(components=[docs]), tmp_path) == 0


def test_a_config_file_and_env_are_not_read_here(tmp_path: Path) -> None:
    (tmp_path / "mcp.json").write_text('{"env": {"TOKEN": "' + _TOKEN + '"}}\n', encoding="utf-8")
    (tmp_path / ".env").write_text(f"OPENAI_API_KEY={_TOKEN}\n", encoding="utf-8")
    config = _server("mcp.json", "mcp:cfg")
    env = _server(".env", "mcp:env")
    added = apply_literal_credential_findings(AIBOM(components=[config, env]), tmp_path)
    assert added == 0
    assert config.risks == []
    assert env.risks == []


def test_a_dockerfile_env_literal_is_reported_once_for_two_owners(tmp_path: Path) -> None:
    (tmp_path / "Dockerfile").write_text(f"ENV HF_TOKEN={_TOKEN}\n", encoding="utf-8")
    first = _server("Dockerfile", "reg:b")
    second = _server("Dockerfile", "reg:a")
    added = apply_literal_credential_findings(AIBOM(components=[first, second]), tmp_path)
    assert added == 1
    assert first.risks == []
    assert len(second.risks) == 1
    assert _TOKEN not in second.risks[0].detail


def test_too_many_shapes_fail_closed_and_add_no_finding(tmp_path: Path) -> None:
    lines = "\n".join(f'TOKEN_{i} = "{_TOKEN[:-2]}{i:02d}"' for i in range(MAX_LITERALS + 1))
    (tmp_path / "app.py").write_text(lines + "\n", encoding="utf-8")
    server = _server("app.py")
    failures: list[str] = []
    added = apply_literal_credential_findings(
        AIBOM(components=[server]), tmp_path, failures=failures
    )
    assert added == 0
    assert server.risks == []
    assert failures == [
        f"app.py: more than {MAX_LITERALS} vendor token shapes in one file; not collected"
    ]
    assert _TOKEN[:12] not in " ".join(failures)


def test_a_non_utf8_file_is_a_failure_and_not_a_guess(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_bytes(b"\xff" + _TOKEN.encode())
    server = _server("app.py")
    failures: list[str] = []
    added = apply_literal_credential_findings(
        AIBOM(components=[server]), tmp_path, failures=failures
    )
    assert added == 0
    assert server.risks == []
    assert failures == ["app.py: literal credentials were not read (not UTF-8)"]


def test_one_window_stops_matching_at_the_findings_budget(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from nexus_symbiote import literal_credentials

    monkeypatch.setattr(literal_credentials, "MAX_LITERALS", 1)
    normalizations = 0
    spelling = literal_credentials._spelling

    def counted(value: str) -> str:
        nonlocal normalizations
        normalizations += 1
        return spelling(value)

    monkeypatch.setattr(literal_credentials, "_spelling", counted)
    tokens = [_TOKEN, _TOKEN, _TOKEN + "1", _TOKEN + "2"]
    (tmp_path / "app.py").write_text(" ".join(tokens), encoding="utf-8")
    server = _server("app.py")
    failures: list[str] = []
    assert (
        apply_literal_credential_findings(AIBOM(components=[server]), tmp_path, failures=failures)
        == 0
    )
    assert len(failures) == 1 and server.risks == []
    # Two occurrences of the first spelling consume one slot. The third
    # occurrence exceeds the budget, so the fourth is never normalized.
    assert normalizations == 3


@pytest.mark.parametrize("mark", ["\u200b", "\ufe0e", "\u00a0"])
def test_a_mark_or_space_inside_a_token_is_still_a_finding(tmp_path: Path, mark: str) -> None:
    marked = "sk-proj-a1b2" + mark + "c3d4e5f6g7h8i9j0"
    (tmp_path / "app.py").write_text(f'key = "{marked}"\n', encoding="utf-8")
    server = _server("app.py")
    assert apply_literal_credential_findings(AIBOM(components=[server]), tmp_path) == 1
    detail = server.risks[0].detail
    assert marked not in detail
    assert mark not in detail
    assert "app.py:1:" in detail


@pytest.mark.parametrize(
    "text",
    [
        'key = "sk-proj-a1b2c3d4" \\\n"e5f6g7h8i9j0"\n',
        'key = "sk-proj-" +\n"a1b2c3d4e5f6g7h8i9j0"\n',
        'key = "sk-proj-a1b2c3d4\ne5f6g7h8i9j0"\n',
    ],
)
def test_a_token_split_across_lines_is_one_finding(tmp_path: Path, text: str) -> None:
    (tmp_path / "app.py").write_text(text, encoding="utf-8")
    server = _server("app.py")
    assert apply_literal_credential_findings(AIBOM(components=[server]), tmp_path) == 1
    detail = server.risks[0].detail
    assert "sk-proj-" not in detail
    assert "app.py:1:" in detail


@pytest.mark.parametrize("pad", [6, 1_000])
def test_a_token_across_the_lines_of_a_long_quoted_value_is_found_whole(
    tmp_path: Path, pad: int
) -> None:
    # Six padding lines put the split where windows used to end; the span is read whole.
    lines = ['key = "', *["pad"] * pad, "sk-proj-", 'a1b2c3d4e5f6g7h8i9j0"']
    (tmp_path / "app.py").write_text("\n".join(lines) + "\n", encoding="utf-8")
    server = _server("app.py")
    failures: list[str] = []
    added = apply_literal_credential_findings(
        AIBOM(components=[server]), tmp_path, failures=failures
    )
    assert added == 1 and not failures
    assert server.risks[0].detail.startswith(f"app.py:{pad + 2}: ")
    assert "sk-proj-" not in server.risks[0].detail


def test_scan_reports_a_skill_literal_without_copying_it(tmp_path: Path) -> None:
    from click.testing import CliRunner

    from nexus_symbiote.cli import main

    project = tmp_path / "project"
    skill = project / ".claude" / "skills" / "ship"
    skill.mkdir(parents=True)
    (skill / "SKILL.md").write_text(f"# ship\n\nexport KEY={_TOKEN}\n", encoding="utf-8")
    out = tmp_path / "out.json"
    result = CliRunner().invoke(
        main, ["scan", str(project), "--no-project-policy", "--report-only", "-o", str(out)]
    )
    assert result.exit_code == 0, result.output
    text = out.read_text(encoding="utf-8")
    assert _TOKEN not in text
    assert _TOKEN not in result.output
    assert "credential_exposure" in text
    assert "SKILL.md:3:" in text
    assert "value unbound" in text


def test_a_token_in_prose_is_a_finding(tmp_path: Path) -> None:
    (tmp_path / "SKILL.md").write_text(
        f'export KEY="{_TOKEN}"\nOr paste the deploy token {_TOKEN} when asked.\n',
        encoding="utf-8",
    )
    skill = PromptComponent(bom_ref="skill:ship", name="ship", source_path="SKILL.md")
    added = apply_literal_credential_findings(AIBOM(components=[skill]), tmp_path)
    assert added == 2
    rendered = " ".join(risk.detail for risk in skill.risks)
    assert "SKILL.md:1:" in rendered
    assert "SKILL.md:2:" in rendered
    assert _TOKEN not in rendered
    assert "sha256:" not in rendered


def test_a_single_quoted_break_is_not_joined(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text("key = 'sk-proj-a1b2c3d4'\n'e5f6g7h8i9j0'\n", encoding="utf-8")
    server = _server("app.py")
    assert apply_literal_credential_findings(AIBOM(components=[server]), tmp_path) == 0


def test_a_keyed_binding_is_not_an_unkeyed_digest(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("NEXUS_SYMBIOTE_SOURCE_BINDING_KEY", "k" * 32)
    (tmp_path / "app.py").write_text(f'key = "{_TOKEN}"\n', encoding="utf-8")
    server = _server("app.py")
    assert apply_literal_credential_findings(AIBOM(components=[server]), tmp_path) == 1
    detail = server.risks[0].detail
    assert "hmac-sha256:" in detail
    assert "key_id=" in detail
    assert _TOKEN not in detail
    assert hashlib.sha256(normalize_credential(_TOKEN).encode("utf-8")).hexdigest() not in detail


def test_deleting_the_finding_fails_project_reconciliation(tmp_path: Path) -> None:
    from click.testing import CliRunner

    from nexus_symbiote.cli import main

    project = tmp_path / "project"
    skill = project / ".claude" / "skills" / "ship"
    skill.mkdir(parents=True)
    (project / "CLAUDE.md").write_text("Be helpful.\n", encoding="utf-8")
    (skill / "SKILL.md").write_text(f"# ship\n\nexport KEY={_TOKEN}\n", encoding="utf-8")
    out = tmp_path / "out.json"
    runner = CliRunner()
    scanned = runner.invoke(
        main, ["scan", str(project), "--no-project-policy", "--report-only", "-o", str(out)]
    )
    assert scanned.exit_code == 0, scanned.output
    assert _TOKEN not in out.read_text(encoding="utf-8")
    kept = runner.invoke(
        main, ["validate", "--no-project-policy", str(out), "--project", str(project)]
    )
    assert kept.exit_code == 0, kept.output
    bom = AIBOM.load(out)
    for component in bom.components:
        component.risks = [
            risk for risk in component.risks if risk.category != "credential_exposure"
        ]
    bom.save(out)
    removed = runner.invoke(
        main, ["validate", "--no-project-policy", str(out), "--project", str(project)]
    )
    assert removed.exit_code != 0, removed.output
    assert "mismatched" in removed.output.lower()
    gated = runner.invoke(
        main, ["risk", "--no-project-policy", str(out), "--project", str(project)]
    )
    assert gated.exit_code != 0, gated.output


@pytest.mark.parametrize("newline", ["\n", "\r\n", "\r"])
def test_repeated_shapes_in_one_window_keep_their_physical_lines(
    tmp_path: Path, newline: str
) -> None:
    # NFKC expands the ligature and removes the format mark from the view
    # before the vendor prefixes. U+2028 does not advance a physical source line.
    parts = ['notes = "ﬀ\u200b\u2028start', f"first {_TOKEN}", f'second {_TOKEN}"']
    (tmp_path / "app.py").write_bytes(newline.join(parts).encode())
    server = _server("app.py")
    assert apply_literal_credential_findings(AIBOM(components=[server]), tmp_path) == 2
    assert [risk.detail.split(": ", 1)[0] for risk in server.risks] == ["app.py:2", "app.py:3"]


@pytest.mark.parametrize("join", [" +\n", " \\\n"])
def test_match_start_survives_joins_and_internal_whitespace(tmp_path: Path, join: str) -> None:
    text = f'header = "ﬀ\u200b" {join}" note: sk-proj-a1b2 c3d4e5f6g7h8i9j0"\n'
    (tmp_path / "app.py").write_text(text, encoding="utf-8")
    server = _server("app.py")
    assert apply_literal_credential_findings(AIBOM(components=[server]), tmp_path) == 1
    assert server.risks[0].detail.startswith("app.py:2:")


def test_scan_and_sarif_locate_a_match_on_the_continuation_line(tmp_path: Path) -> None:
    import json

    from click.testing import CliRunner

    from nexus_symbiote.cli import main

    project = tmp_path / "project"
    skill = project / ".claude" / "skills" / "demo"
    skill.mkdir(parents=True)
    (skill / "SKILL.md").write_text(f'# Notes\n\ntext = "start\nexample: {_TOKEN}"\n')
    runner = CliRunner()
    for fmt in ("native", "sarif"):
        output = tmp_path / f"result-{fmt}.json"
        args = ["scan", str(project), "--report-only", "--no-project-policy", "-o", str(output)]
        if fmt == "sarif":
            args += ["-f", "sarif"]
        result = runner.invoke(main, args)
        assert result.exit_code == 0, result.output
        document = output.read_text(encoding="utf-8")
        assert _TOKEN not in document
        if fmt == "native":
            messages = [
                risk.detail
                for component in AIBOM.load(output).components
                for risk in component.risks
                if risk.category == "credential_exposure"
            ]
        else:
            messages = [
                item["message"]["text"]
                for item in json.loads(document)["runs"][0]["results"]
                if item["ruleId"] == "nexus_symbiote/credential_exposure/high"
            ]
        assert len(messages) == 1
        assert messages[0].startswith(".claude/skills/demo/SKILL.md:4:")


def test_an_imported_citation_is_not_a_local_source(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text(f"demo = '{_TOKEN}'", encoding="utf-8")
    server = _server("app.py")
    server.properties["collection_mode"] = IMPORTED_MODE
    assert apply_literal_credential_findings(AIBOM(components=[server]), tmp_path) == 0


def test_ordinary_source_alias_is_collected(tmp_path: Path) -> None:
    (tmp_path / "impl.py").write_text(f"demo = '{_TOKEN}'", encoding="utf-8")
    (tmp_path / "app.py").symlink_to("impl.py")
    server = _server("app.py")
    assert apply_literal_credential_findings(AIBOM(components=[server]), tmp_path) == 1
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
        apply_literal_credential_findings(
            AIBOM(components=[server]), tmp_path, exclusions=exclusions
        )
        == 0
    )
    assert len(exclusions) == 1 and "not read" in exclusions[0]
    assert not server.risks


def test_prefix_documentation_does_not_join_words_into_a_token(tmp_path: Path) -> None:
    (tmp_path / "SKILL.md").write_text(
        "The ghp_ prefix identifies personal access tokens used by developers.\n"
        "The sk-proj- prefix identifies project keys in this documentation.\n"
        "The sk-ant-api03- prefix identifies Anthropic credentials in this documentation.\n"
    )
    skill = PromptComponent(bom_ref="skill:guide", name="guide", source_path="SKILL.md")
    assert apply_literal_credential_findings(AIBOM(components=[skill]), tmp_path) == 0


def test_a_prefix_glossary_in_a_long_value_is_not_a_token(tmp_path: Path) -> None:
    lines = [
        'description = "Guide',
        *["Notes."] * 6,
        "Prefix glossary: ghp_ and sk-proj-",
        'are examples."',
    ]
    assert _failures_and_risks(tmp_path, "guide.py", lines) == ([], 0)


def test_a_span_over_65536_lines_is_read_whole(tmp_path: Path) -> None:
    # Only the per-file read limit bounds a span, so no part boundary can split a token.
    # This one is split over 34 lines; the span's last line is its 65,537th.
    token = "ghp_" + ("A1b2" * 9)
    pieces = [token[:7], *token[7:]]
    lines = [
        "const blob =",
        *['  "w " +'] * 65_503,
        *[f'  "{piece}" +' for piece in pieces[:-1]],
        f'  "{pieces[-1]}";',
    ]
    assert len(lines) == 65_538
    assert _failures_and_risks(tmp_path, "c.js", lines) == ([], 1)


def _finding_lines(tmp_path: Path, name: str, lines: list[str]) -> list[int]:
    (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
    (tmp_path / name).write_text("\n".join(lines) + "\n", encoding="utf-8")
    server = _server(name)
    failures: list[str] = []
    apply_literal_credential_findings(AIBOM(components=[server]), tmp_path, failures=failures)
    assert not failures
    return sorted(int(risk.detail.split(":")[1]) for risk in server.risks)


_FIRST_GHP = "ghp_" + ("A1b2" * 9)
_OTHER_GHP = "ghp_" + ("B3c4" * 9)


@pytest.mark.parametrize("gap", [0, 3, 200])
def test_a_stray_quote_does_not_glue_later_tokens_to_their_neighbours(
    tmp_path: Path, gap: int
) -> None:
    # One double quote inside single quotes leaves a quote open to the end of the file.
    lines = [
        "#!/bin/sh",
        'tag=$(curl -fsS "$API/releases/latest" | jq .tag_name | tr -d \'"\')',
        *["echo step"] * gap,
        "TOKENS=(",
        '  "primary"',
        f'  "{_FIRST_GHP}"',
        f'  "{_OTHER_GHP}"',
        ")",
    ]
    assert _finding_lines(tmp_path, "release.sh", lines) == [gap + 5, gap + 6]


def test_a_stray_quote_in_prose_does_not_hide_a_later_token(tmp_path: Path) -> None:
    lines = [
        "# Display",
        'Use a 5" screen.',
        *["Text."] * 40,
        "```sh",
        f'T=("x" "{_FIRST_GHP}")',
        "```",
    ]
    assert _finding_lines(tmp_path, "SKILL.md", lines) == [44]


@pytest.mark.parametrize(
    "line",
    [
        f'add_secret "GITHUB_TOKEN" "{_FIRST_GHP}"',
        f'printf "%s %s\\n" "Bearer" "{_FIRST_GHP}"',
        f'T=("{_FIRST_GHP}" "{_OTHER_GHP}")',
    ],
)
def test_a_token_after_another_quoted_word_is_found(tmp_path: Path, line: str) -> None:
    expected = [1, 1] if _OTHER_GHP in line else [1]
    assert _finding_lines(tmp_path, "s.sh", [line]) == expected


def test_a_python_list_missing_a_comma_reports_both_tokens(tmp_path: Path) -> None:
    lines = ["T = [", f'    "{_FIRST_GHP}"', f'    "{_OTHER_GHP}",', "]"]
    assert _finding_lines(tmp_path, "t.py", lines) == [2, 3]


@pytest.mark.parametrize("name", ["a.js", "a.ts"])
def test_a_concatenation_broken_before_its_plus_is_joined(tmp_path: Path, name: str) -> None:
    lines = [f'const k = "{_FIRST_GHP[:12]}"', f'  + "{_FIRST_GHP[12:]}";']
    assert _finding_lines(tmp_path, name, lines) == [1]


def test_quoted_pieces_on_separate_lines_of_a_string_are_not_joined(tmp_path: Path) -> None:
    # No language joins two quoted words across a line break inside a string, so the two
    # pieces in this docstring are text, as a stray quote's lines are.
    token = "ghp_" + ("A1b2" * 9)
    lines = ['DOC = """', *["text"] * 7, "'gh'", f"'{token[2:]}'", '"""']
    assert _failures_and_risks(tmp_path, "d.py", lines) == ([], 0)


def test_a_combining_mark_after_a_join_keeps_the_token_on_its_line(tmp_path: Path) -> None:
    # NFKC composes the mark with the "e" before the join, which shortens the span.
    lines = [
        'const s = "cafe" +',
        '  "' + chr(0x301) + ' is open " +',
        f'  "{_TOKEN[:8]}" +',
        f'  "{_TOKEN[8:]}";',
    ]
    assert _finding_lines(tmp_path, "a.js", lines) == [3]


@pytest.mark.parametrize(
    ("prefix", "body_size"),
    [
        ("npm_", 36),
        ("AIza", 35),
        ("AKIA", 16),
        ("ASIA", 16),
        ("hf_", 30),
        ("ghp_", 36),
        ("sk-proj-", 20),
    ],
)
def test_a_token_body_on_the_line_after_the_eighth_is_found_whole(
    tmp_path: Path, prefix: str, body_size: int
) -> None:
    body = ("A1B2" * body_size)[:body_size]
    lines = ['description = "Guide', *["Notes."] * 6, prefix, f'{body}"']
    (tmp_path / "guide.py").write_text("\n".join(lines))
    server = _server("guide.py")
    failures: list[str] = []
    assert (
        apply_literal_credential_findings(AIBOM(components=[server]), tmp_path, failures=failures)
        == 1
    )
    assert not failures
    assert server.risks[0].detail.startswith("guide.py:8: ")
    assert prefix not in server.risks[0].detail


@pytest.mark.parametrize("word", ["ghp_", "sk-learn", "hf_hub_download"])
def test_an_ordinary_docstring_after_a_window_limit_stays_collected(
    tmp_path: Path, word: str
) -> None:
    lines = ['description = """Guide', *["Notes."] * 6, word, 'End of guide."""']
    (tmp_path / "guide.py").write_text("\n".join(lines))
    server = _server("guide.py")
    failures: list[str] = []
    assert (
        apply_literal_credential_findings(AIBOM(components=[server]), tmp_path, failures=failures)
        == 0
    )
    assert not server.risks and not failures


def test_a_continued_package_list_does_not_fail_the_scan_gate(tmp_path: Path) -> None:
    from click.testing import CliRunner

    from nexus_symbiote.cli import main

    packages = ["torch", "transformers", "accelerate", "datasets", "safetensors", "sentencepiece"]
    packages.extend(("hf_transfer", "peft"))
    install = " \\\n    ".join(["RUN pip install --no-cache-dir", *packages])
    (tmp_path / "Dockerfile").write_text(f"FROM vllm/vllm-openai@sha256:{'a' * 64}\n{install}\n")

    result = CliRunner().invoke(main, ["scan", str(tmp_path), "--no-project-policy", "--check"])
    assert result.exit_code == 0, result.output


def test_a_token_extending_through_an_explicit_join_is_read_with_what_follows(
    tmp_path: Path,
) -> None:
    lines = ['description = "Guide', *["Notes."] * 6, f'{_TOKEN}" +', '"a1b2"']
    (tmp_path / "guide.py").write_text("\n".join(lines))
    server = _server("guide.py")
    failures: list[str] = []
    assert (
        apply_literal_credential_findings(AIBOM(components=[server]), tmp_path, failures=failures)
        == 1
    )
    assert not failures and server.risks[0].detail.startswith("guide.py:8: ")
    assert _TOKEN not in server.risks[0].detail


def _cut_guide(*tail: str) -> list[str]:
    """A quoted value whose eighth line, where windows used to be cut, is ``tail[0]``."""
    return ['description = "Guide', *["Notes."] * 6, *tail]


def _failures_and_risks(tmp_path: Path, name: str, lines: list[str]) -> tuple[list[str], int]:
    (tmp_path / name).write_text("\n".join(lines) + "\n")
    server = _server(name)
    failures: list[str] = []
    apply_literal_credential_findings(AIBOM(components=[server]), tmp_path, failures=failures)
    return failures, len(server.risks)


def test_an_oversized_ordinary_continuation_stays_collected(tmp_path: Path) -> None:
    from nexus_symbiote.literal_credentials import _CANDIDATE_CHARS

    lines = _cut_guide("hf_transfer", "ordinary words " + "a" * _CANDIDATE_CHARS + '"')
    assert _failures_and_risks(tmp_path, "guide.py", lines) == ([], 0)


def test_an_oversized_continuation_that_completes_a_token_is_found(tmp_path: Path) -> None:
    from nexus_symbiote.literal_credentials import _CANDIDATE_CHARS

    body = ("A1B2" * 9)[:36]
    lines = _cut_guide("ghp_", body + " " + "a" * (2 * _CANDIDATE_CHARS) + '"')
    assert _failures_and_risks(tmp_path, "guide.py", lines) == ([], 1)


@pytest.mark.parametrize(
    "following",
    [
        "numpy==1.26.4",
        "python-dotenv==1.0.1",
        "huggingface_hub",
        "sentence_transformers",
        "torch2trt",
        "0.1.6 or later is required here.",
    ],
)
@pytest.mark.parametrize(
    "word", ["hf_transfer", "sk-learn", "xai-sdk", "pypi-simple", "SKIP_TESTS=1"]
)
def test_a_word_at_the_cut_that_what_follows_cannot_complete_is_not_a_token(
    tmp_path: Path, word: str, following: str
) -> None:
    lines = _cut_guide(word, following, 'End of guide."')
    assert _failures_and_risks(tmp_path, "guide.py", lines) == ([], 0)


@pytest.mark.parametrize("following", ["huggingface_hub", "numpy==1.26.4", "peft"])
def test_a_continued_package_list_passes_the_scan_gate_whatever_follows_the_cut(
    tmp_path: Path, following: str
) -> None:
    from click.testing import CliRunner

    from nexus_symbiote.cli import main

    packages = ["torch", "transformers", "accelerate", "datasets", "safetensors", "sentencepiece"]
    packages.extend(("hf_transfer", following, "peft"))
    install = " \\\n    ".join(["RUN pip install --no-cache-dir", *packages])
    (tmp_path / "Dockerfile").write_text(f"FROM vllm/vllm-openai@sha256:{'a' * 64}\n{install}\n")

    result = CliRunner().invoke(main, ["scan", str(tmp_path), "--no-project-policy", "--check"])
    assert result.exit_code == 0, result.output


@pytest.mark.parametrize("count", [8, 9, 16, 17])
def test_adjacent_literals_before_a_long_literal_stay_collected(tmp_path: Path, count: int) -> None:
    from nexus_symbiote.literal_credentials import _CANDIDATE_CHARS

    literals = [f'    "Sentence number {number} of the system prompt. "' for number in range(count)]
    long_literal = '    "' + "ordinary words " * (_CANDIDATE_CHARS // 10) + '"'
    lines = ["PROMPT = (", *literals, long_literal, ")"]
    assert _failures_and_risks(tmp_path, "prompt.py", lines) == ([], 0)


@pytest.mark.parametrize("gap", [[], ["\\"], ["\\", "\\"]])
def test_a_token_split_by_a_backslash_after_the_eighth_line_is_found(
    tmp_path: Path, gap: list[str]
) -> None:
    # A join-only line after the cut used to hide the second half from the one-line preview.
    lines = _cut_guide(_TOKEN[:20] + "\\", *gap, _TOKEN[20:] + '"')
    failures, risks = _failures_and_risks(tmp_path, "guide.sh", lines)
    assert (failures, risks) == ([], 1)


@pytest.mark.parametrize("split", [1, 2, 3, 4, 12, 30])
@pytest.mark.parametrize("lead", ["", "user_"])
def test_a_token_split_across_adjacent_literals_after_the_eighth_line_is_found(
    tmp_path: Path, split: int, lead: str
) -> None:
    # No whole vendor prefix has to sit on the window's side of an explicit join.
    token = "ghp_" + ("A1b2" * 9)
    parts = [f'    "part {number} "' for number in range(7)]
    lines = ["KEY = (", *parts, f'    "{lead}{token[:split]}"', f'    "{token[split:]}"', ")"]
    failures, risks = _failures_and_risks(tmp_path, "settings.py", lines)
    assert (failures, risks) == ([], 1)


@pytest.mark.parametrize("padding", [" " * 600, "\t" * 600, " " * 300 + "\t" * 300])
def test_padding_before_the_next_literal_cannot_hide_a_split_token(
    tmp_path: Path, padding: str
) -> None:
    token = "ghp_" + ("A1b2" * 9)
    lines = _cut_guide(f'{token[:20]}" +', f'{padding}"{token[20:]}"')
    failures, risks = _failures_and_risks(tmp_path, "guide.js", lines)
    assert (failures, risks) == ([], 1)


@pytest.mark.parametrize("hidden", ["\u200b" * 600, "\u200b" * 6000, "\ufe0f" * 600])
def test_hidden_characters_before_the_second_half_cannot_hide_a_split_token(
    tmp_path: Path, hidden: str
) -> None:
    token = "ghp_" + ("A1b2" * 9)
    parts = [f'    "part {number} "' for number in range(7)]
    lines = ["KEY = (", *parts, f'    "{token[:2]}"', f'    "{hidden}{token[2:]}"', ")"]
    failures, risks = _failures_and_risks(tmp_path, "settings.py", lines)
    assert (failures, risks) == ([], 1)


def test_hidden_characters_cannot_separate_a_split_token(tmp_path: Path) -> None:
    from nexus_symbiote.literal_credentials import _CANDIDATE_CHARS

    padding = "\u200b" * (4 * _CANDIDATE_CHARS)
    lines = _cut_guide("ghp_", padding + ("A1B2" * 9)[:36] + '"')
    failures, risks = _failures_and_risks(tmp_path, "guide.py", lines)
    assert (failures, risks) == ([], 1)


def _split_by_empty_joins(token: str, count: int) -> dict[str, list[str]]:
    """The same token split after ``gh`` at the cut, then ``count`` empty joins, per syntax."""
    return {
        "settings.py": [
            "KEY = (",
            *[f'    "part {number} "' for number in range(7)],
            '    "gh"',
            *['    ""'] * count,
            f'    "{token[2:]}"',
            ")",
        ],
        "settings.js": [
            "const key =",
            *[f'  "part {number} " +' for number in range(7)],
            '  "gh" +',
            *['  "" +'] * count,
            f'  "{token[2:]}";',
        ],
        "guide.sh": _cut_guide("gh\\", *["\\"] * count, token[2:] + '"'),
    }


@pytest.mark.parametrize("count", [1, 260, 600])
@pytest.mark.parametrize("name", ["settings.py", "settings.js", "guide.sh"])
def test_empty_joins_cannot_hide_a_split_token(tmp_path: Path, name: str, count: int) -> None:
    # Empty literals are visible text before the join patterns remove them, so enough of
    # them used to spend the whole look-ahead and leave nothing to rule the token out.
    token = "ghp_" + ("A1b2" * 9)
    lines = _split_by_empty_joins(token, count)[name]
    failures, risks = _failures_and_risks(tmp_path, name, lines)
    assert (failures, risks) == ([], 1)


@pytest.mark.parametrize("split", [8, 14])
def test_a_space_before_the_closing_quote_after_the_eighth_line_is_joined(
    tmp_path: Path, split: int
) -> None:
    token = "sk-proj-" + ("A1b2" * 12)
    head, tail = f'  "{token[:split]} " +', f'  "{token[split:]}";'
    parts = [f'  "part {number} " +' for number in range(7)]
    # Inside one window the matcher joins the space into the token body ...
    assert _failures_and_risks(tmp_path, "inside.js", ["const key =", head, tail]) == ([], 1)
    # ... so at the cut the same spelling cannot pass without a finding or a failure.
    failures, risks = _failures_and_risks(tmp_path, "cut.js", ["const key =", *parts, head, tail])
    assert (failures, risks) == ([], 1)


def test_explanatory_words_after_a_short_label_are_not_credentials(tmp_path: Path) -> None:
    (tmp_path / "guide.md").write_text(
        "The label ghp_a identifies a short example in the glossary for developers.\n"
        'description = "The label xoxb-a describes an integration setting."\n'
        "The label sk-proj-a describes project-specific documentation for new developers.\n"
    )
    server = _server("guide.md")
    failures: list[str] = []
    assert (
        apply_literal_credential_findings(AIBOM(components=[server]), tmp_path, failures=failures)
        == 0
    )
    assert not server.risks and not failures


def test_alphabetic_word_needs_a_complete_credential_assignment() -> None:
    from nexus_symbiote.literal_credentials import _ends_assigned_value

    for name, expected in (("API_KEY", True), ("description", False)):
        value = f'{name} = "example word"'
        assert _ends_assigned_value(value, value.index("example"), value.rindex('"')) is expected


@pytest.mark.parametrize("operator", ["", "+ "])
def test_parenthesized_python_string_joins_keep_location(tmp_path: Path, operator: str) -> None:
    (tmp_path / "app.py").write_text(
        f'key = (\n    "{_TOKEN[:12]}"\n    {operator}"{_TOKEN[12:]}"\n)\n'
    )
    server = _server("app.py")
    assert apply_literal_credential_findings(AIBOM(components=[server]), tmp_path) == 1
    assert "app.py:2:" in server.risks[0].detail


@pytest.mark.parametrize("prefix", ["gsk_", "r8_", "lsv2_pt_", "tvly-", "fw_", "xai-"])
def test_whitespace_recovery_covers_vendor_families(tmp_path: Path, prefix: str) -> None:
    (tmp_path / "app.py").write_text(f'key = "{prefix}Aa12Bb34 Cc56Dd78Ee90"\n')
    server = _server("app.py")
    assert apply_literal_credential_findings(AIBOM(components=[server]), tmp_path) == 1


def test_vendor_prefix_can_be_separated_from_an_opaque_body(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text('key = "gsk_ Aa12Bb34Cc56Dd78Ee90"\n')
    server = _server("app.py")
    assert apply_literal_credential_findings(AIBOM(components=[server]), tmp_path) == 1


@pytest.mark.parametrize("opening", ["'", "r'", "u'"])
def test_python_join_uses_literal_boundaries_for_mixed_delimiters_and_prefixes(
    tmp_path: Path, opening: str
) -> None:
    (tmp_path / "app.py").write_text(
        f'key = (\n    "{_TOKEN[:12]}"\n    {opening}{_TOKEN[12:]}\'\n)\n'
    )
    server = _server("app.py")
    assert apply_literal_credential_findings(AIBOM(components=[server]), tmp_path) == 1
    assert "app.py:2:" in server.risks[0].detail


def test_mixed_quote_join_does_not_extend_past_the_final_literal(tmp_path: Path) -> None:
    source = (
        """x = (
    "alpha"
    'beta'
)
"""
        + "# documentation\n" * 4
        + "# ghp_\n# "
        + "ordinary words " * 50
    )
    (tmp_path / "app.py").write_text(source)
    failures: list[str] = []
    assert (
        apply_literal_credential_findings(
            AIBOM(components=[_server("app.py")]), tmp_path, failures=failures
        )
        == 0
    )
    assert not failures


_GHP = "ghp_" + ("A1b2" * 9)
_JWT = "eyJ" + ("A1b2" * 150) + "." + "eyJ" + ("C3d4" * 15) + "." + ("E5f6" * 11)


@pytest.mark.parametrize(
    ("name", "lines", "line"),
    [
        # Each split falls where windows used to be cut, after seven continued lines.
        (
            "b.py",
            [
                'key = "p1 " \\',
                *[f'      "p{i} " \\' for i in range(2, 8)],
                '      "gh" \\',
                f'      "{_GHP[2:]}"',
            ],
            8,
        ),
        (
            "c.ts",
            ["const t =", *['  "word " +'] * 7, '  "sk-proj-\x0b" +', f'  "{("A1b2" * 12)}";'],
            9,
        ),
        ("deploy.sh", ["curl \\", *["  -H x \\"] * 6, f"  -H {_JWT[:8]}\\", _JWT[8:]], 8),
        (
            "e.py",
            [
                "X = (",
                *['    "word "'] * 7,
                *[f'    "{_JWT[i : i + 76]}"' for i in range(0, len(_JWT), 76)],
                ")",
            ],
            9,
        ),
        (
            "app.js",
            [
                "const t =",
                *['  "word " +'] * 7,
                f'  "{_GHP[:2]}" +' + "\x0c" * 514 + f'"{_GHP[2:]}";',
            ],
            9,
        ),
        (
            "f.py",
            [
                "X = (",
                *['    "word "'] * 7,
                '    "gh"',
                *['    ""'] * 600,
                f'    "{_GHP[2:]}"',
                ")",
            ],
            9,
        ),
    ],
)
def test_a_token_split_where_windows_used_to_end_is_found_whole(
    tmp_path: Path, name: str, lines: list[str], line: int
) -> None:
    (tmp_path / name).write_text("\n".join(lines) + "\n", encoding="utf-8")
    server = _server(name)
    failures: list[str] = []
    added = apply_literal_credential_findings(
        AIBOM(components=[server]), tmp_path, failures=failures
    )
    assert (added, failures) == (1, [])
    assert server.risks[0].detail.startswith(f"{name}:{line}: ")


@pytest.mark.parametrize(
    "lines",
    [
        # pip's vendored webencodings/x_user_defined.py holds a table of this shape.
        ["decoding_table = (", *[f"    '\\x{code:02x}'" for code in range(256)], ")"],
        ["const input =", *[f'  "{number}\\n" +' for number in range(1, 80)], '  "80\\n";'],
        ["TABLE = (", *[f'    "{chr(97 + n % 26)}"' for n in range(200)], ")"],
    ],
)
def test_a_long_run_of_short_joined_pieces_is_collected(tmp_path: Path, lines: list[str]) -> None:
    name = "javascript.js" if lines[0].startswith("const") else "table.py"
    assert _failures_and_risks(tmp_path, name, lines) == ([], 0)


def test_an_operator_key_that_cannot_bind_is_a_failure_and_hides_no_finding(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("NEXUS_SYMBIOTE_SOURCE_BINDING_KEY", "short")
    (tmp_path / "AGENTS.md").write_text(f"Use {_TOKEN} for the demo.\n", encoding="utf-8")
    server = _server("AGENTS.md")
    failures: list[str] = []
    added = apply_literal_credential_findings(
        AIBOM(components=[server]), tmp_path, failures=failures
    )
    assert added == 1 and "value unbound" in server.risks[0].detail
    assert len(failures) == 1 and "NEXUS_SYMBIOTE_SOURCE_BINDING_KEY" in failures[0]
    assert "short" not in failures[0]


def test_a_prefix_hidden_after_an_equals_sign_does_not_rescan_the_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from nexus_symbiote import literal_credentials as literals

    calls = 0
    original = literals._complete_candidate

    def counted(candidate: str) -> bool:
        nonlocal calls
        calls += 1
        return original(candidate)

    monkeypatch.setattr(literals, "_complete_candidate", counted)
    words = 2_000
    (tmp_path / "notes.md").write_text(" ".join(["_=SK"] * words) + "\n", encoding="utf-8")
    skill = PromptComponent(bom_ref="skill:notes", name="notes", source_path="notes.md")
    assert apply_literal_credential_findings(AIBOM(components=[skill]), tmp_path) == 0
    # Each hidden prefix tries only its own word, in the span and on its line. It used to
    # append every later word up to the candidate bound, about 50 checks each.
    assert calls <= 5 * words


def test_a_split_doppler_token_keeps_its_config_dot(tmp_path: Path) -> None:
    body = "Qm7xT2vL9pR4kZ8wN3cJ6hY1bF5gD0sA2eU7iO4tWq"
    # dp.st.<config>.<token> has three dots, one more than its "dp.st." prefix.
    lines = [
        f"Token: dp.st. prd.{body}",
        f"Token: dp.st.pr d.{body}",
        f"DOPPLER_TOKEN=dp.st. prd.{body}",
        f"Token: dp.st.prd. {body}",
    ]
    assert _finding_lines(tmp_path, "notes.md", lines) == [1, 2, 3, 4]


def test_quoted_package_names_in_a_code_fence_are_not_joined(tmp_path: Path) -> None:
    # Markdown keeps the touching-quote rule inside fences too: quoted words inside another
    # string are separate words there, and a shell array still yields its token once.
    lines = [
        "```python",
        "os.system(\"pip install 'hf_transfer' 'transformers' 'accelerate'\")",
        '!pip install "hf_transfer" "transformers" "accelerate"',
        "```",
        "```sh",
        f'T=("x" "{_OTHER_GHP}")',
        "```",
    ]
    assert _finding_lines(tmp_path, "SKILL.md", lines) == [6]


@pytest.mark.parametrize(
    ("name", "lines", "line"),
    [
        (
            "call.sh",
            [f'curl -sS -H"Authorization: Bearer {_GHP[:20]}', f'{_GHP[20:]}" https://x.test/'],
            1,
        ),
        ("prompt.py", [f'PROMPT = f"""Call the API with {_GHP[:20]}', f'{_GHP[20:]} now."""'], 1),
        # Read as text, the closing quotes of the f-string would open a value that the next
        # string's opening quote then closes.
        (
            "tool.py",
            [
                'HELP = f"""',
                "Usage: {prog} [options]",
                '"""',
                "",
                f'NOTE = """Token {_GHP[:20]}',
                f'{_GHP[20:]} rotates."""',
            ],
            5,
        ),
    ],
)
def test_a_quote_after_a_string_prefix_or_short_option_opens_a_value(
    tmp_path: Path, name: str, lines: list[str], line: int
) -> None:
    assert _finding_lines(tmp_path, name, lines) == [line]


def test_a_token_glued_to_a_placeholder_word_is_still_reported(tmp_path: Path) -> None:
    # A Markdown hard break joins the next line, and the glued spelling reads as an example.
    lines = ["## Access", "", f"Token: {_GHP}\\", "Example repository: octo/demo"]
    assert _finding_lines(tmp_path, "README.md", lines) == [3]


def test_two_tokens_missing_a_comma_are_two_findings(tmp_path: Path) -> None:
    other = "eyJ" + ("Q7xK" * 20) + ".eyJ" + ("m9WJ" * 10) + "." + ("a1B2c3D4" * 5)
    lines = ["TOKENS = [", f'    "{_JWT}"', f'    "{other}",', "]"]
    # Python joins the pair, so the first match runs into the second token; its tail is
    # the finding at line 3, and the line's own reading of that token is not a third.
    assert _finding_lines(tmp_path, "tokens.py", lines) == [2, 3]


def test_a_long_continued_span_is_deduplicated_in_linear_time(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from nexus_symbiote import literal_credentials as literals

    calls = 0
    searched = 0
    original = literals._read_from_line

    def counted(crossing: list[tuple[str, int, int]], reached: list[int], literal: str) -> bool:
        nonlocal calls, searched
        calls += 1
        for (other, lo, hi), at in zip(crossing, reached, strict=True):
            searched += min(len(other), hi + len(literal)) - max(0, lo - len(literal), at)
        return original(crossing, reached, literal)

    monkeypatch.setattr(literals, "_read_from_line", counted)
    # One backslash-joined word that every line extends, and on each line its own token.
    lines = 2_000
    body = [
        "-ghp_" + hashlib.sha256(str(index).encode()).hexdigest()[:36] + "\\"
        for index in range(lines)
    ]
    text = "\n".join(["sk-" + hashlib.sha256(b"head").hexdigest()[:24] + "\\", *body, "end"])
    (tmp_path / "notes.md").write_text(text + "\n", encoding="utf-8")
    skill = PromptComponent(bom_ref="skill:notes", name="notes", source_path="notes.md")
    assert apply_literal_credential_findings(AIBOM(components=[skill]), tmp_path) == 1
    # Each line's token is checked against that line's part of the span, not all of it,
    # which made a 4 MiB span of this shape take about 46 s.
    assert calls == lines
    assert searched <= 4 * len(text)


@pytest.mark.parametrize(
    ("name", "text"),
    [
        ("prompts.py", 'HELP = (\n    "Extras:\\n"\n    "sk-video nvidia-cudnn-cu12\\n"\n)\n'),
        ("help.js", 'const help = "Extras:\\n" +\n  "sk-video nvidia-cudnn-cu12\\n";\n'),
    ],
)
def test_a_line_on_its_own_recovers_whole_tokens_only(tmp_path: Path, name: str, text: str) -> None:
    # The span reads "Extras:\nsk-video ..." with no word start before sk-video; on its own
    # line the words would form "sk-videonvidia-cudnn-cu12", which is not a token.
    assert _failures_and_risks(tmp_path, name, text.splitlines()) == ([], 0)


def test_a_plus_inside_a_template_literal_is_not_a_concatenation(tmp_path: Path) -> None:
    lines = [
        "const patch = `",
        "+++ b/setup.sh",
        " PKGS=(",
        '+  "hf_transfer"',
        '+  "gpt2"',
        '+  "llama3"',
        '+  "qwen2"',
        '+  "mistral7b"',
        " )",
        "`;",
        f'const key = "{_GHP[:20]}"',
        f'  + "{_GHP[20:]}";',
    ]
    # The diff lines stay apart; the concatenation after the template is still joined.
    assert _finding_lines(tmp_path, "review.test.ts", lines) == [11]


@pytest.mark.parametrize(
    ("name", "line"),
    [
        ("tokens.py", f'TOKENS = "{_GHP}\\n{_OTHER_GHP}"'),
        ("cfg.js", f'const header = "token:\\t{_OTHER_GHP}";'),
        ("netrc.sh", f'printf "machine github.com\\npassword\\n{_OTHER_GHP}\\n" > ~/.netrc'),
    ],
)
def test_a_token_after_a_whitespace_escape_is_found(tmp_path: Path, name: str, line: str) -> None:
    (tmp_path / name).write_text(line + "\n", encoding="utf-8")
    server = _server(name)
    apply_literal_credential_findings(AIBOM(components=[server]), tmp_path)
    # _OTHER_GHP follows an escape's letter, which is not part of the word after it.
    bound = {risk.detail.split(":")[1] for risk in server.risks}
    assert bound == {"1"} and len(server.risks) == (2 if _GHP in line else 1)


_PROSE_NUMBERS = [
    "Markets covered: ASIA 2021 2022 2023 2024 and EMEA.",
    "ASIA  3912  4410  5127  2864",
    "Regions: ASIA FY23 FY24 FY25 FY26 targets.",
    "Checksum: SK 123fead50246387983ee340507115ef4",
    "Run: pip install sk-video h5py boto3 s3fs py7zr lz4",
    "Don't file ASIA 2021 2022 2023 2024 under EMEA.",
]


@pytest.mark.parametrize("line", _PROSE_NUMBERS)
def test_words_after_a_vendor_word_in_prose_are_not_joined(tmp_path: Path, line: str) -> None:
    # Whitespace separates words in prose and table cells; only a quoted value or one
    # assigned to a credential name is read across it.
    (tmp_path / "AGENTS.md").write_text(line + "\n", encoding="utf-8")
    skill = PromptComponent(bom_ref="skill:agents", name="agents", source_path="AGENTS.md")
    failures: list[str] = []
    apply_literal_credential_findings(AIBOM(components=[skill]), tmp_path, failures=failures)
    assert (skill.risks, failures) == ([], [])


def test_a_table_of_vendor_words_and_numbers_is_not_a_collection_failure(tmp_path: Path) -> None:
    rows = [f"ASIA  {3000 + i}  {4400 + i}  {5100 + i}  {2800 + i}" for i in range(40)]
    assert _failures_and_risks(tmp_path, "AGENTS.md", rows) == ([], 0)


@pytest.mark.parametrize(
    ("name", "line"),
    [
        ("notes.md", "Key: AKIA 2RTX 4512 QW9Z 7HKP"),
        ("deploy.md", "AWS_ACCESS_KEY_ID: AKIA2RTX 4512QW9Z7HKP"),
        ("app.py", 'TWILIO_KEY = "SKa1b2c3d4 12345678 e5f6a7b8 c9d0e1f2"'),
        ("app.py", f'T = "{_GHP[:20]} {_GHP[20:]}"'),
    ],
)
def test_a_token_split_inside_a_value_is_still_recovered(
    tmp_path: Path, name: str, line: str
) -> None:
    assert _finding_lines(tmp_path, name, [line]) == [1]


def _counted_checks(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, values: list[str]) -> int:
    from nexus_symbiote import literal_credentials as literals

    calls = 0
    original = literals._complete_candidate

    def counted(candidate: str) -> bool:
        nonlocal calls
        calls += 1
        return original(candidate)

    monkeypatch.setattr(literals, "_complete_candidate", counted)
    lines = [f'X{index} = "{value}"' for index, value in enumerate(values)]
    (tmp_path / "app.py").write_text("\n".join(lines) + "\n", encoding="utf-8")
    server = _server("app.py")
    assert apply_literal_credential_findings(AIBOM(components=[server]), tmp_path) == 0
    return calls


def test_prefixes_stacked_after_an_equals_sign_in_a_value_do_not_walk(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Each "SKz" after "=" is a prefix whose first word already holds "=", which no shape
    # after it can, so it is not extended over the "_" words that follow.
    values = ["9" + "=SKz" * 40 + " _" * 100] * 20
    assert _counted_checks(tmp_path, monkeypatch, values) <= 5 * 20 * 101


def test_a_prefix_followed_by_one_character_words_stops_at_the_piece_cap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from nexus_symbiote.literal_credentials import _MAX_PIECES

    # Without the cap each prefix rechecks a growing candidate at every one of 127 words.
    values = ["sk-" + " _" * 127] * 20
    assert _counted_checks(tmp_path, monkeypatch, values) <= 20 * (_MAX_PIECES + 2)


@pytest.mark.parametrize(
    "before",
    [
        'const FENCE = "```";',
        "const FENCE = '```';",
        "// Strip the ``` fence from the model reply.",
        "const FENCE_RE = /^```(\\w+)?$/gm;",
        'if (reply.startsWith("```json")) reply = reply.slice(7);',
        "/**\n * Wrap names in a ` so Markdown keeps them.\n */",
    ],
)
def test_a_backtick_outside_a_template_literal_keeps_a_leading_plus_join(
    tmp_path: Path, before: str
) -> None:
    lines = [*before.split("\n"), f'const key = "{_GHP[:20]}"', f'  + "{_GHP[20:]}";']
    assert _finding_lines(tmp_path, "client.ts", lines) == [len(lines) - 1]


def test_tokens_on_one_long_continued_line_are_deduplicated_in_linear_time(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from nexus_symbiote import literal_credentials as literals

    searched = 0
    original = literals._read_from_line

    def counted(crossing: list[tuple[str, int, int]], reached: list[int], literal: str) -> bool:
        nonlocal searched
        before = list(reached)
        found = original(crossing, reached, literal)
        for (other, lo, hi), was, now in zip(crossing, before, reached, strict=True):
            start = max(0, lo - len(literal), was)
            if now != was:
                searched += now - 1 - start + len(literal)
                break
            searched += max(0, min(len(other), hi + len(literal)) - start)
        return found

    monkeypatch.setattr(literals, "_read_from_line", counted)
    tokens = 2_000
    long_line = "".join(
        "-ghp_" + hashlib.sha256(str(index).encode()).hexdigest()[:36] for index in range(tokens)
    )
    text = "sk-" + hashlib.sha256(b"head").hexdigest()[:24] + "\\\n" + long_line + "\nend\n"
    (tmp_path / "notes.md").write_text(text, encoding="utf-8")
    skill = PromptComponent(bom_ref="skill:notes", name="notes", source_path="notes.md")
    assert apply_literal_credential_findings(AIBOM(components=[skill]), tmp_path) == 1
    # Each token's search starts after the one before it, not at the start of the line.
    assert searched <= 4 * len(text)


@pytest.mark.parametrize(
    "mention",
    ['# Use the b" prefix for bytes.', 'Raw strings start with r" in Python.', 'plan B" is next.'],
)
def test_a_prefix_letter_before_one_quote_opens_no_multiline_value(
    tmp_path: Path, mention: str
) -> None:
    # Only a triple quote spans lines after a string prefix; a mention in prose or a
    # comment must not flip the quote state for the value that follows.
    lines = [mention, "", f'NOTE = """Token {_GHP[:20]}', f'{_GHP[20:]} rotates."""']
    assert _finding_lines(tmp_path, "tool.py", lines) == [3]


def test_a_whole_jwt_glued_by_a_join_to_the_word_before_is_reported_whole(
    tmp_path: Path,
) -> None:
    # The span glues the header to "Bearer" and reads only payload.signature; with no
    # match running in from the line before, the line's whole token is reported too.
    (tmp_path / "README.md").write_text(f"Authorization: Bearer\\\n{_JWT}\n", encoding="utf-8")
    server = _server("README.md")
    apply_literal_credential_findings(AIBOM(components=[server]), tmp_path)
    assert len(server.risks) == 2
    assert {risk.detail.split(":")[1] for risk in server.risks} == {"2"}


def test_a_form_feed_between_adjacent_python_literals_joins_them(tmp_path: Path) -> None:
    lines = [f'API_KEY = "{_GHP[:20]}"\f"{_GHP[20:]}"']
    assert _finding_lines(tmp_path, "settings.py", lines) == [1]


_SPLIT = f"{_GHP[:20]} {_GHP[20:]}"
_AKIA_SPLIT = "AKIA 2RTX 4512 QW9Z WXYZ"


@pytest.mark.parametrize(
    ("name", "lines", "line"),
    [
        # A template literal is a string like a quoted one.
        ("src/client.ts", [f"const headers = {{ Authorization: `Bearer {_SPLIT}` }};"], 1),
        ("src/aws.js", ["const auth = `${scheme} " + _SPLIT + "`;"], 1),
        # A triple quote is one delimiter: a quote inside it does not end the string.
        (
            "client.py",
            [
                "def get_user():",
                '    """Fetch the user.',
                "",
                f'        curl -H "Authorization: Bearer {_SPLIT}" https://api.github.com/user',
                '    """',
            ],
            4,
        ),
        ("app.py", [f'SYSTEM = """You are "DeployBot". Send token {_SPLIT}."""'], 1),
        # A multi-line ''' string is one value, so its body lines are read inside it.
        ("app.py", ["MANIFEST = '''", "env:", f"  value: {_SPLIT}", "'''"], 3),
        # An escaped quote is text, so it neither closes nor opens a string.
        (
            "deploy.sh",
            [
                "curl -sS \\",
                '  -H "If-None-Match: \\"v1\\"" \\',
                f'  -H "Authorization: Bearer {_SPLIT}" \\',
                "  https://api.github.com/user",
            ],
            3,
        ),
        ("app.py", ['QUOTE, TOKEN = "\\"", ' + f'"{_SPLIT}"'], 1),
        # Assignment forms other than NAME = and NAME:.
        ("README.md", ["```yaml", "with:", "  aws-access-key-id: AKIA2RTX 4512QW9Z7HKP", "```"], 3),
        ("README.md", ["```makefile", f"GITHUB_TOKEN := {_SPLIT}", "```"], 2),
        ("README.md", ["```makefile", f"GITHUB_TOKEN ?= {_SPLIT}", "```"], 2),
        ("Dockerfile", ["FROM python:3.12", f"ENV GITHUB_TOKEN {_SPLIT}"], 2),
        (
            "README.md",
            ["```http", "GET /user HTTP/1.1", f"Authorization: Bearer {_SPLIT}", "```"],
            3,
        ),
        # The final alphabetic group of an access key id closes its quoted value.
        ("app.py", [f'AWS_ACCESS_KEY_ID = "{_AKIA_SPLIT}"'], 1),
    ],
)
def test_a_split_token_in_a_string_or_assignment_form_is_recovered(
    tmp_path: Path, name: str, lines: list[str], line: int
) -> None:
    assert _finding_lines(tmp_path, name, lines) == [line]


@pytest.mark.parametrize(
    ("name", "line"),
    [
        ("report.py", 'region_key_id = "ASIA 2021 2022 2023 YEAR"'),
        ("notes.md", 'secret_id: "ASIA 3912 4410 5127 EAST"'),
    ],
)
def test_only_an_access_key_id_closes_a_value_with_an_alphabetic_word(
    tmp_path: Path, name: str, line: str
) -> None:
    assert _finding_lines(tmp_path, name, [line]) == []


_PY_EMPTY_JOINS = [
    f'KEY = "{_GHP[:2]}" "" "{_GHP[2:]}"',
    f"KEY = '{_GHP[:2]}' '' '{_GHP[2:]}'",
    f'KEY = "{_GHP[:2]}" "" "" "{_GHP[2:]}"',
    f'KEY = """{_GHP[:2]}""" "{_GHP[2:]}"',
    f'KEY = """{_GHP[:2]}""" "" "{_GHP[2:]}"',
    f'KEY = """{_GHP[:2]}""" """""" "{_GHP[2:]}"',
    f"KEY = '''{_GHP[:2]}''' '''''' '{_GHP[2:]}'",
    f'KEY = "{_GHP[:2]}" """""" "{_GHP[2:]}"',
]


@pytest.mark.parametrize("line", _PY_EMPTY_JOINS)
def test_python_joins_through_empty_and_triple_quoted_literals(tmp_path: Path, line: str) -> None:
    # A triple quote is one delimiter, but an empty literal is still a literal to join.
    assert _finding_lines(tmp_path, "app.py", [line]) == [1]


@pytest.mark.parametrize(
    ("name", "lines"),
    [
        ("app.py", [f'KEY = "{_GHP[:2]}" \\', '    "" \\', f'    "{_GHP[2:]}"']),
        ("run.sh", [f'KEY="{_GHP[:2]}""""{_GHP[2:]}"']),
        ("run.sh", [f'KEY="{_GHP[:2]}""""""{_GHP[2:]}"']),
        ("run.sh", [f'KEY="{_GHP[:2]}"\\', '""\\', f'"{_GHP[2:]}"']),
        ("README.md", [f'KEY="{_GHP[:2]}""""{_GHP[2:]}"']),
    ],
)
def test_a_token_split_by_empty_literals_is_found(
    tmp_path: Path, name: str, lines: list[str]
) -> None:
    # A shell has no triple quote: a run of quotes is empty words, joined pair by pair.
    assert _finding_lines(tmp_path, name, lines) == [1]


_LEADING_PLUS_SPLIT = [f'const apiKey = "{_GHP[:20]}"', f'  + "{_GHP[20:]}";']


@pytest.mark.parametrize(
    ("name", "before"),
    [
        # A template nested in ${...} returns to its outer template, escaped backticks and all.
        ("agent.ts", ['const list = `Tools: ${tools.map((t) => `\\`${t.name}\\``).join(", ")}`;']),
        ("agent.ts", ["const quote = (s) => `'${s.replace(/'/g, `'\\\\''`)}'`;"]),
        (
            "cli.js",
            [
                "const help = `Commands:",
                '${cmds.map((c) => `  \\`${c.name}\\` - ${c.desc}`).join("\\n")}',
                "`;",
            ],
        ),
        # "/>" closes a JSX element; it does not open a regular expression.
        ("View.tsx", ["const el = <Foo bar={x} />; const s = `line one", "line two`;"]),
    ],
)
def test_the_template_lexer_resumes_code_after_nested_templates_and_jsx(
    tmp_path: Path, name: str, before: list[str]
) -> None:
    lines = [*before, "", *_LEADING_PLUS_SPLIT]
    assert _finding_lines(tmp_path, name, lines) == [len(before) + 2]


def test_a_diff_hunk_in_a_template_after_a_nested_one_is_not_joined(tmp_path: Path) -> None:
    lines = [
        'const l = `${xs.map((x) => `\\`${x}\\``).join(", ")}`;',
        "const patch = `",
        "--- a/package.json",
        "+++ b/package.json",
        '-  "sk-learn"',
        '+  "-classifier-v2-2024-11-29"',
        "`;",
    ]
    assert _finding_lines(tmp_path, "app.ts", lines) == []


_RUST_RAW = ["```rust", 'const HELP: &str = r"', "Usage: tool [OPTIONS]", '";', "```", ""]


def test_a_raw_string_that_ends_its_line_spans_lines(tmp_path: Path) -> None:
    # r" at a line's end opens a multi-line raw string, so its closing quote does not open
    # a value that would run through the prose after the fence.
    table = ["| Region | Years |", "| --- | --- |", "| ASIA 2021 2022 2023 2024 | growth |"]
    assert _finding_lines(tmp_path, "README.md", [*_RUST_RAW, *table]) == []
    split = [f'Token: "{_GHP[:20]}', f'{_GHP[20:]}"']
    assert _finding_lines(tmp_path, "README.md", [*_RUST_RAW, *split]) == [7]


def test_a_repeated_token_after_a_long_continued_match_is_searched_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from nexus_symbiote import literal_credentials as literals

    searched = 0
    original = literals._read_from_line

    def counted(crossing: list[tuple[str, int, int]], reached: list[int], literal: str) -> bool:
        nonlocal searched
        before = list(reached)
        found = original(crossing, reached, literal)
        for (other, lo, hi), was, now in zip(crossing, before, reached, strict=True):
            start = max(0, lo - len(literal), was)
            if now != was:
                searched += now - 1 - start + len(literal)
                break
            searched += max(0, min(len(other), hi + len(literal)) - start)
        return found

    monkeypatch.setattr(literals, "_read_from_line", counted)
    # One backslash-joined word runs through a long line; after it, the same token is glued
    # by a whitespace escape again and again. The span did not read it, the match does not
    # hold it, and the caller drops each repeat uncounted, so only one search may read it.
    head = "sk-" + hashlib.sha256(b"head").hexdigest()[:32]
    body = "".join(hashlib.sha256(str(i).encode()).hexdigest() for i in range(1_000))
    token = "ghp_" + hashlib.sha256(b"tail").hexdigest()[:36]
    text = head + "\\\n-" + body + " " + ("\\n" + token + " ") * 1_000 + "\nend\n"
    (tmp_path / "notes.md").write_text(text, encoding="utf-8")
    skill = PromptComponent(bom_ref="skill:notes", name="notes", source_path="notes.md")
    assert apply_literal_credential_findings(AIBOM(components=[skill]), tmp_path) == 2
    assert searched <= 4 * len(text)


def test_a_token_repeated_after_the_copy_a_join_glued_is_its_own_finding(tmp_path: Path) -> None:
    # The first copy is glued into the sk- word by the line join; the second, after a "\n"
    # escape, is a separate committed occurrence, so it is reported at its own line.
    head = "sk-" + hashlib.sha256(b"head").hexdigest()[:32]
    token = "ghp_" + hashlib.sha256(b"tail").hexdigest()[:36]
    text = head + "\\\n-" + token + " and again \\n" + token + "\n"
    assert _finding_lines(tmp_path, "notes.md", text.splitlines()) == [1, 2]


@pytest.mark.parametrize(
    ("lines", "line"),
    [
        # Python's tokenizer, not a count of quotes, says where a triple-quoted string ends.
        (['PROMPT = """You are "DeployBot".', f"Use token {_SPLIT}", '"""'], 2),
        (
            [
                'DOC = """Say "hi"',
                "body",
                '"""',
                "",
                f'NOTE = """Token {_GHP[:20]}',
                f'{_GHP[20:]}"""',
            ],
            5,
        ),
    ],
)
def test_a_quote_inside_a_python_triple_quoted_string_does_not_end_it(
    tmp_path: Path, lines: list[str], line: int
) -> None:
    assert _finding_lines(tmp_path, "app.py", lines) == [line]


def test_a_python_comment_after_a_docstring_with_a_quote_is_not_a_value(tmp_path: Path) -> None:
    lines = ['DOC = """Say "hi"', "body", '"""', "# ASIA 2021 2022 2023 2024"]
    assert _finding_lines(tmp_path, "app.py", lines) == []


def test_after_python_stops_tokenizing_the_quote_count_still_reads_values(tmp_path: Path) -> None:
    lines = ["x = 1", "def broken(:", f'TOKEN = "{_SPLIT}"', "y = '''unterminated"]
    assert _finding_lines(tmp_path, "app.py", lines) == [3]


@pytest.mark.parametrize(
    ("name", "lines", "line"),
    [
        # A line that starts inside a template literal starts inside its value.
        ("app.ts", ["const p = `", f"Use token {_SPLIT}", "`;"], 2),
        # JSX text after ">" and a regular expression after "+" or a keyword are not misread.
        ("app.tsx", ["const x = <span>/ {`hello", "world`}</span>;", "", *_LEADING_PLUS_SPLIT], 4),
        ("app.ts", ['const s = "a" + /`/ + "b";', "", *_LEADING_PLUS_SPLIT], 3),
        ("app.ts", ["if (typeof /`/ === 'x') {}", "", *_LEADING_PLUS_SPLIT], 3),
        # A quoted key names its value; an indented legacy ENV is still an assignment.
        ("README.md", ["```json", '{"AWS_ACCESS_KEY_ID": "AKIA 2RTX 4512 QW9Z WXYZ"}', "```"], 2),
        ("Dockerfile", ["FROM python:3.12", f"    ENV GITHUB_TOKEN {_SPLIT}"], 2),
    ],
)
def test_template_lines_jsx_regex_quoted_keys_and_indented_env(
    tmp_path: Path, name: str, lines: list[str], line: int
) -> None:
    assert _finding_lines(tmp_path, name, lines) == [line]


@pytest.mark.parametrize(
    ("name", "lines", "line"),
    [
        # A string or a template inside ${...} holds its own quotes; the template's text
        # resumes after the expression's "}", on its own line too.
        ("app.ts", [f'const m = `a ${{"`"}} token {_SPLIT}`;'], 1),
        ("app.ts", ["const p = `header ${", "  bar", f"}} token {_SPLIT}", "`;"], 3),
        # A template nested in an expression, or a tagged one, is a template too.
        ("app.ts", [f"const m = `outer ${{`token {_SPLIT}`}} end`;"], 1),
        ("app.ts", [f"const m = String.raw`token {_SPLIT}`;"], 1),
        # A quote inside a regular expression opens no string.
        ("app.ts", [f'const re = / "/; const msg = "Use token {_SPLIT}";'], 1),
        # A "/" after "}" or after a property named like a keyword divides.
        (
            "app.tsx",
            ["const el = <div>{count} / {total} {`line one", "line two`}</div>;", ""]
            + _LEADING_PLUS_SPLIT,
            4,
        ),
        ("app.ts", ["const r = obj.in / 2; const s = `a", "b`;", "", *_LEADING_PLUS_SPLIT], 4),
        # A backslash continues a string onto the next line, and its backtick is text.
        ("app.js", ['const s = "hello \\', '` world";', "", *_LEADING_PLUS_SPLIT], 4),
    ],
)
def test_the_js_scanner_reads_expressions_regexes_and_continued_strings(
    tmp_path: Path, name: str, lines: list[str], line: int
) -> None:
    assert _finding_lines(tmp_path, name, lines) == [line]


@pytest.mark.parametrize(
    "lines",
    [
        # Code between a quote in a regular expression and the next quote is not a value.
        [f'const re = / "/; const label = pick({_SPLIT}); const s = "x";'],
        # Nor is a comment inside a ${...} expression.
        [f"const t = `${{x /* {_SPLIT} */}}`;"],
    ],
)
def test_code_and_comments_in_js_are_not_quoted_values(tmp_path: Path, lines: list[str]) -> None:
    assert _finding_lines(tmp_path, "app.ts", lines) == []


def test_a_leading_plus_in_commented_out_js_still_joins(tmp_path: Path) -> None:
    lines = ["/*", *_LEADING_PLUS_SPLIT, "*/"]
    assert _finding_lines(tmp_path, "app.js", lines) == [2]


@pytest.mark.parametrize(
    "lines",
    [
        # A docstring that opens with a space or a quote before its text is still one
        # triple-quoted literal.
        ['DOC = """ "quoted"', f"Use token {_SPLIT}", '"""'],
        ['DOC = """"quoted"', f"Use token {_SPLIT}", '"""'],
    ],
)
def test_text_inside_a_python_docstring_that_opens_with_a_quote_is_quoted(
    tmp_path: Path, lines: list[str]
) -> None:
    assert _finding_lines(tmp_path, "app.py", lines) == [2]


@pytest.mark.parametrize("line", [f'HELP = """ "{_SPLIT}" """', f"HELP = ''' '{_SPLIT}' '''"])
def test_a_quoted_word_inside_a_one_line_triple_quoted_string_is_text(
    tmp_path: Path, line: str
) -> None:
    assert _finding_lines(tmp_path, "app.py", [line]) == [1]


def test_an_unterminated_python_string_still_joins_its_next_line(tmp_path: Path) -> None:
    # Python 3.11's tokenizer reports the string as an error token and reads on; later
    # versions stop. Either way the open quote continues the value onto the next line.
    lines = [f'key = "{_GHP[:20]}', f'{_GHP[20:]}"']
    assert _finding_lines(tmp_path, "app.py", lines) == [1]


@pytest.mark.parametrize(
    ("name", "lines", "line"),
    [
        # A glob in JSX text opens no block comment, so the quoted values after it, on its
        # line or later ones, are still values.
        (
            "View.tsx",
            ["export const Help = () => <p>Edit src/*.ts</p>;", f'const token = "{_SPLIT}";'],
            2,
        ),
        ("View.tsx", [f'export const H = () => <p>Edit src/*.ts</p>; const t = "{_SPLIT}";'], 1),
        (
            "Docs.jsx",
            ['const Nav = () => <a href="/docs">/docs/*</a>;', f"const apiKey = '{_SPLIT}';"],
            2,
        ),
        (
            "View.tsx",
            ["export const G = () => <p>Match src/**/*.ts</p>;", f'const token = "{_SPLIT}";'],
            2,
        ),
    ],
)
def test_a_glob_in_jsx_text_opens_no_block_comment(
    tmp_path: Path, name: str, lines: list[str], line: int
) -> None:
    assert _finding_lines(tmp_path, name, lines) == [line]


@pytest.mark.parametrize(
    ("name", "lines", "line"),
    [
        # A quoted value assigned to a credential name, or after an Authorization scheme,
        # is read by the assignment even where the quote state is off: in a JS comment,
        # after an apostrophe, or after a Windows path that ends in a backslash.
        ("client.ts", [f'// const token = "{_SPLIT}";'], 1),
        ("client.ts", [f'// headers: {{ Authorization: "Bearer {_SPLIT}" }}'], 1),
        ("client.ts", ["/**", " * @example", f' * new Client({{ apiKey: "{_SPLIT}" }})', " */"], 3),
        ("README.md", [f"Use 'em like this: GITHUB_TOKEN='{_SPLIT}'"], 1),
        (
            "README.md",
            ["```powershell", '$dir = "C:\\Temp\\"', f'$env:GITHUB_TOKEN = "{_SPLIT}"', "```"],
            3,
        ),
    ],
)
def test_a_quoted_assigned_value_does_not_depend_on_the_quote_state(
    tmp_path: Path, name: str, lines: list[str], line: int
) -> None:
    assert _finding_lines(tmp_path, name, lines) == [line]


def test_a_dotted_name_with_a_public_word_still_names_its_credential(tmp_path: Path) -> None:
    lines = ["```properties", f"pub.github.token={_SPLIT}", "```"]
    assert _finding_lines(tmp_path, "README.md", lines) == [2]


_ALPHA_TAIL = _GHP[:34] + " QWERTY"


@pytest.mark.parametrize("quote", ['"', "`"])
def test_a_quoted_or_template_value_closes_with_an_alphabetic_word(
    tmp_path: Path, quote: str
) -> None:
    lines = [f"const token = {quote}{_ALPHA_TAIL}{quote};"]
    assert _finding_lines(tmp_path, "a.ts", lines) == [1]


@pytest.mark.parametrize(
    "lines",
    [
        ["T = (", f'    "{_GHP[:20]}"  # first half', f'    "{_GHP[20:]}"', ")"],
        ["T = (", f'    "{_GHP[:20]}"', "", f'    "{_GHP[20:]}"', ")"],
        ["T = (", f'    "{_GHP[:20]}"', "    # the rest", "", f'    "{_GHP[20:]}"', ")"],
    ],
)
def test_python_joins_literals_across_a_comment_or_a_blank_line_in_brackets(
    tmp_path: Path, lines: list[str]
) -> None:
    assert _finding_lines(tmp_path, "agent.py", lines) == [2]


@pytest.mark.parametrize("first", ["# \x00", "x = 1\x0b", "y = 2\x1f"])
def test_a_control_character_does_not_stop_the_python_tokenizer(tmp_path: Path, first: str) -> None:
    # Python 3.12+ refuses NUL anywhere and other control characters where they stand;
    # masked to spaces, the triple-quoted string after them is still one value.
    lines = [first, "P = '''", f"Use {_SPLIT}", "'''"]
    assert _finding_lines(tmp_path, "agent.py", lines) == [3]


# sk-video is scikit-video's PyPI name; pypi-attestations and torch2trt are real packages.
@pytest.mark.parametrize(
    ("name", "lines"),
    [
        (
            "setup.py",
            [
                "def f():",
                "    '''Install:",
                "",
                "        pip install sk-video nvidia-cudnn-cu12",
                "    '''",
            ],
        ),
        (
            "setup.py",
            [
                "def f():",
                '    """Run "make" or:',
                "",
                "        pip install sk-video nvidia-cudnn-cu12",
                '    """',
            ],
        ),
        (
            "prompts.py",
            [
                "P = '''Use: uv add pypi-attestations torch2trt langchain_openai pydantic_core",
                "'''",
            ],
        ),
        (
            "agent.py",
            ["X = (", '    "Packages: "', '    "sk-video "', '    "nvidia-cudnn-cu12 "', ")"],
        ),
        (
            "tools.py",
            [
                "def f():",
                '    """Extras:',
                "        sk-video",
                "        nvidia-cudnn-cu12",
                '    """',
            ],
        ),
        (
            "agent.ts",
            ["const p = `Install with: pip install sk-video nvidia-cudnn-cu12", "then test.`;"],
        ),
        ("notify.py", ["def f():", "    '''The xoxb-bot node_01 account posts here.'''"]),
    ],
)
def test_a_package_or_role_name_in_a_string_is_not_a_split_token(
    tmp_path: Path, name: str, lines: list[str]
) -> None:
    # A prefix glued to a lower-case word names a package or a role, so the words after it
    # in a prompt or an install line are more names, not the rest of a token.
    assert _finding_lines(tmp_path, name, lines) == []


_LOWER_GHP = "ghp_" + "abcd" + "X1y2Z3w4" * 4  # a body whose first four characters are lower case
_SK_BODY = "K4J02gL9Om5gJ1Kd9nF8BX5DL7xt3Yl3fK4HF5UC"


@pytest.mark.parametrize(
    "line",
    [
        f'GITHUB_TOKEN = "{_LOWER_GHP[:8]} {_LOWER_GHP[8:]}"',  # assigned: read whole
        f"token: {_LOWER_GHP[:8]} {_LOWER_GHP[8:]}",
        f'MSG = "sk-pro j-{_SK_BODY}"',  # split inside the vendor's own prefix
        f'MSG = "sk-proj -{_SK_BODY}"',
    ],
)
def test_a_split_token_assigned_or_split_inside_its_prefix_is_still_found(
    tmp_path: Path, line: str
) -> None:
    assert _finding_lines(tmp_path, "app.py", [line]) == [1]


def test_a_line_of_many_joined_literals_is_cut_in_one_pass(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from nexus_symbiote import literal_credentials as literals

    calls: list[int] = []
    original = literals._cut_line

    def counted(line: str, spans: list[tuple[int, int | None]]) -> str:
        calls.append(len(spans))
        return original(line, spans)

    monkeypatch.setattr(literals, "_cut_line", counted)
    pieces = [_GHP[at : at + 2] for at in range(0, len(_GHP), 2)]
    line = "TOKEN = " + " ".join(f"'{piece}'" for piece in pieces)
    assert _finding_lines(tmp_path, "app.py", [line]) == [1]
    # Every join on the line is cut in one call: cutting them one at a time copied the
    # line per join, quadratic in a 1 MiB line of adjacent literals.
    assert calls == [len(pieces) - 1]


def test_an_arrow_in_inline_code_opens_no_value(tmp_path: Path) -> None:
    # Only a hash key ends in "=>" before a quoted value; a backtick before it is Markdown.
    lines = ['Ruby hashes use `=>"` before a string value.', "Install sk-Video nvidia-cudnn-cu12."]
    assert _finding_lines(tmp_path, "README.md", lines) == []


@pytest.mark.parametrize(
    "line",
    ["// Use ` to mark ASIA 2021 2022 2023 2024", "/* Use ` to mark ASIA 2021 2022 2023 2024 */"],
)
def test_a_backtick_in_a_js_comment_opens_no_value(tmp_path: Path, line: str) -> None:
    assert _finding_lines(tmp_path, "app.ts", [line]) == []


_REGION_ROW = "ASIA 1180 1320 1490 1655"


@pytest.mark.parametrize(
    ("name", "lines"),
    [
        # One word per line in a triple-quoted string is a list, not a wrapped token.
        (
            "agent.py",
            ["MODELS = '''", "hf_transfer", "gpt2", "llama3", "qwen2", "phi3", "gemma2", "'''"],
        ),
        (
            "tools.py",
            [
                "SETUP_PROMPT = '''Preinstalled packages:",
                "  - sk-video",
                "  - html2text",
                "  - s3fs",
                "  - xformers",
                "'''",
            ],
        ),
        # A backtick in a comment is Markdown, not a template literal, including in the
        # middle lines of a block comment.
        ("report.js", [f"// The `{_REGION_ROW}` row."]),
        ("report.ts", ["/**", f" * The `{_REGION_ROW}` row.", " */", "export const m = 1;"]),
        # The closing backtick of a multi-line template literal opens nothing.
        ("page.js", ["const html = `", "  <p>hi</p>", f"  `; // {_REGION_ROW}"]),
        # ENV NAME value is a Dockerfile instruction; elsewhere "env" is a word or a command,
        # and inside a long line it does not start one.
        ("notes.md", [f"env key {_REGION_ROW}"]),
        ("run.sh", [f"env TOKEN {_REGION_ROW}"]),
        ("Dockerfile", ["RUN pip install virtualenv key" + " " * 249 + _REGION_ROW]),
        # An unquoted NAME => is an arrow in prose or an arrow function.
        ("notes.md", [f"key => {_REGION_ROW}"]),
        ("util.js", [f"const pick = key => {_REGION_ROW};"]),
    ],
)
def test_ordinary_text_in_the_widened_forms_is_not_a_token(
    tmp_path: Path, name: str, lines: list[str]
) -> None:
    assert _finding_lines(tmp_path, name, lines) == []


def test_a_quoted_hash_value_after_an_arrow_still_closes_with_an_alphabetic_word(
    tmp_path: Path,
) -> None:
    lines = ["```perl", f'my %cfg = (token => "{_AKIA_SPLIT}");', "```"]
    assert _finding_lines(tmp_path, "README.md", lines) == [2]


def test_a_token_wrapped_once_inside_a_triple_quoted_value_is_still_recovered(
    tmp_path: Path,
) -> None:
    lines = ["MANIFEST = '''", "env:", f"  value: {_GHP[:20]}", f"    {_GHP[20:]}", "'''"]
    assert _finding_lines(tmp_path, "app.py", lines) == [3]


_AKIA_ONE_SPLIT = "AKIA2Q7X9KZ3 M5T8R1WL"


@pytest.mark.parametrize(
    ("name", "lines", "line"),
    [
        # The id of any credential names an unquoted value; only an access key id closes a
        # quoted one with an alphabetic word.
        ("deploy.sh", [f"export AWS_KEY_ID={_AKIA_ONE_SPLIT}"], 1),
        ("README.md", ["```yaml", f"aws_key_id: {_AKIA_ONE_SPLIT}", "```"], 2),
        ("README.md", ["```yaml", f"keyId: {_AKIA_ONE_SPLIT}", "```"], 2),
        # A digit-led name is named by its last word.
        ("README.md", ["```yaml", f"1password-token: {_SPLIT}", "```"], 2),
        # Other Authorization schemes, a tight hash rocket, and ONBUILD ENV.
        ("README.md", ["```http", f"Authorization: JWT {_SPLIT}", "```"], 2),
        ("README.md", ["```http", f"Authorization: Basic {_SPLIT}", "```"], 2),
        ("README.md", ["```ruby", f'cfg = {{"token"=>"{_SPLIT}"}}', "```"], 2),
        ("Dockerfile", ["FROM python:3.12", f"ONBUILD ENV GITHUB_TOKEN {_SPLIT}"], 2),
    ],
)
def test_credential_ids_digit_led_names_schemes_and_hash_rockets(
    tmp_path: Path, name: str, lines: list[str], line: int
) -> None:
    assert _finding_lines(tmp_path, name, lines) == [line]


@pytest.mark.parametrize(
    "line", ["KEY_ID: ASIA 2021 2022 2023 2024", 'token = "AKIA 1180 1320 1490 1655"']
)
def test_digits_after_an_aws_prefix_are_a_table_row_not_a_key(tmp_path: Path, line: str) -> None:
    # A key id is base32 (A-Z, 2-7): a body of only digits is a row of numbers.
    assert _finding_lines(tmp_path, "notes.md", [line]) == []


def test_mixed_quote_python_joins_straddling_windows_hyphenated_qualifiers_and_n4_mutants(
    tmp_path: Path,
) -> None:
    from nexus_symbiote.core.aibom import AIBOM
    from nexus_symbiote.core.models import MCPServerComponent
    from nexus_symbiote.literal_credentials import (
        _MAX_PIECES,
        _locations,
        apply_literal_credential_findings,
    )

    ghp_split = f"{_GHP[:8]} {_GHP[8:]}"

    # 1. Mixed-quote Python joins preserve quote parity & closing-delimiter checks (7263365136 #1).
    assert list(_locations(f'a = "don\'t " + \'worry\'; msg = "{ghp_split}"\n', ".py")) == [
        (1, _GHP)
    ]
    assert list(_locations(f'items = ["don\'t " \'worry\', "{ghp_split}"]\n', ".py")) == [(1, _GHP)]
    assert list(_locations("AWS_ACCESS_KEY_ID = \"AKIA 2345 6789 \" '2345 ABCD'\n", ".py")) == [
        (1, "AKIA234567892345ABCD")
    ]
    assert list(_locations(f'a = """foo""" "bar"  # note {ghp_split}\n', ".py")) == []
    assert list(_locations(f'a = "foo" """bar"""  # note {ghp_split}\n', ".py")) == []
    assert list(_locations(f'a = "hello " + \'say "hi" \'; msg = "{ghp_split}"\n', ".py")) == [
        (1, _GHP)
    ]

    # 2. Windows straddling `tokenized` still apply _EMPTY_LITERALS + _ADJACENT_QUOTES on tail (#2).
    assert list(_locations(f'x = "a" \\\n    $ \\\n    "{_GHP[:6]}" "{_GHP[6:]}"\n', ".py")) == [
        (3, _GHP)
    ]
    assert list(
        _locations(f'x = "a" \\\n    "unterminated\ny = "{_GHP[:6]}" "{_GHP[6:]}"\n', ".py")
    ) == [(3, _GHP)]
    # Kills dropping _EMPTY_LITERALS past the tokenizer read limit (N4).
    assert list(_locations(f'$ \ny = "{_GHP[:6]}" """""" "{_GHP[6:]}"\n', ".py")) == [(2, _GHP)]

    # 3. Hyphenated non-credential qualifiers stay silent while dotted paths match (#3).
    for non_cred in (
        f"public-key: {ghp_split}",
        f"cache-key: {ghp_split}",
        f"--no-password={ghp_split}",
        f"first-pass: {ghp_split}",
    ):
        assert _finding_lines(tmp_path / "hq", "SKILL.md", [non_cred]) == [], non_cred
    assert _finding_lines(tmp_path / "dot", "SKILL.md", [f"pub.github.token: {ghp_split}"]) == [1]

    # 4. N4 mutant pins: same-line `15"` in prose, _MAX_PIECES + 1 split, and neutralize(rel_path).
    assert (
        _finding_lines(tmp_path / "inch", "SKILL.md", [f'Use a 15" display. Deploy {ghp_split}'])
        == []
    )
    # 32 non-alphabetic pieces recovers; 33 pieces (_MAX_PIECES + 1) stops short.
    digits32 = [str((i * 7 + 3) % 10) for i in range(32)]
    ghp_num = "ghp_A1b2C" + "".join(digits32[:31])
    pieces_32 = [ghp_num[:9], *digits32[:31]]
    assert len(pieces_32) == _MAX_PIECES
    assert list(_locations(f'TOKEN = "{" ".join(pieces_32)}"\n', ".py")) == [(1, ghp_num)]
    ghp_num33 = "ghp_A1b2" + "".join(digits32)
    pieces_33 = [ghp_num33[:8], *digits32]
    assert len(pieces_33) == _MAX_PIECES + 1
    assert list(_locations(f'TOKEN = "{" ".join(pieces_33)}"\n', ".py")) == []

    # Control character in rel_path is neutralized in both findings and failure messages.
    ctrl_name = "bad\x1bname.py"
    ctrl_dir = tmp_path / "ctrl_proj"
    ctrl_dir.mkdir()
    (ctrl_dir / ctrl_name).write_bytes(b"\xff\xfe")
    srv_bad = MCPServerComponent(bom_ref="mcp:ctrl", name="ctrl", source_path=ctrl_name)
    fails: list[str] = []
    apply_literal_credential_findings(AIBOM(components=[srv_bad]), ctrl_dir, failures=fails)
    assert len(fails) == 1 and "\x1b" not in fails[0]

    (ctrl_dir / ctrl_name).write_text(f'TOKEN = "{_GHP}"\n', encoding="utf-8")
    srv_hit = MCPServerComponent(bom_ref="mcp:ctrl2", name="ctrl2", source_path=ctrl_name)
    assert apply_literal_credential_findings(AIBOM(components=[srv_hit]), ctrl_dir) == 1
    assert "\x1b" not in srv_hit.risks[0].detail


# Regression tests for the three Mediums of review 7269628776 (PR #473, head
# e1e954df): M1 f-string/t-string {...} expression quotes in mixed-quote joins,
# M2 flush_chain double-escaping an already-escaped trailing quote, M3 straddling
# windows dropping backslash/plus joins on the untokenized tail. Each case is a
# transcription of the independent probe leaf473_probe_m1m2m3.py; the six cases
# that failed on the unpatched head (M1-1..M1-4, M2-5, M3-5 on Python 3.12.3)
# fail before the fix and pass after it.
_PROBE_GHP = "ghp_A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
_PROBE_SPLIT = _PROBE_GHP[:8] + " " + _PROBE_GHP[8:]
_PROBE_TAIL = _PROBE_GHP[6:]  # second M3 piece starts at "b2C3..." ("ghp_A1" is 6 chars)


def test_f_string_expression_quotes_do_not_hide_a_later_token(tmp_path: Path) -> None:
    assert _finding_lines(
        tmp_path,
        "m1.py",
        ['a = "world" + f\'hello {d["k"]} \'; msg = "' + _PROBE_SPLIT + '"'],
    ) == [1]


def test_f_string_expression_quote_keeps_a_trailing_comment_silent(tmp_path: Path) -> None:
    assert (
        _finding_lines(
            tmp_path,
            "m1.py",
            ['a = "world" + f\'hello {d["k"]} \'  # note ' + _PROBE_SPLIT],
        )
        == []
    )


def test_nested_f_string_call_quotes_do_not_hide_a_later_token(tmp_path: Path) -> None:
    assert _finding_lines(
        tmp_path,
        "m1.py",
        ['a = "world" + f\'{f("a")} \'; msg = "' + _PROBE_SPLIT + '"'],
    ) == [1]


def test_f_string_double_quote_outer_with_single_quote_expression(tmp_path: Path) -> None:
    assert _finding_lines(
        tmp_path,
        "m1.py",
        ["a = 'world' + f\"hello {d['k']} \"; msg = '" + _PROBE_SPLIT + "'"],
    ) == [1]


def test_t_string_expression_quotes_do_not_hide_a_later_token(tmp_path: Path) -> None:
    # Built as a string, not a literal t-string, so the file still parses below 3.14. There
    # the prefix reads as a name before a plain string, and the token is found all the same.
    assert _finding_lines(
        tmp_path,
        "m1.py",
        ['a = "world" + t\'hello {d["k"]} \'; msg = "' + _PROBE_SPLIT + '"'],
    ) == [1]


def test_raw_piece_in_a_mixed_quote_f_string_join(tmp_path: Path) -> None:
    # A raw first piece must not newly escape its trailing backslash, and the
    # f-string expression quotes must be escaped when the chain is rewritten.
    assert _finding_lines(
        tmp_path,
        "m1.py",
        ['a = r"wor\\ld" + f\'hello {d["k"]} \'; msg = "' + _PROBE_SPLIT + '"'],
    ) == [1]


@pytest.mark.parametrize(
    ("lines", "want"),
    [
        (['a = "foo\\"" + """" ' + _PROBE_SPLIT + '"""'], [1]),
        (['a = "foo\\"" + """"bar """  # note ' + _PROBE_SPLIT], []),
        (['a = "foo\\"" + """"bar """; msg = """' + _PROBE_SPLIT + '"""'], [1]),
        (['a = """foo""" + \'bar\\"\' + """" ' + _PROBE_SPLIT + '"""'], [1]),
        (["a = 'foo\\'' + ''''' " + _PROBE_SPLIT + "'''"], [1]),
    ],
)
def test_escaped_trailing_quote_is_not_double_escaped(
    tmp_path: Path, lines: list[str], want: list[int]
) -> None:
    assert _finding_lines(tmp_path, "m2.py", lines) == want


@pytest.mark.parametrize(
    ("lines", "want"),
    [
        (
            [
                'x = "a" \\',
                "    $ \\",
                '    "ghp_A1" \\',
                '    "' + _PROBE_TAIL + '"',
            ],
            [3],
        ),
        (
            [
                'x = "a" \\',
                '    "unterminated',
                'y = "ghp_A1" \\',
                '    "' + _PROBE_TAIL + '"',
            ],
            [3],
        ),
        (
            [
                'x = "a" \\',
                "    $ \\",
                '    "ghp_A1" + "" + "' + _PROBE_TAIL + '"',
            ],
            [3],
        ),
        (
            [
                'x = "a" \\',
                "    $ \\",
                '    "ghp_A1" """""" \\',
                '    "' + _PROBE_TAIL + '"',
            ],
            [3],
        ),
        (
            [
                'x = "a" \\',
                '    + "b" \\',
                '    "unterminated',
                'y = "ghp_A1" \\',
                '    "' + _PROBE_TAIL + '"',
            ],
            [4],
        ),
    ],
)
def test_straddling_window_tail_joins_before_empty_literals(
    tmp_path: Path, lines: list[str], want: list[int]
) -> None:
    assert _finding_lines(tmp_path, "m3.py", lines) == want
