"""`.env` findings name the key and vendor. They do not name or hash the value."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest
from click.testing import CliRunner

from nexus_symbiote import env_credentials
from nexus_symbiote.cli import main
from nexus_symbiote.core.aibom import AIBOM
from nexus_symbiote.core.collection import IMPORTED_MODE
from nexus_symbiote.core.models import PromptComponent
from nexus_symbiote.credential_allowlist import (
    CredentialAllowlist,
    bind_credential_allowlist,
    credential_allowlist_usage,
    load_credential_allowlist,
)
from nexus_symbiote.env_credentials import MAX_ENV_LINES, apply_env_credential_findings
from nexus_symbiote.generators.sarif import SARIFGenerator
from nexus_symbiote.utils.secrets import normalize_credential
from tests.support import scaling_ratio

_SAMPLE = "sk-proj-thisisfake0123456789ab"


def _bom(tmp_path: Path, name: str = "notes.md") -> PromptComponent:
    (tmp_path / name).write_text("notes\n", encoding="utf-8")
    return PromptComponent(bom_ref="prompt:notes", name="notes", source_path=name)


def test_an_env_assignment_names_the_key_and_vendor_not_the_value(tmp_path: Path) -> None:
    (tmp_path / ".env").write_text(
        f'# comment\n\nexport OPENAI_API_KEY="{_SAMPLE}"\nPORT=3000\n',
        encoding="utf-8",
    )
    notes = _bom(tmp_path)
    added = apply_env_credential_findings(AIBOM(components=[notes]), tmp_path)
    assert added == 2
    rendered = " ".join(risk.detail for risk in notes.risks)
    assert ".env:3: OPENAI_API_KEY holds an openai credential." in rendered
    assert ".env:4: PORT holds an unspecified credential." in rendered
    assert _SAMPLE not in rendered
    assert "sha256:" not in rendered


def test_a_template_uses_the_vendor_shape_digest(tmp_path: Path) -> None:
    (tmp_path / ".env.example").write_text(f"OPENAI_API_KEY={_SAMPLE}\n", encoding="utf-8")
    (tmp_path / ".env.sample").write_text("PORT=1\n", encoding="utf-8")
    notes = _bom(tmp_path)
    added = apply_env_credential_findings(AIBOM(components=[notes]), tmp_path)
    assert added == 1
    detail = notes.risks[0].detail
    assert detail.startswith(".env.example:1: a vendor token shape is committed (value unbound).")
    assert _SAMPLE not in detail


def test_a_mark_inside_the_value_still_names_the_vendor(tmp_path: Path) -> None:
    marked = "sk-proj-thisis" + "\u200b" + "fake0123456789ab"
    (tmp_path / "svc" / ".env").parent.mkdir()
    (tmp_path / "svc" / ".env").write_text(f"OPENAI_API_KEY={marked}\n", encoding="utf-8")
    notes = _bom(tmp_path)
    added = apply_env_credential_findings(AIBOM(components=[notes]), tmp_path)
    assert added == 1
    assert notes.risks[0].detail == "svc/.env:1: OPENAI_API_KEY holds an openai credential."
    assert marked not in notes.risks[0].detail
    assert "\u200b" not in notes.risks[0].detail


def test_a_non_utf8_env_and_a_huge_env_fail_closed(tmp_path: Path) -> None:
    (tmp_path / ".env").write_bytes(b"\xff" + _SAMPLE.encode())
    notes = _bom(tmp_path)
    failures: list[str] = []
    assert (
        apply_env_credential_findings(AIBOM(components=[notes]), tmp_path, failures=failures) == 0
    )
    assert notes.risks == []
    assert failures == ["an env file: env credentials were not read (not UTF-8)"]
    assert _SAMPLE not in failures[0]

    (tmp_path / "nested").mkdir()
    (tmp_path / "nested" / ".env").write_text("A=1\n" * (MAX_ENV_LINES + 1), encoding="utf-8")
    failures.clear()
    assert (
        apply_env_credential_findings(AIBOM(components=[notes]), tmp_path, failures=failures) == 0
    )
    assert any("line bound" in failure for failure in failures)
    assert _SAMPLE not in " ".join(failures)


def test_keys_are_checked_against_all_assignment_values_before_export(tmp_path: Path) -> None:
    (tmp_path / ".env").write_text(
        "SAME_LABEL=SAME_LABEL\nA_SHORT_KEY=one\nPUBLIC_NAME=two\n", encoding="utf-8"
    )
    (tmp_path / ".env.local").write_text(
        'FIRST="SHORT" # inert label\nSECOND=PUBLIC_NAME # another label\n', encoding="utf-8"
    )
    notes = _bom(tmp_path)
    assert apply_env_credential_findings(AIBOM(components=[notes]), tmp_path) == 5
    details = [risk.detail for risk in notes.risks]
    assert all("a key name holds" in line for line in details[:3])
    assert "FIRST holds" in details[3] and "SECOND holds" in details[4]
    assert all(
        name not in notes.model_dump_json() for name in ("SAME_LABEL", "SHORT", "PUBLIC_NAME")
    )


def test_env_aliases_preserve_store_and_template_policies(tmp_path: Path) -> None:
    (tmp_path / ".env.local").write_text("PORT=3000\n", encoding="utf-8")
    (tmp_path / ".env").symlink_to(".env.local")
    (tmp_path / ".env.sample").symlink_to(".env.local")
    notes = _bom(tmp_path)
    failures: list[str] = []
    assert (
        apply_env_credential_findings(AIBOM(components=[notes]), tmp_path, failures=failures) == 2
    )
    assert failures == ["an env file: env symlink crosses the file's credential policy"]
    assert [r.detail for r in notes.risks] == [
        "an env file:1: a key name holds an unspecified credential.",
        "an env file:1: a key name holds an unspecified credential.",
    ]


def test_project_gates_corroborate_env_findings_and_report_collection_failures(
    tmp_path: Path,
) -> None:
    project = tmp_path / "project"
    project.mkdir()
    (project / "CLAUDE.md").write_text("Be helpful.\n", encoding="utf-8")
    env_file = project / ".env"
    env_file.write_text("PORT=3000\n", encoding="utf-8")
    out = tmp_path / "bom.json"
    runner = CliRunner()
    scanned = runner.invoke(
        main, ["scan", str(project), "--no-project-policy", "--report-only", "-o", str(out)]
    )
    assert scanned.exit_code == 0, scanned.output
    assert any("PORT holds" in r.detail for c in AIBOM.load(out).components for r in c.risks)
    common = ["--no-project-policy", "--project", str(project), str(out)]
    for command in ("validate", "risk"):
        result = runner.invoke(main, [command, "--json-output", *common])
        assert result.exit_code == 0, result.output
        assert json.loads(result.stdout)["assessment_basis"] == "project-reconciled"

    env_file.write_bytes(b"\xff")
    for command in ("validate", "risk"):
        result = runner.invoke(main, [command, *common])
        assert result.exit_code == 1, result.output
        assert "env credentials were not read (not UTF-8)" in result.output


def test_a_path_allowlist_suppresses_the_env_file(tmp_path: Path) -> None:
    (tmp_path / ".env").write_text(f"OPENAI_API_KEY={_SAMPLE}\n", encoding="utf-8")
    (tmp_path / ".nexus-symbiote-credential-allowlist.yaml").write_text(
        'allow:\n  - path: ".env"\n    reason: "Local fixture."\n',
        encoding="utf-8",
    )
    allowlist, error = load_credential_allowlist(tmp_path)
    assert error is None
    notes = _bom(tmp_path)
    with bind_credential_allowlist(allowlist):
        added = apply_env_credential_findings(AIBOM(components=[notes]), tmp_path)
    assert added == 0
    assert notes.risks == []


def test_env_locations_use_all_values_even_from_later_allowed_files(tmp_path: Path) -> None:
    project = tmp_path / "project"
    project.mkdir()
    (project / "field study").mkdir()
    (project / "field study" / ".env").write_text("ALPHA=blue\nZONE=north\n")
    (project / "z").mkdir()
    (project / "z" / ".env").write_text('LABEL="field study"\n')
    (project / "z" / ".env.example").write_text("EMPTY=\n")
    (project / ".nexus-symbiote-credential-allowlist.yaml").write_text(
        'allow:\n  - path: "z/.env"\n    reason: "Reference configuration."\n'
    )
    allowlist, error = load_credential_allowlist(project)
    assert error is None
    notes = _bom(project)
    inventory = AIBOM(components=[notes])
    with bind_credential_allowlist(allowlist):
        assert apply_env_credential_findings(inventory, project) == 2
    assert all(r.detail.startswith("an env file:") for r in notes.risks)
    assert "ALPHA holds" in notes.risks[0].detail
    assert "field study" not in inventory.to_native_json()
    assert "field study" not in json.dumps(SARIFGenerator().generate(inventory))


def test_env_gaps_and_failures_keep_locations_private(tmp_path: Path) -> None:
    (tmp_path / ".env").write_text("REGION=map-west\n")
    skipped = tmp_path / "map-west"
    skipped.mkdir()
    (skipped / "notes").write_text("notes")
    inventory = AIBOM(components=[_bom(tmp_path)])
    failures: list[str] = []
    gaps: list[str] = []
    assert (
        apply_env_credential_findings(
            inventory, tmp_path, failures=failures, exclusions=gaps, exclude_paths=[skipped]
        )
        == 1
    )
    assert not failures
    assert gaps == ["env path excluded during collection"]
    assert ".env:1: REGION holds" in inventory.components[0].risks[0].detail

    (skipped / ".env").write_bytes(b"\xff")
    failures.clear()
    assert apply_env_credential_findings(inventory, tmp_path, failures=failures) == 1
    assert failures == ["an env file: env credentials were not read (not UTF-8)"]
    assert inventory.components[0].risks[-1].detail.startswith("an env file:1: a key name holds")


def test_env_display_budget_withholds_labels_but_preserves_findings(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(env_credentials, "MAX_ENV_LINES", 1)
    (tmp_path / ".env").write_text("ONE=first\n")
    (tmp_path / ".env.local").write_text("TWO=second\n")
    notes = _bom(tmp_path)
    assert apply_env_credential_findings(AIBOM(components=[notes]), tmp_path) == 2
    assert all(r.detail.startswith("an env file:1: a key name holds") for r in notes.risks)


def test_shared_walk_failures_remain_private_and_do_not_hide_new_gaps(tmp_path: Path) -> None:
    root = tmp_path / "project"
    root.mkdir()
    (root / ".env").write_text("ZONE=north\n")
    notes = _bom(root)
    bom = AIBOM(components=[notes])
    first = root / "ordinary-link"
    first.symlink_to(tmp_path / "outside")
    published = "ordinary-link: symlink target is absolute"
    generic = "env collection could not safely read every path"

    for recorded, expected in (([], [generic]), ([published], [published])):
        assert apply_env_credential_findings(bom, root, failures=recorded) == 1
        assert recorded == expected
        assert notes.risks[-1].detail.startswith("an env file:1: a key name holds")

    # Replay's sink starts empty, and only failures independently observed on the
    # local project can satisfy the diagnostic. An additional gap still fails.
    local: list[str] = []
    assert apply_env_credential_findings(bom, root, failures=local, prior_failures={published}) == 1
    assert local == []
    (root / "north").symlink_to(tmp_path / "another")
    assert apply_env_credential_findings(bom, root, failures=local, prior_failures={published}) == 1
    assert local == [generic]


def test_a_quoted_value_that_spans_lines_is_value_text_not_assignments(tmp_path: Path) -> None:
    # dotenv reads a quoted value to its closing quote. A key body line that ends in
    # base64 padding, or any continuation line with "=", is value text, not a key.
    body = ["MIIEvQIBADANBgkqhkiG9w0BAQEFAASC", "Zm9vYmFyQmF6UXV4Q29yZ2VHcmF1bHQ=="]
    (tmp_path / ".env").write_text(
        "\n".join(
            [
                'PRIVATE_KEY="-----BEGIN PRIVATE KEY-----',
                *body,
                '-----END PRIVATE KEY-----"',
                "export NOTE='first line",
                "second=part' # trailing comment",
                "PORT=3000",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    notes = _bom(tmp_path)
    failures: list[str] = []
    assert (
        apply_env_credential_findings(AIBOM(components=[notes]), tmp_path, failures=failures) == 3
    )
    assert [risk.detail for risk in notes.risks] == [
        ".env:1: PRIVATE_KEY holds an unspecified credential.",
        ".env:5: NOTE holds an unspecified credential.",
        ".env:7: PORT holds an unspecified credential.",
    ]
    assert not failures
    rendered = " ".join(risk.detail for risk in notes.risks)
    assert body[1].rstrip("=") not in rendered and "second" not in rendered


def test_the_last_line_of_a_wrapped_value_is_not_exported_as_a_key(tmp_path: Path) -> None:
    # A value wrapped onto two lines ends in a line that reads as "NAME=": one case, short
    # and followed by nothing. It is value text, so no key name is exported for it.
    (tmp_path / ".env").write_text(
        'SEED=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP\nJBSWY3DPEHPK3PX=\nEMPTY=\nQUOTED=""\n',
        encoding="utf-8",
    )
    notes = _bom(tmp_path)
    assert apply_env_credential_findings(AIBOM(components=[notes]), tmp_path) == 4
    assert [risk.detail for risk in notes.risks] == [
        ".env:1: SEED holds an unspecified credential.",
        ".env:2: a key name holds an unspecified credential.",
        ".env:3: a key name holds an unspecified credential.",
        ".env:4: QUOTED holds an unspecified credential.",
    ]


@pytest.mark.parametrize("prefix", ["", "export "])
@pytest.mark.parametrize(
    "comment",
    [" # note", "\t#note", " #", "\v#", "\f#", "\u00a0#", "\u2003#", "\u200b#", "=\u2060 # note"],
)
def test_a_bare_name_followed_only_by_a_comment_is_not_exported_as_a_key(
    tmp_path: Path, prefix: str, comment: str
) -> None:
    # An apparently empty or padded prefix before "#" can expose a wrapped key.
    # A literal "#" at the start of a value still keeps a normal label.
    text = (
        f"SEED=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP\n{prefix}JBSWY3DPEHPK3PX={comment}\n"
        'PAD="="\nPAD2=\'==\'\nPAD3=`=`\nREAL=#not-a-comment\nSPACED= ""\n'
    )
    (tmp_path / ".env").write_text(text, encoding="utf-8")
    notes = _bom(tmp_path)
    assert apply_env_credential_findings(AIBOM(components=[notes]), tmp_path) == 7
    assert [risk.detail for risk in notes.risks] == [
        ".env:1: SEED holds an unspecified credential.",
        ".env:2: a key name holds an unspecified credential.",
        ".env:3: a key name holds an unspecified credential.",
        ".env:4: a key name holds an unspecified credential.",
        ".env:5: a key name holds an unspecified credential.",
        ".env:6: REAL holds an unspecified credential.",
        ".env:7: SPACED holds an unspecified credential.",
    ]


def test_visible_or_quoted_value_before_hash_keeps_its_key_label(tmp_path: Path) -> None:
    # A visible character before the "#", a quoted value, and a "#" that opens the value each
    # read as a value, so their names stay: so does a padding run before a non-ASCII text.
    (tmp_path / ".env").write_text(
        'REAL=value\u200b#text\nQUOTED="\u200b#text"\nPLAIN==#text\nNONASCII==#\u00e9\n'
        "SPACED= x#note\nHASHFIRST=#\u00fc\nQUOTEDBLANK='\u3164'\nBLANKTHENTEXT=\u3164x\n"
        "TEXTTHENBLANK=x\u2800\nCONTROLTHENTEXT=\x01x\n"
    )
    notes = _bom(tmp_path)
    assert apply_env_credential_findings(AIBOM(components=[notes]), tmp_path) == 10
    assert [risk.detail.split(" holds")[0] for risk in notes.risks] == [
        ".env:1: REAL",
        ".env:2: QUOTED",
        ".env:3: PLAIN",
        ".env:4: NONASCII",
        ".env:5: SPACED",
        ".env:6: HASHFIRST",
        ".env:7: QUOTEDBLANK",
        ".env:8: BLANKTHENTEXT",
        ".env:9: TEXTTHENBLANK",
        ".env:10: CONTROLTHENTEXT",
    ]


@pytest.mark.parametrize("prefix", ["", "export "])
@pytest.mark.parametrize(
    "tail",
    [
        "\u200b",
        "=\u200b",
        "\u200b=",
        "\u3164",
        "\uffa0",
        "\u115f",
        "\u1160",
        "\u2800",
        " \u3164",
        "\u00a0\u2800",
        "\u200b\u3164\u2800",
        "=\u2800=",
        "\u3164#",
        "\u2800#",
        "\u2800 # note",
        "\u3164#\u00e9",
        "\x01",
        "\x1b",
        "=\x01#",
    ],
)
def test_a_value_that_shows_as_nothing_withholds_the_label_with_or_without_a_comment(
    tmp_path: Path, prefix: str, tail: str
) -> None:
    # The last line of a wrapped secret reads "JWLODM5Y=" and an invisible character after
    # it, from an editor or a paste, makes the value text to a loader but empty to a reader.
    (tmp_path / ".env").write_text(
        f"SEED=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP\n{prefix}JWLODM5Y={tail}\n", encoding="utf-8"
    )
    notes = _bom(tmp_path)
    assert apply_env_credential_findings(AIBOM(components=[notes]), tmp_path) == 2
    assert [risk.detail for risk in notes.risks] == [
        ".env:1: SEED holds an unspecified credential.",
        ".env:2: a key name holds an unspecified credential.",
    ]


@pytest.mark.parametrize(
    "padding",
    ["\u00a0\u200b", "\u200b\u00a0", "\x0c\u200b", "\u200b\x0c", "\u2003\u2060", "\t\ufeff"],
)
def test_a_space_of_any_kind_and_a_format_character_before_a_hash_withhold_the_label(
    tmp_path: Path, padding: str
) -> None:
    (tmp_path / ".env").write_text(f"FRAG={padding}#note\n", encoding="utf-8")
    notes = _bom(tmp_path)
    assert apply_env_credential_findings(AIBOM(components=[notes]), tmp_path) == 1
    assert [risk.detail for risk in notes.risks] == [
        ".env:1: a key name holds an unspecified credential."
    ]


def test_a_format_character_before_the_first_hash_withholds_the_label_whatever_follows(
    tmp_path: Path,
) -> None:
    # The first "#" decides: a later one, with text between, is no part of the prefix.
    (tmp_path / ".env").write_text("FRAG=\u200b# note # more\n")
    notes = _bom(tmp_path)
    assert apply_env_credential_findings(AIBOM(components=[notes]), tmp_path) == 1
    assert [risk.detail for risk in notes.risks] == [
        ".env:1: a key name holds an unspecified credential."
    ]


def test_a_value_that_starts_with_the_other_quote_stays_on_its_line(tmp_path: Path) -> None:
    (tmp_path / ".env").write_text("MSG='\"hi'\nQUOTE=\"'x\"\nPORT=1\n", encoding="utf-8")
    notes = _bom(tmp_path)
    assert apply_env_credential_findings(AIBOM(components=[notes]), tmp_path) == 3
    assert [risk.detail.split(" holds")[0] for risk in notes.risks] == [
        ".env:1: MSG",
        ".env:2: QUOTE",
        ".env:3: PORT",
    ]


@pytest.mark.parametrize("separator", ["\u2028", "\x85", "\x0c", "\x1e"])
def test_only_newlines_end_an_env_line(tmp_path: Path, separator: str) -> None:
    (tmp_path / ".env").write_text(f"PASSWORD=abc{separator}tailWord=x\r\nPORT=1\r\n")
    notes = _bom(tmp_path)
    assert apply_env_credential_findings(AIBOM(components=[notes]), tmp_path) == 2
    assert [risk.detail for risk in notes.risks] == [
        ".env:1: PASSWORD holds an unspecified credential.",
        ".env:2: PORT holds an unspecified credential.",
    ]


def test_an_unterminated_quoted_value_fails_closed(tmp_path: Path) -> None:
    (tmp_path / ".env").write_text('TOKEN="opened\nbodyLine=value\nPORT=1\n', encoding="utf-8")
    notes = _bom(tmp_path)
    failures: list[str] = []
    assert (
        apply_env_credential_findings(AIBOM(components=[notes]), tmp_path, failures=failures) == 0
    )
    assert notes.risks == []
    assert failures == ["an env file: env file has an unterminated quoted value; not collected"]


def test_a_backtick_value_hides_no_line_and_exports_no_name(tmp_path: Path) -> None:
    # Some loaders read a backtick value to its closing backtick; python-dotenv does not
    # treat a backtick as a quote. Both readings are covered: every assignment-shaped line
    # is a finding, and no key name from the file is exported.
    (tmp_path / ".env").write_text(
        f"NOTE=`first\nprivateBody=padded\nGITHUB_TOKEN={_SAMPLE}\nlast`\nNEXT='ordinary'\n"
    )
    notes = _bom(tmp_path)
    failures: list[str] = []
    assert (
        apply_env_credential_findings(AIBOM(components=[notes]), tmp_path, failures=failures) == 4
    )
    assert failures == []
    assert [risk.detail for risk in notes.risks] == [
        ".env:1: a key name holds an unspecified credential.",
        ".env:2: a key name holds an unspecified credential.",
        ".env:3: a key name holds an openai credential.",
        ".env:5: a key name holds an unspecified credential.",
    ]
    assert "privateBody" not in notes.model_dump_json()


@pytest.mark.parametrize(
    "opener", ["K1='esc\\'", 'K1="esc\\\\"', "K1=`open", "K1=it's", "stray words"]
)
def test_after_a_value_whose_end_is_in_doubt_no_later_line_is_taken_for_value_text(
    tmp_path: Path, opener: str
) -> None:
    # python-dotenv reads K1='esc\' on into the next line, so its quotes pair up
    # differently from here on and it binds the two tokens that K2 seems to span.
    lines = [opener, "K2='open", f"FIRST_TOKEN={_SAMPLE}", f"SECOND_TOKEN={_SAMPLE}", "tail'"]
    (tmp_path / ".env").write_text("\n".join(lines) + "\n", encoding="utf-8")
    notes = _bom(tmp_path)
    failures: list[str] = []
    apply_env_credential_findings(AIBOM(components=[notes]), tmp_path, failures=failures)
    details = [risk.detail for risk in notes.risks]
    assert not failures and _SAMPLE not in " ".join(details)
    assert ".env:3: a key name holds an openai credential." in details
    assert ".env:4: a key name holds an openai credential." in details


# A second line that one loader or a shell reads as part of the first value. The word
# before "=" on it is value text and must not be exported.
_VALUE_READS_ON = {
    "quoted-then-backslash": ("export PASSPHRASE='first'\\", ".envrc"),
    "escaped-single-quote": ("MOTD='Don\\'t share", ".env"),
    "single-quote-ends-in-backslash": ("WIN='C:\\tmp\\'", ".env"),
    "double-quote-then-text": ('GREETING="hello" and', ".env"),
    "unquoted-apostrophe": ("MOTD=Don't share", ".env"),
    "unquoted-command-substitution": ("CERT=$(cat", ".env"),
    "unquoted-here-document": ("CERT=<<EOF", ".env"),
}


@pytest.mark.parametrize("case", sorted(_VALUE_READS_ON))
def test_a_line_after_a_value_that_may_read_on_exports_no_name(tmp_path: Path, case: str) -> None:
    first, name = _VALUE_READS_ON[case]
    (tmp_path / name).write_text(f"{first}\nprivateword=tail'\nPORT=3000\n", encoding="utf-8")
    notes = _bom(tmp_path)
    failures: list[str] = []
    added = apply_env_credential_findings(AIBOM(components=[notes]), tmp_path, failures=failures)
    assert "privateword" not in notes.model_dump_json() + " ".join(failures)
    assert added == 3 and not failures
    assert all(": a key name holds" in risk.detail for risk in notes.risks)


def test_an_unquoted_value_with_paired_quotes_keeps_its_key_names(tmp_path: Path) -> None:
    (tmp_path / ".env").write_text(
        'FEATURE_FLAGS={"beta": true}\nALLOWED_ORIGINS=["http://localhost:3000"]\nPORT=1\n',
        encoding="utf-8",
    )
    notes = _bom(tmp_path)
    assert apply_env_credential_findings(AIBOM(components=[notes]), tmp_path) == 3
    assert [risk.detail.split(" holds")[0] for risk in notes.risks] == [
        ".env:1: FEATURE_FLAGS",
        ".env:2: ALLOWED_ORIGINS",
        ".env:3: PORT",
    ]


@pytest.mark.parametrize(
    "key",
    ["JBSWY3DPEHPK3PXPMFRGGZDF", "c0ffee1234deadbeef5678aa", "INTERNATIONALIZATION_KEYS"],
)
def test_a_name_with_a_word_longer_than_fifteen_characters_is_not_exported(
    tmp_path: Path, key: str
) -> None:
    (tmp_path / ".env").write_text(f"{key}=owner\nAWS_SECRET_ACCESS_KEY=x\n", encoding="utf-8")
    notes = _bom(tmp_path)
    assert apply_env_credential_findings(AIBOM(components=[notes]), tmp_path) == 2
    assert [risk.detail.split(" holds")[0] for risk in notes.risks] == [
        ".env:1: a key name",
        ".env:2: AWS_SECRET_ACCESS_KEY",
    ]


def test_store_assignments_never_use_fingerprint_matching(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / ".env").write_text("MODE=ordinary\n")
    notes = _bom(tmp_path)

    def unexpected(*args: object, **kwargs: object) -> bool:
        pytest.fail("store assignment reached fingerprint matching")

    monkeypatch.setattr(env_credentials, "credential_suppressed", unexpected)
    assert apply_env_credential_findings(AIBOM(components=[notes]), tmp_path) == 1


# Value text an unquoted multi-line value puts before "=", each with its neighbours.
_UNQUOTED_SPANS = {
    "pem": (
        ".env",
        [
            "APP_ENV=prod",
            "JWT_PRIVATE_KEY=-----BEGIN PRIVATE KEY-----",
            "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7",
            "privateTailBytes0123==",
            "-----END PRIVATE KEY-----",
            "DEBUG=false",
        ],
        ["privateTailBytes0123", "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7"],
    ),
    "two-line-base64": (
        ".env",
        ["SESSION_SECRET=QUJDREVGR0hJSktM", "Tk9QUVJTVFVWV1hZWg=="],
        ["Tk9QUVJTVFVWV1hZWg"],
    ),
    "two-line-base32": (
        ".env",
        ["TOTP_SEED=JBSWY3DPEHPK3PXP", "MFRGGZDFMZTWQ2LK===="],
        ["MFRGGZDFMZTWQ2LK"],
    ),
    "backslash": (
        ".env",
        ["PASSPHRASE=first\\", "secondhalf=tail", "PORT=1"],
        ["secondhalf"],
    ),
    "heredoc": (
        ".envrc",
        ["export CERT=$(cat <<EOF", "bodyline=continues", "EOF", ")", "export PORT=1"],
        ["bodyline"],
    ),
    "yaml-block": (
        ".env.yaml",
        ["TLS_KEY: |", "  blockscalar=continues", "PORT=1"],
        ["blockscalar"],
    ),
}


@pytest.mark.parametrize("case", sorted(_UNQUOTED_SPANS))
def test_value_text_before_an_equals_sign_is_never_exported_as_a_key(
    tmp_path: Path, case: str
) -> None:
    name, lines, private = _UNQUOTED_SPANS[case]
    (tmp_path / name).write_text("\n".join(lines) + "\n", encoding="utf-8")
    notes = _bom(tmp_path)
    failures: list[str] = []
    added = apply_env_credential_findings(AIBOM(components=[notes]), tmp_path, failures=failures)
    exported = AIBOM(components=[notes]).model_dump_json() + " ".join(failures)
    assert not [text for text in private if text in exported]
    # The assignment that opens the value is still a finding, by location.
    assert added >= 1 and not failures


def test_one_line_that_is_not_an_assignment_withholds_every_key_name(tmp_path: Path) -> None:
    (tmp_path / ".env").write_text("API_TOKEN=abc\nstray words\nPORT=1\n", encoding="utf-8")
    notes = _bom(tmp_path)
    assert apply_env_credential_findings(AIBOM(components=[notes]), tmp_path) == 2
    assert [risk.detail for risk in notes.risks] == [
        ".env:1: a key name holds an unspecified credential.",
        ".env:3: a key name holds an unspecified credential.",
    ]


@pytest.mark.parametrize("key", ["nodeEnv", "Tk9QUVJTVFVWV1hZWg", "A" * 65])
def test_only_a_name_in_one_case_and_of_ordinary_length_is_exported(
    tmp_path: Path, key: str
) -> None:
    (tmp_path / ".env").write_text(f"{key}=value\nlower_name=x\nUPPER_NAME=y\n", encoding="utf-8")
    notes = _bom(tmp_path)
    assert apply_env_credential_findings(AIBOM(components=[notes]), tmp_path) == 3
    assert [risk.detail.split(" holds")[0] for risk in notes.risks] == [
        ".env:1: a key name",
        ".env:2: lower_name",
        ".env:3: UPPER_NAME",
    ]


@pytest.mark.parametrize("quote", ['"', "`"])
@pytest.mark.parametrize("name", [".env", ".env.example"])
def test_a_credential_after_a_quote_that_closes_mid_line_is_still_reported(
    tmp_path: Path, quote: str, name: str
) -> None:
    # A backslash before the closing quote keeps the value open; some loaders end it on
    # its own line instead. The next assignment must not vanish into the value.
    (tmp_path / name).write_text(
        f"WIN_PATH={quote}C:\\Users\\app\\{quote}\nOPENAI_API_KEY={quote}{_SAMPLE}{quote}\nPORT=3000\n",
        encoding="utf-8",
    )
    notes = _bom(tmp_path)
    failures: list[str] = []
    apply_env_credential_findings(AIBOM(components=[notes]), tmp_path, failures=failures)
    details = [risk.detail for risk in notes.risks]
    assert not failures
    assert _SAMPLE not in " ".join(details)
    if name == ".env":
        assert details == [
            ".env:1: a key name holds an unspecified credential.",
            ".env:2: a key name holds an openai credential.",
            ".env:3: a key name holds an unspecified credential.",
        ]
    else:
        assert details == [".env.example:2: a vendor token shape is committed (value unbound)."]


def test_many_quotes_that_close_mid_line_are_read_in_linear_time(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    lines = [f'KEY_{number}="open' for number in range(30)] + ['" trailing words']
    (tmp_path / ".env").write_text("\n".join(lines) + "\n", encoding="utf-8")
    calls = 0
    original = env_credentials._quote_end

    def counted(text: str, quote: str, start: int = 0) -> int | None:
        nonlocal calls
        calls += 1
        return original(text, quote, start)

    monkeypatch.setattr(env_credentials, "_quote_end", counted)
    notes = _bom(tmp_path)
    failures: list[str] = []
    added = apply_env_credential_findings(AIBOM(components=[notes]), tmp_path, failures=failures)
    assert added == 30 and not failures
    # One forward search for the first open quote, then one check per later line.
    assert calls <= 3 * len(lines)


_GHP = "ghp_" + "Q7rT2kLm9xVb4nWc8yZd3fGh6jKp1sAe5uIo"


def _details(tmp_path: Path, files: dict[str, str], notes: PromptComponent | None = None):
    for name, text in files.items():
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_text(text, encoding="utf-8")
    notes = notes or _bom(tmp_path)
    failures: list[str] = []
    apply_env_credential_findings(AIBOM(components=[notes]), tmp_path, failures=failures)
    return [risk.detail for risk in notes.risks], failures


@pytest.mark.parametrize("earlier", ["sk-" + "a" * 20, "sk-proj-short"])
def test_a_shape_that_is_not_a_token_does_not_hide_a_later_token(
    tmp_path: Path, earlier: str
) -> None:
    details, failures = _details(tmp_path, {".env.example": f'KEY="{earlier}, {_GHP}"\n'})
    assert details == [".env.example:1: a vendor token shape is committed (value unbound)."]
    assert not failures


def test_an_allowlisted_token_does_not_hide_a_later_token_on_its_line(tmp_path: Path) -> None:
    import hashlib

    from nexus_symbiote.credential_allowlist import (
        CredentialAllowlist,
        credential_allowlist_usage,
    )
    from nexus_symbiote.scanners.mcp_credentials import normalize_credential

    reviewed = hashlib.sha256(normalize_credential(_SAMPLE).encode()).hexdigest()
    allow = CredentialAllowlist.model_validate(
        {"allow": [{"fingerprint": reviewed, "reason": "Reviewed sample."}]}
    )
    (tmp_path / ".env.example").write_text(f'KEY="{_SAMPLE} {_GHP}"\n', encoding="utf-8")
    notes = _bom(tmp_path)
    with bind_credential_allowlist(allow):
        assert apply_env_credential_findings(AIBOM(components=[notes]), tmp_path) == 1
        usage = credential_allowlist_usage("operator")
    assert usage == [
        "operator credential allowlist entry 1 (fingerprint): "
        "suppressed 1 distinct vendor token(s) in 1 file(s)"
    ]


def test_a_token_after_a_word_is_still_a_token(tmp_path: Path) -> None:
    # Removing every space first glued "Bearer" to the token, which then had no boundary.
    details, _ = _details(
        tmp_path,
        {".env.example": f'AUTH_HEADER="Bearer {_SAMPLE}"\n', ".env": f"AUTH=Bearer {_SAMPLE}\n"},
    )
    assert details == [
        ".env:1: AUTH holds an openai credential.",
        ".env.example:1: a vendor token shape is committed (value unbound).",
    ]


def test_a_byte_order_mark_is_not_part_of_the_first_line(tmp_path: Path) -> None:
    details, _ = _details(tmp_path, {".env": "\ufeff# API_KEY=placeholder\nPORT=3000\n"})
    assert details == [".env:2: PORT holds an unspecified credential."]
    details, _ = _details(tmp_path, {".env": f"\ufeffAPI_KEY={_GHP}\n"})
    assert details == [".env:1: API_KEY holds a github credential."]


def test_an_imported_component_never_records_an_env_finding(tmp_path: Path) -> None:
    from nexus_symbiote.core.collection import IMPORTED_MODE
    from nexus_symbiote.core.models import AgentComponent

    imported = AgentComponent(bom_ref="a:imported", name="reported", autonomy_level=None)
    imported.properties["collection_mode"] = IMPORTED_MODE
    (tmp_path / ".env").write_text(f"API_KEY={_GHP}\n", encoding="utf-8")
    failures: list[str] = []
    added = apply_env_credential_findings(AIBOM(components=[imported]), tmp_path, failures=failures)
    assert added == 0 and not imported.risks
    assert failures == ["an env file: env credential has no component to record it"]

    notes = _bom(tmp_path)
    assert apply_env_credential_findings(AIBOM(components=[imported, notes]), tmp_path) == 1
    assert not imported.risks and len(notes.risks) == 1


def test_value_text_of_a_value_read_line_by_line_is_never_shown_as_a_label(
    tmp_path: Path,
) -> None:
    # The quote closes mid-line, so the reader goes back and reads each line on its own.
    fragment = "Zq8RmVx2LpTn5WcK7yBd"
    details, _ = _details(
        tmp_path,
        {".env": f'A="{fragment}\nB=1" trailing\n', f"cfg/.env.{fragment}": "X=1\n"},
    )
    assert details and all(fragment not in detail for detail in details)
    assert any(detail.startswith("an env file:1: ") for detail in details)


@pytest.mark.parametrize(
    ("files", "expected"),
    [
        ({"docs/.env.example": "# clean\nAPI_KEY=placeholder\n"}, "unused"),
        (
            {"docs/.env.example": f"API_KEY={_GHP}\nOTHER={_SAMPLE}\n"},
            "suppressed 2 distinct vendor token(s) in 1 file(s)",
        ),
        ({"docs/.env": "API_KEY=1\nPORT=2\n"}, "suppressed 1 env file(s)"),
        ({"docs/.env": "# nothing assigned\n"}, "unused"),
    ],
)
def test_a_path_entry_is_recorded_only_for_findings_it_withheld(
    tmp_path: Path, files: dict[str, str], expected: str
) -> None:
    from nexus_symbiote.credential_allowlist import (
        CredentialAllowlist,
        credential_allowlist_usage,
    )

    allow = CredentialAllowlist.model_validate(
        {"allow": [{"path": "docs/**", "reason": "Documentation samples."}]}
    )
    with bind_credential_allowlist(allow):
        details, failures = _details(tmp_path, files)
        usage = credential_allowlist_usage("operator")
    assert details == [] and not failures
    assert usage == [f'operator credential allowlist entry 1 (path "docs/**"): {expected}']


@pytest.mark.parametrize("opening", ['BAD KEY="', '="', 'A#B="', "'K'X=\"", 'export A B="'])
def test_a_line_whose_key_dotenv_refuses_opens_no_value_over_later_lines(
    tmp_path: Path, opening: str
) -> None:
    # python-dotenv refuses line 1 and binds lines 2 and 3; a shell may read the quote on.
    text = f'{opening}start\nDB_PASSWORD=hunter2hunter2\nGITHUB_TOKEN={_GHP}\n"\n'
    details, failures = _details(tmp_path, {".env": text})
    assert not failures
    assert {detail.split(": ", 1)[0] for detail in details} >= {".env:2", ".env:3"}
    assert all("a key name holds" in detail for detail in details)


def test_a_token_after_a_decoy_shape_in_a_template_value_is_reported(tmp_path: Path) -> None:
    text = f'SAMPLE_CONFIG="sk-replace_with_your_own_key_here\nGITHUB_TOKEN={_GHP}\n"\n'
    details, failures = _details(tmp_path, {".env.example": text})
    # Reported on the line that holds it, inside the value.
    assert details == [".env.example:2: a vendor token shape is committed (value unbound)."]
    assert not failures


@pytest.mark.parametrize(
    ("first", "closer"),
    [
        # With its closer on the next line, dash and bash both read that line as part of
        # the same word, so its text before "=" is value text, not a name.
        ("export PASSPHRASE='first'#\\", ""),  # "#" right after a closing quote
        ("export PASSPHRASE=first\xa0#\\", ""),  # a no-break space starts no comment
        ("export PASSPHRASE=first\x0c#'", "'"),  # nor does a form feed
        ("export PASSPHRASE=x\\'y'", "'"),  # an escaped quote, then one left open
        ('export PASSPHRASE="first"#\'', "'"),  # a quote opened after a closing quote
        ("export PASSPHRASE=$'a\\'b'c'", "'"),  # bash reads on; dash refuses the line
        ("export PASSPHRASE=${PASSPHRASE:-first", "}"),  # a parameter expansion left open
        ('export PASSPHRASE="$(printf "%s" first', ')"'),  # a substitution in quotes
    ],
)
def test_text_a_shell_reads_as_value_is_never_exported_as_a_key(
    tmp_path: Path, first: str, closer: str
) -> None:
    text = f"{first}\nsecondhalf_of_passphrase=tail{closer}\nexport PORT=1\n"
    details, failures = _details(tmp_path, {".envrc": text})
    assert not failures and details
    assert not [detail for detail in details if "secondhalf" in detail]
    assert all("a key name holds" in detail for detail in details)


def test_a_lone_carriage_return_withholds_every_key_name(tmp_path: Path) -> None:
    # dotenv loaders end a line at a lone CR; a shell keeps it inside the value.
    details, failures = _details(tmp_path, {".env": "A=first\rsecondhalf=tail\nPORT=1\n"})
    assert not failures and details
    assert all("a key name holds" in detail for detail in details)


@pytest.mark.parametrize(
    "value",
    ["paired'quotes'here", 'a"b"c', "${HOST}:8080", '"http://${HOST}:8080"', "'a b' # note"],
)
def test_a_value_every_reader_ends_on_its_line_keeps_its_key_name(
    tmp_path: Path, value: str
) -> None:
    details, failures = _details(tmp_path, {".env": f"SERVICE_URL={value}\nPORT=1\n"})
    assert not failures
    assert details == [
        ".env:1: SERVICE_URL holds an unspecified credential.",
        ".env:2: PORT holds an unspecified credential.",
    ]


def test_an_operator_key_that_cannot_bind_a_template_is_a_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("NEXUS_SYMBIOTE_SOURCE_BINDING_KEY", "short")
    details, failures = _details(tmp_path, {".env.example": f"OPENAI_API_KEY={_SAMPLE}\n"})
    # Any failure withholds the collector's labels; the finding itself stays.
    assert details == ["an env file:1: a vendor token shape is committed (value unbound)."]
    assert len(failures) == 1 and "NEXUS_SYMBIOTE_SOURCE_BINDING_KEY" in failures[0]
    assert "short" not in failures[0]


def _line_of(text: str, needle: str) -> int:
    # The reader ends a line where python-dotenv does, at a lone carriage return too.
    import io

    lines = [line.removesuffix("\n") for line in io.StringIO(text, newline=None)]
    return next(number for number, line in enumerate(lines, 1) if needle in line)


# Each of these, before a multi-line value, makes the reader take the file line by line.
_LINE_BY_LINE_HEADS = [
    "# owner" + chr(13) + "platform",  # a lone carriage return
    # Values a path holds withhold it, so these are letters ".env.example" does not hold.
    'BAD KEY="q"',  # a key python-dotenv refuses
    "=q",  # an empty key
    'NAME="svc"#main',  # "#" right after a closing quote
    "LEVEL=debug" + chr(0xA0) + "# verbose",  # a no-break space before "#"
    "URL=${BASE:-http",  # an expansion left open
    "export DEBUG",  # a line that assigns nothing
]


@pytest.mark.parametrize("head", [None, *_LINE_BY_LINE_HEADS])
def test_a_template_token_on_its_own_line_inside_a_value_is_reported(
    tmp_path: Path, head: str | None
) -> None:
    # python-dotenv binds the token inside SERVICE_ACCOUNT in every case.
    blob = 'SERVICE_ACCOUNT=\'{\n  "type": "service_account",\n' + f'  "token": "{_GHP}"\n' + "}'\n"
    text = blob if head is None else f"{head}\n{blob}"
    details, failures = _details(tmp_path, {".env.example": text})
    line = _line_of(text, _GHP)
    assert details == [f".env.example:{line}: a vendor token shape is committed (value unbound)."]
    assert not failures


@pytest.mark.parametrize("head", [None, 'NAME="svc"#main'])
def test_a_template_token_wrapped_inside_a_value_is_reported(
    tmp_path: Path, head: str | None
) -> None:
    blob = f'CERT="{_GHP[:20]}\n{_GHP[20:]}"\n'
    text = blob if head is None else f"{head}\n{blob}"
    details, failures = _details(tmp_path, {".env.example": text})
    line = _line_of(text, "CERT=")
    assert details == [f".env.example:{line}: a vendor token shape is committed (value unbound)."]
    assert not failures


@pytest.mark.parametrize(
    "line",
    [
        f"# GITHUB_TOKEN={_GHP}",  # a comment
        f"{_GHP}=1",  # the key position
        f'TOKENS="first\\n{_GHP}"',  # after an escape python-dotenv decodes
        "TOKEN=x" + chr(0x200B) + _GHP,  # after a zero-width space
        f"NOTE='quote: \\' # {_GHP}'",  # after an escaped quote and " #"
    ],
)
def test_a_template_token_anywhere_on_a_line_is_reported(tmp_path: Path, line: str) -> None:
    details, failures = _details(tmp_path, {".env.example": f"{line}\n"})
    assert details == [".env.example:1: a vendor token shape is committed (value unbound)."]
    assert not failures


def test_an_allowlisted_sample_before_an_escape_does_not_hide_a_token(tmp_path: Path) -> None:
    import hashlib

    from nexus_symbiote.credential_allowlist import CredentialAllowlist
    from nexus_symbiote.scanners.mcp_credentials import normalize_credential

    reviewed = hashlib.sha256(normalize_credential(_SAMPLE).encode()).hexdigest()
    allow = CredentialAllowlist.model_validate(
        {"allow": [{"fingerprint": reviewed, "reason": "Reviewed sample."}]}
    )
    with bind_credential_allowlist(allow):
        details, failures = _details(tmp_path, {".env.example": f'T="{_SAMPLE}\\n{_GHP}"\n'})
    assert details == [".env.example:1: a vendor token shape is committed (value unbound)."]
    assert not failures


@pytest.mark.parametrize(
    "text",
    [
        "K=$'a\\''\nLEAK_ONE=v@1\n# '\n",  # dash reads "$" and a single quote
        "K=${X:-'}'\nLEAK_ONE=v@1\n# }\n",  # a quote inside an expansion
        'K="$(echo \')"\nLEAK_ONE=v@1\n# \')"\n',  # a quote inside a substitution
        'x"=1\nLEAK_ONE=v@1\n# "\n',  # a key a shell takes for a word
        "K=(\nLEAK_ONE=v@1\nX=1)\n",  # a bash array
        "K=$[1+\nLEAK_ONE=v@1\nX=1]\n",  # bash arithmetic
        "K=$" + chr(0) + "{X:-\nLEAK_ONE=v@1\n# }\n",  # a NUL, which the shells delete
        "export" + chr(0x0B) + "LEAK_ONE=v@1\n",  # a vertical tab is no separator
    ],
)
def test_text_a_shell_may_read_on_is_not_exported_as_a_key(tmp_path: Path, text: str) -> None:
    details, failures = _details(tmp_path, {".envrc": text})
    assert not failures and details
    assert not [detail for detail in details if "LEAK_ONE" in detail]


def test_a_key_holding_an_interpolated_default_is_withheld(tmp_path: Path) -> None:
    # python-dotenv gives DB_NAME the value ORDERS, which ORDERS_HOST holds.
    details, failures = _details(
        tmp_path, {".env": "DB_NAME=${DB_NAME:-ORDERS}\nORDERS_HOST=db.internal\n"}
    )
    assert not failures
    assert details == [
        ".env:1: DB_NAME holds an unspecified credential.",
        ".env:2: a key name holds an unspecified credential.",
    ]


@pytest.mark.parametrize("line", [f"# GITHUB_TOKEN={_GHP}", f"for X in {_GHP}; do :; done"])
def test_a_vendor_shape_on_a_store_line_that_assigns_nothing_is_reported(
    tmp_path: Path, line: str
) -> None:
    details, failures = _details(tmp_path, {".env": f"{line}\nPORT=1\n"})
    assert not failures
    assert details[0] == ".env:1: a key name holds a github credential."
    assert _GHP not in " ".join(details)


def test_a_store_names_the_vendor_of_a_token_after_an_escape(tmp_path: Path) -> None:
    details, failures = _details(tmp_path, {".env": f'TOKENS="first\\n{_GHP}"\n'})
    assert details == [".env:1: TOKENS holds a github credential."] and not failures


@pytest.mark.parametrize("cut", [5, 12])
def test_a_token_wrapped_inside_a_template_value_is_one_finding(tmp_path: Path, cut: int) -> None:
    # The part after the wrap holds a JWT-shaped tail of its own, which is the same token.
    jwt = "eyJ" + ("A1b2" * 6) + "." + "eyJ" + ("C3d4" * 6) + "." + ("E5f6" * 11)
    details, failures = _details(tmp_path, {".env.example": f'TOKEN="{jwt[:cut]}\n{jwt[cut:]}"\n'})
    assert details == [".env.example:1: a vendor token shape is committed (value unbound)."]
    assert not failures


def test_an_anthropic_key_is_named_as_one(tmp_path: Path) -> None:
    token = "sk-ant-api03-" + ("Ab3d" * 23) + "AbcAA"
    details, failures = _details(tmp_path, {".env": f"ANTHROPIC_API_KEY={token}\n"})
    assert details == [".env:1: ANTHROPIC_API_KEY holds an anthropic credential."] and not failures


@pytest.mark.parametrize(
    "text", ["A=first\r\r\nPORT=1\n", "A=first \r\nPORT=1\r", "A=x\r\t\nPORT=1\n"]
)
def test_a_carriage_return_before_a_line_feed_keeps_key_names(tmp_path: Path, text: str) -> None:
    # Every reader agrees on these keys; only text after a carriage return is in doubt.
    details, failures = _details(tmp_path, {".env": text})
    assert not failures
    port = _line_of(text, "PORT")
    assert [detail.split(" holds")[0] for detail in details] == [".env:1: A", f".env:{port}: PORT"]


@pytest.mark.parametrize("line", ['KEY="ORDERS"#owner', "KEY=ORDERS" + chr(0xA0) + "# owner"])
def test_python_dotenvs_reading_of_a_value_withholds_the_names_that_hold_it(
    tmp_path: Path, line: str
) -> None:
    # python-dotenv gives KEY the value ORDERS here, so another file's ORDERS_HOST holds it.
    details, failures = _details(
        tmp_path, {"a/.env": f"{line}\n", "b/.env": "ORDERS_HOST=db.internal\n"}
    )
    assert not failures
    assert "b/.env:1: a key name holds an unspecified credential." in details


# The items #472's last review (7256918895) left open, and #449's review finding 4.


def _ghp(index: int) -> str:
    return f"ghp_{index:02d}" + "Q7rT2kLm9xVb4nWc8yZd3fGh6jKp1sAe5u"


def _fingerprint_allowlist(token: str) -> CredentialAllowlist:
    digest = hashlib.sha256(normalize_credential(token).encode()).hexdigest()
    return CredentialAllowlist.model_validate(
        {"allow": [{"fingerprint": digest, "reason": "Reviewed sample."}]}
    )


def test_an_allowlisted_token_after_a_finding_on_its_line_is_counted_as_used(
    tmp_path: Path,
) -> None:
    # The first unsuppressed token once ended the line, so the list was never asked about
    # the second one and reported its entry as unused.
    (tmp_path / ".env.example").write_text(f'KEYS="{_GHP} {_SAMPLE}"\n', encoding="utf-8")
    notes = _bom(tmp_path)
    with bind_credential_allowlist(_fingerprint_allowlist(_SAMPLE)):
        assert apply_env_credential_findings(AIBOM(components=[notes]), tmp_path) == 1
        usage = credential_allowlist_usage("operator")
    assert usage == [
        "operator credential allowlist entry 1 (fingerprint): "
        "suppressed 1 distinct vendor token(s) in 1 file(s)"
    ]


def test_each_template_token_on_a_line_is_bound_on_its_own(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("NEXUS_SYMBIOTE_SOURCE_BINDING_KEY", "k" * 32)
    details, failures = _details(tmp_path, {".env.example": f'KEYS="{_ghp(1)} {_ghp(2)}"\n'})
    assert not failures
    assert len(details) == 2 and len(set(details)) == 2
    assert all(
        detail.startswith(".env.example:1: a vendor token shape is committed (")
        for detail in details
    )
    # A token that repeats on the line is one finding.
    again, _ = _details(tmp_path / "again", {".env.example": f'KEYS="{_ghp(1)} {_ghp(1)}"\n'})
    assert len(again) == 1


def test_more_tokens_on_one_template_line_than_the_bound_fail_closed(tmp_path: Path) -> None:
    many = " ".join(_ghp(index) for index in range(33))
    details, failures = _details(tmp_path, {".env.example": f'KEYS="{many}"\n'})
    assert details == []
    assert failures == ["an env file: more than 32 env credentials; not collected"]
    # Suppressed shapes count toward the bound too, as in source files.
    with bind_credential_allowlist(_fingerprint_allowlist(_ghp(0))):
        _, failures = _details(tmp_path, {})
    assert failures == ["an env file: more than 32 env credentials; not collected"]


@pytest.mark.parametrize("quote", ['"', "'"])
def test_a_hash_inside_quotes_in_an_unquoted_store_value_is_value_text(
    tmp_path: Path, quote: str
) -> None:
    # A shell reads ' # ' inside quotes as value text: the token is part of API_KEY.
    token = "sk-proj-" + "Ab12Cd34Ef56Gh78Ij90Kl12Mn34Op56Qr78"
    line = f"API_KEY=prefix{quote} # {token}{quote}\n"
    details, failures = _details(tmp_path, {".env": line})
    assert details == [".env:1: API_KEY holds an openai credential."]
    assert not failures
    # Outside quotes the same text is a comment, as before.
    plain, _ = _details(tmp_path / "plain", {".env": f"API_KEY=prefix # {token}\n"})
    assert plain == [".env:1: API_KEY holds an unspecified credential."]


def _path_allowlist(path: str) -> CredentialAllowlist:
    return CredentialAllowlist.model_validate(
        {"allow": [{"path": path, "reason": "Encrypted store, reviewed."}]}
    )


@pytest.mark.parametrize(
    ("content", "reason"),
    [
        (b"\x85\x02\x0c\x03\xff\xfe" * 16, "env credentials were not read (not UTF-8)"),
        (b"A=1\n" + b"x" * 9_000 + b"\n", "env file exceeds the line bound; not collected"),
    ],
)
def test_a_store_a_path_entry_names_is_no_failure_when_it_cannot_be_read(
    tmp_path: Path, content: bytes, reason: str
) -> None:
    (tmp_path / ".env.gpg").write_bytes(content)
    with bind_credential_allowlist(_path_allowlist(".env.gpg")):
        details, failures = _details(tmp_path, {".env": "PORT=1\n"})
        usage = credential_allowlist_usage("operator")
    assert failures == []
    assert usage == [
        'operator credential allowlist entry 1 (path ".env.gpg"): suppressed 1 env file(s)'
    ]
    # Its values are unknown, so no other file's path or key name is shown.
    assert details == ["an env file:1: a key name holds an unspecified credential."]
    # Without the entry the store is a failure, as before.
    _, failures = _details(tmp_path, {})
    assert failures == [f"an env file: {reason}"]


def test_a_template_a_path_entry_names_still_fails_when_it_cannot_be_read(
    tmp_path: Path,
) -> None:
    # A template's tokens are fingerprinted, so it is read; only a store is skipped by path.
    (tmp_path / ".env.example").write_bytes(b"\xff\xfe" * 8)
    with bind_credential_allowlist(_path_allowlist(".env.example")):
        _, failures = _details(tmp_path, {})
    assert failures == ["an env file: env credentials were not read (not UTF-8)"]


# Antigravity's review 7331884341 of #472: M1 to M3, L1 and L2, and a second quadratic found
# while fixing M3. Each case fails on 1a2f58a8.


def _wrapped_pair(prefix: str, body: str, cut: int) -> tuple[str, str]:
    return prefix + body[:cut], body[cut:]


_HF_BODY = "aBcDeFgHiJkLmNoPqRsTuVwXyZaBcDeFgH"  # hf_ then 34 letters: every piece is letters
_SPLIT_TOKEN = "ghp_" + "aB3dE6gH9jK2mN5pQ8sT1vW4yZ7cF0xYxYxY"  # noqa: S105 - synthetic
_GH_BODY = _GHP[4:]


@pytest.mark.parametrize("key", ["HF_TOKEN", "CERT", "x", "Mixed_Case"])
@pytest.mark.parametrize("cut", [1, 13, 33])
def test_a_wrapped_token_whose_pieces_are_letters_is_found_under_any_key(
    tmp_path: Path, key: str, cut: int
) -> None:
    # A word that only closes a quoted value joins the token before it when a credential
    # name is assigned that value; a .env value written across lines is read that way,
    # whatever its key. #449 found these and #472 did not.
    head, tail = _wrapped_pair("hf_", _HF_BODY, cut)
    details, failures = _details(tmp_path, {".env.example": f'{key}="{head}\n{tail}"\n'})
    assert details == [".env.example:1: a vendor token shape is committed (value unbound)."]
    assert not failures


def test_a_wrapped_token_with_a_letters_tail_is_found_in_single_quotes(tmp_path: Path) -> None:
    head, tail = _wrapped_pair("sk-proj-", "12345678abcdefghijklmnop", 8)
    details, _ = _details(tmp_path, {".env.example": f"OPENAI_API_KEY='{head}\n{tail}'\n"})
    assert details == [".env.example:1: a vendor token shape is committed (value unbound)."]


@pytest.mark.parametrize(
    "opener",
    [
        'BAD KEY="open',  # a key no loader binds, with a quote that pairs with the next one
        'CMD=`"',  # a backtick, which python-dotenv does not read as a quote
        "BAD KEY='qz",  # a different quote, and one that never closes
        'NOTE="qz',  # a value that really closes on the next line
    ],
)
def test_a_line_that_pairs_a_quote_wrongly_does_not_hide_a_later_wrapped_value(
    tmp_path: Path, opener: str
) -> None:
    head, tail = _wrapped_pair("ghp_", _GH_BODY, 20)
    text = f'{opener}\nCERT="{head}\n{tail}"\n'
    details, failures = _details(tmp_path, {".env.example": text})
    assert details == [".env.example:2: a vendor token shape is committed (value unbound)."]
    assert not failures


def test_a_quote_that_never_closes_does_not_name_a_wrapped_token_twice(tmp_path: Path) -> None:
    # The single quote on line 1 never closes, so its span covers the value after it; the
    # token is named once, at the value that holds it.
    head, tail = _wrapped_pair("ghp_", _GH_BODY, 20)
    text = f'BAD KEY=\'qz\nCERT="{head}\n{tail}"\n'
    details, failures = _details(tmp_path, {".env.example": text})
    assert details == [".env.example:2: a vendor token shape is committed (value unbound)."]
    assert not failures


def test_a_quote_that_never_closes_still_fails_the_file_closed_for_a_plain_key(
    tmp_path: Path,
) -> None:
    # Unchanged: a value no loader could close is a collection failure, not a silent pass.
    details, failures = _details(tmp_path, {".env.example": "A='qz\nB=1\n"})
    assert details == []
    assert failures == ["an env file: env file has an unterminated quoted value; not collected"]


@pytest.mark.parametrize("quote", ['"', "'"])
@pytest.mark.parametrize("pieces", [3, 4])
def test_a_token_wrapped_over_more_than_two_lines_of_a_quoted_value_is_found(
    tmp_path: Path, quote: str, pieces: int
) -> None:
    # The source reader joins across one line break at most. A span is also read with its
    # breaks made spaces, which that reader joins across inside a quoted value, as it does
    # on one line. #472's 9f935650 found these and 1a2f58a8 did not.
    token = _SPLIT_TOKEN
    cuts = [0, 16, 29, 34, len(token)] if pieces == 4 else [0, 16, 29, len(token)]
    parts = [token[a:b] for a, b in zip(cuts, cuts[1:], strict=False)]
    text = f"A={quote}" + "\n".join(parts) + f"{quote}\n"
    details, failures = _details(tmp_path, {".env.example": text})
    assert details == [".env.example:1: a vendor token shape is committed (value unbound)."]
    assert not failures
    # CRLF ends the same lines.
    crlf, _ = _details(tmp_path / "crlf", {".env.example": text.replace("\n", "\r\n")})
    assert crlf == details


def test_two_tokens_on_two_lines_of_one_quoted_value_stay_two_findings(tmp_path: Path) -> None:
    # Reading the lines as one must not merge neighbours into a token that is neither.
    first, second = (
        "sk-proj-" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4",
        "sk-proj-" + "Z9y8X7w6V5u4T3s2R1q0P9o8N7m6",
    )
    text = f'K="{_ghp(1)}\n{_ghp(2)}\n{first}\n{second}"\n'
    details, failures = _details(tmp_path, {".env.example": text})
    assert len(details) == 4 and not failures


def test_a_space_split_token_in_a_template_follows_the_source_rule(tmp_path: Path) -> None:
    # A space joins a token inside a quoted value or one assigned to a credential name, as in
    # source files. In a plain value it does not: reading it so would find "sk-" and the
    # words after it in prose. A decision, recorded in docs/credential-allowlist.md.
    token = _SPLIT_TOKEN
    split = f"{token[:16]} {token[16:]}"
    for text, found in (
        (f"GITHUB_TOKEN={split}\n", 1),
        (f'NOTE="{split}"\n', 1),
        (f"NOTE={split}\n", 0),
        (f"# {split}\n", 0),
    ):
        details, failures = _details(tmp_path / str(abs(hash(text))), {".env.example": text})
        assert (len(details), failures) == (found, []), text


def test_a_store_larger_than_the_bound_named_by_a_path_entry_is_no_failure(tmp_path: Path) -> None:
    (tmp_path / ".env.big").write_text("A=1\n" * 262_200, encoding="utf-8")
    assert (tmp_path / ".env.big").stat().st_size > env_credentials.MAX_ENV_BYTES
    _, failures = _details(tmp_path, {".env": "PORT=1\n"})
    assert failures == [
        f"an env file: env file exceeds {env_credentials.MAX_ENV_BYTES} bytes; not collected"
    ]
    with bind_credential_allowlist(_path_allowlist(".env.big")):
        _, failures = _details(tmp_path, {})
        usage = credential_allowlist_usage("operator")
    assert failures == []
    assert usage == [
        'operator credential allowlist entry 1 (path ".env.big"): suppressed 1 env file(s)'
    ]


def test_a_line_with_several_quoted_values_reads_each_one_that_runs_on(tmp_path: Path) -> None:
    head, tail = _wrapped_pair("ghp_", _GH_BODY, 20)
    text = f'A="x" B=\'y\' CERT="{head}\n{tail}"\n'
    details, failures = _details(tmp_path, {".env.example": text})
    assert details == [".env.example:1: a vendor token shape is committed (value unbound)."]
    assert not failures


def test_a_line_that_closes_one_value_and_opens_the_next_reads_both(tmp_path: Path) -> None:
    first, second = _ghp(1), _ghp(2)
    text = f'A="{first[:20]}\n{first[20:]}" B="{second[:20]}\n{second[20:]}"\n'
    details, failures = _details(tmp_path, {".env.example": text})
    assert sorted(details) == [
        ".env.example:1: a vendor token shape is committed (value unbound).",
        ".env.example:2: a vendor token shape is committed (value unbound).",
    ]
    assert not failures


def test_a_dotenv_span_ends_at_the_next_quote_and_covers_a_value_left_open() -> None:
    lines = ['A="x', 'y" B="p', 'q"', "C='open", "more"]
    spans = [
        (s.first, s.last, s.quote, s.text, s.opening, s.closing)
        for s in env_credentials._dotenv_spans(lines)
    ]
    assert spans == [
        (1, 2, '"', "x\ny", 2, 1),
        (2, 3, '"', "p\nq", 5, 1),
        (4, 5, "'", "open\nmore", 2, None),
    ]


def test_a_shape_outside_the_quotes_is_not_dropped_for_being_part_of_a_wrapped_one(
    tmp_path: Path,
) -> None:
    # An allowlisted wrapped sample must not hide another token that merely shares its start.
    sample = "sk-proj-" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8S9t0"
    other = sample[:36]
    text = f'K="{sample[:20]}\n{sample[20:]}" # {other}\n'
    with bind_credential_allowlist(_fingerprint_allowlist(sample)):
        details, failures = _details(tmp_path, {".env.example": text})
        usage = credential_allowlist_usage("operator")
    assert details == [".env.example:2: a vendor token shape is committed (value unbound)."]
    assert not failures
    assert usage == [
        "operator credential allowlist entry 1 (fingerprint): "
        "suppressed 1 distinct vendor token(s) in 1 file(s)"
    ]


def test_a_shape_inside_the_quotes_that_is_part_of_a_wrapped_one_is_that_token(
    tmp_path: Path,
) -> None:
    # The first piece is itself a complete shape; it and the whole are one finding.
    sample = "sk-proj-" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8S9t0"
    details, _ = _details(tmp_path, {".env.example": f'K="{sample[:36]}\n{sample[36:]}"\n'})
    assert details == [".env.example:1: a vendor token shape is committed (value unbound)."]


@pytest.mark.parametrize("blank", [" ", "\t"])
def test_a_long_line_of_blanks_is_read_in_linear_time(tmp_path: Path, blank: str) -> None:
    # r"\s+#.*" read the rest of a run of blanks again from each position inside it. The
    # longest line is under MAX_ENV_LINE_CHARS: a longer one is refused, and not read at all.
    assert env_credentials.MAX_ENV_LINE_CHARS >= 3 + 2040 * 4 + 1

    def read(scale: int) -> None:
        (tmp_path / ".env").write_text(("K=x" + blank * (2040 * scale) + "y\n") * 8)
        apply_env_credential_findings(AIBOM(components=[_bom(tmp_path)]), tmp_path)

    assert scaling_ratio(read, factor=4) < 8


def test_the_comment_pattern_reads_what_it_read_before() -> None:
    import random
    import re

    old = re.compile(r"\s+#.*")
    rng = random.Random(11)  # noqa: S311 - reproducible test inputs
    alphabet = [" ", "\t", "\x0b", "\x0c", "\xa0", "\u2003", "\u2028", "#", "a", "=", "'", '"']
    for _ in range(3000):
        value = "".join(rng.choice(alphabet) for _ in range(rng.randint(0, 16)))
        assert env_credentials._DOTENV_COMMENT.sub("", value) == old.sub("", value), repr(value)


def test_nested_expansions_are_read_in_linear_time(tmp_path: Path) -> None:
    # The patterns that split a value at ${...} read the rest of it again from each "${".
    def read(scale: int) -> None:
        (tmp_path / ".env").write_text(("K=" + "${" * (1020 * scale) + "\n") * 8)
        apply_env_credential_findings(AIBOM(components=[_bom(tmp_path)]), tmp_path)

    assert env_credentials.MAX_ENV_LINE_CHARS > 3 + 2 * 1020 * 4
    assert scaling_ratio(read, factor=4) < 8


def test_a_value_with_many_expansions_withholds_every_label(tmp_path: Path) -> None:
    many = "${A}" * (env_credentials.MAX_EXPANSIONS + 1)
    (tmp_path / ".env").write_text(f"OPENAI_API_KEY={many}\n", encoding="utf-8")
    notes = _bom(tmp_path)
    assert apply_env_credential_findings(AIBOM(components=[notes]), tmp_path) == 1
    assert notes.risks[0].detail == "an env file:1: a key name holds an unspecified credential."
    # Up to the limit the value is read as before, and its key is shown.
    for count in (3, env_credentials.MAX_EXPANSIONS):
        (tmp_path / ".env").write_text("OPENAI_API_KEY=" + "${A}" * count + "\n", encoding="utf-8")
        again = _bom(tmp_path)
        apply_env_credential_findings(AIBOM(components=[again]), tmp_path)
        assert again.risks[0].detail.startswith(".env:1: OPENAI_API_KEY holds"), count


def test_a_clean_file_needs_no_component_to_hold_it(tmp_path: Path) -> None:
    # Every component is imported, so none can record a local finding. A file with no
    # finding has nothing to record.
    (tmp_path / ".env.example").write_text("# comment\nOPENAI_API_KEY=\n", encoding="utf-8")
    imported = PromptComponent(
        bom_ref="prompt:notes",
        name="notes",
        source_path="notes.md",
        properties={"collection_mode": IMPORTED_MODE},
    )
    failures: list[str] = []
    found = apply_env_credential_findings(AIBOM(components=[imported]), tmp_path, failures=failures)
    assert (found, failures) == (0, [])
    # One with a finding still fails, and the allowlist entry it matched is not counted used.
    (tmp_path / ".env.example").write_text(f"K={_GHP}\n", encoding="utf-8")
    failures.clear()
    with bind_credential_allowlist(_fingerprint_allowlist(_GHP)):
        found = apply_env_credential_findings(
            AIBOM(components=[imported]), tmp_path, failures=failures
        )
        assert (found, failures) == (0, [])  # Suppressed: there is nothing to record.
    (tmp_path / ".env.example").write_text(f"K={_ghp(7)}\n", encoding="utf-8")
    failures.clear()
    with bind_credential_allowlist(_fingerprint_allowlist(_GHP)):
        found = apply_env_credential_findings(
            AIBOM(components=[imported]), tmp_path, failures=failures
        )
        usage = credential_allowlist_usage("operator")
    assert found == 0
    assert failures == ["an env file: env credential has no component to record it"]
    assert usage == ["operator credential allowlist entry 1 (fingerprint): unused"]
    # A sample the list suppresses beside a token it does not: nothing was recorded, so
    # the entry suppressed nothing either.
    (tmp_path / ".env.example").write_text(f'K="{_GHP} {_ghp(8)}"\n', encoding="utf-8")
    failures.clear()
    with bind_credential_allowlist(_fingerprint_allowlist(_GHP)):
        apply_env_credential_findings(AIBOM(components=[imported]), tmp_path, failures=failures)
        usage = credential_allowlist_usage("operator")
    assert failures == ["an env file: env credential has no component to record it"]
    assert usage == ["operator credential allowlist entry 1 (fingerprint): unused"]


def test_a_token_wrapped_over_the_lines_of_a_store_value_is_named_by_its_vendor(
    tmp_path: Path,
) -> None:
    head, tail = _wrapped_pair("ghp_", _GH_BODY, 20)
    details, _ = _details(tmp_path, {".env": f'CERT="{head}\n{tail}"\nPORT=1\n'})
    assert details[0] == ".env:1: CERT holds a github credential."


def test_a_token_wrapped_over_three_lines_of_a_store_value_is_named_by_its_vendor(
    tmp_path: Path,
) -> None:
    # The label reads the value with its line breaks made spaces, as a template is read, so
    # the shape is whole when the value wraps over more lines than the source reader joins.
    token = _SPLIT_TOKEN
    text = f'CERT="{token[:16]}\n{token[16:29]}\n{token[29:]}"\nPORT=1\n'
    details, _ = _details(tmp_path, {".env": text})
    assert details[0] == ".env:1: CERT holds a github credential."


def _crowded_template(pairs: int, rows: int) -> str:
    # One quoted value that holds many tokens wrapped over two lines, then lines of whole
    # tokens. The de-duplication compared every shape on those lines with every wrapped token.
    lines = ['A="x']
    for index in range(pairs):
        body = format(index, "036x")
        lines += [f"ghp_{body[:18]}", body[18:]]
    for row in range(rows):
        lines.append(" ".join(f"ghp_{format(pairs + row * 15 + n, '036x')}" for n in range(15)))
    return "\n".join([*lines, '"']) + "\n"


def test_a_template_crowded_with_wrapped_tokens_fails_in_linear_time(tmp_path: Path) -> None:
    # A file past the bound fails whatever the de-duplication would drop, so it does not run.
    # Without that, 0.9 MB of this takes about 4 s, and it grows with the square of the size.
    def read(scale: int) -> None:
        (tmp_path / ".env.example").write_text(
            _crowded_template(900 * scale, 300 * scale), encoding="utf-8"
        )
        apply_env_credential_findings(AIBOM(components=[_bom(tmp_path)]), tmp_path)

    largest = _crowded_template(900 * 4, 300 * 4)
    assert len(largest.encode()) < env_credentials.MAX_ENV_BYTES
    assert largest.count("\n") < env_credentials.MAX_ENV_LINES
    assert scaling_ratio(read, factor=4) < 6.5


def test_a_file_past_the_bound_does_not_run_the_de_duplication(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    outside = []
    real = env_credentials._outside
    monkeypatch.setattr(
        env_credentials, "_outside", lambda *args: outside.append(args) or real(*args)
    )
    template = _crowded_template(env_credentials.MAX_LITERALS + 8, 5)
    details, failures = _details(tmp_path, {".env.example": template})
    assert details == []
    assert failures == [
        f"an env file: more than {env_credentials.MAX_LITERALS} env credentials; not collected"
    ]
    assert outside == []


@pytest.mark.parametrize("count", [32, 33])
def test_wrapped_tokens_are_bounded_in_one_value_and_across_values(
    tmp_path: Path, count: int
) -> None:
    def pieces(index: int) -> tuple[str, str]:
        body = format(index, "036x")
        return f"ghp_{body[:18]}", body[18:]

    # The bound is on the file: tokens wrapped over the lines of one value, or of many.
    one = ['A="x']
    many = []
    for index in range(count):
        head, tail = pieces(index)
        one += [head, tail]
        many += [f'K{index}="{head}', f'{tail}"']
    for name, lines in (("one", [*one, '"']), ("many", many)):
        details, failures = _details(tmp_path / name, {".env.example": "\n".join(lines) + "\n"})
        if count <= env_credentials.MAX_LITERALS:
            assert len(details) == count, name
            assert not failures, name
        else:
            assert details == [], name
            assert failures == [
                f"an env file: more than {env_credentials.MAX_LITERALS} env credentials; "
                "not collected"
            ], name


def test_a_template_with_a_value_that_never_closes_reports_nothing(tmp_path: Path) -> None:
    # Where the value ends is not known, so the file is a failure and names no finding; a line
    # a loader refuses opens no value, so a later token on it is still reported.
    details, failures = _details(tmp_path, {".env.example": f'A="open\nB={_GHP}\n'})
    assert details == []
    assert failures == ["an env file: env file has an unterminated quoted value; not collected"]
    refused, none = _details(tmp_path / "refused", {".env.example": f'BAD KEY="open\nB={_GHP}\n'})
    assert refused == [".env.example:2: a vendor token shape is committed (value unbound)."]
    assert not none


def test_a_blank_after_the_equals_sign_still_opens_a_quoted_value(tmp_path: Path) -> None:
    head, tail = _wrapped_pair("ghp_", _GH_BODY, 20)
    details, failures = _details(tmp_path, {".env.example": f'A= "{head}\n{tail}"\n'})
    assert details == [".env.example:1: a vendor token shape is committed (value unbound)."]
    assert not failures


def test_an_escaped_quote_does_not_end_a_quoted_value(tmp_path: Path) -> None:
    head, tail = _wrapped_pair("ghp_", _GH_BODY, 20)
    text = f'A="say \\"hi\\" {head}\n{tail}"\n'
    details, failures = _details(tmp_path, {".env.example": text})
    assert details == [".env.example:1: a vendor token shape is committed (value unbound)."]
    assert not failures


def test_a_hash_inside_an_expansion_is_value_text_to_a_shell(tmp_path: Path) -> None:
    assert env_credentials._shell_comment("${NAME:-default # x} # c") == len("${NAME:-default # x}")
    assert env_credentials._shell_comment("$(echo a # b) # c") == len("$(echo a # b)")
    assert env_credentials._shell_comment("${NAME:-x # y") is None  # left open: all of it is value
    assert env_credentials._shell_comment("a # b") == 1
    # The shell's reading is the whole value, so its vendor shape is named, and the text a
    # loader cuts at the "#" is known too, so no label can show either reading.
    details, _ = _details(tmp_path, {".env": f"K=${{NAME:-x # {_GHP}}}\n"})
    assert details == [".env:1: a key name holds a github credential."]
