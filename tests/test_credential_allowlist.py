"""Vendor shapes that look like examples stay findings unless an allowlist names them."""

from __future__ import annotations

import hashlib
from pathlib import Path
from unittest.mock import patch

import pytest

from nexus_symbiote.core.aibom import AIBOM
from nexus_symbiote.core.models import PromptComponent
from nexus_symbiote.credential_allowlist import (
    bind_credential_allowlist,
    load_credential_allowlist,
    path_glob_matches,
)
from nexus_symbiote.literal_credentials import apply_literal_credential_findings
from nexus_symbiote.scanners.mcp_credentials import normalize_credential, placeholder
from nexus_symbiote.utils.confined import ConfinedCollection

_FAKE = "sk-proj-thisisfake0123456789ab"
_LOW = "sk-proj-" + ("a" * 24)
_DUMMY = "ghp_" + ("dummy1" * 8)


def _digest(token: str) -> str:
    return hashlib.sha256(normalize_credential(token).encode("utf-8")).hexdigest()


def test_example_words_do_not_make_a_vendor_shape_a_placeholder() -> None:
    example = "sk-proj-" + ("example" * 4)
    assert placeholder(example)
    assert placeholder(_LOW)


def test_pure_non_tokens_are_not_vendor_shapes() -> None:
    from nexus_symbiote.utils.secrets import TOKEN_SHAPE

    for text in ("<YOUR_API_KEY>", "sk-...", "xxxx", "sk-short"):
        assert TOKEN_SHAPE.search(text) is None


def test_a_fingerprint_allowlist_suppresses_one_spelling(tmp_path: Path) -> None:
    (tmp_path / "docs.md").write_text(f'key = "{_FAKE}"\n', encoding="utf-8")
    (tmp_path / ".nexus-symbiote-credential-allowlist.yaml").write_text(
        f'allow:\n  - fingerprint: "{_digest(_FAKE)}"\n    reason: "Reviewed sample."\n',
        encoding="utf-8",
    )
    allowlist, error = load_credential_allowlist(tmp_path)
    assert error is None
    docs = PromptComponent(bom_ref="prompt:docs", name="docs", source_path="docs.md")
    with bind_credential_allowlist(allowlist):
        added = apply_literal_credential_findings(AIBOM(components=[docs]), tmp_path)
    assert added == 0
    assert docs.risks == []


def test_a_path_glob_suppresses_the_file_and_not_its_neighbour(tmp_path: Path) -> None:
    (tmp_path / "docs").mkdir()
    (tmp_path / "docs" / "sample.md").write_text(f'key = "{_FAKE}"\n', encoding="utf-8")
    (tmp_path / "app.md").write_text(f'key = "{_LOW}"\n', encoding="utf-8")
    (tmp_path / ".nexus-symbiote-credential-allowlist.yaml").write_text(
        'allow:\n  - path: "docs/**"\n    reason: "Documentation samples."\n',
        encoding="utf-8",
    )
    allowlist, error = load_credential_allowlist(tmp_path)
    assert error is None and path_glob_matches("docs/**", "docs/sample.md")
    sample = PromptComponent(bom_ref="prompt:sample", name="sample", source_path="docs/sample.md")
    app = PromptComponent(bom_ref="prompt:app", name="app", source_path="app.md")
    with bind_credential_allowlist(allowlist):
        added = apply_literal_credential_findings(AIBOM(components=[sample, app]), tmp_path)
    assert added == 1
    assert sample.risks == []
    assert _LOW not in app.risks[0].detail


def test_a_broken_allowlist_suppresses_nothing(tmp_path: Path) -> None:
    (tmp_path / "docs.md").write_text(f'key = "{_DUMMY}"\n', encoding="utf-8")
    (tmp_path / ".nexus-symbiote-credential-allowlist.yaml").write_text(
        "allow:\n  - reason: missing a target\n",
        encoding="utf-8",
    )
    allowlist, error = load_credential_allowlist(tmp_path)
    assert error is not None and allowlist.allow == []
    docs = PromptComponent(bom_ref="prompt:docs", name="docs", source_path="docs.md")
    with bind_credential_allowlist(allowlist):
        added = apply_literal_credential_findings(AIBOM(components=[docs]), tmp_path)
    assert added == 1
    assert _DUMMY not in docs.risks[0].detail
    assert _DUMMY not in error


def test_a_marked_token_matches_the_normalized_fingerprint(tmp_path: Path) -> None:
    marked = "sk-proj-thisis" + "\u200b" + "fake0123456789ab"
    (tmp_path / "docs.md").write_text(f'key = "{marked}"\n', encoding="utf-8")
    (tmp_path / ".nexus-symbiote-credential-allowlist.yaml").write_text(
        "allow:\n"
        f'  - fingerprint: "{_digest(marked)}"\n'
        '    reason: "Same spelling with a format character."\n',
        encoding="utf-8",
    )
    allowlist, error = load_credential_allowlist(tmp_path)
    assert error is None
    docs = PromptComponent(bom_ref="prompt:docs", name="docs", source_path="docs.md")
    with bind_credential_allowlist(allowlist):
        assert apply_literal_credential_findings(AIBOM(components=[docs]), tmp_path) == 0


def test_segment_patterns_treat_brackets_literally() -> None:
    assert path_glob_matches("samples/[a]*?x*", "samples/[a]bx")
    assert not path_glob_matches("samples/[a]*?x*", "samples/abx")
    assert path_glob_matches("docs/**/sample?.md", "docs/sample1.md")
    assert not path_glob_matches("docs/*.md", "docs/nested/sample.md")


def test_reviewed_credential_policy_reconciles_and_keeps_literals_redacted(tmp_path: Path) -> None:
    import json

    from click.testing import CliRunner

    from nexus_symbiote.cli import main

    project = tmp_path / "project"
    skill = project / ".claude" / "skills" / "ship"
    skill.mkdir(parents=True)
    (project / "CLAUDE.md").write_text("Be helpful.\n", encoding="utf-8")
    (skill / "SKILL.md").write_text(f"# ship\nDEMO_KEY={_FAKE}\n", encoding="utf-8")
    (project / ".mcp.json").write_text(
        json.dumps(
            {
                "mcpServers": {
                    "docs": {"command": "node", "args": ["service.js"], "env": {"DEMO": _FAKE}}
                }
            }
        ),
        encoding="utf-8",
    )
    (project / ".nexus-symbiote-credential-allowlist.yaml").write_text(
        f'allow:\n  - fingerprint: "{_digest(_FAKE)}"\n    reason: "Reviewed sample."\n',
        encoding="utf-8",
    )
    out = tmp_path / "inventory.json"
    runner = CliRunner()

    for flags, accepted in (
        ([], False),
        (["--no-project-policy"], False),
        (["--accept-project-policy"], True),
    ):
        scan = runner.invoke(main, ["scan", str(project), "--report-only", "-o", str(out), *flags])
        assert scan.exit_code == 0, scan.output
        assert _FAKE not in out.read_text(encoding="utf-8") and _FAKE not in scan.output
        bom = AIBOM.load(out)
        findings = [
            c for c in bom.components if any(r.category == "credential_exposure" for r in c.risks)
        ]
        assert len(findings) == (0 if accepted else 2)
        assert ("project credential allowlist" in bom.metadata.policy_weakened) == accepted

    for command in ("validate", "risk"):
        flags = (
            ["--no-score-threshold", "--fail-on-severity", "critical"] if command == "risk" else []
        )
        result = runner.invoke(
            main, [command, str(out), "--project", str(project), "--accept-project-policy", *flags]
        )
        assert result.exit_code == 0, result.output
        assert "project-reconciled" in result.output or "Project-reconciled" in result.output, (
            result.output
        )
        assert _FAKE not in result.output


def test_operator_policy_withholds_checkout_suppressions(tmp_path: Path) -> None:
    import click

    from nexus_symbiote.cli import _bind_project_credential_policy
    from nexus_symbiote.credential_allowlist import credential_suppressed
    from nexus_symbiote.policy import default_policy

    (tmp_path / ".nexus-symbiote-credential-allowlist.yaml").write_text(
        f'allow:\n  - fingerprint: "{_digest(_FAKE)}"\n    reason: "Sample."\n',
        encoding="utf-8",
    )
    policy = default_policy()
    weakenings: list[str] = []
    with click.Context(click.Command("test")):
        assert (
            _bind_project_credential_policy(
                tmp_path,
                policy,
                weakenings,
                ignore_project=False,
                allow_weakening=True,
                operator=policy,
            )
            is None
        )
        assert not credential_suppressed(_FAKE, rel_path="docs.md")
        assert not weakenings


def test_non_file_allowlist_is_a_collection_failure(tmp_path: Path) -> None:
    (tmp_path / ".nexus-symbiote-credential-allowlist.yaml").mkdir()
    allowlist, error = load_credential_allowlist(tmp_path)
    assert error is not None and not allowlist.allow


def test_allowlist_read_and_close_failures_discard_valid_policy(tmp_path: Path) -> None:
    policy = tmp_path / ".nexus-symbiote-credential-allowlist.yaml"
    policy.write_text("allow:\n  - path: docs/sample.md\n    reason: Documentation fixture.\n")
    valid, error = load_credential_allowlist(tmp_path)
    assert error is None and len(valid.allow) == 1

    close = ConfinedCollection.__exit__

    def failed_close(collection: ConfinedCollection, *args: object) -> None:
        close(collection, *args)
        raise OSError("fixture close failed")

    for operation in (
        patch.object(ConfinedCollection, "read_bytes", side_effect=OSError("fixture read failed")),
        patch.object(ConfinedCollection, "__exit__", failed_close),
    ):
        with operation:
            rejected, error = load_credential_allowlist(tmp_path)
        assert not rejected.allow
        assert error == "credential allowlist: file could not be read; nothing is suppressed"


@pytest.mark.parametrize(
    "entry",
    [
        'path: "**"\n    reason: "Every file."',
        'path: "**/*"\n    reason: "Every file."',
        'path: "*/**"\n    reason: "Every file."',
        'path: "*"\n    reason: "Every root file."',
        'path: "docs/**"\n    reason: "   "',
        'fingerprint: "' + "0" * 64 + '"\n    reason: "\t"',
    ],
)
def test_a_match_everything_glob_or_a_blank_reason_suppresses_nothing(
    tmp_path: Path, entry: str
) -> None:
    (tmp_path / "docs").mkdir()
    (tmp_path / "docs" / "sample.md").write_text(f'key = "{_FAKE}"\n', encoding="utf-8")
    (tmp_path / ".nexus-symbiote-credential-allowlist.yaml").write_text(
        f"allow:\n  - {entry}\n", encoding="utf-8"
    )
    allowlist, error = load_credential_allowlist(tmp_path)
    assert error == "credential allowlist: file is not a valid allowlist; nothing is suppressed"
    assert allowlist.allow == []
    docs = PromptComponent(bom_ref="prompt:docs", name="docs", source_path="docs/sample.md")
    with bind_credential_allowlist(allowlist):
        assert apply_literal_credential_findings(AIBOM(components=[docs]), tmp_path) == 1


@pytest.mark.parametrize("canonical", [False, True])
def test_case_variant_refuses_checkout_suppressions(tmp_path: Path, canonical: bool) -> None:
    name = ".nexus-symbiote-credential-allowlist.yaml"
    (tmp_path / name.upper()).write_text('allow: [{path: "docs/**", reason: "Fixture"}]')
    if canonical:
        (tmp_path / name).write_text("allow: []")
    allow, error = load_credential_allowlist(tmp_path)
    assert not allow.allow
    assert error and "case" in error


_AWS_SAMPLE = "AKIA" + "IOSFODNN7EXAMPLE"


def _project_with_a_documented_sample(tmp_path: Path) -> tuple[Path, Path]:
    project = tmp_path / "project"
    project.mkdir()
    (project / "CLAUDE.md").write_text(
        f"# Deploy\n\nSet `AWS_ACCESS_KEY_ID={_AWS_SAMPLE}` as the vendor documents.\n",
        encoding="utf-8",
    )
    reviewed = tmp_path / "operator" / "allow.yaml"
    reviewed.parent.mkdir()
    reviewed.write_text(
        'allow:\n  - path: "CLAUDE.md"\n    reason: "Vendor documentation sample."\n'
        '  - path: "docs/examples/**"\n    reason: "Nothing here yet."\n',
        encoding="utf-8",
    )
    return project, reviewed


def _credential_findings(inventory: Path) -> int:
    return sum(
        risk.category == "credential_exposure"
        for component in AIBOM.load(inventory).components
        for risk in component.risks
    )


def test_an_operator_list_applies_without_checkout_policy_and_records_each_entry(
    tmp_path: Path,
) -> None:
    import json

    from click.testing import CliRunner

    from nexus_symbiote.cli import main

    project, reviewed = _project_with_a_documented_sample(tmp_path)
    out = tmp_path / "inventory.json"
    runner = CliRunner()
    base = ["--no-project-policy"]
    listed = [*base, "--credential-allowlist", str(reviewed)]

    plain = runner.invoke(main, ["scan", str(project), "--report-only", "-o", str(out), *base])
    assert plain.exit_code == 0, plain.output
    assert _credential_findings(out) == 1
    assert AIBOM.load(out).metadata.policy_weakened in (None, [])

    scan = runner.invoke(main, ["scan", str(project), "--report-only", "-o", str(out), *listed])
    assert scan.exit_code == 0, scan.output
    assert _credential_findings(out) == 0
    used = (
        'operator credential allowlist entry 1 (path "CLAUDE.md"): '
        "suppressed 1 distinct vendor token(s) in 1 file(s)"
    )
    unused = 'operator credential allowlist entry 2 (path "docs/examples/**"): unused'
    assert AIBOM.load(out).metadata.policy_weakened == [
        "operator credential allowlist",
        used,
        unused,
    ]
    assert _AWS_SAMPLE not in out.read_text(encoding="utf-8")

    gate = ["--project", str(project), "--json-output"]
    risk = runner.invoke(main, ["risk", str(out), *gate, *listed, "--fail-on-severity", "high"])
    assert risk.exit_code == 0, risk.output
    assert json.loads(risk.stdout)["policy_weakened"][-2:] == [used, unused]
    validate = runner.invoke(main, ["validate", str(out), *gate, *listed])
    assert json.loads(validate.stdout)["policy_weakened"][-2:] == [used, unused]

    # The same inventory does not reconcile once the list is withheld.
    bare = runner.invoke(main, ["risk", str(out), *gate, *base, "--fail-on-severity", "high"])
    assert bare.exit_code == 1, bare.output


def test_an_operator_list_replaces_the_checkout_list(tmp_path: Path) -> None:
    from click.testing import CliRunner

    from nexus_symbiote.cli import main

    project, reviewed = _project_with_a_documented_sample(tmp_path)
    (project / ".nexus-symbiote-credential-allowlist.yaml").write_text(
        'allow:\n  - path: "CLAUDE.md"\n    reason: "The checkout vouches for itself."\n',
        encoding="utf-8",
    )
    reviewed.write_text(
        'allow:\n  - path: "docs/examples/**"\n    reason: "Elsewhere."\n', encoding="utf-8"
    )
    out = tmp_path / "inventory.json"
    scan = CliRunner().invoke(
        main,
        [
            "scan",
            str(project),
            "--report-only",
            "--accept-project-policy",
            "--credential-allowlist",
            str(reviewed),
            "-o",
            str(out),
        ],
    )
    assert scan.exit_code == 0, scan.output
    assert "replaces checkout credential suppressions" in scan.output
    assert _credential_findings(out) == 1
    weakened = AIBOM.load(out).metadata.policy_weakened or []
    assert "project credential allowlist" not in weakened
    assert weakened[-1] == 'operator credential allowlist entry 1 (path "docs/examples/**"): unused'


@pytest.mark.parametrize(
    "files,defect",
    [
        ({".nexus-symbiote-credential-allowlist.yaml": "allow: [\n"}, "not a valid allowlist"),
        ({".NEXUS-SYMBIOTE-CREDENTIAL-ALLOWLIST.YAML": "allow: []\n"}, "unexpected filename case"),
        (
            {
                ".nexus-symbiote-credential-allowlist.yaml": "allow: []\n",
                ".nexus-symbiote-credential-allowlist.yml": "allow: []\n",
            },
            "both .yaml and .yml",
        ),
    ],
)
def test_a_defective_checkout_list_is_not_a_failure_when_an_operator_list_replaces_it(
    tmp_path: Path, files: dict[str, str], defect: str
) -> None:
    from click.testing import CliRunner

    from nexus_symbiote.cli import main

    project, reviewed = _project_with_a_documented_sample(tmp_path)
    for name, text in files.items():
        (project / name).write_text(text, encoding="utf-8")
    out = tmp_path / "inventory.json"
    runner = CliRunner()

    alone = runner.invoke(main, ["scan", str(project), "--report-only", "-o", str(out)])
    assert alone.exit_code == 0, alone.output
    failures = AIBOM.load(out).metadata.completeness.scan_failures
    assert any(failure.startswith("credential allowlist:") for failure in failures)

    listed = ["--credential-allowlist", str(reviewed)]
    scan = runner.invoke(main, ["scan", str(project), "--report-only", "-o", str(out), *listed])
    assert scan.exit_code == 0, scan.output
    failures = AIBOM.load(out).metadata.completeness.scan_failures
    assert not any(failure.startswith("credential allowlist:") for failure in failures)
    assert _credential_findings(out) == 0
    assert "replaces a defective checkout list" in scan.stderr
    assert defect in scan.stderr

    gate = ["--project", str(project), *listed]
    validate = runner.invoke(main, ["validate", str(out), *gate])
    assert validate.exit_code == 0, validate.output
    risk = runner.invoke(main, ["risk", str(out), *gate, "--fail-on-severity", "high"])
    assert risk.exit_code == 0, risk.output


def _inside_the_project(project: Path, reviewed: Path) -> Path:
    inside = project / "allow.yaml"
    inside.write_text(reviewed.read_text(encoding="utf-8"), encoding="utf-8")
    return inside


def _rewritten(text: str):  # type: ignore[no-untyped-def]
    def build(project: Path, reviewed: Path) -> Path:
        reviewed.write_text(text, encoding="utf-8")
        return reviewed

    return build


@pytest.mark.parametrize(
    "build,message",
    [
        (_inside_the_project, "outside the scanned project"),
        (_rewritten("allow: [\n"), "not a valid allowlist"),
        (_rewritten("allow:\n  - path: '**/*.*'\n    reason: Everything.\n"), "not a valid"),
        (_rewritten("allow: []\nignore: all\n"), "not a valid allowlist"),
        (_rewritten("# " + "x" * 64 * 1024 + "\nallow: []\n"), "exceeds 65536 bytes"),
    ],
)
def test_a_defective_operator_list_stops_the_command(tmp_path: Path, build, message: str) -> None:
    from click.testing import CliRunner

    from nexus_symbiote.cli import main

    project, reviewed = _project_with_a_documented_sample(tmp_path)
    out = tmp_path / "inventory.json"
    named = build(project, reviewed)
    scan = CliRunner().invoke(
        main,
        [
            "scan",
            str(project),
            "--report-only",
            "--no-project-policy",
            "--credential-allowlist",
            str(named),
            "-o",
            str(out),
        ],
    )
    assert scan.exit_code == 2, scan.output
    assert message in scan.output
    assert not out.exists()


@pytest.mark.parametrize("command", ["validate", "risk"])
def test_an_operator_list_needs_the_project_it_applies_to(tmp_path: Path, command: str) -> None:
    from click.testing import CliRunner

    from nexus_symbiote.cli import main

    project, reviewed = _project_with_a_documented_sample(tmp_path)
    out = tmp_path / "inventory.json"
    runner = CliRunner()
    assert (
        runner.invoke(main, ["scan", str(project), "--report-only", "-o", str(out)]).exit_code == 0
    )
    result = runner.invoke(main, [command, str(out), "--credential-allowlist", str(reviewed)])
    assert result.exit_code == 2
    assert "--credential-allowlist requires --project" in result.output


@pytest.mark.parametrize(
    "pattern",
    [
        "**/*.*",
        "**/.*",
        "*.md",
        "**/*.md",
        "?*/**",
        "a*/**",
        "docs/\x1b[2K*",
        "docs/\u202e*",
        # A "?" segment is no plain name either: each matches every name of its length.
        "**/?",
        "?/**",
        "**/???.md",
        # A "." segment never matches a collected path, so the entry would silently do
        # nothing, and "." alone would pass the plain-name check.
        ".",
        "./**",
        "**/.",
        "./docs/**",
        "docs/./*.md",
    ],
)
def test_a_glob_without_a_plain_name_or_with_hidden_text_is_refused(pattern: str) -> None:
    from nexus_symbiote.credential_allowlist import AllowEntry

    with pytest.raises(ValueError, match="path glob must"):
        AllowEntry(path=pattern, reason="Fixture.")


@pytest.mark.parametrize(
    "pattern", ["CLAUDE.md", "docs/**", "**/README.md", "docs/**/*.md", ".env", "**/.env.example"]
)
def test_a_glob_that_names_a_file_or_directory_is_kept(pattern: str) -> None:
    from nexus_symbiote.credential_allowlist import AllowEntry

    assert AllowEntry(path=pattern, reason="Fixture.").path == pattern


def test_the_usage_record_counts_without_repeating_a_fingerprint_or_token() -> None:
    from nexus_symbiote.credential_allowlist import (
        AllowEntry,
        CredentialAllowlist,
        credential_allowlist_usage,
        credential_suppressed,
    )

    assert credential_allowlist_usage("operator") == []
    allow = CredentialAllowlist(
        allow=[
            AllowEntry(fingerprint=_digest(_FAKE), reason="Sample."),
            AllowEntry(path="docs/**", reason="Samples."),
            AllowEntry(path="fixtures/**", reason="Nothing here yet."),
        ]
    )
    with bind_credential_allowlist(allow):
        assert credential_suppressed(_FAKE, rel_path="a.md")
        assert credential_suppressed(_FAKE, rel_path="a.md")
        assert credential_suppressed(_FAKE, rel_path="b.md")
        assert credential_suppressed(_DUMMY, rel_path="docs/a.md")
        assert credential_suppressed(_LOW, rel_path="docs/b/c.md")
        assert not credential_suppressed(_DUMMY, rel_path="src/app.py")
        lines = credential_allowlist_usage("operator")
    entry = "operator credential allowlist entry"
    assert lines == [
        # One token in two files is one distinct token.
        f"{entry} 1 (fingerprint): suppressed 1 distinct vendor token(s) in 2 file(s)",
        f'{entry} 2 (path "docs/**"): suppressed 2 distinct vendor token(s) in 2 file(s)',
        f'{entry} 3 (path "fixtures/**"): unused',
    ]
    assert _digest(_FAKE) not in "".join(lines) and _FAKE not in "".join(lines)
    assert credential_allowlist_usage("operator") == []


@pytest.mark.parametrize(
    "reason",
    [
        "\u200b",
        "Reviewed\u200b sample.",
        "Reviewed\u202e sample.",
        "a\tb",
        # A line or paragraph separator breaks the record's one-line form.
        "Reviewed\u2028sample.",
        "Reviewed\u2029sample.",
        # Marks, private-use or unassigned characters alone say nothing a reviewer can read.
        "\ufe0f",
        " \u0301 ",
        "\ue000",
        "\U000e0001",
    ],
)
def test_a_reason_with_text_a_reviewer_cannot_see_is_refused(reason: str) -> None:
    from nexus_symbiote.credential_allowlist import AllowEntry

    with pytest.raises(ValueError, match="reason must"):
        AllowEntry(path="docs/**", reason=reason)


def test_every_report_shows_what_the_list_suppressed(tmp_path: Path) -> None:
    import json

    from click.testing import CliRunner

    from nexus_symbiote.cli import main

    project, reviewed = _project_with_a_documented_sample(tmp_path)
    out = tmp_path / "inventory.json"
    sarif = tmp_path / "inventory.sarif"
    runner = CliRunner()
    listed = ["--no-project-policy", "--credential-allowlist", str(reviewed)]
    used = (
        'operator credential allowlist entry 1 (path "CLAUDE.md"): '
        "suppressed 1 distinct vendor token(s) in 1 file(s)"
    )

    scan = runner.invoke(main, ["scan", str(project), "--report-only", "-o", str(out), *listed])
    assert scan.exit_code == 0, scan.output
    assert "WARNING: the operator credential allowlist suppresses" in scan.stderr
    assert f"Credential allowlist: {used}" in scan.stderr
    exported = runner.invoke(
        main, ["scan", str(project), "--report-only", "-f", "sarif", "-o", str(sarif), *listed]
    )
    assert exported.exit_code == 0, exported.output
    properties = json.loads(sarif.read_text(encoding="utf-8"))["runs"][0]["properties"]
    assert used in properties["credentialAllowlist"]

    gate = ["--project", str(project), *listed]
    for command, extra in (("validate", []), ("risk", ["--fail-on-severity", "high"])):
        result = runner.invoke(main, [command, str(out), *gate, *extra])
        assert f"  - {used}" in result.stdout, result.output


def test_a_command_that_collects_nothing_does_not_call_an_entry_unused(tmp_path: Path) -> None:
    import json

    from click.testing import CliRunner

    from nexus_symbiote.cli import main

    project, reviewed = _project_with_a_documented_sample(tmp_path)
    operator = tmp_path / "operator" / "policy.yaml"
    operator.write_text(
        'version: "1.0"\nvalidate:\n  require_completeness: false\n', encoding="utf-8"
    )
    out = tmp_path / "inventory.json"
    runner = CliRunner()
    listed = ["--no-project-policy", "--credential-allowlist", str(reviewed)]
    assert (
        runner.invoke(
            main, ["scan", str(project), "--report-only", "-o", str(out), *listed]
        ).exit_code
        == 0
    )
    validate = runner.invoke(
        main,
        [
            "validate",
            str(out),
            "--project",
            str(project),
            "--operator-policy",
            str(operator),
            "--allow-unsigned-operator-policy",
            "--json-output",
            *listed,
        ],
    )
    weakened = json.loads(validate.stdout)["policy_weakened"]
    assert "operator credential allowlist: not evaluated, nothing was collected" in weakened
    assert not [entry for entry in weakened if "unused" in entry]


@pytest.mark.parametrize("flag", ["--all-packages", "--advisory-db"])
def test_validate_records_what_the_list_suppressed_whenever_it_recollects(
    tmp_path: Path, flag: str
) -> None:
    import json

    from click.testing import CliRunner

    from nexus_symbiote.cli import main

    project, reviewed = _project_with_a_documented_sample(tmp_path)
    operator = tmp_path / "operator" / "policy.yaml"
    operator.write_text(
        'version: "1.0"\nvalidate:\n  require_completeness: false\n', encoding="utf-8"
    )
    out = tmp_path / "inventory.json"
    runner = CliRunner()
    listed = ["--no-project-policy", "--credential-allowlist", str(reviewed)]
    scan = runner.invoke(main, ["scan", str(project), "--report-only", "-o", str(out), *listed])
    assert scan.exit_code == 0, scan.output
    options = [flag]
    if flag == "--advisory-db":
        database = tmp_path / "osv.json"
        database.write_text("[]", encoding="utf-8")
        options.append(str(database))
    validate = runner.invoke(
        main,
        [
            "validate",
            str(out),
            "--project",
            str(project),
            "--operator-policy",
            str(operator),
            "--allow-unsigned-operator-policy",
            "--json-output",
            *options,
            *listed,
        ],
    )
    weakened = json.loads(validate.stdout)["policy_weakened"]
    # Either option recollects the project with completeness off, and the recollection
    # applies the list, so the record says what it suppressed.
    entry = 'operator credential allowlist entry 1 (path "CLAUDE.md")'
    assert f"{entry}: suppressed 1 distinct vendor token(s) in 1 file(s)" in weakened, weakened
    assert not [line for line in weakened if "not evaluated" in line]


def test_a_glob_cannot_write_a_record_line_of_its_own() -> None:
    from nexus_symbiote.credential_allowlist import (
        AllowEntry,
        CredentialAllowlist,
        credential_allowlist_usage,
    )

    forged = "x): unused; operator credential allowlist entry 2 (path y"
    with bind_credential_allowlist(
        CredentialAllowlist(allow=[AllowEntry(path=forged, reason="Fixture.")])
    ):
        lines = credential_allowlist_usage("project")
    assert lines == [f'project credential allowlist entry 1 (path "{forged}"): unused']


@pytest.mark.parametrize("report_format", ["markdown", "junit"])
def test_markdown_and_junit_gate_reports_show_the_record(
    tmp_path: Path, report_format: str
) -> None:
    from click.testing import CliRunner

    from nexus_symbiote.cli import main

    project, reviewed = _project_with_a_documented_sample(tmp_path)
    out = tmp_path / "inventory.json"
    runner = CliRunner()
    listed = ["--no-project-policy", "--credential-allowlist", str(reviewed)]
    scan = runner.invoke(main, ["scan", str(project), "--report-only", "-o", str(out), *listed])
    assert scan.exit_code == 0, scan.output
    # Markdown escapes the punctuation, so the words are what is compared.
    used = "operator credential allowlist entry 1"
    for command in ("validate", "risk"):
        result = runner.invoke(
            main,
            [
                command,
                str(out),
                "--project",
                str(project),
                *listed,
                "--report-format",
                report_format,
            ],
        )
        assert used in result.stdout and "suppressed 1 distinct" in result.stdout, result.output
        if report_format == "markdown":
            assert "#### Credential allowlist" in result.stdout
        if report_format == "junit":
            # The record is output: a passing gate still shows it, and it is no failure.
            assert "<system-out>" in result.stdout and 'failures="0"' in result.stdout


def test_only_the_records_own_lines_are_shown_as_the_record() -> None:
    from nexus_symbiote.credential_allowlist import credential_allowlist_record

    weakened = [
        # A checkout's exclude path can hold any text, including text shaped like the record.
        'scan.exclude_paths=project credential allowlist entry 1 (path ".env"): unused',
        "project credential allowlist",
        (
            'project credential allowlist entry 1 (path ".env"): '
            "suppressed 1 distinct vendor token(s) in 1 file(s)"
        ),
    ]
    assert credential_allowlist_record(weakened) == weakened[1:]
    assert credential_allowlist_record(None) == []


def test_a_partial_scan_qualifies_an_unused_entry(tmp_path: Path) -> None:
    from click.testing import CliRunner

    from nexus_symbiote.cli import main

    project, reviewed = _project_with_a_documented_sample(tmp_path)
    out = tmp_path / "inventory.json"
    scan = CliRunner().invoke(
        main,
        [
            "scan",
            str(project),
            "--report-only",
            "--no-project-policy",
            "--scanner",
            "model",
            "--credential-allowlist",
            str(reviewed),
            "-o",
            str(out),
        ],
    )
    assert scan.exit_code == 0, scan.output
    weakened = AIBOM.load(out).metadata.policy_weakened or []
    assert 'entry 1 (path "CLAUDE.md"): unused in a partial collection' in " ".join(weakened)


def test_a_source_file_over_the_shape_limit_counts_nothing_as_suppressed(tmp_path: Path) -> None:
    from nexus_symbiote.credential_allowlist import (
        CredentialAllowlist,
        credential_allowlist_usage,
    )

    others = [f"ghp_{number:02d}" + "Q7rT2kLm9xVb4nWc8yZd3fGh6jKp1sAe5u" for number in range(33)]
    (tmp_path / "docs.md").write_text(
        "\n".join([f"listed {_FAKE}", *(f"other {token}" for token in others)]) + "\n",
        encoding="utf-8",
    )
    docs = PromptComponent(bom_ref="prompt:docs", name="docs", source_path="docs.md")
    allow = CredentialAllowlist.model_validate(
        {"allow": [{"fingerprint": _digest(_FAKE), "reason": "Reviewed sample."}]}
    )
    failures: list[str] = []
    with bind_credential_allowlist(allow):
        apply_literal_credential_findings(AIBOM(components=[docs]), tmp_path, failures=failures)
        lines = credential_allowlist_usage("operator")
    assert any("more than 32" in failure for failure in failures) and not docs.risks
    assert lines == ["operator credential allowlist entry 1 (fingerprint): unused"]


def test_baseline_does_not_let_the_checkout_list_relax_its_built_in_gate(tmp_path: Path) -> None:
    from click.testing import CliRunner

    from nexus_symbiote.cli import main

    project, _ = _project_with_a_documented_sample(tmp_path)
    # Twelve committed tokens put the built-in gate's aggregate score over its threshold.
    tokens = [f"ghp_{number:02d}" + "Q7rT2kLm9xVb4nWc8yZd3fGh6jKp1sAe5u" for number in range(12)]
    with (project / "CLAUDE.md").open("a", encoding="utf-8") as handle:
        handle.write("".join(f"Token {number}: {token}\n" for number, token in enumerate(tokens)))
    (project / ".nexus-symbiote-credential-allowlist.yaml").write_text(
        'allow:\n  - path: "CLAUDE.md"\n    reason: "The checkout vouches for itself."\n',
        encoding="utf-8",
    )
    target = tmp_path / "baseline.json"
    runner = CliRunner()
    plain = runner.invoke(main, ["baseline", str(project), "-o", str(target)])
    assert plain.exit_code != 0 and not target.exists(), plain.output
    accepted = runner.invoke(
        main, ["baseline", str(project), "-o", str(target), "--accept-project-policy"]
    )
    assert "baseline withholds checkout credential suppressions" in accepted.output
    assert accepted.exit_code != 0 and not target.exists(), accepted.output


def test_baseline_applies_the_operators_list_before_its_built_in_gate(tmp_path: Path) -> None:
    from click.testing import CliRunner

    from nexus_symbiote.cli import main

    project, reviewed = _project_with_a_documented_sample(tmp_path)
    tokens = [f"ghp_{number:02d}" + "Q7rT2kLm9xVb4nWc8yZd3fGh6jKp1sAe5u" for number in range(12)]
    with (project / "CLAUDE.md").open("a", encoding="utf-8") as handle:
        handle.write("".join(f"Token {number}: {token}\n" for number, token in enumerate(tokens)))
    target = tmp_path / "baseline.json"
    runner = CliRunner()
    plain = runner.invoke(main, ["baseline", str(project), "-o", str(target)])
    assert plain.exit_code != 0 and not target.exists(), plain.output
    for extra in ([], ["--no-project-policy"]):
        listed = runner.invoke(
            main,
            ["baseline", str(project), "-o", str(target), "--credential-allowlist", str(reviewed)]
            + extra,
        )
        assert listed.exit_code == 0, listed.output
        weakened = AIBOM.load(target).metadata.policy_weakened or []
        assert weakened[:2] == [
            "operator credential allowlist",
            (
                'operator credential allowlist entry 1 (path "CLAUDE.md"): '
                "suppressed 13 distinct vendor token(s) in 1 file(s)"
            ),
        ]
        assert _credential_findings(target) == 0
        assert not any(token in target.read_text(encoding="utf-8") for token in tokens)
        target.unlink()


def test_an_entry_with_both_a_fingerprint_and_a_path_is_refused(tmp_path: Path) -> None:
    from nexus_symbiote.credential_allowlist import AllowEntry

    with pytest.raises(ValueError, match="not both"):
        AllowEntry(fingerprint="0" * 64, path="docs/a.md", reason="Fixture.")
    (tmp_path / ".nexus-symbiote-credential-allowlist.yaml").write_text(
        f'allow:\n  - fingerprint: "{"0" * 64}"\n    path: "docs/a.md"\n    reason: "r"\n',
        encoding="utf-8",
    )
    allowlist, error = load_credential_allowlist(tmp_path)
    assert allowlist.allow == [] and error is not None and "not a valid allowlist" in error


def test_an_unknown_key_beside_a_valid_target_is_refused(tmp_path: Path) -> None:
    from click.testing import CliRunner

    from nexus_symbiote.cli import main
    from nexus_symbiote.credential_allowlist import AllowEntry

    # Ignored, "scope" would turn a fingerprint meant for docs/** into one for every file.
    entry = {"fingerprint": _digest(_FAKE), "reason": "Sample.", "scope": "docs/**"}
    with pytest.raises(ValueError):
        AllowEntry.model_validate(entry)
    text = f'allow:\n  - fingerprint: "{_digest(_FAKE)}"\n    reason: "r"\n    scope: "docs/**"\n'
    project = tmp_path / "project"
    project.mkdir()
    (project / ".nexus-symbiote-credential-allowlist.yaml").write_text(text, encoding="utf-8")
    assert load_credential_allowlist(project)[1] is not None
    reviewed = tmp_path / "allow.yaml"
    reviewed.write_text(text, encoding="utf-8")
    result = CliRunner().invoke(
        main,
        [
            "scan",
            str(project),
            "--check",
            "--no-project-policy",
            "--credential-allowlist",
            str(reviewed),
        ],
    )
    assert result.exit_code == 2, result.output


def test_a_path_glob_holding_a_vendor_token_shape_is_refused() -> None:
    from nexus_symbiote.credential_allowlist import AllowEntry

    # Every report quotes the glob, so a token in it would be printed unredacted.
    for pattern in (
        f"docs/{_FAKE}/**",
        f"{_DUMMY}.md",
        "docs/sk-proj-this isfake0123456789ab/*",
        # Glued to the word before it and split by spaces, or spelled in compatibility
        # forms, a token still prints as one once a reader drops the spaces.
        "docs/xghp_" + " ".join(["aaaa"] * 9),
        "docs/x\uff47hp_" + "a" * 36,
        "docs/1sk-proj-0123 4567 89ab cdef 0123 4567",
        "docs/xAKIA IOSF ODNN 7EXA MPLE",
    ):
        with pytest.raises(ValueError, match="vendor token shape"):
            AllowEntry(path=pattern, reason="Fixture.")


@pytest.mark.skipif(not hasattr(Path, "symlink_to"), reason="needs symlinks")
def test_a_symlinked_checkout_list_suppresses_nothing(tmp_path: Path) -> None:
    (tmp_path / "docs").mkdir()
    (tmp_path / "docs" / "notes.yaml").write_text(
        'allow:\n  - path: "docs/**"\n    reason: "Reviewed under another name."\n',
        encoding="utf-8",
    )
    (tmp_path / ".nexus-symbiote-credential-allowlist.yaml").symlink_to("docs/notes.yaml")
    allowlist, error = load_credential_allowlist(tmp_path)
    assert allowlist.allow == [] and error is not None and "symlinked" in error


def test_no_project_policy_does_not_load_the_checkout_list(tmp_path: Path) -> None:
    from click.testing import CliRunner

    from nexus_symbiote.cli import main

    project, _ = _project_with_a_documented_sample(tmp_path)
    (project / ".nexus-symbiote-credential-allowlist.yaml").write_text(
        'allow:\n  - path: "CLAUDE.md"\n    reason: "The checkout vouches for itself."\n',
        encoding="utf-8",
    )
    out = tmp_path / "inventory.json"
    runner = CliRunner()
    flags = ["--report-only", "--no-project-policy", "--accept-project-policy"]
    scan = runner.invoke(main, ["scan", str(project), *flags, "-o", str(out)])
    assert scan.exit_code == 0, scan.output
    assert _credential_findings(out) == 1
    assert not AIBOM.load(out).metadata.policy_weakened

    # A defective list is not read either, so it is no collection failure.
    clean = tmp_path / "clean"
    clean.mkdir()
    (clean / "CLAUDE.md").write_text("# Notes\n\nNothing secret here.\n", encoding="utf-8")
    (clean / ".nexus-symbiote-credential-allowlist.yaml").write_text("allow: [\n", encoding="utf-8")
    ignored = runner.invoke(main, ["scan", str(clean), "--check", "--no-project-policy"])
    assert ignored.exit_code == 0, ignored.output
    read = runner.invoke(main, ["scan", str(clean), "--report-only", "-o", str(out)])
    assert read.exit_code == 0, read.output
    coverage = AIBOM.load(out).metadata.completeness
    assert coverage is not None
    assert any("credential allowlist" in failure for failure in coverage.scan_failures)
    assert runner.invoke(main, ["scan", str(clean), "--check"]).exit_code == 1


def _mcp_project(tmp_path: Path, servers: dict[str, object]) -> tuple[Path, Path]:
    import json

    project = tmp_path / "project"
    project.mkdir()
    (project / ".mcp.json").write_text(json.dumps({"mcpServers": servers}), encoding="utf-8")
    reviewed = tmp_path / "operator" / "allow.yaml"
    reviewed.parent.mkdir()
    reviewed.write_text(
        'allow:\n  - path: ".mcp.json"\n    reason: "Reviewed example config."\n',
        encoding="utf-8",
    )
    return project, reviewed


_GHP = "ghp_" + "Q7rT2kLm9xVb4nWc8yZd3fGh6jKp1sAe5u00"


def test_a_path_entry_suppresses_only_the_vendor_shapes_in_an_mcp_config(tmp_path: Path) -> None:
    from click.testing import CliRunner

    from nexus_symbiote.cli import main

    generic = "Zq8vN3xLw7Rk2Tb9Hy4Mc6Pd1Fj5Gs0Ae8Ku3Wn"
    project, reviewed = _mcp_project(
        tmp_path,
        {
            "generic": {"command": "node", "args": ["s.js"], "env": {"API_KEY": generic}},
            "vendor": {"command": "node", "args": ["t.js"], "env": {"GH_TOKEN": _GHP}},
        },
    )
    out = tmp_path / "inventory.json"
    flags = ["--report-only", "--no-project-policy", "--credential-allowlist", str(reviewed)]
    scan = CliRunner().invoke(main, ["scan", str(project), *flags, "-o", str(out)])
    assert scan.exit_code == 0, scan.output
    inventory = AIBOM.load(out)
    flagged = {
        component.name
        for component in inventory.components
        for risk in component.risks
        if risk.category == "credential_exposure"
    }
    # The list reviews vendor samples; a secret of no known shape is still a finding.
    assert flagged == {"generic"}
    assert inventory.metadata.policy_weakened == [
        "operator credential allowlist",
        (
            'operator credential allowlist entry 1 (path ".mcp.json"): '
            "suppressed 1 distinct vendor token(s) in 1 file(s)"
        ),
    ]
    text = out.read_text(encoding="utf-8")
    assert _GHP not in text and generic not in text


def test_a_server_the_mcp_collector_drops_counts_nothing_as_suppressed(tmp_path: Path) -> None:
    import json

    from click.testing import CliRunner

    from nexus_symbiote.cli import main

    # Two tools of one name make the server record invalid, so it is dropped with its risks.
    project, reviewed = _mcp_project(
        tmp_path,
        {
            "dup": {
                "command": "node",
                "args": ["s.js"],
                "env": {"DEMO": _GHP},
                "tools": [{"name": "t"}, {"name": "t"}],
            }
        },
    )
    out = tmp_path / "inventory.json"
    listed = ["--no-project-policy", "--credential-allowlist", str(reviewed)]
    runner = CliRunner()
    scan = runner.invoke(main, ["scan", str(project), "--report-only", *listed, "-o", str(out)])
    assert scan.exit_code == 0, scan.output
    unused = (
        'operator credential allowlist entry 1 (path ".mcp.json"): unused in a partial collection'
    )
    assert AIBOM.load(out).metadata.policy_weakened == ["operator credential allowlist", unused]
    gate = ["--project", str(project), "--json-output", *listed]
    for command in ("validate", "risk"):
        result = runner.invoke(main, [command, str(out), *gate])
        assert json.loads(result.stdout)["policy_weakened"][-1] == unused, result.output


def test_suppressed_shapes_count_toward_the_file_limit(tmp_path: Path) -> None:
    from click.testing import CliRunner

    from nexus_symbiote.cli import main

    project, reviewed = _project_with_a_documented_sample(tmp_path)
    tokens = [f"ghp_{number:02d}" + "Q7rT2kLm9xVb4nWc8yZd3fGh6jKp1sAe5u" for number in range(32)]
    with (project / "CLAUDE.md").open("a", encoding="utf-8") as handle:
        handle.write("".join(f"Token {number}: {token}\n" for number, token in enumerate(tokens)))
    out = tmp_path / "inventory.json"
    listed = ["--no-project-policy", "--credential-allowlist", str(reviewed)]
    runner = CliRunner()
    scan = runner.invoke(main, ["scan", str(project), "--report-only", *listed, "-o", str(out)])
    assert scan.exit_code == 0, scan.output
    inventory = AIBOM.load(out)
    coverage = inventory.metadata.completeness
    # A path entry cannot lift the limit: 33 shapes are refused, suppressed or not.
    assert coverage is not None
    assert any("more than 32" in failure for failure in coverage.scan_failures)
    assert _credential_findings(out) == 0
    assert (
        'operator credential allowlist entry 1 (path "CLAUDE.md"): unused in a partial collection'
        in (inventory.metadata.policy_weakened or [])
    )
    check = runner.invoke(main, ["scan", str(project), "--check", *listed])
    assert check.exit_code == 1, check.output


@pytest.mark.parametrize(
    ("name", "body", "line"),
    [
        ("one.md", f'API_KEY="{_FAKE} {_GHP}"\n', 1),
        ("two.py", f'KEY = """{_FAKE}\n{_GHP}"""\n', 2),
        ("three.md", f'API_KEY="{_FAKE}\n{_GHP}"\n', 2),
    ],
)
def test_an_allowlisted_token_does_not_hide_the_one_after_it(
    tmp_path: Path, name: str, body: str, line: int
) -> None:
    from nexus_symbiote.credential_allowlist import CredentialAllowlist

    (tmp_path / name).write_text(body, encoding="utf-8")
    allow = CredentialAllowlist.model_validate(
        {"allow": [{"fingerprint": _digest(_FAKE), "reason": "Reviewed sample."}]}
    )
    source = PromptComponent(bom_ref="prompt:source", name="source", source_path=name)
    with bind_credential_allowlist(allow):
        added = apply_literal_credential_findings(AIBOM(components=[source]), tmp_path)
    assert added == 1
    assert [risk.detail.split(": ")[0] for risk in source.risks] == [f"{name}:{line}"]
