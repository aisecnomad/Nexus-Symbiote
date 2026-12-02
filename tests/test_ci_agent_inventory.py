"""Default scan inventories declared CI agents without executing or disclosing workflow data."""

import json
from pathlib import Path

import pytest
from click.testing import CliRunner

from nexus_symbiote.cli import main
from nexus_symbiote.scanners.ide_agents import IDEAgentScanner
from nexus_symbiote.utils.github_actions import action_reference

WORKFLOW = ".github/workflows/review.yml"
PIN = "a1" * 20


def write_workflow(root: Path, text: str, name: str = WORKFLOW) -> Path:
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def test_default_scan_attributes_canonical_ci_agents_without_exporting_step_data(tmp_path):
    root = tmp_path / "repo"
    text = f"""on: [push]
jobs:
  private-job-label:
    runs-on: ubuntu-latest
    steps:
    - uses: OpenAI/Codex-Action@{PIN}
    - uses: openai/codex-action@private-branch-label
      with: {{prompt: private-input-value}}
    - uses: anthropics/claude-code-action@v1
    - uses: anthropics/claude-code-base-action@v1
    - uses: Anthropics//claude-code-action\\base-action@v1
    - uses: google-github-actions/run-gemini-cli@main
    - uses: unrelated/codex-action@v1
    - uses: ./openai/codex-action
    - run: echo openai/codex-action@v1
  reusable:
    uses: elsewhere/automation/.github/workflows/codex-action.yml@main
"""
    write_workflow(root, text)
    write_workflow(root, text, ".github/workflows/examples/not-a-workflow.yml")
    output = tmp_path / "bom.json"
    run = CliRunner().invoke(main, ["scan", str(root), "--report-only", "-o", str(output)])
    assert run.exit_code == 0, run.output
    raw = output.read_text()
    bom = json.loads(raw)
    records = [c for c in bom["components"] if c["bom_ref"].startswith("ci-agent:")]
    assert {c["name"] for c in records} == {
        "anthropics/claude-code-action",
        "anthropics/claude-code-action/base-action",
        "anthropics/claude-code-base-action",
        "google-github-actions/run-gemini-cli",
        "openai/codex-action",
    }
    assert len(records) == 5
    assert not [f for f in bom["metadata"]["completeness"]["scan_failures"] if "workflows" in f]
    assert all(c["source_path"] == WORKFLOW and c["assurance_level"] == "declared" for c in records)
    assert all(c["deployment_status"] == "declared" for c in records)
    codex = next(c for c in records if c["name"] == "openai/codex-action")
    assert codex["properties"]["step_count"] == 2
    assert codex["properties"]["commit_shaped_refs"] == 1
    for value in ["private-job-label", "private-input-value", "private-branch-label"]:
        assert value not in raw


@pytest.mark.parametrize(
    "workflow",
    [
        "on: push\n'on': push\njobs: {a: {steps: [{uses: openai/codex-action@v1}]}}",
        "on: push\njobs: {a: {steps: &steps [{uses: openai/codex-action@v1}]}}",
        "on: push\njobs: [openai/codex-action@v1",
        "on: push\njobs: {a: {env: {true: 1}, steps: [{uses: openai/codex-action@v1}]}}",
        "on: push\njobs: [" + "{}, " * 7000 + "]",
    ],
)
def test_unsupported_or_oversize_workflow_records_a_gap(tmp_path, workflow):
    write_workflow(tmp_path, workflow)
    result = IDEAgentScanner().scan(tmp_path)
    assert not result.components
    assert any(WORKFLOW in failure for failure in result.scan_failures)


@pytest.mark.parametrize(
    ("uses", "name"),
    [
        ("anthropics//claude-code-action@v1", "anthropics/claude-code-action"),
        ("anthropics\\claude-code-action@v1", "anthropics/claude-code-action"),
        ("/anthropics/claude-code-action@v1", "anthropics/claude-code-action"),
        ("Anthropics/claude-code-action/@v1", "anthropics/claude-code-action"),
        ("openai//codex-action@v1", "openai/codex-action"),
        ("OpenAI/Codex-Action@v1", "openai/codex-action"),
        ("google-github-actions\\run-gemini-cli@v0", "google-github-actions/run-gemini-cli"),
        (
            "anthropics/claude-code-action/base-action@v1",
            "anthropics/claude-code-action/base-action",
        ),
        (
            f"ANTHROPICS\\claude-code-action//base-action/@{PIN}",
            "anthropics/claude-code-action/base-action",
        ),
    ],
)
def test_action_spellings_github_resolves_are_inventoried_or_fail_when_anchored(
    tmp_path, uses, name
):
    write_workflow(tmp_path, f"on: push\njobs: {{ci: {{steps: [{{uses: '{uses}'}}]}}}}")
    result = IDEAgentScanner().scan(tmp_path)
    assert [c.name for c in result.components] == [name]
    assert not result.scan_failures and not result.surfaces_excluded
    write_workflow(tmp_path, f"x: &a 1\njobs: {{ci: {{steps: [{{uses: '{uses}'}}]}}}}")
    result = IDEAgentScanner().scan(tmp_path)
    assert not result.components
    assert result.scan_failures == [f"{WORKFLOW}: YAML mapping parse failed or unsupported"]


@pytest.mark.parametrize(
    "uses",
    [
        "openai/codex-action/sub-action@v1",
        "anthropics/claude-code-action/Base-Action@v1",
        "anthropics/claude-code-action/./base-action@v1",
        "anthropics/claude-code-base-action/base-action@v1",
        "google-github-actions/run-gemini-cli/x@v0",
        f"openai\\codex-action\\sub-action@{PIN}",
    ],
)
def test_other_paths_in_agent_repositories_record_a_gap(tmp_path, uses):
    write_workflow(tmp_path, f"on: push\njobs: {{ci: {{steps: [{{uses: '{uses}'}}]}}}}")
    result = IDEAgentScanner().scan(tmp_path)
    assert not result.components
    assert result.scan_failures == [
        f"{WORKFLOW}: allowlisted CI agent action repository has an unsupported path"
    ]


@pytest.mark.parametrize(
    "uses",
    [
        "./anthropics/claude-code-action",
        ".\\anthropics\\claude-code-action",
        "$/anthropics/claude-code-action",
        "docker://anthropics/claude-code-action@v1",
        "anthropics@v1/claude-code-action",
        "anthropics/claude-code-actions@v1",
        "anthropics/claude-code-action-fork@v1",
        "ａnthropics/claude-code-action@v1",
    ],
)
def test_other_references_are_not_agents_and_need_no_gap(tmp_path, uses):
    for prefix in ["", "x: &a 1\n"]:
        write_workflow(tmp_path, f"{prefix}jobs: {{ci: {{steps: [{{uses: '{uses}'}}]}}}}")
        result = IDEAgentScanner().scan(tmp_path)
        assert not result.components and not result.scan_failures
        assert WORKFLOW in result.surfaces_scanned


def test_action_reference_follows_the_runner_parser():
    assert action_reference("Anthropics//claude-code-action\\base-action/@v1@x") == (
        "anthropics/claude-code-action",
        "base-action",
        "v1@x",
    )
    for uses in ["docker://a/b@v1", "./a/b@v1", ".\\a\\b", "$/a/b", "a@v1/b", "ａ/b@v1"]:
        assert action_reference(uses) is None


def test_approval_check_in_an_agent_repository_is_not_an_agent(tmp_path):
    uses = "anthropics/claude-code-action/agent-approval-check@v1"
    write_workflow(tmp_path, f"on: push\njobs: {{ci: {{steps: [{{uses: {uses}}}]}}}}")
    result = IDEAgentScanner().scan(tmp_path)
    assert not result.components and not result.scan_failures
    assert WORKFLOW in result.surfaces_scanned


def test_workflow_without_an_agent_repository_is_not_parsed(tmp_path):
    workflow = "on: push\njobs: {j: {env: {true: 1}, steps: [{uses: a/b@v1, with: {1: x}}]}}"
    write_workflow(tmp_path, workflow)
    result = IDEAgentScanner().scan(tmp_path)
    assert not result.components and not result.scan_failures
    assert WORKFLOW in result.surfaces_scanned


def test_workflow_that_is_not_utf8_records_a_gap(tmp_path):
    path = write_workflow(tmp_path, "")
    path.write_bytes(b"jobs: {ci: {steps: [{uses: openai/codex-action@v1}]}}\n\xff")
    result = IDEAgentScanner().scan(tmp_path)
    assert not result.components
    assert result.scan_failures == [f"{WORKFLOW}: invalid UTF-8"]


@pytest.mark.parametrize("ref", ["v1.2.3+build5", "v" * 255])
def test_bounded_literal_agent_refs_are_inventoried(tmp_path, ref):
    write_workflow(tmp_path, f"jobs: {{ci: {{steps: [{{uses: openai/codex-action@{ref}}}]}}}}")
    result = IDEAgentScanner().scan(tmp_path)
    assert [c.name for c in result.components] == ["openai/codex-action"]
    assert not result.scan_failures


@pytest.mark.parametrize("ref", ["", "test " + "x", "révision", "v" * 256, "v1@x"])
def test_unsupported_agent_refs_report_a_gap_without_exporting_the_ref(tmp_path, ref):
    write_workflow(tmp_path, f"jobs: {{ci: {{steps: [{{uses: 'openai/codex-action@{ref}'}}]}}}}")
    result = IDEAgentScanner().scan(tmp_path)
    assert not result.components
    assert result.scan_failures == [
        f"{WORKFLOW}: allowlisted CI agent action has an unsupported ref"
    ]


def test_flow_style_workflow_and_approved_file_exclusion(tmp_path):
    workflow = "{on: push, jobs: {yes: {steps: [{uses: openai/codex-action@v1}]}}}"
    write_workflow(tmp_path, workflow)
    scanner = IDEAgentScanner()
    assert [c.name for c in scanner.scan(tmp_path).components] == ["openai/codex-action"]
    scanner.configure(exclude_paths=[WORKFLOW])
    result = scanner.scan(tmp_path)
    assert not result.components
    assert WORKFLOW not in result.surfaces_scanned
    assert any(WORKFLOW in gap for gap in result.surfaces_excluded)


def test_credential_shaped_workflow_target_is_withheld(tmp_path):
    target = tmp_path / ".env"
    target.write_text("jobs: {ci: {steps: [{uses: openai/codex-action@v1}]}}", encoding="utf-8")
    workflow = tmp_path / WORKFLOW
    workflow.parent.mkdir(parents=True)
    workflow.symlink_to("../../.env")
    result = IDEAgentScanner().scan(tmp_path)
    assert not result.components
    assert any(WORKFLOW in gap for gap in result.surfaces_excluded)


def test_default_scan_applies_accepted_workflow_exclusion(tmp_path):
    root = tmp_path / "repo"
    write_workflow(root, "on: push\njobs: {ci: {steps: [{uses: openai/codex-action@v1}]}}")
    (root / ".nexus-symbiote.yaml").write_text(
        f"scan: {{exclude_paths: [{WORKFLOW}]}}", encoding="utf-8"
    )
    output = tmp_path / "bom.json"
    run = CliRunner().invoke(
        main, ["scan", str(root), "--accept-project-policy", "--report-only", "-o", str(output)]
    )
    assert run.exit_code == 0, run.output
    assert all(
        c["name"] != "openai/codex-action" for c in json.loads(output.read_text())["components"]
    )


def test_reused_non_agent_step_needs_no_graph_expansion(tmp_path):
    write_workflow(
        tmp_path,
        "on: push\njobs: {build: {steps: [ &checkout {uses: actions/checkout@v4}, *checkout ]}}",
    )
    result = IDEAgentScanner().scan(tmp_path)
    assert not result.components and not result.scan_failures
    assert WORKFLOW in result.surfaces_scanned


def test_ref_drift_with_and_without_operator_key(tmp_path, monkeypatch):
    root = tmp_path / "project"
    runner = CliRunner()
    key = "NEXUS_SYMBIOTE_SOURCE_BINDING_KEY"
    monkeypatch.delenv(key, raising=False)

    def snapshot(name, ref):
        write_workflow(
            root, f"on: push\njobs: {{ci: {{steps: [{{uses: openai/codex-action@{ref}}}]}}}}"
        )
        path = tmp_path / f"{name}.json"
        result = runner.invoke(main, ["scan", str(root), "--report-only", "-o", str(path)])
        assert result.exit_code == 0, result.output
        assert ref not in path.read_text()
        return str(path)

    first = snapshot("first", "private-branch-one")
    second = snapshot("second", "private-branch-two")
    change = runner.invoke(main, ["diff", first, second, "--fail-on-alert"])
    assert change.exit_code == 1 and "unbound" in change.output

    monkeypatch.setenv(key, "test-key-" * 5)
    first = snapshot("first", "private-branch-one")
    same = snapshot("repeat", "private-branch-one")
    assert runner.invoke(main, ["diff", first, same, "--fail-on-alert"]).exit_code == 0
    second = snapshot("second", "private-branch-two")
    change = runner.invoke(main, ["diff", first, second, "--fail-on-alert"])
    assert runner.invoke(main, ["diff", first, second, "--fail-on-alert"]).exit_code == 1
    assert "static_value_binding changed" in change.output
    assert "private-branch" not in change.output


def test_parse_yaml_mapping_rejects_non_scalar_bool_key_in_workflow_mode():
    from nexus_symbiote.policy import PolicyError, parse_yaml_mapping

    with pytest.raises(PolicyError):
        parse_yaml_mapping("!!bool [a]: 1\n", github_workflow=True)


def test_workflow_bom_ref_neutralizes_escape_sequences_and_allows_secret_named_workflows(tmp_path):
    root = tmp_path / "repo"
    # Direct workflow file with "secret" in its filename is not withheld as a credential file.
    write_workflow(
        root,
        "on: push\njobs: {ci: {steps: [{uses: openai/codex-action@v1}]}}\n",
        ".github/workflows/secret-scan.yml",
    )
    # Workflow filename carrying a raw ANSI escape sequence is neutralized in bom_ref.
    write_workflow(
        root,
        "on: push\njobs: {ci: {steps: [{uses: anthropics/claude-code-action@v1}]}}\n",
        ".github/workflows/ci\x1b[2K.yml",
    )
    result = IDEAgentScanner().scan(root)
    assert not result.surfaces_excluded
    assert not result.scan_failures
    by_name = {c.name: c for c in result.components}
    assert "openai/codex-action" in by_name
    assert "anthropics/claude-code-action" in by_name
    assert "\x1b" not in by_name["anthropics/claude-code-action"].bom_ref
    for fmt, ext in (("json", "json"), ("cyclonedx", "cdx.json"), ("sarif", "sarif.json")):
        out = tmp_path / f"bom.{ext}"
        res = CliRunner().invoke(
            main, ["scan", str(root), "--report-only", "-f", fmt, "-o", str(out)]
        )
        assert res.exit_code == 0, res.output
        assert "\x1b" not in out.read_text(encoding="utf-8")


@pytest.mark.parametrize(
    "mention",
    ["with: {repository: openai/codex-action}", "with: {name: anthropics/claude-code-action}"],
)
def test_an_anchored_workflow_that_only_mentions_an_agent_repository_is_not_refused(
    tmp_path, mention
):
    # GitHub runs a repository action only with a ref, so a scalar without "@" names no
    # step: an anchored workflow that mentions the repository elsewhere is not an agent's.
    text = (
        "on: push\ndefaults: &d {run: {shell: bash}}\njobs:\n  a:\n    runs-on: ubuntu-latest\n"
        f"    defaults: *d\n    steps:\n    - uses: actions/checkout@v4\n      {mention}\n"
    )
    write_workflow(tmp_path, text)
    result = IDEAgentScanner().scan(tmp_path)
    assert not result.components and not result.scan_failures
    write_workflow(tmp_path, text.replace("actions/checkout@v4", "openai/codex-action@v1"))
    result = IDEAgentScanner().scan(tmp_path)
    assert not result.components
    assert result.scan_failures == [f"{WORKFLOW}: YAML mapping parse failed or unsupported"]
