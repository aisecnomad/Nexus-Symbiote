"""The Action's credential allowlist is a caller-owned file, never checkout content."""

from __future__ import annotations

import importlib.util
import os
import subprocess
import sys
import tempfile
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "action_credential_allowlist_runner", ROOT / "scripts/run_action.py"
)
assert SPEC is not None and SPEC.loader is not None
runner = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = runner
SPEC.loader.exec_module(runner)

REVIEWED = 'allow:\n  - path: "CLAUDE.md"\n    reason: "Vendor documentation sample."\n'
REPLACED = 'allow:\n  - path: "src/**"\n    reason: "Swapped after it was read."\n'
SAMPLE = "AKIA" + "IOSFODNN7EXAMPLE"


def _layout(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[Path, Path, Path]:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    reviewed = tmp_path / "caller" / "allow.yaml"
    reviewed.parent.mkdir()
    reviewed.write_text(REVIEWED)
    runner_temp = tmp_path / "runner-temp"
    runner_temp.mkdir()
    monkeypatch.setattr(tempfile, "gettempdir", lambda: str(runner_temp))
    return workspace, reviewed, runner_temp


def test_action_passes_the_allowlist_only_as_data() -> None:
    action = yaml.safe_load((ROOT / "action.yml").read_text())
    assert action["inputs"]["credential-allowlist"]["default"] == ""
    scan = next(step for step in action["runs"]["steps"] if step.get("id") == "scan")
    assert scan["env"]["SYMBIOTE_CREDENTIAL_ALLOWLIST"] == "${{ inputs.credential-allowlist }}"
    assert "${{" not in scan["run"] and "allowlist" not in scan["run"]


def test_one_allowlist_snapshot_reaches_collection_validation_and_risk(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    workspace, reviewed, runner_temp = _layout(tmp_path, monkeypatch)
    config = runner.Config.from_env(
        {
            "GITHUB_WORKSPACE": str(workspace),
            "RUNNER_TEMP": str(runner_temp),
            "SYMBIOTE_CREDENTIAL_ALLOWLIST": str(reviewed),
        }
    )
    reviewed.write_text(REPLACED)
    calls: list[list[str]] = []
    seen: list[str] = []

    def command(args: list[str]) -> subprocess.CompletedProcess[str]:
        calls.append(args)
        snapshot = Path(args[args.index("--credential-allowlist") + 1])
        if os.name == "posix":
            assert snapshot.stat().st_mode & 0o077 == 0
        seen.append(snapshot.read_text())
        if args[0] == "scan":
            Path(args[args.index("--output") + 1]).write_text("{}")
        return subprocess.CompletedProcess(args, 0, '{"overall_score": 0}', "")

    assert runner.run(config, command=command, outputs=tmp_path / "outputs") == 0
    scan, validate, risk = calls
    assert [scan[0], validate[0], risk[0]] == ["scan", "validate", "risk"]
    assert all(args.count("--credential-allowlist") == 1 for args in calls)
    assert all("--no-project-policy" in args for args in calls)
    assert scan.index("--credential-allowlist") < scan.index("--")
    snapshot = Path(scan[scan.index("--credential-allowlist") + 1])
    assert snapshot.is_relative_to(runner_temp.resolve())
    assert snapshot != reviewed and not snapshot.is_relative_to(workspace)
    assert {args[args.index("--credential-allowlist") + 1] for args in calls} == {str(snapshot)}
    assert seen == [REVIEWED] * 3
    assert not snapshot.exists()


def test_an_empty_allowlist_input_suppresses_nothing(tmp_path: Path) -> None:
    config = runner.Config.from_env(
        {"GITHUB_WORKSPACE": str(tmp_path), "SYMBIOTE_CREDENTIAL_ALLOWLIST": ""}
    )
    assert config.credential_allowlist is None
    calls: list[list[str]] = []

    def command(args: list[str]) -> subprocess.CompletedProcess[str]:
        calls.append(args)
        if args[0] == "scan":
            Path(args[args.index("--output") + 1]).write_text("{}")
        return subprocess.CompletedProcess(args, 0, '{"overall_score": 0}', "")

    assert runner.run(config, command=command, outputs=tmp_path / "outputs") == 0
    assert len(calls) == 3 and all("--credential-allowlist" not in args for args in calls)


def _in_workspace(tmp_path: Path, workspace: Path) -> str:
    return str(workspace / "allow.yaml")


def _relative(tmp_path: Path, workspace: Path) -> str:
    return "allow.yaml"


def _symlink_into_workspace(tmp_path: Path, workspace: Path) -> str:
    link = tmp_path / "caller" / "link.yaml"
    link.symlink_to(workspace / "allow.yaml")
    return str(link)


def _hard_link_to_workspace_file(tmp_path: Path, workspace: Path) -> str:
    link = tmp_path / "caller" / "hardlink.yaml"
    os.link(workspace / "allow.yaml", link)
    return str(link)


def _oversized(tmp_path: Path, workspace: Path) -> str:
    big = tmp_path / "caller" / "big.yaml"
    big.write_bytes(b"#" * (runner.MAX_CREDENTIAL_ALLOWLIST_BYTES + 1))
    return str(big)


@pytest.mark.parametrize(
    "build,message",
    [
        (_in_workspace, "outside GITHUB_WORKSPACE"),
        (_relative, "outside GITHUB_WORKSPACE"),
        (_symlink_into_workspace, "regular file reached without symlinks"),
        (_hard_link_to_workspace_file, "must not be a hard link"),
        (_oversized, "byte limit"),
    ],
)
def test_the_allowlist_must_be_a_caller_owned_regular_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, build, message: str
) -> None:
    workspace, _, _ = _layout(tmp_path, monkeypatch)
    (workspace / "allow.yaml").write_text(REVIEWED)
    monkeypatch.chdir(tmp_path)
    with pytest.raises(ValueError, match=message):
        runner.Config.from_env(
            {
                "GITHUB_WORKSPACE": str(workspace),
                "SYMBIOTE_CREDENTIAL_ALLOWLIST": build(tmp_path, workspace),
            }
        )


def test_the_snapshot_needs_a_trusted_directory_outside_the_checkout(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    workspace, _, _ = _layout(tmp_path, monkeypatch)
    inside = workspace / "tmp"
    inside.mkdir()
    monkeypatch.setattr(tempfile, "gettempdir", lambda: str(inside))
    config = SimpleNamespace(
        signature_policy=None,
        credential_allowlist=REVIEWED.encode(),
        scratch_parent=inside,
        workspace=workspace,
    )
    with (
        mock.patch("nexus_symbiote.utils.crypto._trust_anchor_error", return_value="untrusted"),
        pytest.raises(runner.ActionError, match="credential-allowlist needs a writable"),
    ):
        runner._scratch_parent(config)
    # Without the list there is nothing to protect, so the configured directory is kept.
    config.credential_allowlist = None
    assert runner._scratch_parent(config) == inside


def test_the_gate_applies_the_caller_list_and_ignores_the_checkout_list(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    workspace, reviewed, runner_temp = _layout(tmp_path, monkeypatch)
    (workspace / "CLAUDE.md").write_text(f"# Deploy\n\nSet `AWS_ACCESS_KEY_ID={SAMPLE}`.\n")
    env = {
        "GITHUB_WORKSPACE": str(workspace),
        "RUNNER_TEMP": str(runner_temp),
        "SYMBIOTE_VALIDATE": "false",
        "SYMBIOTE_FAIL_ON_SEVERITY": "high",
        "SYMBIOTE_UPLOAD_ARTIFACT": "false",
        "SYMBIOTE_SARIF": "false",
    }

    def outcome(extra: dict[str, str]) -> int:
        return int(runner.run(runner.Config.from_env({**env, **extra}), outputs=tmp_path / "out"))

    assert outcome({}) == 1
    assert outcome({"SYMBIOTE_CREDENTIAL_ALLOWLIST": str(reviewed)}) == 0
    # A list in the checkout vouches for nothing: the Action never reads it.
    (workspace / ".nexus-symbiote-credential-allowlist.yaml").write_text(REVIEWED)
    assert outcome({}) == 1


@pytest.mark.skipif(os.name != "posix", reason="POSIX trust-anchor permissions")
def test_the_action_rejects_a_group_writable_original_allowlist(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    workspace, reviewed, _ = _layout(tmp_path, monkeypatch)
    reviewed.chmod(0o664)
    with pytest.raises(runner.InputError, match="group- or world-writable"):
        runner.Config.from_env(
            {"GITHUB_WORKSPACE": str(workspace), "SYMBIOTE_CREDENTIAL_ALLOWLIST": str(reviewed)}
        )


@pytest.mark.parametrize(
    ("validate", "risk_check"),
    # With neither gate the scan's own record is the one the summary shows.
    [("true", "true"), ("true", "false"), ("false", "false")],
)
def test_the_step_summary_shows_what_the_list_suppressed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, validate: str, risk_check: str
) -> None:
    workspace, reviewed, runner_temp = _layout(tmp_path, monkeypatch)
    (workspace / "CLAUDE.md").write_text(f"# Deploy\n\nSet `AWS_ACCESS_KEY_ID={SAMPLE}`.\n")
    config = runner.Config.from_env(
        {
            "GITHUB_WORKSPACE": str(workspace),
            "RUNNER_TEMP": str(runner_temp),
            "SYMBIOTE_CREDENTIAL_ALLOWLIST": str(reviewed),
            "SYMBIOTE_VALIDATE": validate,
            "SYMBIOTE_RISK_CHECK": risk_check,
            "SYMBIOTE_FAIL_ON_SEVERITY": "high",
            "SYMBIOTE_UPLOAD_ARTIFACT": "false",
            "SYMBIOTE_SARIF": "false",
        }
    )
    summary = tmp_path / "summary.md"
    assert runner.run(config, outputs=tmp_path / "out", summary=summary) == 0
    text = summary.read_text(encoding="utf-8")
    # A reviewer reads the summary, so the suppression is recorded there and not only in logs.
    assert "Credential allowlist: operator credential allowlist entry 1" in text
    assert "suppressed 1 distinct vendor token\\(s\\) in 1 file\\(s\\)" in text
    assert SAMPLE not in text
