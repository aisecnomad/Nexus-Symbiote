"""The upstream gate must account for every label on the reviewed source bytes."""

import importlib
import json
import subprocess
from pathlib import Path

import pytest

DIRECTORY = Path(__file__).resolve().parents[1] / "benchmarks" / "inventory"


@pytest.fixture
def gate(monkeypatch):
    monkeypatch.syspath_prepend(str(DIRECTORY))
    return importlib.import_module("check_upstream")


@pytest.fixture
def report(gate):
    return {
        "manifest_sha256": gate.MANIFEST_DIGEST,
        "unlabeled_predictions": 0,
        "counts": {
            "tp": 19,
            "tn": 2,
            "fp": 0,
            "fn": 0,
            "unknown_positive_labels": 0,
            "unknown_negative_labels": 0,
        },
        "cases": [
            {
                "case": case["id"],
                "revision": case["revision"],
                "snapshot": {"sha256": gate.SNAPSHOTS[case["id"]]},
                "counts": {
                    "tp": len(case["tools"]),
                    "tn": len(case["decoys"]),
                    "fp": 0,
                    "fn": 0,
                    "unknown_positive_labels": 0,
                    "unknown_negative_labels": 0,
                    "unexpected_unlabeled": [],
                },
                "collection_failures": [],
                "expected_not_found": [],
                "explicit_decoys_reported": [],
            }
            for case in gate.cases()
        ],
    }


@pytest.mark.parametrize(
    "field,value",
    [
        ("tp", 1),
        ("fn", 1),
        ("fn", False),
        ("fp", 0.0),
        ("fp", 1),
        ("unknown_positive_labels", 1),
        ("unknown_negative_labels", 1),
        ("unexpected_unlabeled", ["unreviewed"]),
    ],
)
def test_count_change_fails(gate, report, field, value):
    row = report["cases"][0]
    row["counts"][field] = value
    assert gate.verify(report) == [row["case"]]


@pytest.mark.parametrize(
    "field", ["collection_failures", "expected_not_found", "explicit_decoys_reported"]
)
def test_failed_replay_writes_evidence(tmp_path, monkeypatch, gate, report, field):
    row = report["cases"][1]
    row[field] = ["failed"]
    monkeypatch.setattr(gate, "run", lambda snapshots: report)
    monkeypatch.setattr(gate, "fetch", lambda *_: pytest.fail("offline run fetched"))
    path = tmp_path / "out.json"
    assert gate.main(["--snapshots", str(tmp_path), "--out", str(path)]) == 1
    assert json.loads(path.read_text()) == {
        "passed": False,
        "failed_cases": [row["case"]],
        "result": report,
    }


def test_requires_all_inputs_in_reviewed_order(gate, report):
    assert gate.verify(report) == []
    report["cases"].reverse()
    with pytest.raises(ValueError, match="source identity"):
        gate.verify(report)
    report["cases"].pop()
    with pytest.raises(ValueError, match="case set"):
        gate.verify(report)


@pytest.mark.parametrize("field", ["snapshot", "revision"])
def test_identity_is_independent_of_counts(gate, report, field):
    report["cases"][0][field] = {"sha256": "a" * 64} if field == "snapshot" else "b" * 40
    with pytest.raises(ValueError, match="source identity"):
        gate.verify(report)


def test_invalid_manifest_rejected_before_network(tmp_path, monkeypatch, gate):
    path = tmp_path / "altered.json"
    path.write_bytes(gate.MANIFEST.read_bytes() + b"\n")
    monkeypatch.setattr(gate, "MANIFEST", path)
    monkeypatch.setattr(gate, "fetch", lambda *_: pytest.fail("unexpected fetch"))
    out = tmp_path / "out.json"
    assert gate.main(["--fetch", "--out", str(out)]) == 1
    assert json.loads(out.read_bytes())["failed_stage"] == "manifest"


def test_fetch_timeout_cannot_be_mistaken_for_a_clean_scan(tmp_path, monkeypatch, gate):
    def timeout(_):
        raise subprocess.TimeoutExpired("git", 120)

    monkeypatch.setattr(gate, "fetch", timeout)
    monkeypatch.setattr(gate, "run", lambda *_: pytest.fail("unexpected scan"))
    out = tmp_path / "out.json"
    assert gate.main(["--fetch", "--out", str(out)]) == 1
    assert json.loads(out.read_bytes()) == {
        "passed": False,
        "failed_stage": "fetch",
        "error_type": "TimeoutExpired",
    }


def test_fetch_is_pinned_bare_and_credential_free(tmp_path, monkeypatch, gate):
    calls = []
    monkeypatch.setattr(gate.shutil, "which", lambda _: "/usr/bin/git")
    monkeypatch.setenv("GITHUB_TOKEN", "fixture")
    monkeypatch.setattr(gate.subprocess, "run", lambda args, **kw: calls.append((args, kw)))
    gate.fetch(tmp_path)
    assert len(calls) == 2 * len(gate.SNAPSHOTS)
    for case, (init, _), (fetch, options) in zip(
        gate.cases(), calls[::2], calls[1::2], strict=True
    ):
        assert "--bare" in init
        assert fetch[-2:] == [f"https://github.com/{case['repository']}.git", case["revision"]]
        assert "--quiet" in fetch and "--no-recurse-submodules" in fetch
        assert "http.followRedirects=false" in fetch
        assert (
            options["check"]
            and options["stdin"] == subprocess.DEVNULL
            and options["stdout"] == subprocess.DEVNULL
            and options["stderr"] == subprocess.DEVNULL
        )
        assert options["env"]["GIT_ALLOW_PROTOCOL"] == "https"
        assert options["env"]["GIT_TERMINAL_PROMPT"] == "0"
        assert "GITHUB_TOKEN" not in options["env"]


def test_nonisolated_mode_cannot_certify_a_wheel(tmp_path, monkeypatch, gate):
    monkeypatch.setattr(gate, "run", lambda *_: pytest.fail("unexpected scan"))
    with pytest.raises(SystemExit) as exc:
        gate.main(
            ["--installed", "--snapshots", str(tmp_path), "--out", str(tmp_path / "out.json")]
        )
    assert exc.value.code == 2


@pytest.mark.parametrize("key,value", [("fn", 1), ("fp", 0.0), ("tp", 18), ("tn", True)])
def test_aggregate_must_agree_with_reviewed_labels(gate, report, key, value):
    report["counts"][key] = value
    assert gate.verify(report) == ["aggregate"]


@pytest.mark.parametrize("value", [1, False, 0.0, None])
def test_unlabeled_total_requires_an_integer_zero(gate, report, value):
    report["unlabeled_predictions"] = value
    assert gate.verify(report) == ["aggregate"]


def test_incomplete_summary_preserves_a_diagnostic(tmp_path, gate, monkeypatch):
    monkeypatch.setattr(gate, "run", lambda _: {"cases": []})
    path = tmp_path / "failure.json"
    assert gate.main(["--snapshots", str(tmp_path), "--out", str(path)]) == 1
    result = json.loads(path.read_text())
    assert result["failed_stage"] == "verification" and result["passed"] is False
