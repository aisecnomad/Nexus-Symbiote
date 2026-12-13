"""The precision gate over a benchmark scan made now, not over committed numbers.

A gate that reads the committed AIBOM-Bench score file passes whatever the collectors do,
because nothing recomputes that file. ``--fresh`` builds the benchmark corpus, scans it with
this checkout and applies the class recall floors to that run.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

import scripts.check_precision_gate as precision_gate
from nexus_symbiote.core.aibom import AIBOM
from nexus_symbiote.core.models import ModelComponent
from nexus_symbiote.scanner_catalog import BUILTIN_SCANNER_NAMES

COMMITTED = precision_gate.BENCH_DIR / "results" / "scores.json"


def test_archived_corpora_do_not_appear_as_tools(tmp_path: Path) -> None:
    results = tmp_path / "results"
    for name in (
        "tool/airgap",
        "alternate/depth64",
        "alt/nested/airgap",
        "corpus-b/nested/network",
    ):
        capture = results / name
        capture.mkdir(parents=True)
        (capture / "exit").write_text("0\n", encoding="utf-8")

    bench = precision_gate.BENCH_DIR
    scored = tmp_path / "scores.json"
    subprocess.run(  # noqa: S603 - the repository scorer reads local fixture files
        [
            sys.executable,
            str(bench / "score.py"),
            "--results",
            str(results),
            "--schemas",
            str(bench / "schemas"),
            "--out",
            str(scored),
        ],
        check=True,
        timeout=30,
    )
    assert set(json.loads(scored.read_text(encoding="utf-8"))) == {"tool", "alternate"}


def test_fresh_scan_uses_the_checkout_with_a_symlinked_temp_root(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    physical = tmp_path / "physical"
    physical.mkdir()
    alias = tmp_path / "alias"
    alias.symlink_to(physical, target_is_directory=True)
    monkeypatch.setenv("PYTHONPATH", "src")
    monkeypatch.setenv("NEXUS_SYMBIOTE_LIMITS", "unknown=1")
    calls = []
    invoke = precision_gate.subprocess.run

    def record(args, **kwargs):
        calls.append((kwargs["cwd"], kwargs["env"]))
        return invoke(args, **kwargs)

    monkeypatch.setattr(precision_gate.subprocess, "run", record)
    scores = precision_gate.fresh_scores(alias)
    assert not precision_gate.evaluate_class_floors(scores)
    assert len(calls) == 3
    for cwd, env in calls:
        assert cwd == physical
        assert Path(env["PYTHONPATH"]) == Path(__file__).resolve().parents[1] / "src"
        assert "NEXUS_SYMBIOTE_LIMITS" not in env


def test_the_fresh_gate_scores_a_scan_made_by_this_checkout(tmp_path: Path) -> None:
    out = tmp_path / "precision-gate.json"
    assert precision_gate.main(["--fresh", "--out", str(out)]) == 0
    summary = json.loads(out.read_text(encoding="utf-8"))
    assert summary["passed"] is True
    assert (summary["aibom_bench_status"], summary["aibom_bench_source"]) == ("passed", "fresh-run")
    measured = summary["aibom_bench_fresh_class_recall"]
    assert set(measured) == set(precision_gate.DEFAULT_CLASS_FLOORS)
    for name, floor in precision_gate.DEFAULT_CLASS_FLOORS.items():
        assert measured[name] >= floor, name
    corpora = summary["aibom_bench_corpora"]
    assert set(corpora) == {"A", "B"}
    for corpus_id, labels, decoys in (("A", 76, 6), ("B", 53, 4)):
        result = corpora[corpus_id]
        assert result["passed"] is True
        assert result["label_count"] == labels
        assert result["decoy_count"] == decoys
        assert 0 < result["matched_labels"] <= labels
        assert result["class_floors"] == precision_gate.FRESH_CLASS_FLOORS[corpus_id]
        for name, floor in result["class_floors"].items():
            assert result["class_recall"][name] >= floor
    assert corpora["A"]["reported_decoys"] == []
    assert set(corpora["B"]["reported_decoys"]) <= {"decoy.vendored-mcp"}
    assert corpora["B"]["class_recall"]["a2a"] is None
    assert corpora["B"]["class_recall"]["skill"] is None
    assert corpora["B"]["class_recall"]["model"] == 1.0
    assert corpora["B"]["class_recall"]["container"] >= 0.4


def test_a_collector_that_stops_finding_a_class_fails_the_fresh_gate(tmp_path: Path) -> None:
    """The regression the committed numbers cannot show: a scan without the MCP collector."""
    without_mcp = tuple(
        argument
        for name in sorted(BUILTIN_SCANNER_NAMES - {"mcp"})
        for argument in ("--scanner", name)
    )
    work = tmp_path / "work"
    work.mkdir()
    scores = precision_gate.fresh_scores(work, scan_options=without_mcp)
    failures = precision_gate.evaluate_class_floors(scores)
    assert any(failure.startswith("mcp-server: recall ") for failure in failures), failures
    committed = json.loads(COMMITTED.read_text(encoding="utf-8"))
    assert precision_gate.evaluate_class_floors(committed) == []


def test_a_fresh_run_that_cannot_be_scored_fails_the_gate(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    work = tmp_path / "work"
    work.mkdir()
    # --check writes no inventory, so there is nothing to score.
    with pytest.raises(ValueError, match="wrote no inventory"):
        precision_gate.fresh_scores(work, scan_options=("--check",))

    def unscorable(_work: Path, **kwargs) -> dict[str, object]:
        raise ValueError("the benchmark run could not be scored")

    monkeypatch.setattr(precision_gate, "fresh_scores", unscorable)
    out = tmp_path / "precision-gate.json"
    assert precision_gate.main(["--fresh", "--out", str(out)]) == 1
    summary = json.loads(out.read_text(encoding="utf-8"))
    assert summary["aibom_bench_status"] == "failed"
    assert summary["failures"] == [
        f"Corpus {name}: scores: ValueError: the benchmark run could not be scored"
        for name in ("A", "B")
    ]


def test_fresh_and_a_score_file_cannot_be_combined(tmp_path: Path) -> None:
    with pytest.raises(SystemExit) as refused:
        precision_gate.main(["--fresh", "--scores", str(COMMITTED), "--out", str(tmp_path / "o")])
    assert refused.value.code == 2


def _perfect_scores(corpus_id: str) -> dict:
    truth_file = "ground_truth_b.json" if corpus_id == "B" else "ground_truth.json"
    truth = json.loads((precision_gate.BENCH_DIR / truth_file).read_bytes())
    labelled = {label["class"] for label in truth["components"]}
    return {
        "nexus-symbiote": {
            "d1": {
                "class_recall": {k: 1.0 if k in labelled else None for k in truth["classes"]},
                "weighted_recall": 1.0,
                "components": {
                    c["id"]: {
                        "detected": True,
                        "soft": c.get("soft", False),
                        "matched": (c.get("match_any") or [c["match_regex"]])[0],
                        "override": None,
                    }
                    for c in truth["components"]
                },
                "decoys": {
                    d["id"]: {"reported": False, "kind": d["kind"]} for d in truth["decoys"]
                },
            }
        }
    }


def test_corpus_b_alone_can_fail_the_gate(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    runs = {}

    def simulate(work: Path, *, corpus_id: str, installed: bool) -> dict:
        assert not installed
        runs[corpus_id] = work
        scores = _perfect_scores(corpus_id)
        if corpus_id == "B":
            d1 = scores["nexus-symbiote"]["d1"]
            d1["components"]["ci.codex-action"].update(detected=False, matched=None)
            d1["class_recall"]["ci-agent"] = 0
            d1["weighted_recall"] = round(1 - 1 / 21.5, 3)
        return scores

    monkeypatch.setattr(precision_gate, "fresh_scores", simulate)
    output = tmp_path / "report.json"
    assert precision_gate.main(["--fresh", "--out", str(output)]) == 1
    assert runs["A"] != runs["B"]
    report = json.loads(output.read_bytes())
    assert report["aibom_bench_status"] == "failed"
    assert report["aibom_bench_corpora"]["A"]["passed"]
    assert not report["aibom_bench_corpora"]["B"]["passed"]
    assert report["failures"] == ["Corpus B: ci-agent: recall 0.000 fell below floor 1.000"]


@pytest.mark.parametrize(
    ("corpus_id", "decoy", "permitted"),
    [
        ("A", "decoy.test-fixture", False),
        ("B", "decoy.vendored-mcp", True),
        ("B", "decoy.readme-model", False),
    ],
)
def test_only_the_known_soft_decoy_is_permitted(corpus_id, decoy, permitted):
    scores = _perfect_scores(corpus_id)
    scores["nexus-symbiote"]["d1"]["decoys"][decoy]["reported"] = True
    report, failures = precision_gate.evaluate_fresh(corpus_id, scores)
    assert report["reported_decoys"] == [decoy]
    assert report["passed"] is permitted
    assert bool(failures) is not permitted


@pytest.mark.parametrize(
    "change",
    [
        lambda d: d["decoys"].pop("decoy.readme-model"),
        lambda d: d["decoys"]["decoy.vendored-mcp"].update(kind="hard"),
        lambda d: d["decoys"]["decoy.comment-model"].update(reported=0),
        lambda d: d["components"].pop("ci.codex-action"),
        lambda d: d["components"]["ci.codex-action"].update(override="manual"),
        lambda d: d["components"]["ci.codex-action"].update(detected=False),
        lambda d: d["components"]["ci.codex-action"].update(matched="unsupported text"),
        lambda d: d["class_recall"].pop("model"),
        lambda d: d["class_recall"].update(skill=0),
        lambda d: d["class_recall"].update(model=0.9),
        lambda d: d["class_recall"].update(model=True),
        lambda d: d["class_recall"].update(training=None),
        lambda d: d.update(weighted_recall=0.999),
        lambda d: d.update(weighted_recall=float("nan")),
    ],
)
def test_incomplete_or_contradictory_scores_are_rejected(change):
    scores = _perfect_scores("B")
    change(scores["nexus-symbiote"]["d1"])
    with pytest.raises(ValueError):
        precision_gate.evaluate_fresh("B", scores)


def test_corpus_a_cannot_substitute_for_b():
    with pytest.raises(ValueError, match="score labels"):
        precision_gate.evaluate_fresh("B", _perfect_scores("A"))


def test_historical_scores_reject_ambiguous_input(tmp_path: Path):
    path = tmp_path / "duplicate.json"
    path.write_text('{"classes": {}, "classes": {}}', encoding="utf-8")
    with pytest.raises(ValueError, match="Duplicate"):
        precision_gate._read_object(path)
    for value in [True, 1.1, -0.1, float("inf"), float("nan"), 10**1000]:
        assert precision_gate.evaluate_class_floors({"classes": {"tool": value}}, {"tool": 0}) == [
            "tool: invalid recall value"
        ]


def test_installed_runs_isolate_the_scanner_and_use_corpus_b_ground_truth(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    calls = []

    def local_run(args, **kwargs):
        assert args[:2] == [sys.executable, "-I"]
        assert "PYTHONPATH" not in kwargs["env"]
        calls.append(args)
        if "-o" in args:
            model = ModelComponent(bom_ref="model:test", name="test")
            path = Path(args[args.index("-o") + 1])
            path.write_text(AIBOM(components=[model]).to_native_json(), encoding="utf-8")
        if "--strict" in args:
            Path(args[args.index("--out") + 1]).write_text(
                json.dumps(_perfect_scores("B")), encoding="utf-8"
            )
        return subprocess.CompletedProcess(args, 0)

    monkeypatch.setenv("PYTHONPATH", "src")
    monkeypatch.setattr(precision_gate.subprocess, "run", local_run)
    precision_gate.fresh_scores(tmp_path, corpus_id="B", installed=True)
    build, scan, score = calls
    assert Path(build[2]).name == "build_corpus_b.py"
    assert scan[2:5] == ["-m", "nexus_symbiote", "scan"]
    assert Path(score[score.index("--ground-truth") + 1]).name == "ground_truth_b.json"
    assert "--strict" in score
    assert json.loads(Path(score[score.index("--overrides") + 1]).read_bytes()) == {"overrides": []}


@pytest.mark.parametrize("output", ["plain text", "{}"])
def test_only_nonempty_native_output_reaches_the_scorer(tmp_path, monkeypatch, output):
    def local_run(args, **kwargs):
        assert "--strict" not in args
        if "-o" in args:
            Path(args[args.index("-o") + 1]).write_text(output, encoding="utf-8")
        return subprocess.CompletedProcess(args, 0)

    monkeypatch.setattr(precision_gate.subprocess, "run", local_run)
    with pytest.raises(ValueError):
        precision_gate.fresh_scores(tmp_path)


def test_installed_option_refuses_an_unqualified_checkout(monkeypatch: pytest.MonkeyPatch):
    flags = SimpleNamespace(isolated=0)
    monkeypatch.setattr(precision_gate, "sys", SimpleNamespace(flags=flags))
    assert not precision_gate._installed_package()
    flags.isolated = 1
    src = precision_gate.BENCH_DIR.parents[1] / "src"
    module = SimpleNamespace(__file__=src / "nexus_symbiote" / "__init__.py")
    monkeypatch.setattr(precision_gate, "nexus_symbiote", module)
    package = SimpleNamespace(locate_file=src.joinpath)
    monkeypatch.setattr(precision_gate, "distribution", lambda _: package)
    for args in (["--installed"], ["--fresh", "--installed"]):
        with pytest.raises(SystemExit) as refused:
            precision_gate.main(args)
        assert refused.value.code == 2


def test_installed_requires_the_distributions_own_import(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    monkeypatch.setattr(precision_gate, "sys", SimpleNamespace(flags=SimpleNamespace(isolated=1)))
    module = SimpleNamespace(__file__=tmp_path / "nexus_symbiote" / "__init__.py")
    monkeypatch.setattr(precision_gate, "nexus_symbiote", module)
    package = SimpleNamespace(locate_file=tmp_path.joinpath)
    monkeypatch.setattr(precision_gate, "distribution", lambda _: package)
    assert precision_gate._installed_package()
    package.locate_file = (tmp_path / "other").joinpath
    assert not precision_gate._installed_package()
