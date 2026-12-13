"""Precision and drift-regression gate (`make precision`).

Enforces:
1. Committed per-case security regression contracts (`benchmarks/manifest.json`).
2. `model_drift` and `a2a_scope_drift` drift-detection invariants over `AIBOMDiffer`.
3. Independent class recall and decoy gates for both AIBOM-Bench corpora (`--fresh`).
   A supplied or archived score file checks only the original Corpus A recall floors.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
import time
from importlib.metadata import PackageNotFoundError, distribution
from pathlib import Path
from typing import Any, TypeGuard

_SCRIPTS_DIR = str(Path(__file__).resolve().parent)
if _SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, _SCRIPTS_DIR)

from benchmark_security import DEFAULT_MANIFEST, load_manifest, run_benchmark  # noqa: E402
from check_security_regressions import regression_failures  # noqa: E402

import nexus_symbiote  # noqa: E402
from nexus_symbiote.core.aibom import AIBOM  # noqa: E402
from nexus_symbiote.core.enums import SerializationSafety  # noqa: E402
from nexus_symbiote.core.hashing import open_regular_file, parse_json_strict  # noqa: E402
from nexus_symbiote.core.models import A2AServerComponent, ModelComponent  # noqa: E402
from nexus_symbiote.diff.differ import AIBOMDiffer  # noqa: E402

# Historical scores predate the dataset and CI agent collectors.
DEFAULT_CLASS_FLOORS: dict[str, float] = {
    "a2a": 1.00,
    "guardrail": 1.00,
    "mcp-server": 0.90,
    "model": 0.70,
    "model-file": 0.85,
    "package": 0.60,
    "prompt": 0.70,
    "skill": 1.00,
    "tool": 0.80,
    "vector-store": 0.65,
}

# Native JSON only, strict matching and no overrides. Zero floors still require a
# measurement. In B only a2a and skill have no labels and must stay unscored.
FRESH_CLASS_FLOORS = {
    "A": {
        **DEFAULT_CLASS_FLOORS,
        "agent-config": 0.400,
        "ci-agent": 1.000,
        "container": 0.500,
        "dataset": 0.545,
        "mcp-server": 0.944,
        "model": 0.880,
        "model-file": 0.900,
        "package": 0.833,
        "prompt": 0.875,
        "tool": 1.000,
        "training": 0.500,
        "vector-store": 1.000,
    },
    "B": {
        # An identifier appearing in a model's source path can satisfy the lexical
        # agent-config, prompt and training matches. Do not ratchet those on paths.
        "agent-config": 0.000,
        "ci-agent": 1.000,
        "container": 0.400,
        "dataset": 0.857,
        "guardrail": 0.000,
        "mcp-server": 1.000,
        "model": 1.000,
        "model-file": 0.889,
        "package": 0.600,
        "prompt": 0.727,
        "tool": 0.800,
        "training": 0.000,
        "vector-store": 0.667,
    },
}
# Freeze the reviewed D1 class weights independently of the benchmark scorer.
# Recompute the aggregate from unrounded label totals, excluding unlabelled classes.
CLASS_WEIGHTS = {
    "mcp-server": 3,
    "tool": 2,
    "skill": 2,
    "prompt": 2,
    "model": 3,
    "model-file": 2,
    "dataset": 2,
    "training": 1,
    "vector-store": 1,
    "a2a": 1,
    "agent-config": 2,
    "ci-agent": 1,
    "container": 1,
    "package": 1,
    "guardrail": 0.5,
}
CORPUS_SUFFIX = {"A": "", "B": "_b"}
LABEL_COUNTS = {"A": (76, 6), "B": (53, 4)}


def verify_drift_kinds() -> list[str]:
    """Verify `model_drift` and `a2a_scope_drift` fail `AIBOMDiffer` with security alerts."""
    failures: list[str] = []
    differ = AIBOMDiffer()
    old_m = ModelComponent(
        bom_ref="model:weights/model.safetensors",
        name="weights/model.safetensors",
        source_path="weights/model.safetensors",
        hashes={"sha256": "0" * 64},
        serialization_safety=SerializationSafety.SAFE,
    )
    new_m = old_m.model_copy(
        update={
            "hashes": {"sha256": "f" * 64},
            "serialization_safety": SerializationSafety.UNSAFE_CODE_EXECUTION,
        }
    )
    if not differ.diff(AIBOM(components=[old_m]), AIBOM(components=[new_m])).security_alerts:
        failures.append("model_drift: altered model digest and safety raised no security alert")

    old_a = A2AServerComponent(
        bom_ref="a2a-server:partner",
        name="partner",
        endpoint_url="https://agent.example.com",
        authentication_required=True,
        skills_declared=["read-tickets"],
    )
    new_a = old_a.model_copy(
        update={"authentication_required": False, "skills_declared": ["read-tickets", "admin"]}
    )
    if not differ.diff(AIBOM(components=[old_a]), AIBOM(components=[new_a])).security_alerts:
        failures.append("a2a_scope_drift: widened A2A skills/auth raised no security alert")
    return failures


BENCH_DIR = Path(__file__).resolve().parent.parent / "benchmarks" / "aibom-bench"
FRESH_RUN_SECONDS = 600


def _object(value: object) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ValueError("expected a JSON object")
    return value


def _read_object(path: Path) -> dict[str, Any]:
    limit = 4 * 1024 * 1024
    with open_regular_file(path) as handle:
        return _object(parse_json_strict(handle.read(limit + 1), max_bytes=limit))


def fresh_scores(
    work: Path,
    scan_options: tuple[str, ...] = (),
    *,
    corpus_id: str = "A",
    installed: bool = False,
) -> dict[str, Any]:
    """Scan one newly built AIBOM-Bench corpus and score that run.

    The committed score file records one graded run, so a gate over it only catches a
    commit that lowers the recorded numbers, never a collector that stopped finding a
    class. This run is scored with strict matching and no reviewer overrides: a name in a
    coverage or log line, and a correction made for the graded run, are not detections.
    """
    suffix = CORPUS_SUFFIX[corpus_id]
    work = work.resolve(strict=True)
    deadline = time.monotonic() + FRESH_RUN_SECONDS
    corpus, home = work / "corpus", work / "home"
    out = work / "results" / "nexus-symbiote" / "airgap"
    out.mkdir(parents=True)
    home.mkdir()
    overrides = work / "no-overrides.json"
    overrides.write_text('{"overrides": []}\n', encoding="utf-8")
    scores = work / "scores.json"
    # The benchmark runner's environment: an empty HOME and a fixed build date.
    env = {
        **{
            name: value
            for name, value in os.environ.items()
            if not name.startswith("NEXUS_SYMBIOTE_")
        },
        "HOME": str(home),
        "XDG_CACHE_HOME": str(home / ".cache"),
        "XDG_CONFIG_HOME": str(home / ".config"),
        "SOURCE_DATE_EPOCH": "1700000000",
    }
    interpreter = [sys.executable]
    if installed:
        env.pop("PYTHONPATH", None)
        interpreter.append("-I")
    else:
        env["PYTHONPATH"] = str(BENCH_DIR.parents[1] / "src")

    def run(*argv: str) -> int:
        done = subprocess.run(  # noqa: S603 - this interpreter, on files of this checkout
            [*interpreter, *argv],
            cwd=work,
            env=env,
            capture_output=True,
            timeout=max(0.0, deadline - time.monotonic()),
            check=False,
        )
        return done.returncode

    manifest = str(work / "manifest.json")
    builder = BENCH_DIR / f"build_corpus{suffix}.py"
    status = run(str(builder), "--out", str(corpus), "--manifest", manifest)
    if status:
        raise ValueError(f"the benchmark corpus could not be built (status {status})")
    inventory = out / "bom.json"
    status = run(
        "-m", "nexus_symbiote", "scan", str(corpus), "-f", "json", "-o", str(inventory),
        *scan_options,
    )  # fmt: skip
    # The corpus plants findings, so the scan gate fails with status 1 and still writes.
    if status not in (0, 1) or not inventory.is_file():
        raise ValueError(f"the scan of the benchmark corpus wrote no inventory (status {status})")
    # score.py also handles text-only tools. Never score a broken native export as prose.
    if not AIBOM.load(inventory).components:
        raise ValueError("the benchmark inventory is empty")
    status = run(
        str(BENCH_DIR / "score.py"),
        "--ground-truth", str(BENCH_DIR / f"ground_truth{suffix}.json"),
        "--results", str(work / "results"),
        "--schemas", str(BENCH_DIR / "schemas"),
        "--overrides", str(overrides),
        "--strict",
        "--out", str(scores),
    )  # fmt: skip
    if status:
        raise ValueError(f"the benchmark run could not be scored (status {status})")
    return _read_object(scores)


def _valid_recall(value: object) -> TypeGuard[int | float]:
    return isinstance(value, (int, float)) and not isinstance(value, bool) and 0 <= value <= 1


def evaluate_class_floors(
    scores_doc: dict[str, Any], floors: dict[str, float] = DEFAULT_CLASS_FLOORS
) -> list[str]:
    """Check per-class recall in an AIBOM-Bench score document against recorded floors."""
    failures: list[str] = []
    per_class = scores_doc.get("per_class_recall")
    if per_class is None:
        per_class = scores_doc.get("classes")
    if per_class is None:
        # The committed AIBOM-Bench layout: {tool: {dataset: {"class_recall": {...}}}}.
        # Only dataset d1 scores component classes; any missing level fails closed below.
        bench = scores_doc.get("nexus-symbiote")
        corpus = bench.get("d1") if isinstance(bench, dict) else None
        per_class = corpus.get("class_recall") if isinstance(corpus, dict) else None
    if not isinstance(per_class, dict):
        return ["scores document missing per_class_recall / classes mapping"]
    for cls_name, floor in sorted(floors.items()):
        if cls_name not in per_class:
            failures.append(f"{cls_name}: missing from scores document")
            continue
        entry = per_class[cls_name]
        recall = entry.get("recall") if isinstance(entry, dict) else entry
        if not _valid_recall(recall):
            failures.append(f"{cls_name}: invalid recall value")
            continue
        if float(recall) + 1e-9 < floor:
            failures.append(f"{cls_name}: recall {float(recall):.3f} fell below floor {floor:.3f}")
    return failures


def _check_labels(labels: list[dict[str, Any]], measured: dict[str, Any], count: int) -> None:
    if (
        len(labels) != count
        or len(measured) != count
        or set(measured) != {label["id"] for label in labels}
    ):
        raise ValueError("missing, duplicate or unexpected score labels")


def evaluate_fresh(corpus_id: str, scores: dict[str, Any]) -> tuple[dict[str, Any], list[str]]:
    """Bind each native run to its labels before trusting the class totals."""
    truth = _read_object(BENCH_DIR / f"ground_truth{CORPUS_SUFFIX[corpus_id]}.json")
    expected_components, expected_decoys = LABEL_COUNTS[corpus_id]
    d1 = _object(_object(scores["nexus-symbiote"])["d1"])
    classes = _object(d1["class_recall"])
    hits = _object(d1["components"])
    decoys = _object(d1["decoys"])
    _check_labels(truth["components"], hits, expected_components)
    _check_labels(truth["decoys"], decoys, expected_decoys)

    floors = FRESH_CLASS_FLOORS[corpus_id]
    detected = dict.fromkeys(floors, 0)
    possible = dict.fromkeys(floors, 0)
    matches = 0
    for label in truth["components"]:
        hit = _object(hits[label["id"]])
        soft = label.get("soft", False)
        matched = hit["matched"]
        if (
            hit["override"] is not None
            or hit["soft"] is not soft
            # score.detect returns the literal or the pattern itself, never arbitrary evidence.
            or (
                matched is not None
                and (
                    not isinstance(matched, str)
                    or not matched
                    or (
                        matched not in label.get("match_any", [])
                        and matched != label.get("match_regex")
                    )
                )
            )
            or hit["detected"] is not (matched is not None)
        ):
            raise ValueError("invalid or overridden component score")
        # Two units per regular label, one per soft label, as in score.py.
        units = 1 if soft else 2
        possible[label["class"]] += units
        if hit["detected"]:
            detected[label["class"]] += units
            matches += 1
    if set(classes) != set(truth["classes"]) or not _valid_recall(d1["weighted_recall"]):
        raise ValueError("missing or invalid class or weighted recall")
    for name, value in classes.items():
        if name not in floors and value is None:
            continue
        if (
            not possible.get(name)
            or not _valid_recall(value)
            or round(detected[name] / possible[name], 3) != value
        ):
            raise ValueError("class recall does not match labelled outcomes")

    weighted = sum(
        CLASS_WEIGHTS[name] * (detected[name] / possible[name])
        for name in truth["classes"]
        if name in floors
    )
    total = sum(CLASS_WEIGHTS[name] for name in floors)
    if round(weighted / total, 3) != d1["weighted_recall"]:
        raise ValueError("weighted recall does not match labelled outcomes")
    failures = evaluate_class_floors({"per_class_recall": classes}, floors)
    reported = []
    for decoy in truth["decoys"]:
        name, kind = decoy["id"], decoy["kind"]
        row = _object(decoys[name])
        if row["kind"] != kind or type(row["reported"]) is not bool:
            raise ValueError("invalid decoy outcome")
        if row["reported"]:
            reported.append(name)
            if (corpus_id, name, kind) != ("B", "decoy.vendored-mcp", "soft"):
                failures.append(f"unexpected {kind} decoy match: {name}")
    return {
        "passed": not failures,
        "class_recall": classes,
        "class_floors": floors,
        "weighted_recall": d1["weighted_recall"],
        "label_count": len(hits),
        "matched_labels": matches,
        "decoy_count": len(decoys),
        "reported_decoys": sorted(reported),
    }, failures


def _installed_package() -> bool:
    """A release check must not silently import the checkout or an editable link."""
    if not sys.flags.isolated or not nexus_symbiote.__file__:
        return False
    try:
        package = distribution("nexus-symbiote")
    except PackageNotFoundError:
        return False
    module = Path(nexus_symbiote.__file__).resolve()
    return (
        not module.is_relative_to(BENCH_DIR.parents[1] / "src")
        and module == Path(str(package.locate_file("nexus_symbiote/__init__.py"))).resolve()
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group()
    source.add_argument(
        "--scores", type=Path, default=None, help="Historical Corpus A recall check only"
    )
    source.add_argument(
        "--fresh",
        action="store_true",
        help="Build and gate AIBOM-Bench corpora A and B separately",
    )
    parser.add_argument(
        "--installed",
        action="store_true",
        help="With --fresh, use the installed distribution under python -I",
    )
    parser.add_argument(
        "--out", type=Path, default=Path("precision-gate.json"), help="Summary output path"
    )
    args = parser.parse_args(argv)
    if args.installed and (not args.fresh or not _installed_package()):
        parser.error("--installed requires --fresh, python -I and a non-editable installation")

    manifest, _ = load_manifest(DEFAULT_MANIFEST)
    reg_report = run_benchmark(DEFAULT_MANIFEST)
    failures = regression_failures(reg_report, manifest)
    failures.extend(verify_drift_kinds())

    corpus_results: dict[str, dict[str, Any]] = {}
    bench_failures: list[str] = []
    fresh_recall: dict[str, object] | None = None
    if args.fresh:
        for corpus_id in ("A", "B"):
            try:
                with tempfile.TemporaryDirectory(prefix=f"precision-gate-{corpus_id}-") as work:
                    scores = fresh_scores(Path(work), corpus_id=corpus_id, installed=args.installed)
                result, issues = evaluate_fresh(corpus_id, scores)
            except (
                OSError,
                ValueError,
                KeyError,
                TypeError,
                RecursionError,
                subprocess.TimeoutExpired,
            ) as exc:
                # Do not relay file contents or subprocess arguments to the job log.
                shown = f": {exc}" if type(exc) is ValueError else ""
                issues = [f"scores: {type(exc).__name__}{shown}"]
                result = {"passed": False}
            corpus_results[corpus_id] = result
            bench_failures.extend(f"Corpus {corpus_id}: {issue}" for issue in issues)
        # Preserve the A-only field for readers of the original CI artifact.
        measured = corpus_results["A"].get("class_recall")
        if measured is not None:
            fresh_recall = {name: measured.get(name) for name in sorted(DEFAULT_CLASS_FLOORS)}
    else:
        score_path = args.scores or BENCH_DIR / "results" / "scores.json"
        try:
            bench_failures.extend(evaluate_class_floors(_read_object(score_path)))
        except (OSError, ValueError, RecursionError) as exc:
            bench_failures.append(f"scores: {type(exc).__name__}")
    failures.extend(bench_failures)

    summary = {
        "passed": not failures,
        "security_cases": len(reg_report.get("results", [])),
        "drift_kinds_checked": ["model_drift", "a2a_scope_drift"],
        "aibom_bench_status": "failed" if bench_failures else "passed",
        "aibom_bench_source": "fresh-run" if args.fresh else "score-file",
        "aibom_bench_installed": args.installed,
        "aibom_bench_corpora": corpus_results,
        "aibom_bench_fresh_class_recall": fresh_recall,
        "failures": failures,
    }
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(summary, indent=2, allow_nan=False) + "\n", encoding="utf-8")
    for item in failures:
        print(item)
    print(f"Precision gate: {'PASSED' if not failures else 'FAILED'} ({len(failures)} failures)")
    return int(bool(failures))


if __name__ == "__main__":
    raise SystemExit(main())
