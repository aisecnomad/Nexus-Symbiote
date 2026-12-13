"""Synthetic unit tests for the blind review process. These are not field observations."""

import hashlib
import json

import pytest

from benchmarks.holdout import evaluate


def save(path, value):
    data = json.dumps(value).encode()
    path.write_bytes(data)
    return hashlib.sha256(data).hexdigest()


@pytest.fixture
def study(tmp_path):
    plan = {
        "protocol_sha256": "4" * 64,
        "scanner_sha256": "5" * 64,
        "cases": {
            "a": {"surface": "js", "snapshot_sha256": "a" * 64},
            "b": {"surface": "js", "snapshot_sha256": "b" * 64},
            "c": {"surface": "go", "snapshot_sha256": "c" * 64},
        },
    }
    digest = save(tmp_path / "study.json", plan)
    for person in ("left", "right"):
        save(
            tmp_path / person,
            {
                "reviewer": person,
                "study_sha256": digest,
                "cases": {key: {"ping": "positive", "helper": "negative"} for key in plan["cases"]},
            },
        )
    return tmp_path / "study.json", tmp_path / "left", tmp_path / "right"


def load(path):
    return json.loads(path.read_bytes())


def observations(pin):
    return {
        "manifest_sha256": pin,
        "scanner_sha256": "5" * 64,
        "cases": {
            "a": {"snapshot_sha256": "a" * 64, "status": "complete", "tools": ["other", "ping"]},
            "b": {"snapshot_sha256": "b" * 64, "status": "complete", "tools": ["helper"]},
            "c": {"snapshot_sha256": "c" * 64, "status": "partial", "tools": []},
        },
    }


def test_freeze_then_score_without_exposing_reviewers_or_labels(study, tmp_path, capsys):
    files = [str(path) for path in study]
    manifest = tmp_path / "manifest"
    evaluate.main(["freeze", *files, "--out", str(manifest)])
    pin = capsys.readouterr().out.strip()
    assert pin == hashlib.sha256(manifest.read_bytes()).hexdigest()
    assert all(term not in manifest.read_text() for term in ("ping", "helper", "left", "right"))
    assert load(manifest)["review_sha256"] == sorted(
        hashlib.sha256(path.read_bytes()).hexdigest() for path in study[1:]
    )
    with pytest.raises(SystemExit):
        evaluate.main(["freeze", *files, "--out", str(manifest)])
    predictions = tmp_path / "output"
    raw_digest = save(predictions, observations(pin))
    report = tmp_path / "report"
    evaluate.main(
        [
            "score",
            *files,
            "--manifest-sha256",
            pin,
            "--predictions",
            str(predictions),
            "--out",
            str(report),
        ]
    )
    result = load(report)
    assert result["manifest_sha256"] == pin
    assert result["predictions_sha256"] == raw_digest
    assert result["cases"]["a"]["unlabeled"] == ["other"]
    assert result["cases"]["b"]["tools"] == ["helper"]
    js, go = result["surfaces"]["js"], result["surfaces"]["go"]
    assert js["counts"] == {
        "tp": 1,
        "tn": 1,
        "fp": 1,
        "fn": 1,
        "unknown_positive_labels": 0,
        "unknown_negative_labels": 0,
        "unlabeled_predictions": 1,
    }
    assert js["labeled_precision"] == 0.5
    assert go["labeled_precision"] is None
    assert go["counts"]["unknown_positive_labels"] == go["counts"]["unknown_negative_labels"] == 1
    assert go["counts"]["tn"] == go["counts"]["fn"] == 0
    for bound in go["label_bounds"].values():
        assert (bound["lower"], bound["upper"]) == (0, 1)


def test_disagreements_including_omissions_require_exact_third_person_ruling(study, tmp_path):
    _, _, right = study
    review = load(right)
    review["cases"]["a"] = {"ping": "negative", "extra": "positive"}
    save(right, review)
    with pytest.raises(ValueError, match="require adjudication"):
        evaluate.freeze(*study)
    decision = tmp_path / "decision"
    ruling = {
        "reviewer": "third",
        "study_sha256": review["study_sha256"],
        "rationale_sha256": "6" * 64,
        "cases": {"a": {"ping": "positive", "extra": "negative", "helper": "negative"}},
    }
    digest = save(decision, ruling)
    manifest, labels = evaluate.freeze(*study, decision)
    assert manifest["adjudication_sha256"] == digest and manifest["disagreements"] == 3
    assert labels["a"] == ruling["cases"]["a"]
    for replacement in (
        {"reviewer": "left"},
        {"reviewer": "right"},
        {"study_sha256": "1" * 64},
        {"cases": {"a": {"ping": "positive"}}},
        {"cases": {**ruling["cases"], "b": {"ping": "negative"}}},
    ):
        save(decision, {**ruling, **replacement})
        with pytest.raises(ValueError):
            evaluate.freeze(*study, decision)


def test_incomplete_or_invalid_review_records_are_rejected(study):
    _, left, right = study
    review = load(left)
    for patch in (
        {"reviewer": "right"},
        {"study_sha256": "2" * 64},
        {"cases": {}},
        {"cases": {"a": review["cases"]["a"]}},
        {"reviewer": ""},
        {"predictions": {}},
    ):
        save(left, {**review, **patch})
        with pytest.raises(ValueError):
            evaluate.freeze(*study)
    review["cases"] = {case: {"ping": "positive"} for case in review["cases"]}
    save(left, review)
    save(right, {**review, "reviewer": "right"})
    with pytest.raises(ValueError, match="explicit negative"):
        evaluate.freeze(*study)
    left.write_text('{"reviewer":"left","reviewer":"right"}')
    with pytest.raises(ValueError, match="Duplicate"):
        evaluate.freeze(*study)


def test_freeze_binds_exact_files_and_prediction_inputs(study, tmp_path):
    manifest, labels = evaluate.freeze(*study)
    pin = hashlib.sha256(evaluate.encode(manifest).encode()).hexdigest()
    path = tmp_path / "predictions"
    original = observations(pin)
    cases = original["cases"]
    for patch in (
        {"manifest_sha256": "0" * 64},
        {"scanner_sha256": "f" * 64},
        {"cases": {"a": cases["a"]}},
        {"cases": {**cases, "d": cases["a"]}},
        *(
            {"cases": {**cases, "a": {**cases["a"], **bad}}}
            for bad in (
                {"status": "good"},
                {"status": "unknown", "tools": ["ping"]},
                {"snapshot_sha256": "9" * 64},
                {"tools": ["ping", "ping"]},
                {"tools": [""]},
                {"tools": None},
            )
        ),
    ):
        save(path, {**original, **patch})
        with pytest.raises(ValueError):
            evaluate.score(manifest, labels, pin, path)
    save(path, original)
    labels["b"]["ping"] = "negative"
    with pytest.raises(ValueError, match="digest mismatch"):
        evaluate.score(manifest, labels, pin, path)
    left = study[1]
    left.write_bytes(left.read_bytes() + b"\n")
    with pytest.raises(ValueError, match="digest mismatch"):
        evaluate.score(*evaluate.freeze(*study), pin, path)
