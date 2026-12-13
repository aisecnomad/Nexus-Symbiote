"""Freeze independently reviewed MCP labels, then score a separate prediction file."""

from __future__ import annotations

import argparse
import hashlib
import json
from collections import Counter, defaultdict
from pathlib import Path
from typing import Annotated, Literal, TypeVar

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from benchmarks.inventory.run_inventory import label_bounds, score_tools
from nexus_symbiote.core.hashing import parse_json_strict
from nexus_symbiote.scanners.base import read_regular_text
from nexus_symbiote.utils.files import write_output_file

Identifier = Annotated[str, Field(pattern=r"^[a-z0-9][a-z0-9_.-]{0,63}$")]
Digest = Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]
Tool = Annotated[str, Field(pattern=r"^[a-zA-Z0-9_.-]{1,128}$")]
Labels = Annotated[dict[Tool, Literal["positive", "negative"]], Field(min_length=1)]
T = TypeVar("T", bound=BaseModel)


class Record(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class Sample(Record):
    surface: Identifier
    snapshot_sha256: Digest


class Study(Record):
    protocol_sha256: Digest
    scanner_sha256: Digest
    cases: dict[Identifier, Sample] = Field(min_length=1)


class Review(Record):
    reviewer: Identifier
    study_sha256: Digest
    cases: dict[Identifier, Labels] = Field(min_length=1)


class Adjudication(Review):
    rationale_sha256: Digest


class Observation(Record):
    snapshot_sha256: Digest
    status: Literal["complete", "partial", "unknown", "failed"]
    tools: list[Tool]


class Predictions(Record):
    manifest_sha256: Digest
    scanner_sha256: Digest
    cases: dict[Identifier, Observation]


def read(path: Path, kind: type[T]) -> tuple[T, str]:
    raw = read_regular_text(path).encode("utf-8")
    return kind.model_validate(parse_json_strict(raw)), hashlib.sha256(raw).hexdigest()


def encode(document: dict) -> str:
    return json.dumps(document, sort_keys=True, separators=(",", ":")) + "\n"


def freeze(
    study: Path, first: Path, second: Path, adjudication: Path | None = None
) -> tuple[dict, dict[str, Labels]]:
    plan, study_hash = read(study, Study)
    if len({sample.snapshot_sha256 for sample in plan.cases.values()}) != len(plan.cases):
        raise ValueError("Repeated source snapshot")
    left, left_hash = read(first, Review)
    right, right_hash = read(second, Review)
    if left.reviewer == right.reviewer:
        raise ValueError("Two distinct reviewers required")
    for review in (left, right):
        if review.study_sha256 != study_hash or review.cases.keys() != plan.cases.keys():
            raise ValueError("Review does not match the study")
    disputes: dict[str, set[str]] = {}
    for case in plan.cases:
        a, b = left.cases[case], right.cases[case]
        differences = {name for name in a.keys() | b.keys() if a.get(name) != b.get(name)}
        if differences:
            disputes[case] = differences

    final = left.cases
    decision_hash = None
    if disputes and adjudication is None:
        raise ValueError("Disagreements require adjudication")
    if adjudication is not None:
        decision, decision_hash = read(adjudication, Adjudication)
        if decision.reviewer in (left.reviewer, right.reviewer):
            raise ValueError("A separate adjudicator is required")
        if decision.study_sha256 != study_hash or disputes != {
            case: set(names) for case, names in decision.cases.items()
        }:
            raise ValueError("Adjudication must resolve exactly the disputed labels")
        for case, labels in decision.cases.items():
            final[case].update(labels)
    if {label for names in final.values() for label in names.values()} != {"positive", "negative"}:
        raise ValueError("The study needs both positive and explicit negative labels")
    # Keep all labels and reviewer names out of the manifest sent to the operator.
    manifest = {
        "format": "mcp-holdout-v1",
        "study": plan.model_dump(),
        "study_sha256": study_hash,
        "review_sha256": sorted([left_hash, right_hash]),
        "adjudication_sha256": decision_hash,
        "disagreements": sum(map(len, disputes.values())),
        "labels_sha256": hashlib.sha256(encode(final).encode()).hexdigest(),
    }
    return manifest, final


def score(manifest: dict, labels: dict[str, Labels], pin: str, predictions: Path) -> dict:
    if (
        hashlib.sha256(encode(manifest).encode()).hexdigest() != pin
        or hashlib.sha256(encode(labels).encode()).hexdigest() != manifest["labels_sha256"]
    ):
        raise ValueError("Frozen manifest digest mismatch")
    run, run_hash = read(predictions, Predictions)
    study = manifest["study"]
    if run.manifest_sha256 != pin or run.scanner_sha256 != study["scanner_sha256"]:
        raise ValueError("Predictions are for a different manifest or scanner")
    if run.cases.keys() != labels.keys():
        raise ValueError("Predictions must include every frozen case exactly once")
    totals: dict[str, Counter[str]] = defaultdict(Counter)
    cases = {}
    for case, observed in run.cases.items():
        sample = study["cases"][case]
        if observed.snapshot_sha256 != sample["snapshot_sha256"]:
            raise ValueError("Prediction snapshot mismatch")
        tools = set(observed.tools)
        if observed.status == "unknown" and tools:
            raise ValueError("An unobserved case cannot supply tool predictions")
        if len(tools) != len(observed.tools):
            raise ValueError("Duplicate predicted tool")
        counts = score_tools(
            tools,
            [name for name, label in labels[case].items() if label == "positive"],
            [name for name, label in labels[case].items() if label == "negative"],
            collection_incomplete=observed.status != "complete",
        )
        surface = sample["surface"]
        extra = counts.pop("unexpected_unlabeled")
        totals[surface].update(counts)
        totals[surface]["unlabeled_predictions"] += len(extra)
        cases[case] = {
            "surface": surface,
            "status": observed.status,
            "tools": sorted(tools),
            "unlabeled": extra,
            "counts": counts,
        }
    surfaces = {}
    for surface, counts in totals.items():
        classified = counts["tp"] + counts["fp"]
        surfaces[surface] = {
            "counts": dict(counts),
            "labeled_precision": counts["tp"] / classified if classified else None,
            "label_bounds": label_bounds(counts),
        }
    return {
        "manifest_sha256": pin,
        "scanner_sha256": run.scanner_sha256,
        "predictions_sha256": run_hash,
        "surfaces": surfaces,
        "cases": cases,
    }


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(required=True, dest="command")
    for command in ("freeze", "score"):
        sub = commands.add_parser(command)
        sub.add_argument("study", type=Path)
        sub.add_argument("reviews", nargs=2, type=Path)
        sub.add_argument("--adjudication", type=Path)
        sub.add_argument("--out", required=True, type=Path)
        if command == "score":
            sub.add_argument("--manifest-sha256", required=True)
            sub.add_argument("--predictions", required=True, type=Path)
    args = parser.parse_args(argv)
    try:
        manifest, labels = freeze(args.study, *args.reviews, args.adjudication)
        output = manifest
        if args.command == "score":
            output = score(manifest, labels, args.manifest_sha256, args.predictions)
        payload = encode(output)
        write_output_file(args.out, payload, overwrite=False)
    except (OSError, ValidationError, RecursionError, UnicodeError):
        parser.error("Invalid or inaccessible input or output")
    except ValueError as exc:
        parser.error(str(exc))
    print(hashlib.sha256(payload.encode()).hexdigest())


if __name__ == "__main__":
    main()
