"""diff compares offline advisory receipts by meaning, not as scanned-surface strings."""

from __future__ import annotations

import json
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner

from nexus_symbiote.cli import main
from nexus_symbiote.core.aibom import AIBOM
from nexus_symbiote.offline_advisories import load_offline_advisory_db
from nexus_symbiote.scan_advisories import ADVISORY_SURFACE_PREFIX, recorded_advisories

_MODIFIED = (datetime.now(UTC) - timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%SZ")


def _record(identifier: str, name: str = "pillow", version: str = "1.0") -> dict[str, object]:
    return {
        "id": identifier,
        "modified": _MODIFIED,
        "affected": [{"package": {"ecosystem": "PyPI", "name": name}, "versions": [version]}],
    }


def _write_feed(path: Path, records: list[dict[str, object]], indent: int | None = None) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(records, indent=indent), encoding="utf-8")
    return path


def _feed(path: Path, *identifiers: str) -> Path:
    return _write_feed(path, [_record(identifier) for identifier in identifiers])


def _recorded(inventory: Path) -> list[str]:
    document = json.loads(inventory.read_text(encoding="utf-8"))
    return [
        entry["id"]
        for component in document["components"]
        for entry in component.get("properties", {}).get("advisories", [])
    ]


def _scan(project: Path, output: Path, *options: str) -> Path:
    result = CliRunner().invoke(
        main,
        ["scan", str(project), "--no-project-policy", "--report-only", "-o", str(output), *options],
    )
    assert result.exit_code == 0, result.output
    return output


def _diff(old: Path, new: Path) -> tuple[int, dict]:
    result = CliRunner().invoke(main, ["diff", str(old), str(new), "--json-output"])
    return result.exit_code, json.loads(result.stdout)


def _project(tmp_path: Path, requirements: str) -> Path:
    project = tmp_path / "project"
    project.mkdir(exist_ok=True)
    (project / "requirements.txt").write_text(requirements, encoding="utf-8")
    return project


def test_a_refreshed_feed_is_a_note_that_names_both_digests(tmp_path: Path) -> None:
    project = _project(tmp_path, "langchain==0.3.27\npillow==9.0.0\n")
    matched = _record("PYSEC-1", version="9.0.0")
    monday = _write_feed(tmp_path / "monday" / "osv.json", [matched])
    tuesday = _write_feed(
        tmp_path / "tuesday" / "osv.json", [matched, _record("PYSEC-2", "unrelated")]
    )
    options = ("--all-packages", "--advisory-db")
    old = _scan(project, tmp_path / "old.json", *options, str(monday))
    new = _scan(project, tmp_path / "new.json", *options, str(tuesday))
    assert _recorded(old) == _recorded(new) == ["PYSEC-1"]
    code, report = _diff(old, new)
    assert code == 0, report
    assert report["security_alerts"] == []
    (change,) = report["metadata_changes"]
    assert change["severity"] == "info"
    for feed in (monday, tuesday):
        assert load_offline_advisory_db(feed)[1] in change["detail"]


def test_the_same_records_serialized_differently_do_not_alert(tmp_path: Path) -> None:
    project = _project(tmp_path, "pillow==9.0.0\n")
    records = [_record("PYSEC-1", version="9.0.0")]
    compact = _write_feed(tmp_path / "compact" / "osv.json", records)
    indented = _write_feed(tmp_path / "indented" / "osv.json", records, indent=2)
    assert load_offline_advisory_db(compact)[1] != load_offline_advisory_db(indented)[1]
    options = ("--all-packages", "--advisory-db")
    old = _scan(project, tmp_path / "old.json", *options, str(compact))
    new = _scan(project, tmp_path / "new.json", *options, str(indented))
    assert _recorded(old) == ["PYSEC-1"]
    code, report = _diff(old, new)
    assert code == 0, report
    assert report["security_alerts"] == []


def test_an_advisory_the_refreshed_feed_drops_still_alerts(tmp_path: Path) -> None:
    project = _project(tmp_path, "pillow==9.0.0\n")
    unrelated = _record("PYSEC-2", "unrelated")
    monday = _write_feed(
        tmp_path / "monday" / "osv.json", [_record("PYSEC-1", version="9.0.0"), unrelated]
    )
    tuesday = _write_feed(tmp_path / "tuesday" / "osv.json", [unrelated])
    options = ("--all-packages", "--advisory-db")
    old = _scan(project, tmp_path / "old.json", *options, str(monday))
    new = _scan(project, tmp_path / "new.json", *options, str(tuesday))
    assert _recorded(old) == ["PYSEC-1"] and _recorded(new) == []
    code, report = _diff(old, new)
    assert code == 1, report
    assert any(
        "properties.advisories removed" in alert["alert"] and alert["severity"] == "high"
        for alert in report["security_alerts"]
    ), report["security_alerts"]


def test_an_advisory_no_receipt_records_still_alerts(tmp_path: Path) -> None:
    # recorded_advisories() exports only entries whose digest a receipt records, so an entry
    # rebound to another digest silently leaves the CycloneDX and VEX exports.
    project = _project(tmp_path, "pillow==9.0.0\n")
    feed = _write_feed(tmp_path / "feed" / "osv.json", [_record("PYSEC-1", version="9.0.0")])
    options = ("--all-packages", "--advisory-db", str(feed))
    old = _scan(project, tmp_path / "old.json", *options)
    new = _scan(project, tmp_path / "new.json", *options)
    document = json.loads(new.read_text(encoding="utf-8"))
    for component in document["components"]:
        for entry in component.get("properties", {}).get("advisories", []):
            entry["db_sha256"] = "sha256:" + "0" * 64
    new.write_text(json.dumps(document), encoding="utf-8")
    code, report = _diff(old, new)
    assert code == 1, report
    assert any(
        "properties.advisories changed" in alert["alert"] for alert in report["security_alerts"]
    ), report["security_alerts"]


@pytest.mark.parametrize(
    "forge",
    [
        pytest.param(lambda entry: {**entry, "db_sha256": True}, id="digest-true"),
        pytest.param(lambda entry: {**entry, "db_sha256": 1}, id="digest-one"),
        pytest.param(lambda entry: {**entry, "db_sha256": None}, id="digest-null"),
        pytest.param(
            lambda entry: {**entry, "db_sha256": {"receipt_bound": True}}, id="digest-object"
        ),
        pytest.param(
            lambda entry: {
                "bound": True,
                "entry": {key: value for key, value in entry.items() if key != "db_sha256"},
            },
            id="forged-wrapper",
        ),
    ],
)
@pytest.mark.parametrize("side", ["new", "old"])
def test_a_non_string_feed_digest_cannot_pass_for_a_bound_advisory(
    tmp_path: Path, forge: Callable[[dict[str, Any]], Any], side: str
) -> None:
    # recorded_advisories() exports only entries with a string digest a receipt records, so
    # each forged entry leaves the CycloneDX and VEX exports and must not compare as bound.
    project = _project(tmp_path, "pillow==9.0.0\n")
    feed = _write_feed(tmp_path / "feed" / "osv.json", [_record("PYSEC-1", version="9.0.0")])
    scanned = _scan(project, tmp_path / "scan.json", "--all-packages", "--advisory-db", str(feed))
    document = json.loads(scanned.read_text(encoding="utf-8"))
    for component in document["components"]:
        properties = component.get("properties", {})
        if "advisories" in properties:
            properties["advisories"] = [forge(entry) for entry in properties["advisories"]]
    forged = tmp_path / "forged.json"
    forged.write_text(json.dumps(document), encoding="utf-8")
    assert recorded_advisories(AIBOM.model_validate_json(scanned.read_text(encoding="utf-8")))
    assert not recorded_advisories(AIBOM.model_validate_json(forged.read_text(encoding="utf-8")))
    old, new = (scanned, forged) if side == "new" else (forged, scanned)
    code, report = _diff(old, new)
    assert code == 1, report
    assert any(
        "properties.advisories changed" in alert["alert"] and alert["severity"] == "high"
        for alert in report["security_alerts"]
    ), report["security_alerts"]


def _rebind_receipts(inventory: Path, target: Path) -> Path:
    document = json.loads(inventory.read_text(encoding="utf-8"))
    claim = document["metadata"]["completeness"]
    for field in ("surfaces_scanned", "unobserved_surfaces"):
        surfaces = []
        for surface in claim.get(field, []):
            if surface.startswith(ADVISORY_SURFACE_PREFIX + "{"):
                receipt = json.loads(surface.removeprefix(ADVISORY_SURFACE_PREFIX))
                receipt["db_sha256"] = "sha256:" + "0" * 64
                surface = ADVISORY_SURFACE_PREFIX + json.dumps(receipt, sort_keys=True)
            surfaces.append(surface)
        claim[field] = surfaces
    target.write_text(json.dumps(document), encoding="utf-8")
    return target


@pytest.mark.parametrize("side", ["new", "old"])
def test_a_rewritten_receipt_that_unbinds_unchanged_entries_alerts(
    tmp_path: Path, side: str
) -> None:
    # The entries stay byte-identical; only the receipt's digest changes, so the exports of
    # the rewritten snapshot keep none of its advisories.
    project = _project(tmp_path, "pillow==9.0.0\n")
    feed = _write_feed(tmp_path / "feed" / "osv.json", [_record("PYSEC-1", version="9.0.0")])
    scanned = _scan(project, tmp_path / "scan.json", "--all-packages", "--advisory-db", str(feed))
    rebound = _rebind_receipts(scanned, tmp_path / "rebound.json")
    assert recorded_advisories(AIBOM.model_validate_json(scanned.read_text(encoding="utf-8")))
    assert not recorded_advisories(AIBOM.model_validate_json(rebound.read_text(encoding="utf-8")))
    old, new = (scanned, rebound) if side == "new" else (rebound, scanned)
    code, report = _diff(old, new)
    assert code == 1, report
    assert any(
        "properties.advisories changed" in alert["alert"] and alert["severity"] == "high"
        for alert in report["security_alerts"]
    ), report["security_alerts"]


def test_an_added_pin_does_not_narrow_advisory_coverage(tmp_path: Path) -> None:
    feed = _feed(tmp_path / "operator" / "osv.json", "PYSEC-1")
    options = ("--all-packages", "--advisory-db", str(feed))
    project = _project(tmp_path, "langchain==0.3.27\n")
    old = _scan(project, tmp_path / "old.json", *options)
    _project(tmp_path, "langchain==0.3.27\nrequests==2.31.0\n")
    new = _scan(project, tmp_path / "new.json", *options)
    _, report = _diff(old, new)
    assert [alert["severity"] for alert in report["security_alerts"]] == ["medium"]
    assert "requests" in report["security_alerts"][0]["alert"]


def test_narrowed_advisory_coverage_alerts(tmp_path: Path) -> None:
    feed = _feed(tmp_path / "operator" / "osv.json", "PYSEC-1")
    options = ("--all-packages", "--advisory-db", str(feed))
    project = _project(tmp_path, "langchain==0.3.27\nrequests==2.31.0\n")
    baseline = _scan(project, tmp_path / "baseline.json", *options)

    # A package that leaves the project is reported on its component, not as narrowed
    # coverage of the packages that remain.
    _project(tmp_path, "langchain==0.3.27\n")
    fewer = _scan(project, tmp_path / "fewer.json", *options)
    _, report = _diff(baseline, fewer)
    assert not any("advisory coverage narrowed" in a["alert"] for a in report["security_alerts"])
    assert any("'requests'" in a["alert"] for a in report["security_alerts"])
    assert any("components_checked 2 → 1" in c["detail"] for c in report["metadata_changes"])

    # A package that stays but can no longer be checked narrows coverage.
    _project(tmp_path, "langchain==0.3.27\nrequests>=2\n")
    floating = _scan(project, tmp_path / "floating.json", *options)
    _, report = _diff(baseline, floating)
    assert any(
        "advisory coverage narrowed" in alert["alert"]
        and "components_checked 2 → 1" in alert["alert"]
        for alert in report["security_alerts"]
        if alert["severity"] == "high"
    ), report["security_alerts"]

    _project(tmp_path, "langchain==0.3.27\nrequests==2.31.0\nflask>=2\n")
    partial = _scan(project, tmp_path / "partial.json", *options)
    _, report = _diff(baseline, partial)
    assert any(
        "advisory coverage narrowed" in alert["alert"]
        and "coverage complete → partial" in alert["alert"]
        for alert in report["security_alerts"]
    ), report["security_alerts"]

    _project(tmp_path, "langchain==0.3.27\nrequests==2.31.0\n")
    unchecked = _scan(project, tmp_path / "unchecked.json", "--all-packages")
    code, report = _diff(baseline, unchecked)
    assert code == 1
    assert any(
        "offline advisory matching is no longer recorded" in alert["alert"].lower()
        for alert in report["security_alerts"]
    ), report["security_alerts"]


def test_a_wider_package_scope_is_not_narrowed_coverage(tmp_path: Path) -> None:
    feed = _feed(tmp_path / "operator" / "osv.json", "PYSEC-1")
    project = _project(tmp_path, "langchain==0.3.27\nrequests==2.31.0\n")
    catalog = _scan(project, tmp_path / "catalog.json", "--advisory-db", str(feed))
    everything = _scan(project, tmp_path / "all.json", "--all-packages", "--advisory-db", str(feed))
    _, wider = _diff(catalog, everything)
    assert not any("advisory coverage" in alert["alert"] for alert in wider["security_alerts"])
    _, narrower = _diff(everything, catalog)
    assert any(
        "registry_packages all-supported → ai-catalog" in alert["alert"]
        for alert in narrower["security_alerts"]
        if alert["severity"] == "high"
    ), narrower["security_alerts"]


def _edit_receipt(inventory: Path, edit) -> None:  # noqa: ANN001
    from nexus_symbiote.scan_advisories import ADVISORY_SURFACE_PREFIX

    document = json.loads(inventory.read_text(encoding="utf-8"))
    surfaces = document["metadata"]["completeness"]["surfaces_scanned"]
    for index, surface in enumerate(surfaces):
        if surface.startswith(ADVISORY_SURFACE_PREFIX):
            receipt = json.loads(surface.removeprefix(ADVISORY_SURFACE_PREFIX))
            edit(receipt)
            surfaces[index] = ADVISORY_SURFACE_PREFIX + json.dumps(receipt, separators=(",", ":"))
    inventory.write_text(json.dumps(document), encoding="utf-8")


def test_a_receipt_from_before_a_count_existed_does_not_narrow(tmp_path: Path) -> None:
    project = _project(tmp_path, "langchain==0.3.27\npillow==9.0.0\n")
    feed = _feed(tmp_path / "feed" / "osv.json", "PYSEC-1")
    options = ("--all-packages", "--advisory-db", str(feed))
    old = _scan(project, tmp_path / "old.json", *options)
    new = _scan(project, tmp_path / "new.json", *options)
    _edit_receipt(old, lambda r: (r.pop("components_unidentified"), r.pop("registry_packages")))
    code, report = _diff(old, new)
    assert code == 0, report
    assert report["security_alerts"] == []


def test_a_receipt_that_drops_or_garbles_a_count_narrows(tmp_path: Path) -> None:
    project = _project(tmp_path, "langchain==0.3.27\npillow==9.0.0\n")
    feed = _feed(tmp_path / "feed" / "osv.json", "PYSEC-1")
    options = ("--all-packages", "--advisory-db", str(feed))
    old = _scan(project, tmp_path / "old.json", *options)
    for name, edit in (
        ("dropped", lambda r: r.pop("components_excluded")),
        ("garbled", lambda r: r.update(components_skipped="none")),
        ("checked-text", lambda r: r.update(components_checked="two")),
        ("checked-negative", lambda r: r.update(components_checked=-1)),
        ("checked-float", lambda r: r.update(components_checked=2.0)),
    ):
        new = _scan(project, tmp_path / f"{name}.json", *options)
        _edit_receipt(new, edit)
        code, report = _diff(old, new)
        assert code == 1, (name, report)
        assert any("coverage narrowed" in str(a) for a in report["security_alerts"]), name


def test_identical_snapshots_with_recorded_advisories_stay_quiet(tmp_path: Path) -> None:
    project = _project(tmp_path, "pillow==9.0.0\n")
    feed = _write_feed(tmp_path / "feed" / "osv.json", [_record("PYSEC-1", version="9.0.0")])
    scanned = _scan(project, tmp_path / "scan.json", "--all-packages", "--advisory-db", str(feed))
    copy = tmp_path / "copy.json"
    copy.write_text(scanned.read_text(encoding="utf-8"), encoding="utf-8")
    assert _recorded(scanned) == ["PYSEC-1"]
    code, report = _diff(scanned, copy)
    assert code == 0, report
    assert report["security_alerts"] == []
