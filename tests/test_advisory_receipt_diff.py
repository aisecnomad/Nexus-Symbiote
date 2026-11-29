"""diff compares offline advisory receipts by meaning, not as scanned-surface strings."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

from click.testing import CliRunner

from nexus_symbiote.cli import main
from nexus_symbiote.offline_advisories import load_offline_advisory_db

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


def test_non_string_db_sha256_tampering_raises_high_alert(tmp_path: Path) -> None:
    project = _project(tmp_path, "pillow==9.0.0\n")
    feed = _write_feed(tmp_path / "feed" / "osv.json", [_record("PYSEC-1", version="9.0.0")])
    options = ("--all-packages", "--advisory-db", str(feed))
    old = _scan(project, tmp_path / "old.json", *options)
    for label, forged in (
        ("bool-true", True),
        ("int-one", 1),
        ("null", None),
        ("dict-sentinel", {"receipt_bound": True}),
    ):
        new = _scan(project, tmp_path / f"tampered-{label}.json", *options)
        document = json.loads(new.read_text(encoding="utf-8"))
        for component in document["components"]:
            for entry in component.get("properties", {}).get("advisories", []):
                entry["db_sha256"] = forged
        new.write_text(json.dumps(document), encoding="utf-8")
        code, report = _diff(old, new)
        assert code == 1, (label, report)
        assert any(
            "properties.advisories changed" in alert["alert"] and alert["severity"] == "high"
            for alert in report["security_alerts"]
        ), (label, report["security_alerts"])


def test_refreshed_advisory_alias_and_summary_rate_medium_not_high(tmp_path: Path) -> None:
    project = _project(tmp_path, "pillow==9.0.0\n")
    base_rec = _record("PYSEC-1", version="9.0.0")
    monday = _write_feed(tmp_path / "monday" / "osv.json", [base_rec])
    tuesday_alias = _write_feed(
        tmp_path / "tuesday-alias" / "osv.json",
        [{**base_rec, "aliases": ["CVE-2099-0001"]}],
    )
    tuesday_summary = _write_feed(
        tmp_path / "tuesday-summary" / "osv.json",
        [{**base_rec, "summary": "Updated vulnerability description."}],
    )
    options = ("--all-packages", "--advisory-db")
    old = _scan(project, tmp_path / "old.json", *options, str(monday))
    for label, feed in (("alias", tuesday_alias), ("summary", tuesday_summary)):
        new = _scan(project, tmp_path / f"new-{label}.json", *options, str(feed))
        code, report = _diff(old, new)
        assert code == 1, (label, report)
        prop_alerts = [
            alert
            for alert in report["security_alerts"]
            if "properties.advisories changed" in alert["alert"]
        ]
        assert prop_alerts and {a["severity"] for a in prop_alerts} == {"medium"}, (
            label,
            report["security_alerts"],
        )


def test_advisory_export_tampering_downgrades_and_branch_mutations_rate_high(
    tmp_path: Path,
) -> None:
    project = _project(tmp_path, "pillow==9.0.0\nrequests==2.31.0\n")
    rec1 = {
        **_record("PYSEC-1", version="9.0.0"),
        "database_specific": {"severity": "CRITICAL"},
    }
    rec2 = {
        **_record("PYSEC-2", version="9.0.0"),
        "database_specific": {"severity": "LOW"},
    }
    feed = _write_feed(tmp_path / "feed" / "osv.json", [rec1, rec2])
    options = ("--all-packages", "--advisory-db", str(feed))
    old = _scan(project, tmp_path / "old.json", *options)
    base_doc = json.loads(old.read_text(encoding="utf-8"))

    def _pillow_entries(doc: dict[str, object]) -> list[dict[str, object]]:
        for comp in doc["components"]:  # type: ignore[attr-defined]
            if comp.get("name") == "pillow":
                return comp["properties"]["advisories"]
        raise AssertionError("pillow component missing")

    def _mutate(label: str, fn: object) -> tuple[int, dict[str, object]]:
        doc = json.loads(json.dumps(base_doc))
        fn(doc)  # type: ignore[operator]
        candidate = tmp_path / f"case-{label}.json"
        candidate.write_text(json.dumps(doc), encoding="utf-8")
        return _diff(old, candidate)

    # F1(a) drop via matched_ids, (b) invalid exported id, (c) severity downgrade,
    # (d) low-rated duplicate prepended, (e) merge into existing PYSEC-2 as alias,
    # (f) move PYSEC-1 to another component, (g) >16 alias truncation hiding PYSEC-1,
    # F2 non-string id, F3 withdrawal / unbound addition / digest in summary.
    def _drop_via_matched_ids(doc: dict[str, object]) -> None:
        entries = _pillow_entries(doc)
        p2 = next(e for e in entries if e["id"] == "PYSEC-2")
        p2["matched_ids"] = ["PYSEC-1", "PYSEC-2"]
        entries[:] = [p2]

    def _invalid_exported_id(doc: dict[str, object]) -> None:
        entries = _pillow_entries(doc)
        p1 = next(e for e in entries if e["id"] == "PYSEC-1")
        p1["id"] = "PYSEC 1 (withdrawn)"
        p1["aliases"] = ["PYSEC-1"]

    def _downgrade_severity(doc: dict[str, object]) -> None:
        entries = _pillow_entries(doc)
        p1 = next(e for e in entries if e["id"] == "PYSEC-1")
        p1["severity"] = "low"
        p1["matcher_severity"] = "low"

    def _duplicate_low_first(doc: dict[str, object]) -> None:
        entries = _pillow_entries(doc)
        p1 = next(e for e in entries if e["id"] == "PYSEC-1")
        shadow = {**p1, "severity": "low", "matcher_severity": "low"}
        entries.insert(0, shadow)

    def _merge_into_existing(doc: dict[str, object]) -> None:
        entries = _pillow_entries(doc)
        p2 = next(e for e in entries if e["id"] == "PYSEC-2")
        p2["aliases"] = ["PYSEC-1"]
        p2["severity"] = "critical"
        p2["matcher_severity"] = "critical"
        entries[:] = [p2]

    def _move_to_other_component(doc: dict[str, object]) -> None:
        entries = _pillow_entries(doc)
        p1 = next(e for e in entries if e["id"] == "PYSEC-1")
        entries[:] = [e for e in entries if e["id"] != "PYSEC-1"]
        for comp in doc["components"]:  # type: ignore[attr-defined]
            if comp.get("name") == "requests":
                comp.setdefault("properties", {})["advisories"] = [p1]

    def _alias_truncation(doc: dict[str, object]) -> None:
        entries = _pillow_entries(doc)
        p1 = next(e for e in entries if e["id"] == "PYSEC-1")
        p1["id"] = "CVE-2099-9000"
        p1["aliases"] = [f"AAA-{i:02d}" for i in range(16)] + ["PYSEC-1"]

    def _withdraw_one(doc: dict[str, object]) -> None:
        entries = _pillow_entries(doc)
        entries[:] = [e for e in entries if e["id"] != "PYSEC-1"]

    def _add_unbound_beside(doc: dict[str, object]) -> None:
        entries = _pillow_entries(doc)
        entries.append(
            {
                **entries[0],
                "id": "PYSEC-3",
                "db_sha256": "sha256:" + "f" * 64,
            }
        )

    def _digest_in_summary(doc: dict[str, object]) -> None:
        entries = _pillow_entries(doc)
        entries[0]["summary"] = "Verified against sha256:" + "a" * 64

    def _non_string_id(doc: dict[str, object]) -> None:
        entries = _pillow_entries(doc)
        entries[0]["id"] = ["PYSEC-1"]

    for label, fn in (
        ("drop-via-matched-ids", _drop_via_matched_ids),
        ("invalid-exported-id", _invalid_exported_id),
        ("downgrade-severity", _downgrade_severity),
        ("duplicate-low-first", _duplicate_low_first),
        ("merge-into-existing", _merge_into_existing),
        ("move-to-other-component", _move_to_other_component),
        ("alias-truncation", _alias_truncation),
        ("withdraw-one", _withdraw_one),
        ("add-unbound-beside", _add_unbound_beside),
        ("digest-in-summary", _digest_in_summary),
        ("non-string-id", _non_string_id),
    ):
        code, report = _mutate(label, fn)
        assert code == 1, (label, report)
        prop_alerts = [
            alert
            for alert in report["security_alerts"]  # type: ignore[index]
            if "properties.advisories changed" in alert["alert"]
        ]
        assert prop_alerts and any(a["severity"] == "high" for a in prop_alerts), (
            label,
            report["security_alerts"],
        )

    # F2: non-string aliases must not crash diff (exit 3 under --detailed-exit-codes, not 4).
    nested_doc = json.loads(json.dumps(base_doc))
    _pillow_entries(nested_doc)[0]["aliases"] = [["CVE-2099-0001"]]
    nested_path = tmp_path / "nested-aliases.json"
    nested_path.write_text(json.dumps(nested_doc), encoding="utf-8")
    detailed = CliRunner().invoke(
        main,
        ["diff", str(old), str(nested_path), "--json-output", "--detailed-exit-codes"],
    )
    assert detailed.exit_code == 3, detailed.output

    # F4: old-side unbound / non-string db_sha256 rates HIGH when changed.
    old_bad_doc = json.loads(json.dumps(base_doc))
    _pillow_entries(old_bad_doc)[0]["db_sha256"] = 1
    old_bad = tmp_path / "old-bad.json"
    old_bad.write_text(json.dumps(old_bad_doc), encoding="utf-8")
    code_old, report_old = _diff(old_bad, old)
    assert code_old == 1
    assert any(
        "properties.advisories changed" in a["alert"] and a["severity"] == "high"
        for a in report_old["security_alerts"]
    ), report_old["security_alerts"]

    # Positive controls: CVE promotion and new bound advisory addition rate MEDIUM at property level.
    def _cve_promotion(doc: dict[str, object]) -> None:
        entries = _pillow_entries(doc)
        p1 = next(e for e in entries if e["id"] == "PYSEC-1")
        p1["id"] = "CVE-2099-1234"
        p1["aliases"] = ["PYSEC-1"]

    def _add_bound_advisory(doc: dict[str, object]) -> None:
        entries = _pillow_entries(doc)
        entries.append({**entries[1], "id": "PYSEC-3"})

    for label, fn in (("cve-promotion", _cve_promotion), ("add-bound", _add_bound_advisory)):
        code_ok, report_ok = _mutate(label, fn)
        assert code_ok == 1, (label, report_ok)
        prop_alerts = [
            alert
            for alert in report_ok["security_alerts"]  # type: ignore[index]
            if "properties.advisories changed" in alert["alert"]
        ]
        assert prop_alerts and {a["severity"] for a in prop_alerts} == {"medium"}, (
            label,
            report_ok["security_alerts"],
        )
