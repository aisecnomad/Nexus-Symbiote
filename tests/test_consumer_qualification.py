"""Offline parser tests using synthetic response shapes. No consumer ran here."""

import json
from hashlib import sha256

import pytest

from benchmarks.interop import qualify
from nexus_symbiote import __version__


def prepare(path, capsys, spec="1.7"):
    qualify.main(["prepare", "--spec", spec, "--out", str(path)])
    digest = capsys.readouterr().out.strip()
    assert digest == sha256(path.read_bytes()).hexdigest()
    return digest


def test_canary_uses_fresh_packages_for_each_requested_spec(tmp_path, capsys):
    names = set()
    for spec in ("1.6", "1.7"):
        path = tmp_path / spec
        prepare(path, capsys, spec)
        doc = json.loads(path.read_bytes())
        assert doc["specVersion"] == spec
        app, tool = doc["components"]
        names.update([app["purl"], tool["purl"]])
        assert doc["dependencies"] == [{"ref": app["bom-ref"], "dependsOn": [tool["bom-ref"]]}]
        with pytest.raises(SystemExit):
            prepare(path, capsys, spec)
    assert len(names) == 4


def dependency_track(components):
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "metadata": {
            "tools": {"components": [{"name": "Dependency-Track", "version": "4.1.0"}]},
            "component": {"bom-ref": "project"},
        },
        "components": [
            {**{key: c[key] for key in ("name", "purl", "version")}, "bom-ref": str(i)}
            for i, c in reversed(list(enumerate(components)))
        ],
        "dependencies": [
            {"ref": "project", "dependsOn": ["0"]},
            {"ref": "0", "dependsOn": ["1"]},
            {"ref": "1"},
        ],
    }


def guac(components):
    def npm(c):
        name = {
            "name": c["name"],
            "versions": [{"version": c["version"], "qualifiers": [], "subpath": ""}],
        }
        return {"type": "npm", "namespaces": [{"namespace": "", "names": [name]}]}

    app, tool = components
    return {"data": {"isDependency": [{"package": npm(app), "dependencyPackage": npm(tool)}]}}


def check(tmp_path, capsys, kind, change=None, *, spec="1.7"):
    canary = tmp_path / "input.json"
    pin = prepare(canary, capsys, spec)
    doc = json.loads(canary.read_bytes())
    consumer = "guac" if kind is guac else "dependency-track"
    observed = kind(doc["components"])
    if change:
        change(observed)
    raw = tmp_path / "readback.json"
    raw.write_bytes(observed if isinstance(observed, bytes) else json.dumps(observed).encode())
    out = tmp_path / "receipt.json"
    args = [
        "check",
        "--canary",
        str(canary),
        "--canary-sha256",
        pin,
        "--consumer",
        consumer,
        "--consumer-version",
        "4.1.0",
        "--readback",
        str(raw),
        "--out",
        str(out),
    ]
    return args, doc, raw, out


@pytest.mark.parametrize(("kind", "spec"), [(guac, "1.7"), (dependency_track, "1.6")])
def test_receipt_pins_artifacts_and_versions(tmp_path, capsys, kind, spec):
    args, doc, raw, out = check(tmp_path, capsys, kind, spec=spec)
    qualify.main(args)
    receipt = json.loads(out.read_bytes())
    assert receipt["status"] == "PASS"
    assert receipt["producer_version"] == __version__
    assert receipt["consumer_version"] == "4.1.0"
    assert receipt["consumer"] == ("guac" if kind is guac else "dependency-track")
    assert receipt["canary_sha256"] == args[4]
    assert receipt["readback_sha256"] == sha256(raw.read_bytes()).hexdigest()
    assert receipt["cyclonedx_spec"] == spec
    assert receipt["expected_dependency"] == {
        "from": doc["components"][0]["purl"],
        "to": doc["components"][1]["purl"],
    }
    with pytest.raises(SystemExit):
        qualify.main(args)


@pytest.mark.parametrize(
    ("kind", "change"),
    [
        (dependency_track, lambda r: r["components"].pop()),
        (dependency_track, lambda r: r["components"][0].update(purl="pkg:npm/other@2.0.0")),
        (dependency_track, lambda r: r["components"][0].update(version="2.0.1")),
        (dependency_track, lambda r: r["components"][0].update({"bom-ref": "0"})),
        (dependency_track, lambda r: r["dependencies"].pop(1)),
        (dependency_track, lambda r: r["dependencies"][2].update(dependsOn=["0"])),
        (dependency_track, lambda r: r["dependencies"].append(r["dependencies"][1])),
        (dependency_track, lambda r: r["dependencies"][1].update(dependsOn=["1", "unknown"])),
        (dependency_track, lambda r: r["metadata"].update(tools=[])),
        (dependency_track, lambda r: r["metadata"]["tools"]["components"][0].update(version="4.2")),
        (guac, lambda r: r.update(errors=[{}])),
        (guac, lambda r: r["data"]["isDependency"].clear()),
        (guac, lambda r: r["data"]["isDependency"][0]["package"].update(type="pypi")),
        (guac, lambda r: r["data"]["isDependency"][0]["dependencyPackage"].clear()),
        (guac, lambda r: r["data"]["isDependency"][0]["package"]["namespaces"].append({})),
        (lambda _: b'{"data": {}, "data": {}}', None),
        (lambda _: b"invalid", None),
    ],
)
def test_incomplete_or_ambiguous_readback_fails(tmp_path, capsys, kind, change):
    args, _, raw, out = check(tmp_path, capsys, kind, change)
    with pytest.raises(SystemExit) as failed:
        qualify.main(args)
    assert failed.value.code == 1
    receipt = json.loads(out.read_bytes())
    assert receipt["status"] == "FAIL"
    assert receipt["readback_sha256"] == sha256(raw.read_bytes()).hexdigest()


@pytest.mark.parametrize("issue", ["edited", "digest", "version", "echo", "prior-run"])
def test_no_qualification_for_changed_or_repeated_inputs(tmp_path, capsys, issue):
    args, doc, raw, out = check(tmp_path, capsys, dependency_track)
    if issue == "edited":
        doc["dependencies"] = []
        data = json.dumps(doc).encode()
        (tmp_path / "input.json").write_bytes(data)
        args[4] = sha256(data).hexdigest()
    elif issue == "digest":
        args[4] = "a" * 64
    elif issue == "version":
        args[8] = "latest"
    elif issue == "echo":
        raw.write_bytes(json.dumps(doc).encode())
    else:
        fresh = tmp_path / "new"
        args[2], args[4] = str(fresh), prepare(fresh, capsys)
    with pytest.raises(SystemExit):
        qualify.main(args)
    assert not out.exists() or json.loads(out.read_bytes())["status"] == "FAIL"
