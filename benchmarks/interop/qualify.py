"""Issue a unique CycloneDX canary or check one operator-supplied readback offline."""

from __future__ import annotations

import argparse
import json
import re
import secrets
from hashlib import sha256
from pathlib import Path
from typing import Any

from nexus_symbiote import __version__
from nexus_symbiote.core.aibom import AIBOM, DependencyEdge, parse_native_bytes, read_native_bytes
from nexus_symbiote.core.models import RegistryEntryComponent
from nexus_symbiote.generators.cyclonedx import CycloneDXGenerator
from nexus_symbiote.utils.files import write_output_file


def _packages(nonce: str) -> tuple[RegistryEntryComponent, RegistryEntryComponent]:
    def package(role: str, version: str) -> RegistryEntryComponent:
        name = f"nxs-{nonce}-{role}"
        return RegistryEntryComponent(
            bom_ref=f"package:{role}",
            name=name,
            version=version,
            registry_type="npm",
            package_url=f"pkg:npm/{name}@{version}",
        )

    return package("app", "1.0.0"), package("tool", "2.0.0")


def _canary(nonce: str, spec: str) -> str:
    app, tool = _packages(nonce)
    bom = AIBOM(
        components=[app, tool],
        dependencies=[
            DependencyEdge(
                source_ref=app.bom_ref, target_ref=tool.bom_ref, relationship="depends-on"
            )
        ],
    )
    exported = CycloneDXGenerator(projection_version=3, spec_version=spec).generate(bom)
    if [
        (item["bom-ref"], item["name"], item["version"], item["purl"])
        for item in exported["components"]
    ] != [
        (package.bom_ref, package.name, package.version, package.package_url)
        for package in (app, tool)
    ] or exported["dependencies"] != [{"ref": app.bom_ref, "dependsOn": [tool.bom_ref]}]:
        raise ValueError("unexpected export graph")
    return json.dumps(exported, indent=2, sort_keys=True) + "\n"


def _guac_package(component: RegistryEntryComponent) -> dict[str, Any]:
    """Selected GraphQL fields for one unscoped, versioned npm package."""
    version: dict[str, Any] = {"version": component.version, "subpath": "", "qualifiers": []}
    name = {"name": component.name, "versions": [version]}
    return {"type": "npm", "namespaces": [{"namespace": "", "names": [name]}]}


def _guac(doc: dict[str, Any], app: RegistryEntryComponent, tool: RegistryEntryComponent) -> bool:
    expected = {"package": _guac_package(app), "dependencyPackage": _guac_package(tool)}
    return "errors" not in doc and doc.get("data") == {"isDependency": [expected]}


def _ref(value: Any) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError("missing reference")
    return value


def _dependency_track(
    doc: dict[str, Any], version: str, app: RegistryEntryComponent, tool: RegistryEntryComponent
) -> bool:
    if doc.get("bomFormat") != "CycloneDX" or not isinstance(doc.get("specVersion"), str):
        return False
    metadata = doc["metadata"]
    tools = metadata["tools"]
    if isinstance(tools, dict):
        tools = tools["components"]
    if not isinstance(tools, list) or not any(
        item.get("name") in ("Dependency-Track", "OWASP Dependency-Track")
        and item.get("version") == version
        for item in tools
    ):
        return False
    expected = {app.package_url: app, tool.package_url: tool}
    components = doc["components"]
    if not isinstance(components, list) or len(components) != 2:
        return False
    refs: dict[str, str] = {}
    for item in components:
        package = expected.pop(item["purl"])
        if (
            item["name"] != package.name
            or item["version"] != package.version
            or item.get("components")
        ):
            return False
        refs[package.bom_ref] = _ref(item["bom-ref"])
    source, target = refs[app.bom_ref], refs[tool.bom_ref]
    if source == target:
        return False
    # An export may introduce a project node above the two tested packages.
    root = metadata.get("component", {})
    project = root.get("bom-ref")
    if root.get("components") or project is not None and _ref(project) in {source, target}:
        return False
    graph: dict[str, list[str]] = {}
    if not isinstance(doc["dependencies"], list):
        return False
    for row in doc["dependencies"]:
        origin = _ref(row["ref"])
        destinations = row.get("dependsOn", [])
        if (
            origin in graph
            or origin not in {project, source, target}
            or not isinstance(destinations, list)
            or any(node not in (source, target) for node in destinations)
            or len(set(destinations)) != len(destinations)
        ):
            return False
        graph[origin] = destinations
    return graph.get(source) == [target] and not graph.get(target)


def _check(args: argparse.Namespace) -> dict[str, Any]:
    raw = read_native_bytes(args.canary)
    if sha256(raw).hexdigest() != args.canary_sha256:
        raise ValueError("wrong input digest")
    original = parse_native_bytes(raw)
    spec = original["specVersion"]
    nonce = original["components"][0]["name"].split("-")[1]
    if not re.fullmatch("[a-f0-9]{32}", nonce) or raw != _canary(nonce, spec).encode():
        raise ValueError("not a canary generated by this exporter")
    app, tool = _packages(nonce)
    readback = read_native_bytes(args.readback)
    try:
        doc = parse_native_bytes(readback)
        if args.consumer == "guac":
            passed = _guac(doc, app, tool)
        else:
            passed = _dependency_track(doc, args.consumer_version, app, tool)
    except (AttributeError, KeyError, TypeError, ValueError):
        passed = False
    return {
        "profile": "nexus-symbiote/consumer-readback/v1",
        "consumer": args.consumer,
        "consumer_version": args.consumer_version,
        "producer_version": __version__,
        "cyclonedx_spec": spec,
        "projection": 3,
        "canary_sha256": args.canary_sha256,
        "readback_sha256": sha256(readback).hexdigest(),
        "checker_sha256": sha256(Path(__file__).read_bytes()).hexdigest(),
        "expected_dependency": {"from": app.package_url, "to": tool.package_url},
        "status": "PASS" if passed else "FAIL",
    }


def main(argv: list[str] | None = None) -> None:
    cli = argparse.ArgumentParser(description=__doc__)
    commands = cli.add_subparsers(dest="command", required=True)
    prepare = commands.add_parser("prepare")
    prepare.add_argument("--spec", choices=("1.6", "1.7"), default="1.7")
    prepare.add_argument("--out", type=Path, required=True)
    check = commands.add_parser("check")
    check.add_argument("--consumer", choices=("guac", "dependency-track"), required=True)
    check.add_argument("--consumer-version", required=True)
    check.add_argument("--canary", type=Path, required=True)
    check.add_argument("--canary-sha256", required=True)
    check.add_argument("--readback", type=Path, required=True)
    check.add_argument("--out", type=Path, required=True)
    args = cli.parse_args(argv)
    try:
        if args.command == "prepare":
            data = _canary(secrets.token_hex(16), args.spec)
            write_output_file(args.out, data, overwrite=False)
            print(sha256(data.encode()).hexdigest())
            return
        if not re.fullmatch(
            r"v?[0-9]+(?:\.[0-9]+){1,3}(?:[-+][\w.+-]{1,64})?", args.consumer_version
        ):
            cli.error("supply a concrete consumer version")
        receipt = _check(args)
        write_output_file(args.out, json.dumps(receipt, indent=2) + "\n", overwrite=False)
    except (AttributeError, IndexError, KeyError, OSError, TypeError, ValueError):
        cli.error("check input files, pinned canary and unused output path")
    print(receipt["status"])
    if receipt["status"] != "PASS":
        raise SystemExit(1)


if __name__ == "__main__":
    main()
