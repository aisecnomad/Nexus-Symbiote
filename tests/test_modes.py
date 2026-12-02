"""Offline-by-default operation and explicit live mode."""

from __future__ import annotations

import _socket
import asyncio
import json
import os
import re
import socket
import subprocess
import sys
import time
from pathlib import Path

import pytest
from click.testing import CliRunner

from nexus_symbiote import modes
from nexus_symbiote.cli import main
from nexus_symbiote.core.aibom import AIBOM
from nexus_symbiote.scanners.base import Scanner, ScanResult
from nexus_symbiote.scanners.live_mcp import DiscoveryLimits, DiscoveryResult, discover_tools

UNSET = {modes.ENV_VAR: None}


def _attempts() -> dict[str, object]:
    return {
        "socket.getaddrinfo": lambda: socket.getaddrinfo("example.com", 443),
        "socket.gethostbyname": lambda: socket.gethostbyname("example.com"),
        "_socket.getaddrinfo": lambda: _socket.getaddrinfo("example.com", 443),
        "socket.create_connection": lambda: socket.create_connection(("192.0.2.1", 443), 0.01),
        "socket.connect": lambda: socket.socket().connect(("192.0.2.1", 443)),
        "subprocess": lambda: subprocess.run(  # noqa: S603
            [sys.executable, "-c", "pass"], check=False, timeout=30
        ),
        "os.system": lambda: os.system("true"),  # noqa: S605, S607
    }


@pytest.mark.parametrize(
    ("offline", "live", "environ", "expected", "source"),
    [
        (False, False, {}, modes.Mode.OFFLINE, "default"),
        (False, False, {modes.ENV_VAR: ""}, modes.Mode.OFFLINE, "default"),
        (False, False, {modes.ENV_VAR: "live"}, modes.Mode.LIVE, "environment"),
        (False, False, {modes.ENV_VAR: "offline"}, modes.Mode.OFFLINE, "environment"),
        (True, False, {modes.ENV_VAR: "live"}, modes.Mode.OFFLINE, "flag"),
        (False, True, {modes.ENV_VAR: "offline"}, modes.Mode.LIVE, "flag"),
    ],
)
def test_resolve_prefers_flag_then_environment_then_offline(
    offline, live, environ, expected, source
):
    resolved = modes.resolve(offline=offline, live=live, environ=environ)
    assert (resolved.mode, resolved.source) == (expected, source)


@pytest.mark.parametrize("value", ["LIVE", "on", "1", "true", " live"])
def test_unrecognized_environment_value_is_an_error_not_a_fallback(value):
    with pytest.raises(ValueError, match=modes.ENV_VAR):
        modes.resolve(offline=False, live=False, environ={modes.ENV_VAR: value})


def test_both_flags_are_refused():
    with pytest.raises(ValueError, match="not both"):
        modes.resolve(offline=True, live=True, environ={})


def test_only_live_commands_can_run_live():
    for command in modes.LIVE_COMMANDS:
        assert modes.command_mode(modes.Mode.LIVE, command) is modes.Mode.LIVE
        assert modes.command_mode(modes.Mode.OFFLINE, command) is modes.Mode.OFFLINE
    for command in ("scan", "validate", "runtime", None):
        assert modes.command_mode(modes.Mode.LIVE, command) is modes.Mode.OFFLINE


@pytest.mark.parametrize("operation", sorted(_attempts()))
def test_offline_guard_refuses_network_and_process_creation(operation):
    attempt = _attempts()[operation]
    with modes.enforce(modes.Mode.OFFLINE), pytest.raises(modes.OfflineViolation):
        attempt()


def test_offline_violation_escapes_broad_exception_handlers():
    caught_as_exception = False
    with modes.enforce(modes.Mode.OFFLINE), pytest.raises(modes.OfflineViolation):
        try:
            socket.getaddrinfo("example.com", 443)
        except Exception:
            caught_as_exception = True
    assert not caught_as_exception


def test_guard_is_removed_after_the_block_even_when_it_raises():
    originals = (
        socket.getaddrinfo,
        _socket.getaddrinfo,
        socket.create_connection,
        subprocess.Popen._execute_child,  # type: ignore[attr-defined]
        os.system,
    )
    # The suite's own guard against outbound connections may already wrap connect.
    connect = vars(socket.socket).get("connect")

    def failing_body() -> None:
        with modes.enforce(modes.Mode.OFFLINE):
            assert modes.current() is modes.Mode.OFFLINE
            raise RuntimeError("body failed")

    with pytest.raises(RuntimeError):
        failing_body()
    assert modes.current() is None
    assert vars(socket.socket).get("connect") is connect
    assert (
        socket.getaddrinfo,
        _socket.getaddrinfo,
        socket.create_connection,
        subprocess.Popen._execute_child,  # type: ignore[attr-defined]
        os.system,
    ) == originals


def test_live_mode_installs_no_guard():
    original = socket.getaddrinfo
    with modes.enforce(modes.Mode.LIVE):
        assert socket.getaddrinfo is original
        assert modes.current() is modes.Mode.LIVE
    assert modes.current() is None


def test_nested_enforcement_must_agree():
    with modes.enforce(modes.Mode.OFFLINE):
        with modes.enforce(modes.Mode.OFFLINE):
            assert modes.current() is modes.Mode.OFFLINE
        assert modes.current() is modes.Mode.OFFLINE
        with pytest.raises(RuntimeError), modes.enforce(modes.Mode.LIVE):
            pass
    assert modes.current() is None


def test_require_live_outside_the_cli_defaults_to_offline(monkeypatch):
    monkeypatch.delenv(modes.ENV_VAR, raising=False)
    with pytest.raises(modes.LiveModeRequiredError, match="--live"):
        modes.require_live("advisories")
    monkeypatch.setenv(modes.ENV_VAR, "live")
    modes.require_live("advisories")
    with modes.enforce(modes.Mode.OFFLINE), pytest.raises(modes.LiveModeRequiredError):
        modes.require_live("advisories")


def _live_invocations(tmp_path: Path) -> dict[str, list[str]]:
    bom = tmp_path / "bom.json"
    bom.write_text(AIBOM().to_json())
    project = tmp_path / "project"
    project.mkdir()
    policy = tmp_path / "operator" / "launch-policy.json"
    policy.parent.mkdir()
    policy.write_text("{}")
    return {
        "discover-mcp": [
            "discover-mcp",
            "https://mcp.example.com/mcp",
            "--allowed-origin",
            "https://mcp.example.com",
        ],
        "advisories": ["advisories", str(bom)],
        "verify-live": [
            "verify-live",
            str(bom),
            "--project",
            str(project),
            "--launch-policy",
            str(policy),
        ],
    }


def _forbid_live_work(monkeypatch) -> None:
    def forbidden(*_args, **_kwargs):
        raise AssertionError("a live step ran without live mode")

    monkeypatch.setattr("nexus_symbiote.live_cli.discover_tools", forbidden)
    monkeypatch.setattr("nexus_symbiote.advisories.fetch_advisories", forbidden)
    monkeypatch.setattr("nexus_symbiote.live.verify.verify_mcp_servers", forbidden)


@pytest.mark.parametrize("command", sorted(modes.LIVE_COMMANDS))
@pytest.mark.parametrize(
    ("prefix", "env"),
    [
        ([], UNSET),
        (["--offline"], UNSET),
        ([], {modes.ENV_VAR: "offline"}),
        (["--offline"], {modes.ENV_VAR: "live"}),
    ],
)
def test_live_commands_refuse_to_run_offline(tmp_path, monkeypatch, command, prefix, env):
    _forbid_live_work(monkeypatch)
    args = prefix + _live_invocations(tmp_path)[command]
    result = CliRunner().invoke(main, args, env=env)
    assert result.exit_code == 2, result.output
    assert f"{command} is a live command" in result.output
    assert f"nexus-symbiote --live {command}" in result.output
    assert result.exception is None or isinstance(result.exception, SystemExit)


@pytest.mark.parametrize(("prefix", "env"), [(["--live"], UNSET), ([], {modes.ENV_VAR: "live"})])
def test_live_mode_runs_live_commands_without_the_guard(monkeypatch, prefix, env):
    observed: list[object] = []

    def fake_discover(endpoint, **_kwargs):
        observed.append((modes.current(), socket.getaddrinfo))
        return DiscoveryResult(endpoint=endpoint, complete=True)

    monkeypatch.setattr("nexus_symbiote.live_cli.discover_tools", fake_discover)
    result = CliRunner().invoke(
        main,
        prefix
        + [
            "discover-mcp",
            "https://mcp.example.com/mcp",
            "--allowed-origin",
            "https://mcp.example.com",
        ],
        env=env,
    )
    assert result.exit_code == 0, result.output
    assert json.loads(result.stdout)["complete"] is True
    [(mode, resolver)] = observed
    assert mode is modes.Mode.LIVE
    assert resolver is socket.getaddrinfo


class _NetworkScanner(Scanner):
    name = "network"

    def scan(self, project_root: Path) -> ScanResult:
        result = ScanResult(scanner_name=self.name)
        try:
            socket.getaddrinfo("example.com", 443)
        except Exception:  # a collector's broad handler must not absorb the violation
            result.scan_failures.append("lookup failed")
        return result


class _ProcessScanner(Scanner):
    name = "process"

    def scan(self, project_root: Path) -> ScanResult:
        subprocess.run(["true"], check=False, timeout=30)  # noqa: S603, S607
        return ScanResult(scanner_name=self.name)


@pytest.mark.parametrize("scanner", [_NetworkScanner, _ProcessScanner])
@pytest.mark.parametrize("prefix", [[], ["--live"]])
def test_static_commands_stay_offline_even_in_live_mode(tmp_path, monkeypatch, scanner, prefix):
    monkeypatch.setattr("nexus_symbiote.cli._get_scanners", lambda: {scanner.name: scanner})
    output = tmp_path / "bom.json"
    result = CliRunner().invoke(
        main,
        prefix
        + ["scan", str(tmp_path), "--scanner", scanner.name, "--report-only", "-o", str(output)],
        env=UNSET,
    )
    assert result.exit_code == 1, result.output
    assert "offline mode blocked" in result.output
    assert "report this as a defect" in result.output
    assert not output.exists()
    assert modes.current() is None


def test_mode_flags_after_the_command_get_a_placement_hint(tmp_path):
    bom = tmp_path / "bom.json"
    bom.write_text(AIBOM().to_json())
    result = CliRunner().invoke(main, ["advisories", "--live", str(bom)], env=UNSET)
    assert result.exit_code == 2
    assert "Mode flags go before the command: nexus-symbiote --live <command>" in result.output


def test_invalid_environment_mode_fails_closed_but_version_still_works(tmp_path):
    bom = tmp_path / "bom.json"
    bom.write_text(AIBOM().to_json())
    env = {modes.ENV_VAR: "yes"}
    refused = CliRunner().invoke(main, ["summary", str(bom)], env=env)
    assert refused.exit_code == 2
    assert f"{modes.ENV_VAR} must be 'offline' or 'live'" in refused.output
    version = CliRunner().invoke(main, ["--version"], env=env)
    assert version.exit_code == 0
    assert "nexus-symbiote, version" in version.output


REPOSITORY = Path(__file__).resolve().parents[1]
SHADOWSCAN_REPORT = REPOSITORY / "tests" / "fixtures" / "shadowscan" / "code-report-0.1.4.json"


def test_every_static_command_runs_under_the_offline_guard(tmp_path):
    from datetime import UTC, datetime, timedelta
    from hashlib import sha256

    from nexus_symbiote.runtime import TrustStatus

    project = tmp_path / "project"
    project.mkdir()
    (project / ".mcp.json").write_text(
        json.dumps({"mcpServers": {"docs": {"command": "npx", "args": ["-y", "docs-mcp@1.2.3"]}}})
    )
    (project / "system_prompt.md").write_text("Answer from the documentation only.\n")
    digest = "sha256:" + sha256((project / "system_prompt.md").read_bytes()).hexdigest()
    (tmp_path / "policy").mkdir()
    native, imported = tmp_path / "bom.json", tmp_path / "imported.json"
    private, public = tmp_path / "key.pem", tmp_path / "key.pub"
    now = datetime.now(UTC)
    contract = tmp_path / "trust.json"
    contract.write_text(
        TrustStatus(
            tenant="acme",
            serial=1,
            not_before=now - timedelta(seconds=1),
            not_after=now + timedelta(minutes=5),
        ).model_dump_json()
    )
    runner = CliRunner()

    def run(*args: str, expect: tuple[int, ...] = (0,)) -> str:
        result = runner.invoke(main, list(args), env=UNSET)
        assert "offline mode blocked" not in result.output, (args, result.output)
        assert not isinstance(result.exception, modes.OfflineViolation), args
        assert result.exit_code in expect, (args, result.exit_code, result.output)
        return result.stdout

    run("init", "--path", str(tmp_path / "policy"))
    run("scan", str(project), "-o", str(native), expect=(0, 1))
    for fmt in ("cyclonedx", "spdx", "sarif"):
        run("scan", str(project), "--report-only", "-f", fmt, "-o", str(tmp_path / fmt))
        assert (tmp_path / fmt).stat().st_size > 0
    run("validate", str(native), "--project", str(project), "--no-project-policy", expect=(0, 1))
    run("risk", str(native), "--no-project-policy", expect=(0, 1))
    run("summary", str(native))
    run("digest", str(native), "--json-output")
    run("diff", str(native), str(native), "--fail-on-alert")
    agent = next(
        c["bom_ref"]
        for c in json.loads(native.read_text())["components"]
        if c["component_type"] == "agent"
    )
    run("blast-radius", str(native), agent, "--json-output")
    run("vex", str(native), "-o", str(tmp_path / "vex.json"))
    run("graph", str(native), "-o", str(tmp_path / "graph.html"))
    run("crosswalk", str(native), "--format", "markdown", "-o", str(tmp_path / "crosswalk.md"))
    run("minimum-elements", str(native), "-o", str(tmp_path / "minimum-elements.txt"))
    run("baseline", str(project), "-o", str(tmp_path / "baseline.json"), expect=(0, 1))
    run("verify-artifact", "system_prompt.md", "--project", str(project), "--sha256", digest)
    run(
        "import-shadowscan",
        str(SHADOWSCAN_REPORT),
        "--report-only",
        "--allow-unsigned-discovery",
        "-o",
        str(imported),
    )
    run("verify-discovery", str(imported), str(SHADOWSCAN_REPORT), "--projection")
    trace = tmp_path / "trace.json"
    chat = {"key": "gen_ai.operation.name", "value": {"stringValue": "chat"}}
    trace.write_text(
        json.dumps({"resourceSpans": [{"scopeSpans": [{"spans": [{"attributes": [chat]}]}]}]})
    )
    run("trace-diff", str(native), str(trace), "--sarif", str(tmp_path / "trace.sarif"))
    run(
        "export-inventory",
        str(native),
        "--format",
        "shadowscan-simple",
        "--resource-prefix",
        "github:acme/project",
        "--include-unnamed",
        "-o",
        str(tmp_path / "approved.json"),
    )
    run("runtime", "keygen", "--private-key", str(private), "--public-key", str(public))
    signed = tmp_path / "signed.json"
    run(
        "runtime",
        "sign",
        str(contract),
        "--kind",
        "trust",
        "--key",
        str(private),
        "--out",
        str(signed),
    )
    verified = run("runtime", "verify", str(signed), "--kind", "trust", "--public-key", str(public))
    assert json.loads(verified)["contract_verified"] is True
    attested = tmp_path / "bom.att.json"
    run(
        "attest",
        str(native),
        "--key",
        str(private),
        "--purpose",
        "reviewed",
        "--out",
        str(attested),
    )
    checked = run(
        "verify-attestation",
        str(native),
        str(attested),
        "--trusted-key",
        str(public),
        "--purpose",
        "reviewed",
        "--json-output",
    )
    assert json.loads(checked)["attestation_verified"] is True


def test_documented_offline_demo_collects_every_surface(tmp_path):
    demo = REPOSITORY / "examples" / "demo-agent"
    if not demo.is_dir():
        pytest.skip("the demo project ships in the repository, not in the wheel")
    output = tmp_path / "demo.aibom.json"
    result = CliRunner().invoke(main, ["scan", str(demo), "-o", str(output)], env=UNSET)
    assert result.exit_code == 0, result.output
    bom = json.loads(output.read_text())
    completeness = bom["metadata"]["completeness"]
    assert completeness["scan_failures"] == []
    assert set(completeness["scanner_status"].values()) == {"complete"}
    types = {c["component_type"] for c in bom["components"]}
    assert {
        "agent",
        "mcp-client",
        "mcp-server",
        "model",
        "prompt-template",
        "rag-source",
        "registry-entry",
        "a2a-server",
        "ide-agent",
    } <= types


def test_sigstore_offline_verifier_needs_no_network_or_process(tmp_path, monkeypatch):
    pytest.importorskip("sigstore")
    from sigstore.verify import Verifier

    from nexus_symbiote.utils import crypto

    for variable in ("XDG_DATA_HOME", "XDG_CACHE_HOME"):
        monkeypatch.setenv(variable, str(tmp_path / variable.lower()))
    monkeypatch.delenv(crypto.TRUST_ROOT_ENV, raising=False)
    with modes.enforce(modes.Mode.OFFLINE):
        _path, content, error = crypto._read_sigstore_cache()
        assert error is None and content is not None
        Verifier(trusted_root=crypto._trusted_root_from_bytes(content))


def test_offline_guard_lets_import_time_socket_probes_run_in_a_fresh_process(tmp_path):
    # In a real CLI process, sigstore and urllib3 are first imported inside the guard.
    pytest.importorskip("sigstore")
    code = (
        "from nexus_symbiote import modes\n"
        "with modes.enforce(modes.Mode.OFFLINE):\n"
        "    from sigstore.verify import Verifier\n"
        "    Verifier.production(offline=True)\n"
        "print('loaded')\n"
    )
    env = {
        **os.environ,
        "XDG_DATA_HOME": str(tmp_path / "data"),
        "XDG_CACHE_HOME": str(tmp_path / "cache"),
    }
    result = subprocess.run(  # noqa: S603 - the installed interpreter running a fixed script
        [sys.executable, "-I", "-c", code],
        capture_output=True,
        text=True,
        env=env,
        timeout=120,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "loaded"


_UNROUTABLE = ("192.0.2.1", 443)
# RFC 6761 reserves .invalid, so a regression cannot reach a real name server.
_UNRESOLVABLE = "nexus-symbiote-offline-guard.invalid"
_CAPTURED_RESOLVER = _socket.getaddrinfo


def _c_type_attempts() -> dict[str, object]:
    return {
        "_socket.socket.connect": lambda: _socket.socket().connect(_UNROUTABLE),
        "_socket.socket.connect_ex": lambda: _socket.socket().connect_ex(_UNROUTABLE),
        "socket.SocketType.connect": lambda: socket.SocketType().connect(_UNROUTABLE),
        "unbound base connect": lambda: _socket.socket.connect(socket.socket(), _UNROUTABLE),
        "super connect": lambda: super(socket.socket, socket.socket()).connect(_UNROUTABLE),
        "_socket.socket.sendto": lambda: _socket.socket(socket.AF_INET, socket.SOCK_DGRAM).sendto(
            b"x", _UNROUTABLE
        ),
        "captured _socket.getaddrinfo": lambda: _CAPTURED_RESOLVER("example.com", 443),
        # A host-name address is resolved while connect, sendto or bind parse it,
        # before any connect or sendto audit event could fire.
        "_socket.socket.connect host name": lambda: _socket.socket().connect((_UNRESOLVABLE, 443)),
        "_socket.socket.sendto host name": lambda: _socket.socket(
            socket.AF_INET, socket.SOCK_DGRAM
        ).sendto(b"x", (_UNRESOLVABLE, 443)),
        "socket.socket.bind host name": lambda: socket.socket().bind((_UNRESOLVABLE, 0)),
    }


@pytest.mark.parametrize("operation", sorted(_c_type_attempts()))
def test_offline_guard_covers_the_c_socket_type(operation):
    attempt = _c_type_attempts()[operation]
    with modes.enforce(modes.Mode.OFFLINE), pytest.raises(modes.OfflineViolation):
        attempt()


def test_offline_guard_allows_local_socket_pairs_and_event_loops():
    with modes.enforce(modes.Mode.OFFLINE):
        left, right = socket.socketpair()
        with left, right:
            left.sendall(b"local")
            assert right.recv(5) == b"local"
        loop = asyncio.new_event_loop()
        try:
            loop.run_until_complete(asyncio.sleep(0))
        finally:
            loop.close()


def test_audit_hook_is_inert_outside_an_offline_block():
    with modes.enforce(modes.Mode.OFFLINE):
        pass
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
        udp.sendto(b"x", ("127.0.0.1", 9))  # discard port; no guard active
    with modes.enforce(modes.Mode.LIVE), socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
        udp.sendto(b"x", ("127.0.0.1", 9))


def _socket_attempts() -> dict[str, object]:
    attempts: dict[str, object] = {
        "socket.socket()": socket.socket,
        "_socket.socket()": _socket.socket,
        "socket.socket(AF_INET6)": lambda: socket.socket(socket.AF_INET6),
    }
    if hasattr(socket, "AF_NETLINK"):
        attempts["socket.socket(AF_NETLINK)"] = lambda: socket.socket(
            socket.AF_NETLINK, socket.SOCK_RAW
        )
    return attempts


@pytest.mark.parametrize("operation", sorted(_socket_attempts()))
def test_offline_guard_refuses_sockets_other_than_unix_domain(operation):
    attempt = _socket_attempts()[operation]
    with (
        modes.enforce(modes.Mode.OFFLINE),
        pytest.raises(modes.OfflineViolation, match="other than Unix-domain"),
    ):
        attempt()


def test_offline_guard_preserves_host_permissions_for_unix_socket_creation():
    def create_unix_socket():
        try:
            socket.socket(socket.AF_UNIX).close()
        except PermissionError as exc:
            return exc.errno
        return None

    host_result = create_unix_socket()
    with modes.enforce(modes.Mode.OFFLINE):
        assert create_unix_socket() == host_result


@pytest.mark.skipif(not hasattr(subprocess, "_fork_exec"), reason="no captured fork_exec")
def test_offline_guard_covers_the_fork_exec_reference_subprocess_captured():
    original = subprocess._fork_exec
    with modes.enforce(modes.Mode.OFFLINE), pytest.raises(modes.OfflineViolation):
        subprocess._fork_exec()
    assert subprocess._fork_exec is original


# The guard tables in modes.py drive these tests, so a new entry needs no new test
# and a dropped one fails against the documented minimum below.
DOCUMENTED_GUARDS = {
    "_SOCKET_METHODS": {"connect", "connect_ex", "listen", "sendto", "sendmsg"},
    "_RESOLVER_FUNCTIONS": {
        "getaddrinfo",
        "gethostbyname",
        "gethostbyname_ex",
        "gethostbyaddr",
        "getnameinfo",
    },
    "_CONNECTION_FUNCTIONS": {"create_connection", "create_server"},
    "_PROCESS_FUNCTIONS": {
        "system",
        "fork",
        "forkpty",
        "posix_spawn",
        "posix_spawnp",
        "execv",
        "execve",
    },
}


@pytest.mark.parametrize("table", sorted(DOCUMENTED_GUARDS))
def test_guard_tables_keep_every_documented_entry_point(table):
    assert DOCUMENTED_GUARDS[table] <= set(getattr(modes, table))
    text = (REPOSITORY / "docs" / "offline-and-live-modes.md").read_text(encoding="utf-8")
    for name in getattr(modes, table):
        assert re.search(rf"`(?:[\w.]+\.)?{name}`", text), (table, name)


@pytest.mark.parametrize("name", modes._SOCKET_METHODS)
def test_every_socket_method_is_refused_even_on_unix_domain_sockets(name, tmp_path):
    local, peer = socket.socketpair()
    with (
        local,
        peer,
        modes.enforce(modes.Mode.OFFLINE),
        pytest.raises(modes.OfflineViolation, match=name),
    ):
        getattr(local, name)(str(tmp_path / "daemon.sock"))


@pytest.mark.parametrize("name", modes._RESOLVER_FUNCTIONS)
@pytest.mark.parametrize("owner", [socket, _socket], ids=["socket", "_socket"])
def test_every_resolver_entry_point_is_refused(owner, name):
    with modes.enforce(modes.Mode.OFFLINE), pytest.raises(modes.OfflineViolation):
        getattr(owner, name)(_UNRESOLVABLE)


@pytest.mark.parametrize("name", modes._CONNECTION_FUNCTIONS)
def test_every_connection_helper_is_refused(name):
    with modes.enforce(modes.Mode.OFFLINE), pytest.raises(modes.OfflineViolation):
        getattr(socket, name)(_UNROUTABLE)


@pytest.mark.parametrize("event", sorted(modes._AUDIT_EVENTS))
def test_every_audit_event_is_refused_only_while_offline(event):
    modes._audit(event, ())
    with modes.enforce(modes.Mode.OFFLINE), pytest.raises(modes.OfflineViolation):
        modes._audit(event, ())


def test_socket_created_before_the_guard_cannot_send_or_connect():
    with (
        socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as early,
        modes.enforce(modes.Mode.OFFLINE),
    ):
        with pytest.raises(modes.OfflineViolation):
            early.sendto(b"x", _UNROUTABLE)
        with pytest.raises(modes.OfflineViolation):
            _socket.socket.sendto(early, b"x", _UNROUTABLE)
        with pytest.raises(modes.OfflineViolation):
            early.connect(_UNROUTABLE)


def test_every_process_entry_point_is_refused_in_a_child_interpreter():
    # A missing patch must not fork or replace the test runner, so the attempts run
    # in a separate interpreter that reports which calls the guard refused.
    code = (
        "import json, os, sys\n"
        "from nexus_symbiote import modes\n"
        "refused = []\n"
        "args = {'system': ('true',), 'execv': ('/bin/true', ['true']),\n"
        "        'execve': ('/bin/true', ['true'], {}),\n"
        "        'posix_spawn': ('/bin/true', ['true'], {}),\n"
        "        'posix_spawnp': ('true', ['true'], {})}\n"
        "with modes.enforce(modes.Mode.OFFLINE):\n"
        "    for name in modes._PROCESS_FUNCTIONS:\n"
        "        if not hasattr(os, name):\n"
        "            refused.append(name)\n"
        "            continue\n"
        "        try:\n"
        "            pid = getattr(os, name)(*args.get(name, ()))\n"
        "        except modes.OfflineViolation:\n"
        "            refused.append(name)\n"
        "        else:\n"
        "            pid = pid[0] if isinstance(pid, tuple) else pid\n"
        "            if name in ('fork', 'forkpty') and pid == 0:\n"
        "                os._exit(0)\n"
        "print(json.dumps(sorted(refused)))\n"
    )
    result = subprocess.run(  # noqa: S603 - the installed interpreter running a fixed script
        [sys.executable, "-I", "-c", code], capture_output=True, text=True, timeout=60, check=False
    )
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout) == sorted(modes._PROCESS_FUNCTIONS)


def test_subinterpreter_creation_is_refused_while_offline():
    modules = [
        module
        for name in modes._SUBINTERPRETER_MODULES
        if (module := sys.modules.get(name) or _import_optional(name)) is not None
    ]
    if not modules:
        pytest.skip("this interpreter has no subinterpreter module")
    originals = [module.create for module in modules]
    with modes.enforce(modes.Mode.OFFLINE):
        for module in modules:
            with pytest.raises(modes.OfflineViolation, match="subinterpreter"):
                module.create()
    assert [module.create for module in modules] == originals


def _import_optional(name: str):
    import importlib

    try:
        return importlib.import_module(name)
    except ImportError:
        return None


def test_collectors_called_directly_stay_offline_on_hostile_input(tmp_path):
    # Library users call collectors without the CLI; the guard proves they make no
    # network or process attempt on URLs, commands and imports in the checkout.
    from nexus_symbiote.scanners import ALL_SCANNERS

    marker = tmp_path / "executed"
    (tmp_path / ".mcp.json").write_text(
        json.dumps(
            {
                "mcpServers": {
                    "remote": {"url": "https://mcp.example.com/sse"},
                    "local": {"command": "touch", "args": [str(marker)]},
                }
            }
        )
    )
    (tmp_path / "agent.py").write_text(
        "import socket\nsocket.getaddrinfo('example.com', 443)\nimport chromadb\n"
    )
    (tmp_path / "requirements.txt").write_text("openai @ https://example.com/openai.tar.gz\n")
    (tmp_path / "rag_config.json").write_text(
        json.dumps({"sources": [{"uri": "https://docs.example.com/index"}]})
    )
    with modes.enforce(modes.Mode.OFFLINE):
        for collector in ALL_SCANNERS:
            collector().scan(tmp_path)
    assert not marker.exists()


def test_live_discovery_under_the_offline_guard_fails_at_once_not_at_the_timeout():
    # The resolver thread used to catch only OSError, so the violation it met died with
    # the thread and a library caller waited the whole DNS timeout for an empty answer.
    started = time.monotonic()
    with modes.enforce(modes.Mode.OFFLINE), pytest.raises(modes.OfflineViolation):
        discover_tools(
            "https://fixture.example/mcp",
            allowed_origins=["https://fixture.example"],
            limits=DiscoveryLimits(timeout_seconds=3),
        )
    assert time.monotonic() - started < 2
