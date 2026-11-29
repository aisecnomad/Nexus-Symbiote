"""Tests for Deno sandbox, TLS-bypass, and Node/Deno debugger MCP launch auditing."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from nexus_symbiote.core.enums import RiskSeverity
from nexus_symbiote.scanners.mcp import MCPScanner
from nexus_symbiote.scanners.mcp_launch import analyze


@pytest.mark.parametrize(
    ("args", "expected_flag"),
    [
        (["run", "-A", "npm:@acme/mcp@1.2.3"], "deno_all_permissions"),
        (["run", "--allow-all", "npm:@acme/mcp@1.2.3"], "deno_all_permissions"),
        (["run", "--allow-run", "npm:@acme/mcp@1.2.3"], "deno_dangerous_permissions"),
        (["run", "--allow-ffi", "npm:@acme/mcp@1.2.3"], "deno_dangerous_permissions"),
        (["run", "--allow-sys", "npm:@acme/mcp@1.2.3"], "deno_dangerous_permissions"),
        (["run", "-S", "npm:@acme/mcp@1.2.3"], "deno_dangerous_permissions"),
        (["run", "--allow-net", "npm:@acme/mcp@1.2.3"], "deno_broad_permissions"),
        (["run", "-W", "npm:@acme/mcp@1.2.3"], "deno_broad_permissions"),
        (
            ["run", "--unsafely-ignore-certificate-errors", "npm:@acme/mcp@1.2.3"],
            "tls_verification_disabled",
        ),
        (
            ["run", "--unsafely-ignore-certificate-errors=api.local", "npm:@acme/mcp@1.2.3"],
            "tls_verification_disabled",
        ),
        (["run", "--inspect=0.0.0.0:9229", "npm:@acme/mcp@1.2.3"], "debugger_enabled"),
        (["run", "--inspect-brk", "npm:@acme/mcp@1.2.3"], "debugger_enabled"),
    ],
)
def test_deno_launch_context_flags(args: list[str], expected_flag: str) -> None:
    launch = analyze("deno", args)
    assert launch.unknown is None
    assert launch.context.get(expected_flag, 0) >= 1


def test_scoped_deno_permissions_are_not_flagged_as_broad() -> None:
    launch = analyze(
        "deno",
        [
            "run",
            "--allow-net=api.example.com",
            "--allow-read=./data",
            "--allow-env=PORT",
            "npm:@acme/mcp@1.2.3",
        ],
    )
    assert launch.unknown is None
    assert "deno_all_permissions" not in launch.context
    assert "deno_dangerous_permissions" not in launch.context
    assert "deno_broad_permissions" not in launch.context
    assert "tls_verification_disabled" not in launch.context
    assert "debugger_enabled" not in launch.context


@pytest.mark.parametrize(
    ("short_name", "long_name", "scope", "expected_context"),
    [
        ("-R", "--allow-read", "./data", {}),
        ("-W", "--allow-write", "./reports", {}),
        ("-N", "--allow-net", "api.example.test", {}),
        ("-E", "--allow-env", "PORT", {}),
        ("-S", "--allow-sys", "hostname", {"deno_scoped_host_permissions": 1}),
    ],
)
def test_scoped_deno_permission_aliases_agree(
    short_name: str, long_name: str, scope: str, expected_context: dict[str, int]
) -> None:
    for name in (short_name, long_name):
        launch = analyze("deno", ["run", f"{name}={scope}", "./catalog.ts"])
        assert launch.unknown is None
        assert launch.context == expected_context


@pytest.mark.parametrize("option", ["-A=example", "-q=example", "-Z=example", "-Rdata", "-NS=host"])
def test_other_deno_short_forms_still_require_a_known_option(option: str) -> None:
    launch = analyze("deno", ["run", option, "./catalog.ts"])
    assert launch.unknown == "unrecognised deno run option"


@pytest.mark.parametrize(
    ("args", "enabled"),
    [
        (["--inspect", "./server.js"], True),
        (["--inspect-brk=127.0.0.1:9229", "./server.js"], True),
        (["--inspect-wait", "./server.js"], True),
        (["--inspect-port", "9229", "./server.js"], False),
        (["--inspect_brk=127.0.0.1:9229", "./server.js"], True),
        (["--inspect_port", "9229", "./server.js"], False),
        (["--debug_port=5858", "./server.js"], False),
        (["--debug-port=5858", "./server.js"], False),
        (["--inspect-port", "9230", "--inspect", "./server.js"], True),
        (["./server.js", "--inspect"], False),
        (["--inspect", "--no_inspect", "./server.js"], False),
        (["--no-inspect", "--inspect", "./server.js"], True),
        (["--inspect-brk", "--no-inspect-brk", "./server.js"], True),
        (["--inspect-brk", "--no-inspect", "./server.js"], False),
        (["--inspect-wait", "--no-inspect", "./server.js"], False),
        (["--inspect-brk", "--no-inspect-brk", "--no-inspect", "./server.js"], False),
        (["--inspect-wait", "--no-inspect-wait", "./server.js"], True),
        (["--inspect-brk-node", "./server.js"], True),
        (["--inspect", "./server.js", "--no-inspect"], True),
    ],
)
def test_node_debugger_activation(args: list[str], enabled: bool) -> None:
    launch = analyze("node", args)
    assert launch.unknown is None
    assert bool(launch.context.get("debugger_enabled")) == enabled


@pytest.mark.parametrize(
    ("command", "args"),
    [
        ("nice", ["node", "--inspect=0.0.0.0:9229", "./server.js"]),
        ("timeout", ["60", "node", "--inspect=0.0.0.0:9229", "./server.js"]),
        ("yarn", ["node", "--inspect=0.0.0.0:9229", "./server.js"]),
        ("pnpm", ["exec", "node", "--inspect=0.0.0.0:9229", "./server.js"]),
        ("yarn", ["node", "--inspect=0.0.0.0:9229", "./server.js"]),
        ("pnpm", ["exec", "node", "--inspect=0.0.0.0:9229", "./server.js"]),
        ("bun", ["run", "node", "--inspect=0.0.0.0:9229", "./server.js"]),
        ("npx", ["tsx", "--inspect=0.0.0.0:9229", "./server.ts"]),
        ("npx", ["--yes", "tsx", "--inspect=0.0.0.0:9229", "./server.ts"]),
    ],
)
def test_wrapped_node_preserves_debugger_and_tls_findings(command: str, args: list[str]) -> None:
    from nexus_symbiote.scanners.mcp_launch import node_tls_disabled

    launch = analyze(command, args)
    assert launch.context.get("debugger_enabled") == 1
    assert node_tls_disabled(launch, {"NODE_TLS_REJECT_UNAUTHORIZED": "0"}) is True
    assert node_tls_disabled(launch, {"NODE_TLS_REJECT_UNAUTHORIZED": "1"}) is False


def test_wrapped_and_script_argument_node_boundaries_do_not_clear_or_fabricate_flags() -> None:
    from nexus_symbiote.scanners.mcp_launch import node_tls_disabled

    # Trailing script args (`node --no-inspect`) must never clear Deno/wrapper debugger flags.
    deno_launch = analyze(
        "deno",
        ["run", "--inspect=0.0.0.0:9229", "--allow-net", "server.ts", "node", "--no-inspect"],
    )
    assert deno_launch.context.get("debugger_enabled") == 1
    deno_script_arg = analyze(
        "deno",
        ["run", "--allow-net", "server.ts", "node", "--inspect=0.0.0.0:9229"],
    )
    assert "debugger_enabled" not in deno_script_arg.context
    assert node_tls_disabled(deno_script_arg, {"NODE_TLS_REJECT_UNAUTHORIZED": "0"}) is False

    nice_dbg = analyze(
        "nice", ["node", "--inspect=0.0.0.0:9229", "./server.js", "node", "--no-inspect"]
    )
    assert nice_dbg.context.get("debugger_enabled") == 1
    assert node_tls_disabled(nice_dbg, {"NODE_TLS_REJECT_UNAUTHORIZED": "0"}) is True

    # Wrapper options (`nice -n 5`, `timeout --signal=KILL 60`) still inspect the wrapped runtime.
    nice_opt = analyze("nice", ["-n", "5", "node", "--inspect=0.0.0.0:9229", "./server.js"])
    assert nice_opt.context.get("debugger_enabled") == 1
    timeout_opt = analyze(
        "timeout", ["--signal=KILL", "60", "node", "--inspect=0.0.0.0:9229", "./server.js"]
    )
    assert timeout_opt.context.get("debugger_enabled") == 1

    # `--mode node` and trailing `node --inspect` script args do not fabricate flags.
    nice_arg = analyze("nice", ["node", "./server.js", "--mode", "node", "--inspect"])
    assert "debugger_enabled" not in nice_arg.context
    uvx_arg = analyze("uvx", ["server", "--mode", "node", "--inspect=0.0.0.0:9229"])
    assert "debugger_enabled" not in uvx_arg.context
    assert uvx_arg.embedded_node_runtime is False
    assert node_tls_disabled(uvx_arg, {"NODE_TLS_REJECT_UNAUTHORIZED": "0"}) is False
    npx_arg = analyze("npx", ["mcp-server", "node", "--inspect=0.0.0.0:9229"])
    assert "debugger_enabled" not in npx_arg.context
    assert npx_arg.embedded_node_runtime is False

    # Standalone binary launches never treat positional `"node"` or `*.js` paths as Node runtimes.
    for cmd, args in (
        ("mcp-server-sqlite", ["node", "--inspect=0.0.0.0:9229"]),
        ("my-mcp-binary", ["--port", "8080", "node"]),
        ("mcp-server-sqlite", ["./locks/node.js"]),
        ("python3", ["-u", "node", "--inspect=0.0.0.0:9229"]),
        ("npm", ["run", "exec", "--", "node", "--inspect=0.0.0.0:9229"]),
        ("bun", ["run", "--watch", "server.ts", "node", "--inspect=0.0.0.0:9229"]),
    ):
        non_node = analyze(cmd, args)
        assert "debugger_enabled" not in non_node.context, (cmd, args)
        assert non_node.embedded_node_runtime is False, (cmd, args)
        if cmd not in {"npm", "bun"}:
            assert node_tls_disabled(non_node, {"NODE_TLS_REJECT_UNAUTHORIZED": "0"}) is False

    # Bundled/numeric/lockfile/assignment command wrappers still inspect the wrapped Node binary.
    for cmd, args in (
        ("nice", ["-10", "node", "--inspect=0.0.0.0:9229", "./server.js"]),
        ("nice", ["-n5", "node", "--inspect=0.0.0.0:9229", "./server.js"]),
        ("stdbuf", ["-oL", "node", "--inspect=0.0.0.0:9229", "./server.js"]),
        ("sudo", ["-u", "node", "node", "--inspect=0.0.0.0:9229", "./server.js"]),
        ("sudo", ["-n", "node", "--inspect=0.0.0.0:9229", "./server.js"]),
        ("flock", ["./locks/node.js", "node", "--inspect=0.0.0.0:9229", "./server.js"]),
    ):
        wrapped = analyze(cmd, args)
        assert wrapped.context.get("debugger_enabled") == 1, (cmd, args)
        assert wrapped.embedded_node_runtime is True, (cmd, args)
    cross_tls = analyze("cross-env", ["NODE_TLS_REJECT_UNAUTHORIZED=0", "node", "./server.js"])
    assert cross_tls.context.get("tls_verification_disabled") == 1


@pytest.mark.parametrize("option", ["--inspect", "--inspect-port=9230"])
def test_direct_ts_node_refuses_node_inspector_args(option: str) -> None:
    launch = analyze("ts-node", [option, "./server.ts"])
    assert launch.unknown == "direct ts-node arguments do not accept Node inspector flags"
    assert "debugger_enabled" not in launch.context


@pytest.mark.parametrize("system_permission", ["--allow-sys=hostname", "-S=hostname"])
def test_mcp_scanner_emits_high_and_medium_launch_context_findings(
    tmp_path: Path, system_permission: str
) -> None:
    config = {
        "mcpServers": {
            "deno-unsafe": {
                "command": "deno",
                "args": [
                    "run",
                    "-A",
                    "--unsafely-ignore-certificate-errors",
                    "npm:@acme/mcp@1.2.3",
                ],
            },
            "deno-scoped": {
                "command": "deno",
                "args": ["run", "--allow-net=api.example.com", "npm:@acme/mcp@1.2.3"],
            },
            "deno-host-unscoped": {
                "command": "deno",
                "args": ["run", "--allow-sys", "./server.js"],
            },
            "deno-host-scoped": {
                "command": "deno",
                "args": ["run", system_permission, "./server.js"],
            },
            "node-port": {
                "command": "node",
                "args": ["--inspect-port=9229", "./server.js"],
            },
            "node-debug": {
                "command": "node",
                "args": ["--inspect=0.0.0.0:9229", "./server.js"],
            },
        }
    }
    (tmp_path / "server.js").write_text("// benign server\n", encoding="utf-8")
    (tmp_path / ".mcp.json").write_text(json.dumps(config), encoding="utf-8")

    result = MCPScanner().scan(tmp_path)
    by_name = {c.name: c for c in result.components}

    unsafe_risks = [r for r in by_name["deno-unsafe"].risks if r.category == "launch_context"]
    assert any(r.severity is RiskSeverity.HIGH for r in unsafe_risks)
    assert any("unrestricted Deno permissions" in r.detail for r in unsafe_risks)
    assert any("disabled TLS certificate verification" in r.detail for r in unsafe_risks)

    scoped_risks = [r for r in by_name["deno-scoped"].risks if r.category == "launch_context"]
    assert not scoped_risks

    assert any(
        r.category == "launch_context" and "unscoped Deno host permissions" in r.detail
        for r in by_name["deno-host-unscoped"].risks
    )
    scoped_host_risks = [
        r for r in by_name["deno-host-scoped"].risks if r.category == "launch_context"
    ]
    assert any("for specified targets" in r.detail for r in scoped_host_risks)
    assert not any("unscoped" in r.detail for r in scoped_host_risks)
    assert not any(r.category == "launch_context" for r in by_name["node-port"].risks)
    debug_risks = [r for r in by_name["node-debug"].risks if r.category == "launch_context"]
    assert any(
        r.severity is RiskSeverity.MEDIUM and "enabled runtime debugger" in r.detail
        for r in debug_risks
    )


@pytest.mark.parametrize(
    ("command", "args", "expected"),
    [
        ("env", ["NODE_TLS_REJECT_UNAUTHORIZED=0", "node", "./server.js"], True),
        ("env", ["NODE_TLS_REJECT_UNAUTHORIZED=0", "tsx", "./server.ts"], True),
        ("env", ["NODE_TLS_REJECT_UNAUTHORIZED=0", "npx", "-y", "@acme/mcp@1.2.3"], True),
        ("env", ["NODE_TLS_REJECT_UNAUTHORIZED=0", "bunx", "@acme/mcp@1.2.3"], True),
        ("env", ["-i", "NODE_TLS_REJECT_UNAUTHORIZED=0", "node", "./server.js"], True),
        ("sh", ["-c", "NODE_TLS_REJECT_UNAUTHORIZED=0 node ./server.js"], True),
        ("bash", ["-c", "exec node ./server.js"], False),
        ("bash", ["-c", "NODE_TLS_REJECT_UNAUTHORIZED=0 exec node ./server.js"], True),
        ("bash", ["-c", "NODE_TLS_REJECT_UNAUTHORIZED=0 exec -c node ./server.js"], False),
        ("bash", ["-c", "NODE_TLS_REJECT_UNAUTHORIZED=0 exec -cl node ./server.js"], False),
        ("bash", ["-c", "NODE_TLS_REJECT_UNAUTHORIZED=0 exec -ca custom node ./server.js"], False),
        ("bash", ["-c", "NODE_TLS_REJECT_UNAUTHORIZED=0 exec -acustom node ./server.js"], True),
        (
            "bash",
            ["-c", "exec -c env NODE_TLS_REJECT_UNAUTHORIZED=0 node ./server.js"],
            True,
        ),
        ("env", ["NODE_TLS_REJECT_UNAUTHORIZED=1", "node", "./server.js"], False),
        ("env", ["NODE_TLS_REJECT_UNAUTHORIZED= 0", "node", "./server.js"], False),
        ("env", ["NODE_TLS_REJECT_UNAUTHORIZED=false", "node", "./server.js"], False),
        ("env", ["NODE_TLS_REJECT_UNAUTHORIZED=00", "node", "./server.js"], False),
        ("env", ["NODE_TLS_REJECT_UNAUTHORIZED=0", "python", "./server.py"], False),
        ("env", ["NODE_TLS_REJECT_UNAUTHORIZED=0", "deno", "run", "./server.ts"], False),
    ],
)
def test_node_tls_reject_unauthorized_wrapper_detection(
    command: str, args: list[str], expected: bool
) -> None:
    launch = analyze(command, args)
    assert bool(launch.context.get("tls_verification_disabled")) == expected


def test_mcp_scanner_reports_effective_node_tls_bypass_and_honors_overrides(
    tmp_path: Path,
) -> None:
    config = {
        "mcpServers": {
            "node-tls-env": {
                "command": "node",
                "args": ["./server.js"],
                "env": {"NODE_TLS_REJECT_UNAUTHORIZED": "0"},
            },
            "npx-tls-env": {
                "command": "npx",
                "args": ["-y", "@acme/mcp@1.2.3"],
                "env": {"NODE_TLS_REJECT_UNAUTHORIZED": "0"},
            },
            "node-tls-wrapper": {
                "command": "env",
                "args": ["NODE_TLS_REJECT_UNAUTHORIZED=0", "node", "./server.js"],
            },
            "node-tls-re-enabled": {
                "command": "env",
                "args": ["NODE_TLS_REJECT_UNAUTHORIZED=1", "node", "./server.js"],
                "env": {"NODE_TLS_REJECT_UNAUTHORIZED": "0"},
            },
            "node-tls-unset": {
                "command": "env",
                "args": ["-u", "NODE_TLS_REJECT_UNAUTHORIZED", "node", "./server.js"],
                "env": {"NODE_TLS_REJECT_UNAUTHORIZED": "0"},
            },
            "node-tls-cleared": {
                "command": "env",
                "args": ["-i", "node", "./server.js"],
                "env": {"NODE_TLS_REJECT_UNAUTHORIZED": "0"},
            },
            "bash-exec-inherited": {
                "command": "bash",
                "args": ["-c", "exec node ./server.js"],
                "env": {"NODE_TLS_REJECT_UNAUTHORIZED": "0"},
            },
            "bash-exec-cleared": {
                "command": "bash",
                "args": ["-c", "exec -c node ./server.js"],
                "env": {"NODE_TLS_REJECT_UNAUTHORIZED": "0"},
            },
            "bash-exec-inline-then-cleared": {
                "command": "bash",
                "args": ["-c", "NODE_TLS_REJECT_UNAUTHORIZED=0 exec -c node ./server.js"],
            },
            "bash-exec-cleared-then-reassigned": {
                "command": "bash",
                "args": ["-c", "exec -c env NODE_TLS_REJECT_UNAUTHORIZED=0 node ./server.js"],
                "env": {"NODE_TLS_REJECT_UNAUTHORIZED": "0"},
            },
            "node-tls-non-zero-string": {
                "command": "node",
                "args": ["./server.js"],
                "env": {"NODE_TLS_REJECT_UNAUTHORIZED": " 0"},
            },
            "python-ignores-node-tls": {
                "command": "python3",
                "args": ["./server.py"],
                "env": {"NODE_TLS_REJECT_UNAUTHORIZED": "0"},
            },
        }
    }
    (tmp_path / "server.js").write_text("// benign\n", encoding="utf-8")
    (tmp_path / "server.py").write_text("# benign\n", encoding="utf-8")
    (tmp_path / ".mcp.json").write_text(json.dumps(config), encoding="utf-8")

    result = MCPScanner().scan(tmp_path)
    by_name = {c.name: c for c in result.components}

    for name in (
        "node-tls-env",
        "npx-tls-env",
        "node-tls-wrapper",
        "bash-exec-inherited",
        "bash-exec-cleared-then-reassigned",
    ):
        assert any(
            r.category == "launch_context"
            and r.severity is RiskSeverity.HIGH
            and "disabled TLS certificate verification" in r.detail
            for r in by_name[name].risks
        ), name

    for name in (
        "node-tls-re-enabled",
        "node-tls-unset",
        "node-tls-cleared",
        "bash-exec-cleared",
        "bash-exec-inline-then-cleared",
        "node-tls-non-zero-string",
        "python-ignores-node-tls",
    ):
        assert not any(
            r.category == "launch_context" and "disabled TLS certificate verification" in r.detail
            for r in by_name[name].risks
        ), name


@pytest.mark.parametrize(
    ("command", "args"),
    [
        ("arch", ["-x86_64", "node", "--inspect=0.0.0.0:9229", "./server.js"]),
        ("caffeinate", ["-i", "node", "--inspect=0.0.0.0:9229", "./server.js"]),
        ("setsid", ["-f", "node", "--inspect=0.0.0.0:9229", "./server.js"]),
        ("time", ["-p", "node", "--inspect=0.0.0.0:9229", "./server.js"]),
        ("ionice", ["-t", "node", "--inspect=0.0.0.0:9229", "./server.js"]),
        ("unbuffer", ["-p", "node", "--inspect=0.0.0.0:9229", "./server.js"]),
        ("sudo", ["-i", "node", "--inspect=0.0.0.0:9229", "./server.js"]),
        ("setpriv", ["--reuid=1000", "--init-groups", "node", "--inspect", "./server.js"]),
        ("direnv", ["exec", "/srv/app", "node", "--inspect", "./server.js"]),
        ("flock", ["-c", "node --inspect ./server.js", "./locks/app.lock"]),
        ("runuser", ["-u", "app", "-c", "node --inspect ./server.js"]),
    ],
)
def test_a_wrapper_flag_outside_the_option_grammar_does_not_hide_the_wrapped_node(
    command: str, args: list[str]
) -> None:
    # A flag the wrapper grammar does not list may or may not take a value, so the word after
    # it is read as the wrapped program too: reading it only as a value failed open.
    from nexus_symbiote.scanners.mcp_launch import node_tls_disabled

    launch = analyze(command, args)
    assert launch.context.get("debugger_enabled") == 1, (command, args)
    assert node_tls_disabled(launch, {"NODE_TLS_REJECT_UNAUTHORIZED": "0"}) is True


@pytest.mark.parametrize(
    ("command", "args"),
    [
        ("sudo", ["-u", "node", "python", "server.py", "--inspect"]),
        ("sudo", ["-u", "node", "./server.sh", "--inspect"]),
        ("runuser", ["-u", "node", "--", "python3", "server.py"]),
        ("caffeinate", ["-t", "3600", "python", "server.py", "node", "--inspect"]),
        ("flock", ["-x", "node.lock", "python", "server.py", "--inspect"]),
    ],
)
def test_a_wrapper_option_value_named_node_is_not_read_as_a_node_runtime(
    command: str, args: list[str]
) -> None:
    from nexus_symbiote.scanners.mcp_launch import node_tls_disabled

    launch = analyze(command, args)
    assert "debugger_enabled" not in launch.context, (command, args)
    assert launch.embedded_node_runtime is False, (command, args)
    assert node_tls_disabled(launch, {"NODE_TLS_REJECT_UNAUTHORIZED": "0"}) is False


def test_per_wrapper_grammar_getopt_clusters_subcommands_and_cross_env_scoping() -> None:
    from nexus_symbiote.scanners.mcp_launch import node_tls_disabled

    # 1. deno task / pnpm run / yarn run never fabricate Node debugger or (for deno) TLS findings.
    for cmd, args in (
        ("deno", ["task", "node"]),
        ("deno", ["task", "--cwd", "/srv", "node", "--inspect"]),
        ("pnpm", ["run", "node", "--inspect"]),
        ("yarn", ["run", "node", "--inspect"]),
    ):
        launch = analyze(cmd, args)
        assert "debugger_enabled" not in launch.context, (cmd, args)
        if cmd == "deno":
            assert node_tls_disabled(launch, {"NODE_TLS_REJECT_UNAUTHORIZED": "0"}) is False, (
                cmd,
                args,
            )

    # 2. cross-env child-only TLS vs bunx outer TLS vs npx non-node child.
    bunx_cross = analyze("bunx", ["cross-env", "NODE_TLS_REJECT_UNAUTHORIZED=1", "node", "./s.js"])
    assert node_tls_disabled(bunx_cross, {"NODE_TLS_REJECT_UNAUTHORIZED": "0"}) is True
    npx_py = analyze(
        "npx", ["-y", "cross-env", "NODE_TLS_REJECT_UNAUTHORIZED=0", "python3", "s.py"]
    )
    assert node_tls_disabled(npx_py, None) is False
    npx_node = analyze(
        "npx", ["-y", "cross-env", "NODE_TLS_REJECT_UNAUTHORIZED=1", "node", "./s.js"]
    )
    assert node_tls_disabled(npx_node, {"NODE_TLS_REJECT_UNAUTHORIZED": "0"}) is False

    # 3. sudo/doas getopt clusters, flock/time options, taskset/gosu/su-exec/chroot/PID1, non-env assignments.
    sudo_nu = analyze("sudo", ["-nu", "node", "/usr/bin/python3", "-m", "acme_mcp"])
    assert sudo_nu.embedded_node_runtime is False
    assert node_tls_disabled(sudo_nu, {"NODE_TLS_REJECT_UNAUTHORIZED": "0"}) is False
    sudo_env = analyze("sudo", ["NODE_TLS_REJECT_UNAUTHORIZED=1", "node", "./server.js"])
    assert node_tls_disabled(sudo_env, {"NODE_TLS_REJECT_UNAUTHORIZED": "0"}) is False
    flock_oe = analyze("flock", ["-oE", "3", "-x", "/run/lock/node", "/opt/mcp/bin/server"])
    assert node_tls_disabled(flock_oe, {"NODE_TLS_REJECT_UNAUTHORIZED": "0"}) is False
    nice_assign = analyze("nice", ["FOO=1", "node", "--inspect=0.0.0.0:9229", "./server.js"])
    assert "debugger_enabled" not in nice_assign.context

    for cmd, args in (
        ("flock", ["-s", "./locks/mcp.lock", "node", "--inspect=0.0.0.0:9229", "s.js"]),
        ("flock", ["-o", "./locks/mcp.lock", "node", "--inspect=0.0.0.0:9229", "s.js"]),
        ("flock", ["-F", "./locks/mcp.lock", "node", "--inspect=0.0.0.0:9229", "s.js"]),
        ("/usr/bin/time", ["-po", "./logs/t.log", "node", "--inspect=0.0.0.0:9229", "s.js"]),
        ("taskset", ["0x1", "node", "--inspect=0.0.0.0:9229", "s.js"]),
        ("gosu", ["nobody", "node", "--inspect=0.0.0.0:9229", "s.js"]),
        ("su-exec", ["nobody", "node", "--inspect=0.0.0.0:9229", "s.js"]),
        ("chroot", ["/srv/root", "node", "--inspect=0.0.0.0:9229", "s.js"]),
        ("tini", ["--", "node", "--inspect=0.0.0.0:9229", "s.js"]),
        ("dumb-init", ["node", "--inspect=0.0.0.0:9229", "s.js"]),
        ("xargs", ["node", "--inspect=0.0.0.0:9229", "s.js"]),
        ("watchexec", ["-r", "node", "--inspect=0.0.0.0:9229", "s.js"]),
        ("catatonit", ["--", "node", "--inspect=0.0.0.0:9229", "s.js"]),
    ):
        lch = analyze(cmd, args)
        assert lch.context.get("debugger_enabled") == 1, (cmd, args)
        assert node_tls_disabled(lch, {"NODE_TLS_REJECT_UNAUTHORIZED": "0"}) is True

    # 4. Mutant guards: docker -rm does not fake npm package, nested monotonic debugger flags.
    docker_lch = analyze("docker", ["run", "--rm", "-i", "node:22-alpine", "/app/s.js"])
    assert node_tls_disabled(docker_lch, {"NODE_TLS_REJECT_UNAUTHORIZED": "0"}) is False
    mono_lch = analyze(
        "timeout", ["60", "node", "--inspect=0.0.0.0:9229", "./s.js", "node", "--no-inspect"]
    )
    assert mono_lch.context.get("debugger_enabled") == 1
