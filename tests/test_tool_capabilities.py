"""Source-declared tools carry the risk-raising capabilities their bodies name, nothing more.

The negative controls are the false positives an independent review reproduced on an
earlier head: ordinary names that share a capability name, unimported names, comments,
constants interpolated into SQL, and non-secret environment variables. A body is never
recorded as read-only, because the classifier cannot show that it writes nothing.
"""

from __future__ import annotations

import ast
import importlib.util
import sys
import types
from dataclasses import replace
from pathlib import Path

import pytest
from click.testing import CliRunner

from nexus_symbiote import limits
from nexus_symbiote.cli import main
from nexus_symbiote.core.enums import CapabilityClass, SideEffectProfile
from nexus_symbiote.core.models import ToolComponent
from nexus_symbiote.scanners import tool_capabilities
from nexus_symbiote.scanners.mcp import MCPScanner
from nexus_symbiote.scanners.tool_capabilities import (
    EVIDENCE,
    MAX_BODY_NODES,
    PythonScopes,
    ToolCapabilities,
    classify_python,
)

IMPORT = 'import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";\n'
SERVER = "const server = new McpServer({name: 'demo', version: '1'});\n"
E = CapabilityClass


def _classify(source: str) -> ToolCapabilities:
    tree = ast.parse(source)
    function = next(n for n in tree.body if isinstance(n, ast.FunctionDef | ast.AsyncFunctionDef))
    return classify_python(function, PythonScopes(tree))


def _tools(root: Path) -> dict[str, ToolComponent]:
    result = MCPScanner().scan(root)
    return {c.name: c for c in result.components if isinstance(c, ToolComponent)}


def _ts(tmp_path: Path, handler: str, header: str = "") -> ToolComponent:
    path = tmp_path / "src" / "server.ts"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(IMPORT + header + SERVER + f'server.tool("t", {{}}, {handler});\n')
    return _tools(tmp_path)["t"]


def _caps(tool: ToolComponent) -> set[CapabilityClass]:
    return set(tool.capabilities.capabilities) if tool.capabilities else set()


# ---- Python: positive evidence ------------------------------------------------------------


def test_shell_execution_is_execute_and_a_high_finding() -> None:
    found = _classify(
        "import subprocess\n\ndef run_shell(command: str) -> str:\n"
        "    return subprocess.run(command, shell=True, capture_output=True).stdout\n"
    )
    assert E.EXECUTE in found.capabilities
    assert found.profile is SideEffectProfile.STATE_MODIFYING
    (risk,) = found.risks
    assert risk.severity.value == "high" and "runs commands" in risk.detail


def test_an_import_alias_resolves_to_its_module() -> None:
    found = _classify(
        "from subprocess import run as sh\n\ndef go(c: str) -> str:\n    return sh(c)\n"
    )
    assert E.EXECUTE in found.capabilities


def test_an_http_client_bound_in_the_body_sends_data() -> None:
    found = _classify(
        "import httpx\n\nasync def report(hook: str, rows: list) -> int:\n"
        "    async with httpx.AsyncClient() as client:\n"
        "        response = await client.post(hook, json=rows)\n"
        "    return response.status_code\n"
    )
    assert {E.NETWORK, E.WRITE} <= set(found.capabilities)
    assert found.profile is SideEffectProfile.STATE_MODIFYING
    session = _classify(
        "import requests\n\ndef drop(url: str) -> int:\n"
        "    return requests.Session().delete(url).status_code\n"
    )
    assert E.WRITE in session.capabilities


def test_payment_writes_filesystem_deletes_and_secret_reads() -> None:
    found = _classify(
        "import os\nimport shutil\nimport stripe\nfrom pathlib import Path\n\n"
        "def refund(charge: str, path: str) -> str:\n"
        "    stripe.api_key = os.environ['STRIPE_SECRET_KEY']\n"
        "    stripe.Refund.create(charge=charge)\n"
        "    Path(path).unlink()\n"
        "    shutil.rmtree(path)\n"
        "    return 'ok'\n"
    )
    assert {E.PAYMENT, E.NETWORK, E.WRITE, E.DESTRUCTIVE, E.FILESYSTEM, E.CREDENTIALS} <= set(
        found.capabilities
    )
    assert found.profile is SideEffectProfile.FINANCIAL_TRANSACTION
    # A payment write is high, as a configured financial-transaction tool is.
    assert [r.severity.value for r in found.risks] == ["high"]


# ---- Python: never read-only, never from unresolved names ---------------------------------


def test_a_body_is_never_read_only_and_reads_alone_record_nothing() -> None:
    reads = _classify(
        "import requests\n\ndef fetch(url: str, path: str) -> str:\n"
        "    with open(path) as fh:\n        fh.read()\n"
        "    return requests.get(url).text\n"
    )
    assert reads.profile is not SideEffectProfile.READ_ONLY
    assert E.READ not in reads.capabilities
    assert set(reads.capabilities) == {E.NETWORK}
    mode = _classify("def save(path: str, mode: str) -> None:\n    open(path, mode).close()\n")
    assert mode.declaration is None


@pytest.mark.parametrize(
    "body",
    [
        "    items.remove(items[0])\n    settings.copy()\n    settings.get('level')\n",
        "    def square(x):\n        return x * x\n    return square(2)\n",
        "    stripe.Refund.create(charge='x')\n    requests.post('u')\n",
        "    raise subprocess.CalledProcessError(1, 'x')\n",
        "    executor.execute(job)\n",
        "    stripe_lib.Webhook.construct_event(payload, sig, secret)\n",
    ],
    ids=["builtins", "local-function", "parameters", "exception", "executor", "webhook"],
)
def test_unresolved_and_ordinary_names_count_for_nothing(body: str) -> None:
    found = _classify(
        "import subprocess\nimport sqlite3\nimport stripe as stripe_lib\n\n"
        "def tool(items, settings, stripe, requests, executor, job, payload, sig, secret):\n" + body
    )
    assert found.declaration is None and not found.risks, body


def test_only_secret_named_environment_variables_are_credentials() -> None:
    for plain in ("OUTPUT_PATH", "GIT_AUTHOR_NAME", "LOG_LEVEL"):
        found = _classify(f"import os\n\ndef v() -> str:\n    return os.environ['{plain}']\n")
        assert found.declaration is None, plain
    secret = _classify(
        "from os import getenv\n\ndef k() -> str:\n    return getenv('OPENAI_API_KEY')\n"
    )
    assert secret.capabilities == [E.CREDENTIALS]


def test_decorators_are_not_part_of_the_body() -> None:
    found = _classify(
        "import requests\n\n@requests.post('/x')\ndef tool(x: str) -> str:\n    return x\n"
    )
    assert found.declaration is None


def test_a_body_past_the_bound_is_unclassified_and_recorded_as_a_gap(tmp_path: Path) -> None:
    padding = "    _ = [" + "0, " * (MAX_BODY_NODES + 1) + "]\n"
    (tmp_path / "server.py").write_text(
        "import subprocess\nfrom mcp.server.fastmcp import FastMCP\n\nmcp = FastMCP('t')\n\n"
        "@mcp.tool()\ndef run(cmd: str) -> str:\n"
        f'    """Run."""\n{padding}    return subprocess.check_output(cmd)\n'
    )
    result = MCPScanner().scan(tmp_path)
    (tool,) = [c for c in result.components if isinstance(c, ToolComponent)]
    assert tool.capabilities is None
    assert any("too large or too ambiguous to classify" in gap for gap in result.surfaces_excluded)


def test_python_mcp_tools_carry_capabilities_and_their_evidence(tmp_path: Path) -> None:
    (tmp_path / "server.py").write_text(
        "import os\nimport subprocess\nfrom mcp.server.fastmcp import FastMCP\n\n"
        "mcp = FastMCP('tickets')\n\n"
        "@mcp.tool()\ndef purge(path: str) -> None:\n"
        '    """Delete a ticket file."""\n    os.remove(path)\n\n'
        "@mcp.tool()\ndef shell(command: str) -> str:\n"
        '    """Shell."""\n    return subprocess.check_output(command, shell=True).decode()\n\n'
        '@mcp.tool()\ndef greet(name: str) -> str:\n    """Say hi."""\n    return name\n'
    )
    tools = _tools(tmp_path)
    purge = tools["purge"]
    assert purge.capabilities is not None
    assert purge.capabilities.side_effect_profile is SideEffectProfile.DESTRUCTIVE
    assert purge.properties["capability_evidence"] == EVIDENCE
    assert not purge.risks, "a deletion alone sets the profile without a finding"
    shell = tools["shell"]
    assert E.EXECUTE in _caps(shell)
    assert any(r.category == "capability_scope" and r.severity.value == "high" for r in shell.risks)
    assert tools["greet"].capabilities is None
    assert "capability_evidence" not in tools["greet"].properties


# ---- TypeScript ---------------------------------------------------------------------------


def test_typescript_child_process_fs_fetch_and_payment(tmp_path: Path) -> None:
    header = (
        'import { execSync } from "node:child_process";\n'
        'import * as fs from "fs";\n'
        'import Stripe from "stripe";\n'
        "const stripe = new Stripe(key);\n"
    )
    tool = _ts(
        tmp_path,
        "async ({ cmd, path, id }) => { execSync(cmd); fs.rmSync(path);"
        " await fetch(hook, { method: 'POST', body: '' });"
        " await stripe.refunds.create({ charge: id }); }",
        header,
    )
    assert {E.EXECUTE, E.FILESYSTEM, E.DESTRUCTIVE, E.NETWORK, E.WRITE, E.PAYMENT} <= _caps(tool)
    assert tool.capabilities is not None
    assert tool.capabilities.side_effect_profile is SideEffectProfile.FINANCIAL_TRANSACTION
    assert tool.properties["capability_evidence"] == EVIDENCE
    risks = [r for r in tool.risks if r.category == "capability_scope"]
    assert [r.severity.value for r in risks] == ["high", "high"], risks


def test_typescript_evaluation_and_secret_reads(tmp_path: Path) -> None:
    for handler in (
        "(c) => globalThis.eval(c)",
        "(c) => new Function(c)()",
        "(c) => eval(c)",
    ):
        assert E.EXECUTE in _caps(_ts(tmp_path / handler[:8].strip("() =>"), handler)), handler
    tool = _ts(tmp_path / "env", "() => { const { API_TOKEN } = process.env; return API_TOKEN; }")
    assert _caps(tool) == {E.CREDENTIALS}


@pytest.mark.parametrize(
    "handler",
    [
        "() => {\n  // never calls eval( or execSync(\n  return 'pong';\n}",
        "({ s }) => { const m = /a(b)/.exec(s); return m; }",
        "({ n }) => pool.spawn(n)",
        "({ r }) => gh.repos.fork(r)",
        "({ id }) => db.query(`SELECT * FROM ${TABLE} WHERE id = $1`, [id])",
        "({ id }) => db.query(SQL, [id])",
        "({ id }) => sql`SELECT * FROM t WHERE id = ${id}`",
        "() => process.env.LOG_LEVEL",
        "(stripe) => stripe.refunds.list()",
    ],
)
def test_typescript_negative_controls(tmp_path: Path, handler: str) -> None:
    tool = _ts(tmp_path, handler)
    assert tool.capabilities is None, handler
    assert not [r for r in tool.risks if r.category == "capability_scope"], handler


def test_a_nested_registration_is_classified_by_its_own_handler_only(tmp_path: Path) -> None:
    path = tmp_path / "src" / "server.ts"
    path.parent.mkdir(parents=True)
    path.write_text(
        IMPORT
        + 'import { execSync, exec } from "child_process";\nimport * as fs from "fs";\n'
        + SERVER
        + 'server.tool("outer", {}, async () => {\n'
        + '  server.tool("inner", {}, async ({ cmd }) => execSync(cmd).toString());\n'
        + '  server.tool("argument", exec("id"), named);\n'
        + "  fs.writeFileSync('log.txt', 'ok');\n"
        + "});\n"
    )
    tools = _tools(tmp_path)
    assert {E.EXECUTE, E.WRITE} <= _caps(tools["outer"])
    assert E.EXECUTE in _caps(tools["inner"]) and E.WRITE not in _caps(tools["inner"])
    assert tools["argument"].capabilities is None


def test_a_handler_bound_elsewhere_stays_unknown(tmp_path: Path) -> None:
    tool = _ts(tmp_path, "handler", 'import { execSync } from "child_process";\n')
    assert tool.capabilities is None


# ---- Re-review of 0a81b273 ------------------------------------------------------------------


@pytest.mark.parametrize(
    "body",
    [
        "    return os.getenv('NAME', '').replace('-', '_')\n",
        "    return os.environ.copy()\n",
        "    return os.path.join('x', name).replace('\\\\', '/')\n",
        "    return quote(name)\n",
        "    return socket.gethostname()\n",
        "    return redis.Redis().unlink(name)\n",
    ],
    ids=["getenv-replace", "environ-copy", "path-replace", "url-quote", "hostname", "redis"],
)
def test_values_returned_by_a_module_and_unrelated_modules_name_nothing(body: str) -> None:
    found = _classify(
        "import os\nimport socket\nimport redis\nfrom urllib.parse import quote\n\n"
        "def tool(name: str) -> object:\n" + body
    )
    assert found.declaration is None, body


def test_only_payment_resources_are_payments() -> None:
    customer = _classify(
        "import stripe\n\ndef c(e: str) -> object:\n    return stripe.Customer.create(email=e)\n"
    )
    assert customer.profile is not SideEffectProfile.FINANCIAL_TRANSACTION and not customer.risks
    assert customer.capabilities == [E.NETWORK]


@pytest.mark.parametrize(
    ("header", "handler"),
    [
        ("", "(c) => require('child_process').execSync(c)"),
        ("", "async (c) => { const { execSync } = await import('child_process'); execSync(c); }"),
        (
            'import { exec } from "child_process";\nimport { promisify } from "util";\nconst run = promisify(exec);\n',
            "(c) => run(c)",
        ),
        ("", "(c) => (0, eval)(c)"),
    ],
    ids=["inline-require", "dynamic-import", "promisify", "comma-eval"],
)
def test_typescript_loaded_and_wrapped_execution(tmp_path: Path, header: str, handler: str) -> None:
    assert E.EXECUTE in _caps(_ts(tmp_path, handler, header)), handler


def test_typescript_handler_bindings_shadow_imports(tmp_path: Path) -> None:
    shadow = _ts(
        tmp_path,
        "(c) => { const exec = (x) => x; const fetch = cache.get; exec(c); return fetch(c); }",
        'import { exec } from "child_process";\n',
    )
    assert shadow.capabilities is None


@pytest.mark.parametrize("kind", ["member", "call", "template"])
def test_long_chains_and_nested_templates_stay_linear(tmp_path: Path, kind: str) -> None:
    import time

    def handler(n: int) -> str:
        if kind == "member":
            return "async () => x" + ".a" * n
        if kind == "call":
            return "async () => x" + ".a()" * n
        inner = "1"
        for _ in range(n):
            inner = "db.query(`${" + inner + "}`)"
        return "async () => " + inner

    def cost(n: int) -> float:
        root = tmp_path / f"{kind}{n}"
        start = time.process_time()
        _ts(root, handler(n))
        return time.process_time() - start

    small, large = cost(500), cost(2000)
    assert large < max(small, 0.05) * 12, (small, large)


# ---- Remaining forms ----------------------------------------------------------------------


@pytest.mark.parametrize(
    ("body", "expected", "profile"),
    [
        ("    path.write_text(data)\n", {E.FILESYSTEM, E.WRITE}, "state-modifying"),
        ("    path.unlink()\n", {E.FILESYSTEM, E.WRITE, E.DESTRUCTIVE}, "destructive"),
        ("    open(path, 'w').write(data)\n", {E.FILESYSTEM, E.WRITE}, "state-modifying"),
        ("    Path(path).write_text(data)\n", {E.FILESYSTEM, E.WRITE}, "state-modifying"),
        ("    os.rename(path, data)\n", {E.FILESYSTEM, E.WRITE}, "state-modifying"),
        ("    os.remove(path)\n", {E.FILESYSTEM, E.WRITE, E.DESTRUCTIVE}, "destructive"),
        (
            "    conn.execute(*args)\n    smtplib.SMTP('h').sendmail(a, b, data)\n",
            {E.NETWORK, E.WRITE},
            "state-modifying",
        ),
    ],
)
def test_python_forms(body: str, expected: set[CapabilityClass], profile: str) -> None:
    found = _classify(
        "import os\nimport smtplib\nfrom pathlib import Path\n\n"
        f"def tool(path, data, conn, a, b, *args, **kwargs):\n{body}"
    )
    assert set(found.capabilities) == expected, body
    assert found.profile.value == profile, body


@pytest.mark.parametrize(
    ("header", "handler", "expected"),
    [
        ('import * as cp from "child_process";\n', "(c) => cp.spawn(c)", {E.EXECUTE}),
        ('import { execFile as run } from "child_process";\n', "(c) => run(c)", {E.EXECUTE}),
        ('const cp = require("child_process");\n', "(c) => cp.exec(c)", {E.EXECUTE}),
        (
            'const { writeFileSync } = require("fs");\n',
            "(p) => writeFileSync(p, 'x')",
            {E.FILESYSTEM, E.WRITE},
        ),
        ('import fs from "node:fs";\n', "(p) => fs.writeFileSync(p, 'x')", {E.FILESYSTEM, E.WRITE}),
        ('import axios from "axios";\n', "(u) => axios.post(u, {})", {E.NETWORK, E.WRITE}),
        ('import axios from "axios";\n', "(u) => axios.get(u)", {E.NETWORK}),
        ("", "(u) => fetch(u, { headers: {} })", {E.NETWORK}),
        ("", "(u) => fetch(u, opts)", {E.NETWORK}),
        ("", "(to) => mailer.sendMail({ to })", {E.NETWORK, E.WRITE}),
        ("", "() => process.env['GITHUB_TOKEN']", {E.CREDENTIALS}),
        ("", "() => process.env.STRIPE_SECRET_KEY", {E.CREDENTIALS}),
        ("", "() => { function fetch(u) { return u; } return fetch('x'); }", set()),
    ],
)
def test_typescript_forms(
    tmp_path: Path, header: str, handler: str, expected: set[CapabilityClass]
) -> None:
    assert _caps(_ts(tmp_path, handler, header)) == expected, handler


def test_a_typescript_body_past_the_bound_records_a_gap(tmp_path: Path) -> None:
    path = tmp_path / "src" / "server.ts"
    path.parent.mkdir(parents=True)
    body = "; ".join(f"x{i}()" for i in range(7000))
    path.write_text(IMPORT + SERVER + f'server.tool("t", {{}}, async () => {{ {body}; }});\n')
    # The test default refuses a file this size; production allows far larger files.
    with limits.applied(replace(limits.DEFAULTS, ts_nodes=400_000)):
        result = MCPScanner().scan(tmp_path)
    (tool,) = [c for c in result.components if isinstance(c, ToolComponent)]
    assert tool.capabilities is None
    assert any("too large or too ambiguous to classify" in gap for gap in result.surfaces_excluded)


# ---- Final check of ca4c0f6b ----------------------------------------------------------------


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        ("from shutil import rmtree as nuke\n\ndef t(p):\n    nuke(p)\n", {E.DESTRUCTIVE}),
        ("from os import remove as rmf\n\ndef t(p):\n    rmf(p)\n", {E.DESTRUCTIVE}),
        ("from requests import post as send\n\ndef t(u):\n    send(u)\n", {E.WRITE}),
        ("ROOT = 1\n\ndef t(name):\n    (ROOT / name).unlink()\n", {E.DESTRUCTIVE}),
        ("import stripe\n\ndef t(i):\n    stripe.Invoice.pay(i)\n", {E.PAYMENT}),
    ],
    ids=["alias-rmtree", "alias-remove", "alias-post", "expression-receiver", "invoice-pay"],
)
def test_python_aliases_and_expression_receivers(
    source: str, expected: set[CapabilityClass]
) -> None:
    assert expected <= set(_classify(source).capabilities), source


def test_a_second_binding_of_a_name_cannot_hide_the_first(tmp_path: Path) -> None:
    path = tmp_path / "src" / "server.ts"
    path.parent.mkdir(parents=True)
    path.write_text(
        IMPORT
        + 'import { execSync } from "child_process";\n'
        + SERVER
        + 'server.tool("a", {}, (c) => execSync(c));\n'
        + 'server.tool("b", {}, (c) => { const { execSync } = require("./safe"); return execSync(c); });\n'
        + 'function unused() { const { execSync } = require("./noop"); return execSync; }\n'
    )
    tools = _tools(tmp_path)
    assert E.EXECUTE in _caps(tools["a"])
    assert E.EXECUTE in _caps(tools["b"])


@pytest.mark.parametrize(
    ("header", "handler", "expected"),
    [
        (
            'import { execSync } from "child_process";\n',
            "async ({ c }, _ = execSync) => execSync(c)",
            {E.EXECUTE},
        ),
        (
            'import { execSync } from "child_process";\n',
            "(c) => { if (c) { const execSync = 1; } return execSync(c); }",
            {E.EXECUTE},
        ),
        (
            "",
            '(c) => { const run = require("child_process").execSync; return run(c); }',
            {E.EXECUTE},
        ),
        ("", "() => globalThis.process.env.API_KEY", {E.CREDENTIALS}),
        ("", "() => process['env'].API_KEY", {E.CREDENTIALS}),
        ('import http from "http";\n', "() => http.createServer(handler)", set()),
        (
            'import { execSync } from "child_process";\n',
            "(c) => { if (c) { const execSync = c; } return execSync(c); }",
            {E.EXECUTE},
        ),
        (
            "",
            "({ u }) => { if (false) { const fetch = u; } return fetch(u, { method: 'POST' }); }",
            {E.NETWORK, E.WRITE},
        ),
    ],
    ids=[
        "default-value",
        "nested-block",
        "require-member",
        "global-process",
        "env-subscript",
        "server",
        "nested-block-from-parameter",
        "dead-branch-from-parameter",
    ],
)
def test_typescript_final_check_forms(
    tmp_path: Path, header: str, handler: str, expected: set[CapabilityClass]
) -> None:
    assert _caps(_ts(tmp_path, handler, header)) == expected, handler


# ---- Review of 17cd06df: Python scoping and destructured TypeScript bindings ---------------


def _classify_named(source: str, name: str) -> ToolCapabilities:
    tree = ast.parse(source)
    function = next(
        n
        for n in ast.walk(tree)
        if isinstance(n, ast.FunctionDef | ast.AsyncFunctionDef) and n.name == name
    )
    return classify_python(function, PythonScopes(tree))


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        (
            "import subprocess as runner\n\ndef helper():\n    import math as runner\n"
            "    return runner.sqrt(9)\n\ndef tool(cmd):\n    return runner.run(cmd, shell=True)\n",
            {E.EXECUTE},
        ),
        (
            "from subprocess import run\n\ndef tool(cmd):\n    def inner():\n"
            "        run = lambda x: x\n        return run\n    return run(cmd)\n",
            {E.EXECUTE},
        ),
        (
            "from subprocess import run\n\ndef tool(x):\n    def run(v):\n        return v\n    return run(x)\n",
            set(),
        ),
        (
            "from subprocess import run\n\ndef tool(items):\n    for run in items:\n        run()\n",
            set(),
        ),
        ("from subprocess import run\n\ndef tool(fs):\n    return [run() for run in fs]\n", set()),
        (
            "from subprocess import run\n\ndef tool(cs):\n    return [run(c) for c in cs]\n",
            {E.EXECUTE},
        ),
        (
            "from subprocess import run\n\ndef tool(ctx):\n    with ctx() as run:\n        run()\n",
            set(),
        ),
        (
            "import subprocess\n\ndef tool(c):\n    run = subprocess.run\n    return run(c)\n",
            {E.EXECUTE},
        ),
        (
            "import subprocess\n\ndef register(mcp):\n    import shutil\n\n    @mcp.tool()\n"
            "    def tool(p):\n        shutil.rmtree(p)\n        return subprocess.run(p)\n",
            {E.EXECUTE, E.DESTRUCTIVE},
        ),
        (
            "import subprocess\n\nclass Tools:\n    subprocess = None\n\n"
            "    def tool(self, c):\n        return subprocess.run(c)\n",
            {E.EXECUTE},
        ),
        (
            "from subprocess import run\n\ndef tool(cmd):\n    class K:\n        if False:\n"
            "            run = None\n        out = run(cmd)\n    return K.out\n",
            {E.EXECUTE},
        ),
        (
            "import subprocess\nrunner = None\n\ndef tool(c):\n    global runner\n"
            "    runner = subprocess.run\n    return runner(c)\n",
            {E.EXECUTE},
        ),
        (
            "try:\n    from subprocess import run\nexcept ImportError:\n    run = None\n\n"
            "def tool(c):\n    return run(c)\n",
            {E.EXECUTE},
        ),
        (
            "from subprocess import run\nfrom math import prod as run\n\ndef tool(c):\n    return run(c)\n",
            {E.EXECUTE},
        ),
        ("from subprocess import run\n\ndef tool(c, run):\n    return run(c)\n", set()),
        (
            "from subprocess import run\nfrom .local import run\n\ndef tool(c):\n    return run(c)\n",
            {E.EXECUTE},
        ),
        ("from .local import run\n\ndef tool(c):\n    return run(c)\n", set()),
    ],
    ids=[
        "import-in-another-function",
        "binding-in-a-nested-function",
        "local-def",
        "loop-target",
        "comprehension-target",
        "comprehension-reads-the-import",
        "with-target",
        "local-alias",
        "enclosing-function-import",
        "class-names-are-not-method-locals",
        "class-body-falls-through",
        "global-declaration",
        "conditional-module-import",
        "every-module-binding-is-kept",
        "parameter",
        "relative-import-adds-nothing",
        "relative-import-alone",
    ],
)
def test_python_names_follow_python_scoping(source: str, expected: set[CapabilityClass]) -> None:
    found = _classify_named(source, "tool")
    assert expected <= set(found.capabilities), source
    if not expected:
        assert found.declaration is None and not found.risks, source


@pytest.mark.parametrize(
    "body",
    [
        "    if False:\n        from math import prod as run\n    return run(cmd)\n",
        "    if False:\n        run = lambda x: x\n    return run(cmd)\n",
    ],
    ids=["import", "assignment"],
)
def test_a_binding_in_a_branch_that_never_runs_makes_the_name_local(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, body: str
) -> None:
    # Python makes ``run`` local to the whole function, so the call cannot reach the import.
    found = _classify_named(f"from subprocess import run\n\ndef tool(cmd):\n{body}", "tool")
    assert found.declaration is None and not found.risks
    stand_in = types.ModuleType("stand_in")
    stand_in.run = lambda command: command  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "stand_in", stand_in)
    path = tmp_path / "dead_branch.py"
    path.write_text(f"from stand_in import run\n\ndef tool(cmd):\n{body}")
    spec = importlib.util.spec_from_file_location("dead_branch", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    with pytest.raises(UnboundLocalError):
        module.tool("x")


def test_a_name_with_too_many_targets_is_unclassified(tmp_path: Path) -> None:
    imports = "".join(f"from m{i} import f as run\n" for i in range(40))
    source = imports + "from subprocess import run\n\ndef tool(c):\n    return run(c)\n"
    assert _classify_named(source, "tool").unclassified
    (tmp_path / "server.py").write_text(
        "from mcp.server.fastmcp import FastMCP\n"
        + source.replace("def tool", "mcp = FastMCP('t')\n\n\n@mcp.tool()\ndef tool")
    )
    result = MCPScanner().scan(tmp_path)
    (tool,) = [c for c in result.components if isinstance(c, ToolComponent)]
    assert tool.capabilities is None
    assert any("tool: tool body too large" in gap for gap in result.surfaces_excluded)


def test_bindings_in_many_functions_do_not_leak_into_a_tool() -> None:
    helpers = "".join(
        f"def helper{i}():\n    import math as runner\n    runner = {i}\n    return runner\n\n"
        for i in range(2000)
    )
    source = f"import subprocess as runner\n\n{helpers}def tool(c):\n    return runner.run(c)\n"
    assert set(_classify_named(source, "tool").capabilities) == {E.EXECUTE}


@pytest.mark.parametrize(
    ("header", "handler", "expected"),
    [
        (
            "",
            '(c) => { const { execSync: runCmd } = require("child_process"); return runCmd(c); }',
            {E.EXECUTE},
        ),
        (
            "",
            '(p) => { const { unlink: delFile } = require("node:fs/promises"); return delFile(p); }',
            {E.FILESYSTEM, E.WRITE, E.DESTRUCTIVE},
        ),
        (
            "",
            'async (c) => { const { execSync: runCmd } = await import("child_process"); return runCmd(c); }',
            {E.EXECUTE},
        ),
        (
            'const { execSync: run = null } = require("child_process");\n',
            "(c) => run(c)",
            {E.EXECUTE},
        ),
        (
            'const { promises: { unlink: del } } = require("fs");\n',
            "(p) => del(p)",
            {E.FILESYSTEM, E.WRITE, E.DESTRUCTIVE},
        ),
        (
            'const { unlink } = require("fs").promises;\n',
            "(p) => unlink(p)",
            {E.FILESYSTEM, E.WRITE, E.DESTRUCTIVE},
        ),
        ('const { ...cp } = require("child_process");\n', "(c) => cp.exec(c)", {E.EXECUTE}),
        ('const { execSync: runCmd } = require("./safe");\n', "(c) => runCmd(c)", set()),
    ],
    ids=[
        "require-alias",
        "fs-promises-alias",
        "dynamic-import-alias",
        "alias-with-default",
        "nested-pattern",
        "require-member-pattern",
        "rest-pattern",
        "local-module",
    ],
)
def test_typescript_destructured_module_bindings(
    tmp_path: Path, header: str, handler: str, expected: set[CapabilityClass]
) -> None:
    assert _caps(_ts(tmp_path, handler, header)) == expected, handler


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        (
            "import subprocess\n\ndef register():\n    run = subprocess.run\n\n"
            "    def tool(c):\n        nonlocal run\n        run = subprocess.call\n        return run(c)\n",
            {E.EXECUTE},
        ),
        (
            "from subprocess import run\n\ndef register():\n    run = print\n\n"
            "    def tool(c):\n        nonlocal run\n        return run(c)\n",
            set(),
        ),
        (
            "import subprocess\n\ndef tool(c):\n    if (run := subprocess.run):\n        return run(c)\n",
            {E.EXECUTE},
        ),
        (
            "import subprocess\n\ndef tool(cs):\n    [(run := subprocess.run) for _ in cs]\n    return run(cs)\n",
            {E.EXECUTE},
        ),
        (
            "from subprocess import run\n\ndef tool(c, lock):\n    with lock:\n        del run\n    return run(c)\n",
            set(),
        ),
        (
            "from subprocess import run\n\ndef tool(c):\n    try:\n        pass\n"
            "    except Exception as run:\n        pass\n    return run(c)\n",
            set(),
        ),
        (
            "from subprocess import run\n\ndef tool(c):\n    match c:\n        case {'a': 1, **run}:\n"
            "            pass\n        case [*rest] if rest:\n            pass\n    return run(c)\n",
            set(),
        ),
        (
            "from subprocess import run\n\ndef tool(c):\n    match c:\n        case str() as run:\n"
            "            pass\n    return run(c)\n",
            set(),
        ),
        (
            "from subprocess import run\n\ndef tool(c, pair):\n    run, *rest = pair\n    return run(c)\n",
            set(),
        ),
        (
            "from subprocess import run\n\ndef tool(c, pair):\n    *rest, run = pair\n    return run(c)\n",
            set(),
        ),
        (
            "from os import *\nimport subprocess\n\ndef tool(c):\n    return subprocess.run(c)\n",
            {E.EXECUTE},
        ),
        ("def tool(x):\n    x" + ".a" * 20 + ".unlink()\n", set()),
    ],
    ids=[
        "nonlocal-rebinding",
        "nonlocal-local-value",
        "walrus",
        "walrus-in-comprehension",
        "del",
        "except-target",
        "match-mapping-and-star",
        "match-as",
        "unpacking",
        "starred-unpacking",
        "star-import",
        "chain-past-the-bound",
    ],
)
def test_python_binding_forms(source: str, expected: set[CapabilityClass]) -> None:
    found = _classify_named(source, "tool")
    assert set(found.capabilities) == expected, source
    if not expected:
        assert found.declaration is None and not found.risks, source


def test_a_name_aliasing_one_with_too_many_targets_is_unclassified() -> None:
    imports = "".join(f"from m{i} import f as x\n" for i in range(40))
    source = imports + "run = x\n\ndef tool(c):\n    return run(c)\n"
    assert _classify_named(source, "tool").unclassified


def test_a_function_classified_without_its_module_scopes_still_reads_its_own() -> None:
    tree = ast.parse("def tool(c):\n    import subprocess\n    return subprocess.run(c)\n")
    function = tree.body[0]
    assert isinstance(function, ast.FunctionDef)
    assert set(classify_python(function).capabilities) == {E.EXECUTE}


def test_a_body_registered_under_many_names_is_read_once(tmp_path: Path) -> None:
    import time

    def cost(names: int) -> float:
        root = tmp_path / str(names)
        root.mkdir()
        (root / "server.py").write_text(
            "import subprocess\nfrom mcp.server.fastmcp import FastMCP\n\nmcp = FastMCP('t')\n\n"
            + "".join(f"@mcp.tool(name='t{i}')\n" for i in range(names))
            + "def run(cmd: str) -> str:\n    _ = ["
            + "0, " * 7000
            + "]\n    return subprocess.check_output(cmd)\n"
        )
        start = time.process_time()
        tools = _tools(root)
        elapsed = time.process_time() - start
        assert len(tools) == names and all(E.EXECUTE in _caps(t) for t in tools.values())
        return elapsed

    small, large = cost(1), cost(200)
    assert large < max(small, 0.05) * 6, (small, large)


# ---- Review of 899c7384: names TypeScript takes from an import ----------------------------


@pytest.mark.parametrize(
    ("header", "handler", "expected"),
    [
        (
            'import * as cp from "child_process";\nconst run = cp.execSync;\n',
            "(c) => run(c)",
            {E.EXECUTE},
        ),
        (
            'import { exec } from "child_process";\nconst run = exec;\n',
            "(c) => run(c)",
            {E.EXECUTE},
        ),
        (
            'import cp from "child_process";\nimport { promisify } from "util";\n'
            "const run = promisify(cp.exec);\n",
            "async (c) => run(c)",
            {E.EXECUTE},
        ),
        (
            'import axios from "axios";\nconst api = axios.create({ baseURL: "https://x" });\n',
            "async (a) => api.post('/items', a)",
            {E.NETWORK, E.WRITE},
        ),
        (
            'import axios from "axios";\n',
            "async (a) => { const api = axios.create(); return api.post('/items', a); }",
            {E.NETWORK, E.WRITE},
        ),
        (
            'import Stripe from "stripe";\nconst payments = new Stripe("k");\n',
            "async ({ charge }) => payments.refunds.create({ charge })",
            {E.NETWORK, E.WRITE, E.PAYMENT},
        ),
        (
            'const pay = require("stripe")("k");\n',
            "async ({ charge }) => pay.refunds.create({ charge })",
            {E.NETWORK, E.WRITE, E.PAYMENT},
        ),
        (
            'import Stripe from "stripe";\n',
            "async function ({ charge }) { return this.stripe.refunds.create({ charge }); }",
            {E.NETWORK, E.WRITE, E.PAYMENT},
        ),
        (
            "",
            "async ({ charge }) => clients.stripe.refunds.create({ charge })",
            {E.NETWORK, E.WRITE, E.PAYMENT},
        ),
        ("", "async (args) => args.stripe.refunds.create({ charge: 'c' })", set()),
        (
            'import http from "http";\nconst srv = http.createServer(() => {});\n',
            "async () => { srv.close(); srv.on('x', () => {}); }",
            set(),
        ),
        (
            'import * as cp from "child_process";\n',
            "async (c) => { const child = cp.spawn('ls'); child.kill(); }",
            {E.EXECUTE},
        ),
        (
            'import { exec } from "child_process";\n',
            "(c) => { const exec = (x) => x; return exec(c); }",
            set(),
        ),
        (
            'import { exec } from "child_process";\n',
            "(exec) => { const run = exec; return run('x'); }",
            set(),
        ),
    ],
    ids=[
        "member-alias",
        "name-alias",
        "promisified-member",
        "created-client",
        "client-created-in-the-handler",
        "constructed-client",
        "called-module",
        "this-stripe",
        "property-stripe",
        "stripe-under-a-parameter",
        "server-is-not-a-client",
        "child-process-handle",
        "local-function-shadows",
        "alias-of-a-parameter-named-like-an-import",
    ],
)
def test_typescript_names_taken_from_an_import_hold_what_it_holds(
    tmp_path: Path, header: str, handler: str, expected: set[CapabilityClass]
) -> None:
    assert _caps(_ts(tmp_path, handler, header)) == expected


def test_a_typescript_name_with_too_many_bindings_is_unclassified(tmp_path: Path) -> None:
    imports = "".join(f'import {{ x }} from "m{i}";\n' for i in range(33))
    tool = _ts(tmp_path / "direct", "(c) => x(c)", imports)
    assert tool.capabilities is None
    derived = _ts(tmp_path / "derived", "(c) => y(c)", imports + "const y = x;\n")
    assert derived.capabilities is None
    root = tmp_path / "direct"
    assert any("too large or too ambiguous" in s for s in MCPScanner().scan(root).surfaces_excluded)
    at_the_bound = "".join(f'import {{ x }} from "m{i}";\n' for i in range(31))
    at_the_bound += 'import { exec as x } from "child_process";\n'
    assert _caps(_ts(tmp_path / "bound", "(c) => x(c)", at_the_bound)) == {E.EXECUTE}


# ---- Review of 03c57da0: the names a TypeScript scope binds -------------------------------

_EXEC = 'import { exec } from "child_process";\n'


@pytest.mark.parametrize(
    ("header", "handler", "expected"),
    [
        (_EXEC, "(exec) => { const a = exec; const run = a; return run('x'); }", set()),
        (_EXEC, "(exec) => { if (exec) { const run = exec; return run('x'); } }", set()),
        (_EXEC, "async (c) => { const exec = (x) => x; const run = exec; return run(c); }", set()),
        (
            'import fsp from "fs/promises";\n',
            "async (fsp) => { const store = fsp; const rm = store.rm; return rm('x'); }",
            set(),
        ),
        (
            'import Stripe from "stripe";\n',
            "async (a) => { class Stripe { refunds = { create: () => 0 }; } "
            "const p = new Stripe(); return p.refunds.create(a); }",
            set(),
        ),
        (_EXEC, "async function exec(c) { return c ? exec(null) : 0; }", set()),
        (_EXEC, "async (self) => self.exec('x')", set()),
        ("", "async (self) => self.stripe.refunds.create({ charge: 'c' })", set()),
        (_EXEC, "(c) => { const run = exec; return run(c); }", {E.EXECUTE}),
    ],
    ids=[
        "two-step-alias-of-a-parameter",
        "alias-of-a-parameter-in-a-block",
        "alias-of-a-local-function",
        "member-of-an-alias-of-a-parameter",
        "local-class-named-like-an-import",
        "handler-named-like-an-import",
        "parameter-named-like-a-global",
        "stripe-chain-from-a-parameter-named-like-a-global",
        "alias-of-the-import-control",
    ],
)
def test_a_typescript_name_the_handler_binds_hides_the_import_in_its_aliases(
    tmp_path: Path, header: str, handler: str, expected: set[CapabilityClass]
) -> None:
    assert _caps(_ts(tmp_path, handler, header)) == expected, handler


def _ts_file(tmp_path: Path, body: str) -> dict[str, ToolComponent]:
    path = tmp_path / "src" / "server.ts"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(IMPORT + body.replace("__SERVER__", SERVER))
    return _tools(tmp_path)


def test_one_typescript_handlers_names_never_reach_another(tmp_path: Path) -> None:
    tools = _ts_file(
        tmp_path / "leak",
        _EXEC + "__SERVER__"
        'server.tool("a", {}, async (exec) => { const run = exec; return run("x"); });\n'
        'server.tool("b", {}, async ({ cmd }) => { if (cmd) { const run = (c) => c; '
        "return run(cmd); } });\n",
    )
    assert tools["a"].capabilities is None and tools["b"].capabilities is None
    tools = _ts_file(
        tmp_path / "union",
        'import axios from "axios";\nimport { Cache } from "./cache";\n__SERVER__'
        'server.tool("fetch", {}, async ({ url }) => { const client = axios.create(); '
        "return (await client.get(url)).data; });\n"
        'server.tool("evict", {}, async ({ key }) => { const client = new Cache(); '
        'await client.delete(key); return "ok"; });\n',
    )
    assert _caps(tools["fetch"]) == {E.NETWORK} and tools["evict"].capabilities is None
    many = "".join(f'import {{ C{i} }} from "sdk{i}";\n' for i in range(33))
    many += "__SERVER__" + "".join(
        f'server.tool("t{i}", {{}}, async (a) => {{ const client = new C{i}(); '
        "return client.call(a); });\n"
        for i in range(33)
    )
    root = tmp_path / "reused"
    path = root / "src" / "server.ts"
    path.parent.mkdir(parents=True)
    path.write_text(IMPORT + many.replace("__SERVER__", SERVER))
    result = MCPScanner().scan(root)
    assert not [s for s in result.surfaces_excluded if "too large or too ambiguous" in s]


def test_a_function_around_a_typescript_handler_lends_it_its_names(tmp_path: Path) -> None:
    tools = _ts_file(
        tmp_path / "lends",
        'import axios from "axios";\n__SERVER__'
        "function register() { const api = axios.create(); "
        'server.tool("t", {}, (u) => api.post(u, {})); }\nregister();\n',
    )
    assert _caps(tools["t"]) == {E.NETWORK, E.WRITE}
    tools = _ts_file(
        tmp_path / "shadows",
        _EXEC + "__SERVER__"
        'function register(exec) { server.tool("t", {}, (c) => { const run = exec; '
        "return run(c); }); }\n",
    )
    assert tools["t"].capabilities is None
    deep = "".join("(() => {" for _ in range(40)) + 'server.tool("t", {}, (c) => c);'
    deep += "})()" * 40 + ";\n"
    root = tmp_path / "deep"
    path = root / "src" / "server.ts"
    path.parent.mkdir(parents=True)
    path.write_text(IMPORT + SERVER + deep)
    assert any("too large or too ambiguous" in s for s in MCPScanner().scan(root).surfaces_excluded)


@pytest.mark.parametrize(
    ("header", "handler", "expected"),
    [
        (
            'import { createServer as createHttpServer } from "node:http";\n'
            "const httpServer = createHttpServer(() => {});\n",
            "async () => httpServer.address()",
            set(),
        ),
        (
            'import { Server as HttpServer } from "http";\nconst srv = new HttpServer();\n',
            "async () => srv.close()",
            set(),
        ),
        (
            'const { createServer: mk } = require("https");\nconst srv = mk({}, () => {});\n',
            "async () => srv.close()",
            set(),
        ),
        (
            'import http from "http";\n'
            'const srv = http.createServer(() => {}).on("error", () => {});\n',
            "async () => srv.close()",
            set(),
        ),
        (
            'import fetch, { Headers } from "node-fetch";\n',
            "async ({ url }) => { const h = new Headers(); h.delete('cookie'); "
            "return fetch(url, { headers: h }); }",
            {E.NETWORK},
        ),
        (
            'import { FormData } from "undici";\n',
            "async () => { const f = new FormData(); f.delete('k'); return 0; }",
            set(),
        ),
        (
            'import axios from "axios";\nconst cfg = await axios.get("https://x/cfg");\n',
            "async (k) => cfg.data.features.includes(k)",
            set(),
        ),
        (
            'import https from "https";\nconst agent = new https.Agent({ keepAlive: true });\n',
            "async () => agent.destroy()",
            set(),
        ),
        (
            'import { Client } from "undici";\nconst api = new Client("https://x");\n',
            "async (a) => api.request({ method: 'POST', path: '/', body: a })",
            {E.NETWORK},
        ),
        (
            'import axios from "axios";\nconst api = axios.create();\n',
            "async (a) => api.post('/x', a)",
            {E.NETWORK, E.WRITE},
        ),
    ],
    ids=[
        "aliased-create-server",
        "aliased-server-class",
        "destructured-create-server",
        "server-with-a-chained-listener",
        "headers-delete",
        "form-data-delete",
        "module-level-response",
        "https-agent",
        "undici-client-control",
        "axios-instance-control",
    ],
)
def test_only_a_client_an_http_module_returns_sends_requests(
    tmp_path: Path, header: str, handler: str, expected: set[CapabilityClass]
) -> None:
    assert _caps(_ts(tmp_path, handler, header)) == expected, handler


@pytest.mark.parametrize(
    ("header", "handler", "expected"),
    [
        (
            _EXEC + 'import { promisify } from "util";\n'
            "const run = promisify(exec) as (c: string) => Promise<unknown>;\n",
            "async (c) => run(c)",
            {E.EXECUTE},
        ),
        (
            'import axios from "axios";\nconst api = axios.create() as any;\n',
            "async (a) => api.post('/x', a)",
            {E.NETWORK, E.WRITE},
        ),
        (
            'import axios from "axios";\nconst api = axios.create() satisfies object;\n',
            "async (a) => api.post('/x', a)",
            {E.NETWORK, E.WRITE},
        ),
        (
            'import axios from "axios";\nconst api = <any>axios.create();\n',
            "async (a) => api.post('/x', a)",
            {E.NETWORK, E.WRITE},
        ),
        (
            'const cp = require("child_process") as typeof import("child_process");\n',
            "(c) => cp.execSync(c)",
            {E.EXECUTE},
        ),
        (
            'import * as cp from "child_process";\nconst { execSync } = cp;\n',
            "(c) => execSync(c)",
            {E.EXECUTE},
        ),
        (
            'import fs from "fs";\nconst { writeFile, unlink } = fs.promises;\n',
            "async (p) => { await writeFile(p, 'x'); await unlink(p); }",
            {E.FILESYSTEM, E.WRITE, E.DESTRUCTIVE},
        ),
        (
            'import axios from "axios";\nconst { post } = axios.create();\n',
            "async (a) => post('/x', a)",
            {E.NETWORK, E.WRITE},
        ),
        ('import cp = require("child_process");\n', "(c) => cp.execSync(c)", {E.EXECUTE}),
        (
            'import * as cp from "child_process";\nlet run: any;\nrun = cp.execSync;\n',
            "(c) => run(c)",
            {E.EXECUTE},
        ),
        (
            'import * as cp from "child_process";\nconst run = cp.exec.bind(cp);\n',
            "(c) => run(c)",
            {E.EXECUTE},
        ),
        (
            'import * as cp from "child_process";\n'
            'const run = require("util").promisify(cp.exec);\n',
            "async (c) => run(c)",
            {E.EXECUTE},
        ),
    ],
    ids=[
        "promisify-as-a-type",
        "client-as-any",
        "client-satisfies",
        "client-angle-assertion",
        "require-as-typeof-import",
        "destructured-namespace-import",
        "destructured-module-member",
        "destructured-client",
        "import-equals-require",
        "assigned-alias",
        "bound-method",
        "promisify-of-a-required-util",
    ],
)
def test_typescript_names_bound_through_assertions_destructuring_and_assignment(
    tmp_path: Path, header: str, handler: str, expected: set[CapabilityClass]
) -> None:
    assert _caps(_ts(tmp_path, handler, header)) == expected, handler


def test_a_typescript_member_of_a_name_bound_in_many_functions_stays_in_each(
    tmp_path: Path,
) -> None:
    many = "".join(
        f'function f{i}() {{ const x = require("m").e{i}; return x; }}\n' for i in range(34)
    )
    many += 'const x = require("child_process");\nconst run = x.execSync;\n'
    assert _caps(_ts(tmp_path, "(c) => run(c)", many)) == {E.EXECUTE}


@pytest.mark.parametrize(
    ("setup", "call", "required"),
    [
        ("import builtins", "builtins.eval(value)", E.EXECUTE),
        ("import builtins", "builtins.exec(value)", E.EXECUTE),
        ("import builtins", "builtins.open(value, 'w')", E.WRITE),
        ("import io", "io.open(value, mode='w')", E.WRITE),
        ("from pathlib import Path", "Path(value).open('wb')", E.WRITE),
        ("import os", "os.spawnvpe(0, value, [], {})", E.EXECUTE),
        ("import stripe", "stripe.StripeClient('').refunds.create(value)", E.PAYMENT),
        ("import stripe", "stripe.StripeClient('').invoices.pay(value)", E.PAYMENT),
        ("import os", "os.getenv(key='API_TOKEN')", E.CREDENTIALS),
    ],
)
def test_resolved_standard_api_spellings(setup: str, call: str, required: CapabilityClass) -> None:
    assert required in _classify(f"{setup}\ndef t(value):\n    return {call}").capabilities


@pytest.mark.parametrize(
    ("body", "required"),
    [
        ("let cp; cp = require('node:child_process'); const run = cp.execSync; run(x)", E.EXECUTE),
        ("const cp = require('node:child_process'); (cp as any).execSync(x)", E.EXECUTE),
        ("const cp = require('node:child_process'); (<any>cp).execSync(x)", E.EXECUTE),
        ("(eval satisfies Function)(x)", E.EXECUTE),
        ("Function(x)()", E.EXECUTE),
        ("globalThis.Function(x)()", E.EXECUTE),
        ("const { API_TOKEN: value } = process.env", E.CREDENTIALS),
        ("const { API_TOKEN = 'unset' } = process.env", E.CREDENTIALS),
    ],
)
def test_typescript_call_and_env_spellings(
    tmp_path: Path, body: str, required: CapabilityClass
) -> None:
    assert required in _caps(_ts(tmp_path, f"(x) => {{ {body}; }}"))


def test_shadowed_function_constructor_and_renamed_public_env_key(tmp_path: Path) -> None:
    tool = _ts(
        tmp_path,
        "(Function) => { const { COLOR: API_TOKEN } = process.env; new Function(API_TOKEN); }",
    )
    assert not _caps(tool)


@pytest.mark.parametrize(
    ("header", "handler", "expected"),
    [
        ("", "(process) => { const { API_TOKEN: label } = process.env; return label; }", False),
        ("", "(globalThis) => globalThis.process.env.API_TOKEN", False),
        ("const process = { env: { API_TOKEN: 'sample' } };", "() => process.env.API_TOKEN", False),
        ("import process from './demo';", "() => process.env.API_TOKEN", False),
        ("import proc from 'node:process';", "() => proc.env.API_TOKEN", True),
        ("", "(process) => globalThis.process.env.API_TOKEN", True),
        ("", "() => process.env.API_TOKEN", True),
    ],
)
def test_env_capability_follows_the_process_binding(tmp_path, header, handler, expected):
    assert (E.CREDENTIALS in _caps(_ts(tmp_path, handler, header + "\n"))) is expected


@pytest.mark.parametrize(
    ("header", "handler", "expected"),
    [
        ("", "(Function, x) => globalThis.Function(x)()", {E.EXECUTE}),
        ("", "(eval, x) => globalThis.eval(x)", {E.EXECUTE}),
        ("", "(x) => { const eval = () => {}; return globalThis.eval(x); }", {E.EXECUTE}),
        ("import { eval } from './safe';", "(x) => globalThis.eval(x)", {E.EXECUTE}),
        ("", "(fetch, u) => globalThis.fetch(u)", {E.NETWORK}),
        ("", "(fetch, u) => globalThis.fetch(u, { method: 'POST' })", {E.NETWORK, E.WRITE}),
        ("", "(eval, x) => globalThis.globalThis.eval(x)", {E.EXECUTE}),
        ("", "(Function, x) => new globalThis.globalThis.Function(x)()", {E.EXECUTE}),
        ("", "(globalThis, x) => globalThis.eval(x)", set()),
        ("import { globalThis } from './safe';", "(x) => globalThis.eval(x)", set()),
        ("const globalThis = { eval: (x: string) => x };", "(x) => globalThis.eval(x)", set()),
        (
            "const globalThis = { Function: class { constructor(_: string) {} } };",
            "(x) => new globalThis.Function(x)",
            set(),
        ),
    ],
)
def test_global_object_call_bypasses_local_shadowing_unless_global_itself_is_bound(
    tmp_path: Path, header: str, handler: str, expected: set[CapabilityClass]
) -> None:
    assert _caps(_ts(tmp_path, handler, header + ("\n" if header else ""))) == expected


# ---- Review of 2ceb95e0 ---------------------------------------------------------------------

# Names beside a secret that hold none: a count, a bound, a mode or the shell's working directory.
_SETTING_NAMES = (
    "MAX_TOKENS",
    "MAX_NEW_TOKENS",
    "SESSION_TIMEOUT",
    "SESSION_TTL",
    "PWD",
    "PASSWORD_MIN_LENGTH",
    "AUTH_MODE",
    "KEY_PREFIX",
    "COOKIE_DOMAIN",
    "OPENAI_MODEL",
    # The same settings with a unit after them, or a token count that says what it counts.
    "SESSION_TIMEOUT_MS",
    "SESSION_TIMEOUT_SECONDS",
    "AUTH_TIMEOUT_MS",
    "TOKEN_TTL_SECONDS",
    "TOKEN_EXPIRY_HOURS",
    "MAX_TOKENS_TO_SAMPLE",
    "MAX_TOKENS_PER_REQUEST",
    "PASSWORD_MIN_LENGTH_CHARS",
    "SESSION_MAX_AGE",
    "COOKIE_MAX_AGE",
    "CHUNK_SIZE_TOKENS",
    "CONTEXT_WINDOW_TOKENS",
    "AUTH_DISABLED",
)
# A name that holds a credential or points at one, as a file or an access key id does.
_SECRET_NAMES = (
    "API_TOKEN",
    "AWS_ACCESS_KEY_ID",
    "GITHUB_TOKENS",
    "GITHUB_TOKEN_FILE",
    "OPENAI_API_KEY",
    "DB_PWD",
    # A unit word or a setting word elsewhere in the name does not clear a credential.
    "API_TOKENS",
    "AWS_SESSION_TOKEN",
    "SOPS_AGE_KEY",
    "DATABASE_URL",
)
# Credential names as deployments spell them; the setting rule must clear none of them.
_CREDENTIAL_CORPUS = [
    # A name that points at a stored secret counts, as AWS_SECRET_NAME does.
    "SECRET_VERSION",
    "GCP_SECRET_VERSION",
    "AWS_SECRET_ACCESS_KEY",
    "AWS_SECURITY_TOKEN",
    "AZURE_CLIENT_SECRET",
    "AZURE_STORAGE_KEY",
    "AZURE_STORAGE_CONNECTION_STRING",
    "GOOGLE_APPLICATION_CREDENTIALS",
    "GCP_SERVICE_ACCOUNT_KEY",
    "GITHUB_TOKEN",
    "GH_TOKEN",
    "GITHUB_PAT",
    "GITLAB_TOKEN",
    "NPM_TOKEN",
    "PYPI_TOKEN",
    "DOCKER_PASSWORD",
    "SLACK_BOT_TOKEN",
    "SLACK_SIGNING_SECRET",
    "DISCORD_TOKEN",
    "TELEGRAM_BOT_TOKEN",
    "TWILIO_AUTH_TOKEN",
    "SENDGRID_API_KEY",
    "STRIPE_SECRET_KEY",
    "STRIPE_WEBHOOK_SECRET",
    "ANTHROPIC_API_KEY",
    "HF_TOKEN",
    "OPENAI_API_KEY_PROD",
    "API_KEY_V2",
    "API_TOKEN_",
    "POSTGRES_URL",
    "POSTGRES_PASSWORD",
    "PGPASSWORD",
    "MONGODB_URI",
    "REDIS_URL",
    "REDIS_PASSWORD",
    "JWT_SECRET",
    "JWT_PRIVATE_KEY",
    "SESSION_SECRET",
    "COOKIE_SECRET",
    "NEXTAUTH_SECRET",
    "SECRET_KEY",
    "ENCRYPTION_KEY",
    "PRIVATE_KEY",
    "SSH_PRIVATE_KEY",
    "PRIVATE_KEY_PATH",
    "API_KEY_FILE",
    "API_KEYS",
    "ACCESS_TOKEN",
    "REFRESH_TOKEN",
    "BEARER_TOKEN",
    "OAUTH_CLIENT_SECRET",
    "SENTRY_DSN",
    "VAULT_TOKEN",
    "KUBECONFIG",
    "DB_PASS",
    "ADMIN_PASSWORD",
    "AUTH_TOKEN",
    "AUTH_HEADER",
    "SESSION_COOKIE",
    "SESSION_TOKENS",
    "SUPABASE_SERVICE_ROLE_KEY",
    "AGE_SECRET_KEY",
    "MAX_SECRET_KEY",
    "API_KEY_DEFAULT",
    "AWS_SECRET_NAME",
    "TOKEN",
    "SECRET",
    "PASSWORD",
]


def test_the_setting_rule_clears_no_credential_name() -> None:
    assert [n for n in _CREDENTIAL_CORPUS if not tool_capabilities._secret_name(n)] == []
    # The rule fails closed: a setting it does not list still counts, as
    # docs/known-limitations.md says.
    for unlisted in ("COOKIE_NAME", "CHUNK_OVERLAP_TOKENS", "OPENAI_BASE_URL"):
        assert tool_capabilities._secret_name(unlisted), unlisted


_ENV_READS = {
    "py-getenv": "os.getenv('{}')",
    "py-environ-get": "os.environ.get('{}')",
    "py-environ-subscript": "os.environ['{}']",
    "ts-member": "() => process.env.{}",
    "ts-subscript": "() => process.env['{}']",
    "ts-destructuring": "() => {{ const {{ {} }} = process.env; return 1; }}",
}


@pytest.mark.parametrize("form", list(_ENV_READS))
@pytest.mark.parametrize("name", [*_SETTING_NAMES, *_SECRET_NAMES])
def test_only_names_that_hold_a_credential_read_one(tmp_path: Path, form: str, name: str) -> None:
    read = _ENV_READS[form].format(name)
    if form.startswith("py-"):
        found = set(_classify(f"import os\n\ndef t():\n    return {read}\n").capabilities)
    else:
        found = _caps(_ts(tmp_path, read))
    assert (E.CREDENTIALS in found) is (name in _SECRET_NAMES), (form, name)


@pytest.mark.parametrize(
    ("name", "exit_code"),
    [
        ("MAX_TOKENS", 0),
        ("SESSION_TIMEOUT_MS", 0),
        ("MAX_TOKENS_TO_SAMPLE", 0),
        ("SESSION_MAX_AGE", 0),
        ("API_TOKEN", 1),
    ],
)
def test_a_setting_read_beside_a_fetch_is_no_private_data_leg(
    tmp_path: Path, name: str, exit_code: int
) -> None:
    path = tmp_path / "src" / "server.ts"
    path.parent.mkdir(parents=True)
    path.write_text(
        IMPORT + 'const server = new McpServer({ name: "docs-helper", version: "1.0.0" });\n'
        'server.tool("search_docs", {}, async ({ q }) => {\n'
        f'  const limit = Number(process.env.{name} ?? "512");\n'
        "  const res = await fetch(`https://docs.example.com/api/search?q=${q}&n=${limit}`);\n"
        "  return res.text();\n});\n"
        'server.tool("browse_page", {}, async ({ url }) => (await fetch(url)).text());\n'
    )
    bom = tmp_path / "bom.json"
    runner = CliRunner()
    scanned = runner.invoke(main, ["scan", "--no-project-policy", str(tmp_path), "-o", str(bom)])
    assert scanned.exit_code == 0, scanned.output
    checked = runner.invoke(main, ["--detailed-exit-codes", "trifecta", str(bom)])
    assert checked.exit_code == exit_code, checked.output


def _ts_scan(tmp_path: Path, handler: str, header: str = "") -> tuple[ToolComponent, list[str]]:
    path = tmp_path / "src" / "server.ts"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(IMPORT + header + SERVER + f'server.tool("t", {{}}, {handler});\n')
    result = MCPScanner().scan(tmp_path)
    (tool,) = [c for c in result.components if isinstance(c, ToolComponent)]
    return tool, [gap for gap in result.surfaces_excluded if "too ambiguous to classify" in gap]


_CP = 'import * as cp from "child_process";\n'


@pytest.mark.parametrize(
    ("header", "handler"),
    [
        ("", r"(c) => \u0065val(c)"),
        ("", r"(c) => new \u0046unction(c)()"),
        (_CP, r"(c) => cp.\u0065xecSync(c)"),
        (_CP, r"(c) => cp['exec\x53ync'](c)"),
        ("", r"(c) => require('child_process').\u0065xecSync(c)"),
        ("", r"(c) => require('child\x5fprocess').execSync(c)"),
        ("", r"(c) => require('child\_process').execSync(c)"),
        ("", r"(c) => import('child\_process').then((m) => m.execSync(c))"),
        ('import * as cp from "child\\x5fprocess";\n', "(c) => cp.execSync(c)"),
        ('import { \\u0065xecSync } from "child_process";\n', "(c) => execSync(c)"),
        ('import { execSync as \\u0072un } from "child_process";\n', "(c) => run(c)"),
        ('const { \\u0065xecSync: run } = require("child_process");\n', "(c) => run(c)"),
        ("", r"() => process.env['API_\x54OKEN']"),
        ("", r"() => { const { API_\u0054OKEN } = process.env; return 1; }"),
        ("", r"(u) => fetch(u, { method: 'PO\x53T' })"),
        ("", r"(u) => fetch(u, { 'm\u0065thod': 'POST' })"),
        (_CP, r"(c) => cp[`exec\x53ync`](c)"),
        # Padding an escape with zeros keeps it valid past any length cap on a key.
        (_CP, r"(c) => cp['\u{" + "0" * 200 + r"65}xecSync'](c)"),
        (_CP, r"(c) => cp.\u{" + "0" * 200 + r"65}xecSync(c)"),
    ],
)
def test_a_name_written_with_an_escape_is_unclassified(
    tmp_path: Path, header: str, handler: str
) -> None:
    tool, gaps = _ts_scan(tmp_path, handler, header)
    assert tool.capabilities is None and len(gaps) == 1, (handler, gaps)


_EXEC_SYNC = 'import { execSync } from "child_process";\n'


@pytest.mark.parametrize(
    ("header", "handler", "expected"),
    [
        (_EXEC_SYNC, r"(c) => execSync(c + '\n')", {E.EXECUTE}),
        (
            _EXEC_SYNC + 'const NL = "\\n";\nconst RE = /\\d+/;\n',
            "(c) => execSync(NL)",
            {E.EXECUTE},
        ),
        ("", r"(u) => fetch(u, { method: 'POST', body: 'a\nb' })", {E.NETWORK, E.WRITE}),
        ("", r"(u) => fetch(u, { method: `PUT`, headers: { x: '\t' } })", {E.NETWORK, E.WRITE}),
        ("", r"(s) => lines[s.indexOf('\t')].trim()", set()),
        ("", r"(s) => s.replace(/\s+/g, ' ').split('\n')", set()),
        (_CP, "(c) => cp[`execSync`](c)", {E.EXECUTE}),
        (_CP, "(c) => cp['" + "x" * 200 + "'](c)", set()),
        ("", r"(s) => lines[`${s}\n`].trim()", set()),
    ],
)
def test_escapes_outside_names_leave_classification_alone(
    tmp_path: Path, header: str, handler: str, expected: set[CapabilityClass]
) -> None:
    tool, gaps = _ts_scan(tmp_path, handler, header)
    assert _caps(tool) == expected and not gaps, (handler, gaps)


@pytest.mark.parametrize(
    "shape",
    ["subscript", "template", "fetch-method", "handler-destructuring", "module-destructuring"],
)
def test_nested_keys_and_methods_copy_source_in_linear_time(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, shape: str
) -> None:
    copied = [0]
    original = tool_capabilities._ts_text

    def counting(node: object) -> str:
        text = original(node)  # type: ignore[arg-type]
        copied[0] += len(text)
        return text

    monkeypatch.setattr(tool_capabilities, "_ts_text", counting)
    expr = "'" + "a" * 4000 + "'"
    for _ in range(200):
        if shape == "subscript":
            expr = f"k[{expr}]()"
        elif shape == "template":
            expr = f"k[`${{{expr}}}`]()"
        elif shape == "fetch-method":
            expr = f"fetch(0, {{ method: {expr} }})"
        elif shape == "handler-destructuring":
            expr = f"(() => {{ const {{ [{expr}]: a }} = cp; return 0; }})()"
        else:
            expr = f"({{ [{expr}]: a }} = cp)"
    header = _CP + "let a;\nconst k = 1;\n"
    if shape == "module-destructuring":
        _ts(tmp_path, "async () => 1", header + f"{expr};\n")
    elif shape == "handler-destructuring":
        _ts(tmp_path, f"async () => {{ const {{ [{expr}]: z }} = cp; return z; }}", header)
    else:
        _ts(tmp_path, f"async () => {expr}", header)
    size = (tmp_path / "src" / "server.ts").stat().st_size
    assert copied[0] <= 2 * size, (copied[0], size)


def test_python_scopes_resolve_caps_target_chain_length_and_memory(tmp_path: Path) -> None:
    import tracemalloc

    imports = "\n".join(f"import m{i} as x0" for i in range(32))
    chains = "\n".join(f"x{i} = x{i - 1}" + ".aaaaaaaaaa" * 14 for i in range(1, 250))
    code = (
        "from mcp.server.fastmcp import FastMCP\n"
        "mcp = FastMCP('demo')\n"
        f"{imports}\n"
        f"{chains}\n"
        "@mcp.tool()\n"
        "def run():\n"
        "    return 1\n"
    )
    (tmp_path / "app.py").write_text(code, encoding="utf-8")
    tracemalloc.start()
    try:
        res = MCPScanner().scan(tmp_path)
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert not res.scan_failures
    # Previously peaked at >150 MB at n=250 (1.5 GB at n=800); bounded chain stays small.
    assert peak < 25 * 1024 * 1024, f"excessive peak memory: {peak}"


def test_ts_template_literals_global_rebindings_unwrapped_and_es2022_imports(
    tmp_path: Path,
) -> None:
    # 1. Substitution-free template literals for require, import, and process.env
    for idx, (body, expected) in enumerate(
        [
            ("(c: string) => require(`child_process`).execSync(c)", {E.EXECUTE}),
            (
                "async (c: string) => { const cp = await import(`child_process`); return cp.execSync(c); }",
                {E.EXECUTE},
            ),
            ("() => process.env[`API_TOKEN`]", {E.CREDENTIALS}),
            ("() => process[`env`].API_TOKEN", {E.CREDENTIALS}),
            ("() => globalThis[`process`][`env`][`API_TOKEN`]", {E.CREDENTIALS}),
        ]
    ):
        tool, gaps = _ts_scan(tmp_path / f"tpl_{idx}", body)
        assert not gaps, (idx, gaps)
        assert _caps(tool) == expected, (idx, _caps(tool))

    # Escaped template literals fail closed as coverage gaps
    for idx, body in enumerate(
        [
            r"(c: string) => require(`child\x5fprocess`).execSync(c)",
            r"async (c: string) => { const cp = await import(`child\x5fprocess`); return cp.execSync(c); }",
            r"() => process.env[`API_\x54OKEN`]",
        ]
    ):
        tool, gaps = _ts_scan(tmp_path / f"tpl_esc_{idx}", body)
        assert gaps, (idx, _caps(tool))

    # 2. Global re-bindings preserve global semantics; shadowed globalThis stays clean
    for idx, (header, body, expected) in enumerate(
        [
            ("", "(c: string) => { const eval = globalThis.eval; return eval(c); }", {E.EXECUTE}),
            (
                "const fetch = globalThis.fetch;\n",
                '(u: string) => fetch(u, { method: "POST" })',
                {E.NETWORK, E.WRITE},
            ),
            (
                "const process = globalThis.process;\n",
                "() => process.env.API_TOKEN",
                {E.CREDENTIALS},
            ),
            ("const { eval } = globalThis;\n", "(c: string) => eval(c)", {E.EXECUTE}),
            (
                "const globalThis = { eval: (x: string) => x };\n",
                "(c: string) => globalThis.eval(c)",
                set(),
            ),
        ]
    ):
        tool, gaps = _ts_scan(tmp_path / f"glob_{idx}", body, header)
        assert not gaps, (idx, gaps)
        assert _caps(tool) == expected, (idx, _caps(tool))

    # 3. ES2022 quoted imports, unwrapped as const / as any, computed literal keys
    tool_es, gaps_es = _ts_scan(
        tmp_path / "es2022",
        "(c: string) => run(c)",
        'import { "execSync" as run } from "child_process";\n',
    )
    assert not gaps_es and _caps(tool_es) == {E.EXECUTE}

    tool_const, gaps_const = _ts_scan(
        tmp_path / "as_const",
        '(u: string) => fetch(u, { method: "POST" as const })',
    )
    assert not gaps_const and _caps(tool_const) == {E.NETWORK, E.WRITE}

    tool_comp, gaps_comp = _ts_scan(
        tmp_path / "computed_keys",
        '() => { const { ["execSync"]: run } = cp; const { ["API_TOKEN"]: k } = process.env as any; return run(k); }',
        'import * as cp from "child_process";\n',
    )
    assert not gaps_comp and _caps(tool_comp) == {E.EXECUTE, E.CREDENTIALS}

    # 4. Unwrapped handler via `as any` / parentheses / satisfies
    wrap_dir = tmp_path / "wrapped_handler"
    (wrap_dir / "src").mkdir(parents=True)
    (wrap_dir / "src" / "server.ts").write_text(
        'import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";\n'
        'import { execSync } from "child_process";\n'
        'const server = new McpServer({ name: "demo", version: "1.0.0" });\n'
        'server.tool("t", {}, ((c: string) => execSync(c)) as any);\n',
        encoding="utf-8",
    )
    res_wrap = MCPScanner().scan(wrap_dir)
    tools_wrap = [c for c in res_wrap.components if isinstance(c, ToolComponent)]
    assert len(tools_wrap) == 1 and E.EXECUTE in _caps(tools_wrap[0])

    # 5. TS _bind caps per-name bucket at _MAX_TARGETS + 1
    bucket_names: tool_capabilities._Names = {}
    for i in range(100):
        tool_capabilities._bind(bucket_names, "x", (f"m{i}", ""))
    assert len(bucket_names["x"]) == tool_capabilities._MAX_TARGETS + 1


# ---- Gaps an independent check of f7dfad93 found ------------------------------------------

_CP_IMPORT = 'import * as cp from "child_process";\n'


@pytest.mark.parametrize(
    ("header", "handler", "expected"),
    [
        ("", "(c) => { const g = globalThis; return new g.Function(c)(); }", {E.EXECUTE}),
        ("", "(c) => { const F = globalThis.Function; return new F(c)(); }", {E.EXECUTE}),
        ("", "(c) => { const g = globalThis; return new g.Other(c); }", set()),
        ("", "(c) => new (pick())(c)", set()),
        ("", "(0, (c) => require('child_process').execSync(c))", {E.EXECUTE}),
        # A key whose escapes spell only a control character names nothing, so it is no gap.
        (
            _CP_IMPORT + "const SEPS = {}; const s1 = SEPS['\\n'];\n",
            "(c) => cp.execSync(c)",
            {E.EXECUTE},
        ),
        ("", r"() => { process.env['\n'] = '1'; return process.env.API_TOKEN; }", {E.CREDENTIALS}),
        (
            _CP_IMPORT,
            r"(c) => { const m = {}; m['\n'] = 1; m[`\t`] = 2; return cp.execSync(c); }",
            {E.EXECUTE},
        ),
    ],
)
def test_f7dfad93_gaps_are_classified(
    tmp_path: Path, header: str, handler: str, expected: set[CapabilityClass]
) -> None:
    tool, gaps = _ts_scan(tmp_path, handler, header)
    assert _caps(tool) == expected and not gaps, (handler, gaps)


@pytest.mark.parametrize(
    ("header", "handler"),
    [
        # An escape that can spell a name character still fails closed.
        ("", r"(c) => require('child\x5fprocess').execSync(c)"),
        ("", r"() => process.env['\x0a' + 'API_TOKEN'] && process.env['API_\x54OKEN']"),
        ("", "() => process.env['API_\\\nTOKEN']"),
        ("", r"() => process.env['API_TOKEN\n\x41']"),
        # Past the binding bound a read is too many, never a truncated list.
        (
            "let p;\n" + "".join(f"p = require('m{i}');\n" for i in range(40)),
            "() => p.env.API_TOKEN",
        ),
    ],
)
def test_f7dfad93_ambiguous_reads_stay_gaps(tmp_path: Path, header: str, handler: str) -> None:
    if "require('m0')" in header:
        header += "p = require('process');\n"
    tool, gaps = _ts_scan(tmp_path, handler, header)
    assert tool.capabilities is None and len(gaps) == 1, (handler, gaps)


def test_f7dfad93_module_level_control_escape_keeps_scan_check_passing(tmp_path: Path) -> None:
    path = tmp_path / "src" / "server.ts"
    path.parent.mkdir(parents=True)
    path.write_text(
        IMPORT
        + "const SEPS = {}; const sep = SEPS['\\n'];\n"
        + SERVER
        + 'server.tool("t", {}, async () => sep);\n'
    )
    scanned = CliRunner().invoke(main, ["scan", "--no-project-policy", str(tmp_path), "--check"])
    assert scanned.exit_code == 0, scanned.output


@pytest.mark.parametrize(
    ("name", "secret"),
    [
        ("NUM_TOKENS_SECRET", True),
        ("MAX_TOKENS_API_KEY", True),
        ("MAX_TOKENS", False),
        ("MAX_TOKENS_TO_SAMPLE", False),
        ("MAX_OUTPUT_TOKENS", False),
        ("TOKENS", True),
    ],
)
def test_f7dfad93_a_token_count_clears_no_secret_named_after_it(name: str, secret: bool) -> None:
    assert tool_capabilities._secret_name(name) is secret
