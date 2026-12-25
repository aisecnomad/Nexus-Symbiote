# Offline and live modes

If a static inventory scanner can resolve DNS or open outbound sockets while reading an untrusted repository, a crafted file or compromised dependency can turn CI into an exfiltration channel. As of `v0.3.0`, every Nexus SymBiote command runs **offline by default** behind a runtime audit-hook tripwire (`Bounded`). Only three commands can contact the network or spawn processes — and only when the operator explicitly enables **live mode**.

## Why

- **Untrusted input isolation:** Scanning hostile repositories, weights, and reports offline eliminates accidental DNS/HTTP egress from Python dependencies.
- **Verifiable air-gap behavior:** "This command makes no network calls and spawns no processes" is enforced at runtime (`modes.py`) and covered by [`tests/test_modes.py`](../tests/test_modes.py) rather than asserted only in docs.
- **Explicit boundary for live evidence:** Runtime MCP tool descriptors and current OSV advisories cannot be derived statically; live mode exposes them without making external contact implicit.

## What

| Behavior | Offline (default) | Live (`--live` or `NEXUS_SYMBIOTE_MODE=live`) |
| --- | --- | --- |
| **DNS resolution & network sockets** | **Refused** (`OfflineViolation`, `BaseException`) | Allowed for the three live commands only |
| **Process creation** | **Refused** (`OfflineViolation`, `BaseException`) | Unguarded for live commands; only `verify-live` spawns pinned launchers |
| **`discover-mcp`, `advisories`, `verify-live`** | **Refused** (exit `2` with usage hint) | Runs |
| **Every other command (`scan`, `validate`, `risk`, `diff`, …)** | Runs offline | Runs — **still offline** |

### The three live commands and their safeguards

| Command | Target reached | Safeguards beyond `--live` |
| --- | --- | --- |
| **`discover-mcp`** | Operator-named HTTPS MCP endpoint | Exact `--allowed-origin` match; HTTPS only; DNS pinned to one explicitly permitted public IP (blocks private, loopback, link-local, site-local, NAT64, 6to4, Teredo, documentation, and other special-purpose ranges regardless of Python version); no proxies or redirects; `SSLKEYLOGFILE` ignored; bounded size/time; never calls tools; bearer token read from `--token-env` and never exported; reports store origin + URL digest (full path written only to `--raw-descriptors`). |
| **`advisories`** | `https://api.osv.dev/v1/querybatch` | Same pinned HTTPS transport; sends only exact `pkg:pypi`/`pkg:npm` ecosystem, normalized name, and version (excludes private names via `--exclude`, or restricts to lockfile-recorded public registries via `--exclude-private-origins`; note unrecorded Python packages without `uv.lock`/`poetry.lock` are withheld by `--exclude-private-origins` — use `--exclude` to keep public PyPI checks); `--dry-run` runs offline; capped at 500 packages, 10,000 advisories/package, 20,000 total, and 120 s wall-clock budget; zero response text copied into report. |
| **`verify-live`** | Operator-pinned stdio launchers in `--launch-policy` | Launch policy must live outside the project and every enclosing Git repository (including parent repos of submodules), be a single-link regular file owned by caller/root, owner-writable only, inside non-world-writable (or sticky) caller/root-owned ancestors ([launch policy](cli-reference.md#launch-policy)); absolute executable path + SHA-256 pin verified on a private staged copy; cleared env (default `PATH` only), private cwd, no project args; Linux PID-namespace containment; 20 s deadline; never calls tools. |

**Mode precedence (fail-closed):** `--offline` or `--live` (placed **before** the subcommand) overrides `NEXUS_SYMBIOTE_MODE`, which overrides the `offline` default. Passing both flags or an unrecognized value (such as `NEXUS_SYMBIOTE_MODE=LIVE`) exits `2` rather than falling back. `.nexus-symbiote.yaml` can never select live mode.

## How

### Use it

```bash
# Offline (default)
nexus-symbiote scan . -o agentbom.json
nexus-symbiote --offline scan . -o agentbom.json

# Explicit live mode (flag goes BEFORE the subcommand)
nexus-symbiote --live advisories agentbom.json -o advisories.json
nexus-symbiote --live discover-mcp https://mcp.example.com/mcp \
  --allowed-origin https://mcp.example.com --token-env MCP_TOKEN -o observed.json

# Or via environment variable for a dedicated live CI job
export NEXUS_SYMBIOTE_MODE=live
nexus-symbiote advisories agentbom.json -o advisories.json
```

`advisories --dry-run` prints the package identities it would query without touching the network, so it runs offline. Running any live command offline fails closed with exit `2`:

```text
$ nexus-symbiote advisories agentbom.json
Error: advisories is a live command: it queries the OSV vulnerability API (api.osv.dev)
over HTTPS. Commands run offline by default. Re-run with --live before the command
(nexus-symbiote --live advisories ...) or set NEXUS_SYMBIOTE_MODE=live.
```

The GitHub Action (`scan`, `validate`, `risk`, `diff`) and pre-commit hooks (`scan --check`) are always offline.

### Detect drift on a remote MCP server

A remote MCP server can alter its tools without changing a single byte in your repository. Capture a reviewed baseline with `discover-mcp --record` and run scheduled drift checks with `diff`:

```bash
# Once: capture a reviewed baseline and store it outside PR reach
nexus-symbiote --live discover-mcp https://mcp.example.com/mcp \
  --allowed-origin https://mcp.example.com --token-env MCP_TOKEN \
  --record -o tickets.baseline.json

# On a schedule (e.g. GitHub Actions `schedule:` workflow with token in secrets):
nexus-symbiote --live discover-mcp https://mcp.example.com/mcp \
  --allowed-origin https://mcp.example.com --token-env MCP_TOKEN \
  --record -o tickets.today.json
nexus-symbiote diff tickets.baseline.json tickets.today.json --fail-on-alert
```

**What `--record` captures (`observed` assurance):**

- One `mcp-server` component (ref derived from endpoint or `--server-ref`) recording negotiated protocol version, `serverInfo`, declared capabilities, `observed_identity_hash`, redacted `instructions` + digest, prompts, and resource templates.
- One `tool` component per served tool carrying the same `rfc8785-jcs-v2` fingerprint used by static collection (covering `title`, `outputSchema`, and `_meta`).

**Drift severity and review hygiene:**

- **Critical alert:** Changed tool definition, added/removed tool, or changed instructions, prompts, resource templates, or non-fingerprinted descriptor members (such as `icons`).
- **High alert:** Changed server version or capability set (`observed_identity_hash`).
- **Medium alert:** Changed negotiated protocol version alone.
- **Incomplete observations fail closed:** Write no inventory and exit `1` so scheduled jobs cannot record partial baselines.
- **Inspecting redacted descriptors:** When displayed descriptors omit schema literals or reduce URLs covered by the fingerprint, stderr names the tool. Pass `--raw-descriptors review.json` to save original content (bearer token masked, owner-readable only) for manual inspection — keep `review.json` out of the baseline and delete it after review.
- **Session ID reflection:** Because servers choose session IDs, session IDs are not masked; a declaration echoing a session ID of ≥8 characters aborts the observation (shorter IDs, different case, or JSON numbers are not caught).

### Verify pinned stdio servers

Before running `verify-live`, unset cloud, registry, and API credential variables refused by its preflight check (or pass `--allow-host-credentials` on an operator-controlled host to acknowledge parent-process credentials while keeping launch policy and isolation checks active).

Create an out-of-repo launch policy JSON mapping each stdio server's `bom_ref` to its absolute binary path and SHA-256 pin:

```json
{"mcp-server:3f6c...": {"command": "/opt/mcp/weather-server", "sha256": "sha256:9b1e..."}}
```

List server references from an inventory:

```bash
jq '.components[] | select(.component_type == "mcp-server") | {bom_ref, name, transport}' agentbom.json
```

**Scope, remote transport evidence, and failure reasons:**

- `--project` is required and names the untrusted checkout. Running against an inventory with zero stdio servers verifies nothing and exits `1`.
- **Remote servers (`sse`, `streamable-http`, `http`) without a launch command:** Listed as `not-verifiable` (`remote-transport`) without failing unless `--require-transport-evidence` is set. To verify them, observe with `discover-mcp --record`, sign with `attest --purpose generated`, and supply `--transport-evidence`, `--transport-evidence-attestation`, and an out-of-repo `--trusted-key`.
  - Evidence binds only to an `https` origin recorded in the inventory (missing/`[redacted]` endpoints, mismatched origins, incomplete observations, or URLs with queries/dot segments/rewritten escapes fail with `invalid-transport-evidence`).
  - Until `--record` stores `observed_endpoint_hash`, binding is origin-only unless `--require-full-url-binding` is set (which checks the inventory's named path or digest against the evidence). Bound freshness with `--max-evidence-age HOURS` (future-dated evidence always fails).
  - Verified remote tools preserve observation metadata and store the attestation SHA-256 in `evidence_refs`; each server report prints `endpoint_binding` and `observed_at`.
- **Ambiguous or unknown transports:** A remote-labeled server that also records a launch command fails with `ambiguous-transport` unless explicitly pinned in the launch policy. Unrecognized transport labels fail with `unsupported-transport`.
- Each failed server carries a reason: `missing-launch-policy`, `invalid-launch-policy`, `launcher-unavailable`, `launcher-digest-mismatch`, `launcher-start-failed`, `isolation-unavailable`, `isolation-teardown-failed`, `deadline`, `unsupported-protocol-version`, `protocol`, `invalid-descriptor`, `ambiguous-approved-tools`, `ambiguous-transport`, `invalid-transport-evidence`, `unsupported-transport` or `internal-error`. The 20-second deadline covers each server's MCP exchange and descriptor checks; the JSON report records SHA-256 digests of the inventory, launch policy, and each launcher pin.
- **Drift & `--record`:** Compares instructions, prompts, resource templates, and extra descriptor members against `observed_declaration_hash` (unrecorded values report as `new` drift) and `serverInfo`/capabilities against `observed_identity_hash` (`changed` vs. `unrecorded`). `--record` writes an unsigned candidate inventory; any changed/new tool, declaration, or server identity prints on stderr, records `previous_definition_hash`, and exits `1` unless `--accept-drift` is passed so scripted refreshes cannot silently absorb a rug pull.

### What a live observation does not cover

An observation captures a point-in-time server declaration, never proof of tool behavior:

- **Not observed:** Tool implementations or backend behavior, `resources/list` entries or contents, `prompts/get` messages, authorization metadata, or changes after the session ends.
- **Observer fingerprinting:** A hostile server can serve different responses to observers. `discover-mcp` sends no `User-Agent` and `clientInfo.name = nexus-symbiote-discovery` unless overridden via `--client-name`, `--client-version`, and `--user-agent`; `verify-live` starts launchers with no arguments, a private cwd, and default `PATH` only.
- **Protocol & parser bounds:** Negotiates MCP `2025-11-25`, `2025-06-18`, `2025-03-26`, or `2024-11-05` via `initialize` (others refused). Chunked SSE replies cap one event line at the 1 MiB response limit; closed streams are not resumed (fail incomplete). Served descriptors must fit within 256 KiB, 32 nesting levels, and 20,000 nodes; `type`, `required`, `dependentRequired`, and `dependencies` arrays >64 items containing non-strings are refused up front to prevent quadratic checks, and each `dependencies` map object fails at its first schema error.

### How offline mode is enforced

During every offline command, [`src/nexus_symbiote/modes.py`](../src/nexus_symbiote/modes.py) patches Python entry points and activates a CPython audit hook, both raising `OfflineViolation` (a `BaseException` that collectors' `except Exception` handlers cannot swallow — aborting with exit `1` before any inventory is written):

- **Patched `socket.socket` methods:** `connect`, `connect_ex`, `listen`, `sendto`, `sendmsg`.
- **Patched name resolvers (`socket` and `_socket`):** `getaddrinfo`, `gethostbyname`, `gethostbyname_ex`, `gethostbyaddr`, `getnameinfo`.
- **Patched connection helpers:** `socket.create_connection`, `socket.create_server`.
- **Patched process entry points:** `subprocess`, `os.system`, `os.fork`, `os.forkpty`, `os.posix_spawn`, `os.posix_spawnp`, `os.execv`, `os.execve`, and `_posixsubprocess.fork_exec` (including `subprocess`'s cached reference).
- **Patched subinterpreters:** `_interpreters.create` (`_xxsubinterpreters.create` on Python 3.12), blocking subinterpreter audit-hook escape.
- **CPython audit hook (`_socket.socket` / `socket.SocketType`):** Because the C socket type is immutable, the audit hook blocks creation of any non-Unix socket family (allowing Unix socket pairs for asyncio while still refusing `connect`, `listen`, `sendto`, and `sendmsg` on all families) and blocks C-level `socket.connect`, `socket.sendto`, `socket.sendmsg`, DNS resolution, and process creation events — even on references captured before guard activation. (`urllib3.util.connection` is pre-imported before guard activation so its local `::1` IPv6 probe does not trip offline Sigstore verification.) Because CPython audit hooks cannot be removed, the hook stays installed and inert outside offline commands.

Original Python attributes restore when the command exits. CI verifies every static command under this guard and confirms Sigstore's offline verifier loads its embedded trust root without network access.

### Limits

> **Warning (Tripwire, not an OS sandbox):** The offline guard protects against accidental egress from this package and Python dependencies (`Bounded`). Native C extensions making direct syscalls bypass it, `_posixsubprocess.fork_exec` emits no audit event for pre-captured references, `verify-live` child processes are outside the Python guard, and live mode disables the guard for the three live commands. Sockets created before guard activation can still `accept`/`send`/`recv` or resolve hostnames before an audited event fires, and pre-opened descriptors can be wrapped as Unix sockets.

For a hard boundary on untrusted repositories, pair with OS network isolation (`unshare --net --map-root-user`, `docker run --network none`, or a deny-all egress policy) and run `verify-live` launchers inside an externally isolated worker ([operational guidance](operational-guidance.md)).

### Try it without network access

Run against the bundled synthetic agent [`examples/demo-agent`](../examples/demo-agent) and fixture ShadowScan report completely offline:

```bash
nexus-symbiote scan examples/demo-agent -o demo.aibom.json
nexus-symbiote summary demo.aibom.json
nexus-symbiote import-shadowscan tests/fixtures/shadowscan/code-report-0.1.4.json \
  --report-only -o imported.aibom.json
```

See [`examples/README.md`](../examples/README.md) for the complete offline walkthrough.
