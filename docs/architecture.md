# Architecture and trust boundaries

Every file inside a scanned repository is attacker-controlled input: filenames can carry CI log injections, symlinks can point at `/etc/passwd`, and a pull request can rewrite `.nexus-symbiote.yaml` to weaken its own gate. Nexus SymBiote isolates untrusted inputs behind descriptor-relative confined reads, static-only parsers, and an offline audit-hook tripwire before any gate decision runs.

As of `v0.3.0`, this page maps the data flow, module boundaries, trust zones, and failure modes. Read the [security model](security-model.md) for evidence semantics and control tiers, the [threat model](threat-model.md) for the STRIDE attack matrix, and [known limitations](known-limitations.md) for uncollected surfaces.

- [Data flow](#data-flow)
- [What a scan does](#what-a-scan-does)
- [Modules](#modules)
- [Trust boundaries](#trust-boundaries)
- [Compromise and failure-mode matrix](#compromise-and-failure-mode-matrix)
- [Adding a collector](#adding-a-collector)

## Data flow

```mermaid
flowchart LR
    subgraph untrusted["Untrusted / Hostile Inputs"]
        checkout["Scanned checkout<br/>(source, configs, weights, prompts)"]
        supplied["Supplied AgentBOM /<br/>foreign SBOM / exports"]
        discovery["ShadowScan report /<br/>OTLP traces / DSSE envelope"]
    end

    subgraph trusted["Trusted Operator Inputs (outside checkout)"]
        op_inputs["CLI flags & env<br/>--operator-policy<br/>signer & launch policies<br/>binding key & limits<br/>trusted Ed25519 keys"]
    end

    subgraph boundary["Confined Offline Core (modes.py audit hook)"]
        confined["Confined reader<br/>(utils/confined.py)<br/>dir_fd + O_NOFOLLOW + bounds"]
        collectors["9 static collectors<br/>(scanners/)<br/>never exec, import, or load"]
        bom["Native AgentBOM JSON<br/>(core/aibom.py)<br/>declared / observed / verified"]
    end

    subgraph gates["Gates, Analysis & Exports"]
        validate["validate · risk · digest<br/>(reconciles via --project)"]
        diff["diff · diff-instructions<br/>blast-radius · graph · crosswalk"]
        exports["CycloneDX 1.7 · SPDX 3.0.1<br/>SARIF 2.1.0 · VEX · Cedar/Rego<br/>DSSE attest · ShadowScan export"]
    end

    checkout --> confined --> collectors --> bom
    op_inputs --> confined
    op_inputs --> validate
    op_inputs --> diff
    supplied --> validate
    discovery --> bom
    bom --> validate
    bom --> diff
    bom --> exports
```

### Opt-in live commands and separate runtime layer

Every command runs **offline by default** (`modes.py`). Only three commands access the network or spawn processes, and only when the operator passes `--live` or sets `NEXUS_SYMBIOTE_MODE=live` ([offline and live modes](offline-and-live-modes.md)):

| Command | External target | Code |
| --- | --- | --- |
| `discover-mcp` | Remote MCP server over HTTPS at an operator-approved `--allowed-origin` | `scanners/live_mcp.py`, `live/inventory.py` |
| `verify-live` | Local MCP servers started from operator-pinned stdio launchers (Linux only) | `live/stdio.py`, `live/pinned_process.py`, `live/verify.py` |
| `advisories` | OSV API (`api.osv.dev`) over HTTPS with exact package names and versions | `advisories.py` |

The **runtime mediation layer** (`runtime.py`, `runtime_validation.py`, `runtime_receipts.py`, `live/session.py`, and the `runtime` subcommands) is decoupled from static scanning. It reads no repository checkout; it verifies Ed25519 DSSE contracts and mediates tool calls through `ReferenceGateway` ([runtime assurance](runtime-assurance.md)).

## What a scan does

`nexus-symbiote scan` executes six sequential phases in [`src/nexus_symbiote/cli.py`](../src/nexus_symbiote/cli.py):

1. **Policy resolution.** Loads any signed `--operator-policy` (outside the checkout) first, then checks `.nexus-symbiote.yaml` at the scan root unless `--no-project-policy` is set. Settings that **tighten** governing gates apply automatically; relaxations are withheld with a stderr warning unless `--accept-project-policy` is passed (and remain bounded by any operator policy). Every applied relaxation is recorded in `policy_weakened`.
2. **Confined collection.** Runs selected collectors exclusively through `utils/confined.py`. Each collector returns components, relationships, findings, scanned surfaces, exclusions/gaps, and scan failures with paths normalized relative to the scan root.
3. **Assembly.** Merges collector outputs into one deterministic native `AgentBOM`, constructs the repository agent node (reading optional `agent.yaml`; see [agent manifest](agent-manifest.md)), and validates the relationship graph.
4. **Coverage accounting.** Records a completeness claim naming every requested and completed collector (`complete`, `partial`, `failed`, or `unknown` if omitted), plus every excluded path and collection failure.
5. **Gate evaluation.** Evaluates the risk policy against collected findings and coverage. The scan gate fails closed on any collection failure, incomplete coverage, finding at or above `fail_on_severity`, or risk score at or above `fail_threshold` ([how findings affect gates](finding-catalog.md#how-findings-affect-the-gates)).
6. **Atomic export.** Writes native JSON or projects once to CycloneDX 1.7, SPDX 3.0.1, or SARIF 2.1.0 without following symlinks (`utils/files.py`).

**Reconciliation and baselines:** `validate --project` and `risk --project` re-run steps 1–4 against the checkout and fail closed if the supplied inventory mismatches fresh evidence. `baseline` runs `scan` and writes output only when the inventory passes both the active policy and the built-in policy.

## Modules

| Layer | Modules (`src/nexus_symbiote/`) | Responsibility |
| --- | --- | --- |
| **CLI & reporting** | `cli.py`, `supply_chain_cli.py`, `live_cli.py`, `runtime_cli.py`, `reporting.py` | Parse operator flags, enforce platform confinement check, resolve policy, neutralize untrusted output strings, map gate outcomes to exit codes |
| **Offline & bounds guards** | `modes.py`, `limits.py`, `utils/confined.py` | Block DNS/non-Unix sockets/process creation offline; enforce operator-only [collection limits](collection-limits.md); perform `dir_fd` + `O_NOFOLLOW` regular-file reads with post-read identity verification |
| **Static collectors** | `scanners/` (`mcp`, `model`, `prompt`, `rag`, `registry`, `a2a`, `ide_agents`, `shadowscan`, `source`), `scanner_catalog.py` | Static parsing only (never execute, import, or load weights); closed 9-collector catalog governing completeness |
| **Text & credential hygiene** | `text_poisoning.py`, `source_unicode.py`, `literal_credentials.py`, `credential_allowlist.py`, `env_credentials.py`, `utils/secrets.py`, `utils/markdown.py`, `utils/terminal.py`, `utils/files.py` | Deterministic O(N) text-poisoning/Unicode checks, vendor credential detection and allowlists, CommonMark `@path` parsing, secret redaction, inert terminal/CI formatting, atomic non-symlink writes |
| **Core domain & digests** | `core/` (`models.py`, `aibom.py`, `enums.py`, `hashing.py`, `coverage.py`, `content_digest.py`), `digest_cli.py` | Pydantic v2 AgentBOM schema, RFC 8785 JCS tool fingerprinting, SHA-256 file hashing, shared coverage logic, reproducible [content digests](reproducible-inventories.md) |
| **Policy & verification** | `policy.py`, `operator_policy.py`, `policy_export.py`, `signature_policy.py`, `discovery_policy.py`, `settings_precedence.py`, `validators/` (`completeness.py`, `integrity.py`, `risk.py`) | Checkout and signed operator policy resolution, Cedar/Rego export, signer/discovery policies, IDE settings precedence, `--project` reconciliation, integrity and risk gates |
| **Drift, graph & audit** | `diff/differ.py`, `instruction_diff.py`, `graph.py`, `lineage.py`, `trifecta.py`, `risk_classes.py`, `graph_view.py`, `graph_cli.py`, `security_graph.py`, `security_graph_cli.py`, `control_plane_audit.py`, `control_plane_cli.py` | Field-by-field inventory and instruction diffing, blast-radius and toxic capability flows, CSP-pinned offline HTML [graph view](graph-view.md), advisory/trace correlation, control-plane audits (`lineage.py` is a library helper unused by CLI commands) |
| **Exports, standards & imports** | `generators/`, `spdx_profiles.py`, `export_standard_cli.py`, `sbom_import.py`, `evidence_profile.py`, `sbom_cli.py`, `crosswalk.py`, `crosswalk_cli.py`, `minimum_elements.py`, `minimum_elements_cli.py`, `inventory_export.py`, `inventory_export_cli.py` | CycloneDX 1.7, SPDX 3.0.1, SARIF 2.1.0, VEX, lossless native recovery, foreign SBOM import, framework crosswalks, G7 minimum elements, ShadowScan approved lists |
| **Attestation, traces & advisories** | `attestation.py`, `attestation_cli.py`, `otlp.py`, `trace_evidence.py`, `runtime_bom_drift.py`, `trace_cli.py`, `advisories.py`, `offline_advisories.py`, `scan_advisories.py`, `vex_decisions.py`, `mcp_server.py`, `mcp_server_cli.py` | Ed25519 DSSE [inventory attestations](inventory-attestation.md), bounded OTLP/JSON and Kubernetes ML-BOM drift reconciliation, offline/OSV advisory matching, VEX decisions, offline read-only MCP query server |
| **Live & runtime layers** | `scanners/live_mcp.py`, `live/`, `runtime.py`, `runtime_validation.py`, `runtime_receipts.py` | Opt-in HTTPS MCP discovery, Linux PID-namespace pinned stdio launcher verification, signed runtime contracts, isolated schema-validation worker, hash-chained Merkle receipts |

## Trust boundaries

Every boundary classifies its primary guarantee using the four-tier taxonomy in [security model](security-model.md#control-tiers) (`Enforced`, `Bounded`, `Detected`, `Assumed`).

| Boundary | Crossing & trust posture | Control tier | Controls & test evidence | Failure behavior |
| --- | --- | --- | --- | --- |
| **Checkout filesystem** | Every file, directory, symlink, and name under scan root (**Hostile**) | **Bounded** / **Enforced** (POSIX `dir_fd`) | `dir_fd` + `O_NOFOLLOW` on every path segment; relative symlinks read only if resolving to a regular file/dir inside root; post-read inode identity check; fail-closed [collection limits](collection-limits.md); strict JSON (no duplicate keys/NaN) and YAML (no anchors/aliases/tags except bounded Compose merges); static parsers only; offline audit hook ([`test_confined_bounds.py`](../tests/test_confined_bounds.py), [`test_confined_links_and_variants.py`](../tests/test_confined_links_and_variants.py), [`test_modes.py`](../tests/test_modes.py)) | **Fail-closed:** Refused reads, symlink escapes, and exceeded limits record explicit gaps/failures and fail default gates; offline violations abort immediately (`BaseException`). |
| **Project policy** | `.nexus-symbiote.yaml` at scan or `--project` root (**Untrusted on external PRs**) | **Bounded** | Strict YAML schema (1 MiB / node cap, no anchors); tightenings apply automatically; relaxations withheld without `--accept-project-policy` and capped by `--operator-policy`; cannot enable live mode or raise limits ([`test_mixed_checkout_policy.py`](../tests/test_mixed_checkout_policy.py), [`test_policy.py`](../tests/test_policy.py)) | **Fail-closed:** Malformed, ambiguous, symlinked, or unreadable policy exits `1` (`4` with `--detailed-exit-codes`). |
| **Operator inputs** | CLI options, env vars, `--operator-policy`, signer/launch policies, binding key, trusted Ed25519 keys (**Trusted**) | **Bounded** / **Enforced** (DSSE signatures) | Signer, launch, and operator policies plus trusted public keys are refused inside the scanned project or any enclosing git tree; binding key never written to inventory ([`test_signature_policy.py`](../tests/test_signature_policy.py), [`test_enclosing_policy_authority.py`](../tests/test_enclosing_policy_authority.py)) | **Fail-closed:** Misplaced, group/world-writable, symlinked, hard-linked, or unsigned policy/key rejects execution before scanning. |
| **Supplied BOMs & artifacts** | Native AgentBOMs, ShadowScan reports, CycloneDX/SPDX exports, DSSE envelopes, OTLP traces (**Hostile**) | **Bounded** / **Enforced** (signatures & digests) | Regular-file non-symlink bounded reads (16 MiB inventory/ShadowScan, 64 MiB recovery/trace, 2 MiB attestation); format-version check; `--project` reconciliation against fresh scan; DSSE signature checked before payload parse; OTLP content attributes excluded ([`test_project_reconciliation.py`](../tests/test_project_reconciliation.py), [`test_attestation.py`](../tests/test_attestation.py)) | **Fail-closed:** Tampered digests, forged local provenance, invalid signatures, or oversized files fail validation (`exit 1`). |
| **Live network peers** | Remote MCP servers (`discover-mcp`) and OSV API (`advisories`) (**Hostile**) | **Bounded** | Opt-in `--live` only; HTTPS only to explicit `--allowed-origin` or `api.osv.dev`; DNS pinned to public IPs; no redirects or proxies; bounded responses; tools never invoked ([`test_modes.py`](../tests/test_modes.py)) | **Fail-closed:** Non-HTTPS, private/loopback IP resolution, redirects, or response overruns abort collection. |
| **Pinned stdio launchers** | Executables named in `verify-live` launch policy (**Trusted bytes, untrusted behavior**) | **Bounded** / **Assumed** (OS isolation) | SHA-256 verified on private staged copy; cleared env (default `PATH` only); private cwd; Linux PID-namespace (`unshare`) + `pidfd` `SIGKILL` teardown ([`test_verify_live_scope.py`](../tests/test_verify_live_scope.py)) | **Fail-closed:** Digest mismatch, non-Linux host, blocked user namespaces, or unconfirmed teardown fails (`isolation-unavailable` / `isolation-teardown-failed`). |
| **Runtime callers** | Tool calls, contracts, and approvals submitted to `ReferenceGateway` (**Hostile**) | **Enforced** (Ed25519 DSSE) / **Assumed** (bypass prevention) | Purpose-separated Ed25519 key rings, signer quorums, signed revocation trust statuses, supersession, SQLite rollback protection, one-use argument-bound approvals, isolated schema-validation worker ([`test_runtime_contracts.py`](../tests/test_runtime_contracts.py), [`test_runtime_receipts.py`](../tests/test_runtime_receipts.py)) | **Fail-closed:** Any signature, quorum, expiry, revocation, schema, or state-store failure denies the tool call. |
| **Outputs & viewers** | Terminal, CI logs, exported files, `graph` HTML, Markdown reports (**Output sink**) | **Bounded** | Untrusted strings neutralized and never start a line; Action wraps child output in random `stop-commands` token; atomic non-symlink writes; `graph.html` HTML-escapes all strings and pins one inline style/script via SHA-256 CSP ([`test_action_output_protocol.py`](../tests/test_action_output_protocol.py)) | **Fail-closed:** Symlinked or refused output targets abort with `OutputRefusedError` and fail the Action gate. |

All collected paths are stored relative to the scan root so inventories compare reproducibly across checkout locations. For evidence-level rules (`declared`, `observed`, `verified`, `reported`), see the [glossary](glossary.md) and [security model](security-model.md).

## Compromise and failure-mode matrix

| Failure or compromise scenario | System behavior | Blast radius & operator mitigation |
| --- | --- | --- |
| **Host lacks POSIX `dir_fd` / `O_NOFOLLOW` (e.g., Windows)** | **Fail-closed:** Every command (except `--help`/`--version`) exits `1` (`unsupported platform`) before reading files ([`test_platform_support.py`](../tests/test_platform_support.py)). | Zero reads attempted. Run the Linux [container image](container-image.md) instead. |
| **Collection limit exceeded (bytes, entries, depth)** | **Fail-closed:** Collector stops reading the over-limit surface, records an explicit gap naming the bound, and fails default gates. | Bounded memory/disk per run; limits do not bound wall-clock CPU time — always set CI `timeout-minutes`. |
| **Native `tree-sitter` parser memory-safety bug** | **Outside offline guard:** Native C code runs in-process with scanner privileges and can bypass Python audit hooks. | Runs with scanner UID/network access. Scan untrusted repositories in an unprivileged, `--network none` container ([operational guidance](operational-guidance.md)). |
| **Missing `NEXUS_SYMBIOTE_SOURCE_BINDING_KEY`** | **Fail-closed on drift:** Scan records low `completeness` findings; `diff --fail-on-alert` exits `1` with `medium` unbound-values alerts on every comparison. | Redacted value changes cannot pass `diff` silently. Provision a ≥32-char secret outside the checkout. |
| **PR edits `.nexus-symbiote.yaml` to raise thresholds** | **Fail-closed by default:** Relaxations are withheld unless `--accept-project-policy` is passed; GitHub Action passes `--no-project-policy`. | Zero impact when using Action or `--no-project-policy`. Protect `.github/` workflows via org rulesets so a PR cannot edit its own workflow. |
| **Sigstore trust root unavailable or corrupted** | **Fail-closed:** Offline Sigstore verification rejects signatures; model/discovery integrity stays `UNKNOWN` and `validate` fails. | Cannot forge a `VERIFIED` state offline. Pin `--trust-root` SHA-256 or use the Action's hash-locked trust root. |
| **SQLite runtime state store locked or corrupted** | **Fail-closed:** `ReferenceGateway` cannot confirm non-replay/non-rollback and denies tool execution. | Blocks mediated calls until state store recovers; never fails open to allow unverified execution. |
| **Unrecognized config file or dynamic indirection** | **Fail-open (out of collector scope):** No collector matches the surface; zero gap recorded; gates pass. | Blind spot for unsupported formats. Mitigate via code review and [known limitations](known-limitations.md) tracking. |

## Adding a collector

The collector universe in [`src/nexus_symbiote/scanner_catalog.py`](../src/nexus_symbiote/scanner_catalog.py) is **closed**. Completeness requires every built-in collector to succeed, so adding a collector is a breaking baseline change: older inventories lack its status and evaluate as `partial`.

Every new collector must:

1. Subclass `scanners/base.py:Scanner`, return a `ScanResult`, and perform all reads exclusively through `Scanner._collection` (so confined reader failures and gaps attach automatically).
2. Record recognized-but-uncollectable inputs as gaps (`surfaces_excluded`) and read/parse errors as failures (`scan_failures`) — never drop them silently.
3. Parse statically only (never execute, import, or load target files) and emit only root-relative paths.
4. Register in `scanner_catalog.py`, `scanners.ALL_SCANNERS`, the CLI registry, policy collector names, and the Action runner list — enforced in CI by [`tests/test_coverage_security.py`](../tests/test_coverage_security.py).
5. Ship adversarial tests covering oversized, malformed, deeply nested, symlinked, and log-injection inputs.

Follow the review contract in [CONTRIBUTING.md](../CONTRIBUTING.md#security-changes) for every collector or gate change.
