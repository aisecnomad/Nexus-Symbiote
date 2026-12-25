# Glossary

Canonical terminology across Nexus SymBiote `v0.3.0`. Where code, CLI flags, or external standards use a different name for the same concept, the entry maps it explicitly.

## The document

### AgentBOM

The Agent Bill of Materials written by Nexus SymBiote: an agent's components, relationships, findings, and coverage claims. The native representation is JSON (`spec_version` `1.2.0`; [schemas](../schemas/README.md)); CycloneDX 1.7, SPDX 3.0.1, SARIF 2.1.0, and VEX are projections derived from it.

### AIBOM

The code and CLI alias for AgentBOM: the `AIBOM` class, `AIBOM_PATH` arguments, schema file `nexus-symbiote-aibom-1.0.schema.json`, and the Action's `aibom-path` output. Unlike tools that scope "AIBOM" to models and datasets only, here it is the exact same document as AgentBOM.

### Inventory, snapshot

An **inventory** is an AgentBOM (or the components it records). A **snapshot** is an inventory saved at one point in time for later comparison with `diff`.

### Content digest

The SHA-256 of an inventory's RFC 8785 canonical JSON with collection-event metadata stripped (serial number, collection timestamps, and import source paths). Identical content collected at different times or checkout paths yields the same content digest, printed by `digest` under profile `nexus-symbiote/inventory-content/v1` ([reproducible inventories](reproducible-inventories.md#the-content-digest)). Equal digests prove identical content, never producer identity. The inventory's serial number is the UUIDv5 derived from this digest ([serial number](reproducible-inventories.md#the-serial-number)).

### Component

One inventory record: `agent`, `mcp-server`, `mcp-client`, `tool`, `model`, `prompt`, `guardrail`, `memory-store`, `rag-source`, `data-source`, `registry-entry`, `skill`, `a2a-client`, `a2a-server`, `ide-agent`, `verified-extension`, or `credential` (`ComponentType` in `core/enums.py`). Note: `verified-extension` names the record kind (an agent extension) — it never implies the extension was cryptographically verified.

### Credential

A `credential` component records an authentication secret referenced by another component (environment variable, workflow secret label, or literal parameter). It records only the name and whether a literal value is committed in the checkout — never the secret value or its hash (records containing token-shaped values are rejected). A committed value emits a `high` `credential_exposure` finding; an `acts-as-identity` edge connects the using component.

## Collection and coverage

### Collector, scanner

A static module that inspects one declaration surface. Docs use **collector**; code and CLI use **scanner** (`--scanner`, `scanners/`, `scanner_status`). As of `v0.3.0`, the closed built-in set has nine collectors: `mcp`, `model`, `prompt`, `rag`, `registry`, `a2a`, `ide_agents`, `shadowscan`, and `source`.

### Coverage gap

A recognized input a collector cannot collect — such as an unsupported declaration form or an extra policy `exclude_paths` match. Gaps record in `surfaces_excluded`, set collector status to `partial`, and fail default gates. Unrecognized surfaces produce no gap ([known limitations](known-limitations.md)).

### Scan failure

A read, parse, or [collection-limit](collection-limits.md) error that aborted collection of a file or collector (also called a collection failure). Failures record in `scan_failures`, set collector status to `failed`, and fail default gates.

### Coverage words

Each layer reports coverage with distinct vocabulary:

| Layer / command | Values |
| --- | --- |
| **Single collector (`scanner_status`)** | `complete`, `partial` (gap recorded), `failed` (error recorded), `unknown` (did not run) |
| **`validate` (`completeness.coverage_status`)** | `complete`, `partial`, `unknown` (check `status` is `pass` or `fail`) |
| **`risk` (`coverage_status`)** | `reported` (complete coverage of non-empty inventory), `partial`, `unknown` |
| **CycloneDX, SPDX, SARIF exports** | `incomplete`, or `unknown` (`noAssertion` in SPDX) — never `complete` |
| **`advisories`** | `complete`, `partial`, `none` |
| **`crosswalk` (`coverage_status`)** | Same vocabulary as `risk` |
| **`graph` (`coverage`)** | `status`: export vocabulary (`incomplete` / `unknown`); `collection`: `validate` vocabulary |

Two commands use `coverage` for domain-specific counts: `minimum-elements` counts G7 CycloneDX fields (`present` / `assessable` + `percent`), and `trace-diff` counts trace files and spans read.

## Evidence

### Declared, observed, verified

The `assurance_level` of a component or claim records how it was established:

- **Declared:** Asserted by a file, manifest, supplier, or imported report.
- **Observed:** Directly measured by a named collector from bytes in a stated scope (e.g., weight SHA-256 or static tool fingerprint).
- **Verified:** Confirmed by an operator-policy cryptographic or pin check (e.g., Sigstore signature or SHA-256 pin in `--signature-policy`).

Static collection never elevates a component to `verified`, and supplied `verified` labels are rejected during `--project` reconciliation. The [security model](security-model.md) adds two runtime states beyond assurance levels: **approved configuration** (signed runtime approval) and **mediated execution** (gateway decision).

### Reported

Telemetry emitted by the agent itself. `trace-diff` tags tools, models, agents, and MCP endpoints seen in OpenTelemetry traces as `reported`. Because instrumentation can omit, sample, or forge spans, `reported` evidence never raises assurance and missing spans prove nothing ([trace evidence](trace-evidence.md#trust-model-reported-not-observed)).

### Trust tier

Provenance standing of a component: `internal-verified` > `internal-unverified` > `third-party-signed` > `third-party-unsigned` > `untrusted-public` > `unknown`. Collectors record only what evidence supports (e.g., `third-party-signed` when a model passes `--signature-policy`). In a supplied inventory, trust tier is an unverified claim; `diff` alerts `medium` if a tier rises without supporting verification.

### Binding key

`NEXUS_SYMBIOTE_SOURCE_BINDING_KEY` — an operator-held secret of at least 32 characters, kept outside the checkout and never written into any inventory.

- **With the key:** Scans compute keyed HMACs over redacted MCP launch values, A2A/RAG URL paths and tenants, withheld-hash prompt imports, and redacted IDE settings values (`.codex/config.toml`, `.cursor/cli.json`, Antigravity, xAI, Copilot, Claude settings) so `diff` and `validate --project` detect value-only edits without exporting secrets.
- **Without the key:** Only unkeyed structural digests (preserving URL hosts even when adjacent to shell operators or chained schemes) are recorded. Every record with unbound values attaches a low `completeness` finding naming the key, causing `diff --fail-on-alert` to fail closed with a `medium` unbound-values alert on every comparison so redacted edits cannot pass silently ([source binding](verification-source-binding.md)).

Use the same key for a baseline and every scan compared against it.

### Inventory attestation

An Ed25519-signed DSSE envelope over an in-toto Statement v1 produced by `attest`, binding a file's SHA-256 (and native inventory content digest) to a `purpose` (`generated`, `reviewed`, or `policy`). `verify-attestation` checks it against out-of-checkout trusted keys. It authenticates exact bytes/content for a stated purpose at signer clock time — never accuracy, completeness, safety, or newest-baseline freshness ([inventory attestation](inventory-attestation.md#what-an-attestation-establishes)).

### Supplied inventory, reconciliation

A supplied inventory is any AgentBOM passed to a command rather than freshly scanned. With `--project`, `validate` and `risk` re-scan the checkout and reconcile both, setting `assessment_basis` to `project-reconciled`, `project-reconciled-with-supplier-claims`, or `project-reconciliation-failed` (`validate` emits `project-not-reconciled` if completeness is disabled). Without `--project`, `assessment_basis` is `supplied-bom` (`supplied-claims` in completeness output): only the file's internal claims were checked.

## Gates and policy

### Finding, alert, issue

- **Finding (risk):** Categorized observation on a single component ([finding catalog](finding-catalog.md)).
- **Alert:** Change between two snapshots rated `medium` or higher by `diff` ([drift gate](drift-gate.md#what-the-alerts-mean)).
- **Issue:** Completeness or integrity violation reported by `validate`.

### Severity

Impact rating for findings and `diff` alerts: `critical` > `high` > `medium` > `low` > `info`.

### Risk level

Aggregate label printed beside the risk score (e.g., `Risk Score: 41.0 (high)`):

| Risk level | Condition |
| --- | --- |
| `critical` | Any `critical` finding, or score ≥ `fail_threshold` |
| `high` | Score ≥ `warn_threshold` (`25.0` default) and < `fail_threshold` |
| `moderate` | Score > `0` and < `warn_threshold` |
| `clean` | Score `0` with reported coverage |
| `unknown` | No findings with un-reported coverage, or `--project` reconciliation failed |

A `high` risk level can still pass the gate when below `fail_threshold` (e.g., the demo agent scores `41.0` against default threshold `50.0`).

### Gate

A fail-closed check that exits `1` on failure: the scan gate (`scan`, `baseline`), completeness and integrity gates (`validate`), risk gate (`risk`), drift gate (`diff --fail-on-alert`), trace gate (`trace-diff`, disabled with `--fail-on none`), and G7 coverage gate (`minimum-elements --fail-under`). The GitHub Action reports `collection`, `completeness`, `integrity`, `risk`, and `drift`. Default gates fail closed on incomplete or unknown coverage; `diff` fails on coverage regressions.

### Baseline, candidate

A **baseline** is a reviewed snapshot against which later **candidate** snapshots are compared by `diff`. `baseline` writes output only when both the active policy and the built-in policy pass. Because baselines are unsigned by default and `diff` checks no signature, trust depends on staging baselines from a protected branch or verifying an [inventory attestation](#inventory-attestation) first ([trust anchor](drift-gate.md#the-trust-anchor-is-the-baseline)).

### Policy kinds

| Policy | Owner & location | Effect |
| --- | --- | --- |
| **Built-in policy** | Release defaults (`--no-project-policy`) | Default gates across all 9 collectors. |
| **Signed operator policy** | Operator, outside checkout and enclosing Git trees (`--operator-policy`) | Non-weakening gate floor verified via Ed25519 DSSE (`purpose: policy`) unless `--allow-unsigned-operator-policy` is set; checkout policies may only narrow it ([policy reference](policy-reference.md)). |
| **Project policy** | Checkout (`.nexus-symbiote.yaml` / `.yml`) | Selects collectors, exclusions, gates, and output. Tightenings apply automatically; relaxations require `--accept-project-policy` (bounded by any operator policy) and log in `policy_weakened` ([policy reference](policy-reference.md)). |
| **Signer policy** | Operator, outside checkout (`--signature-policy`) | Sigstore signers or SHA-256 pins verifying model weights and ShadowScan reports ([signer policy](cli-reference.md#signer-policy)). |
| **Launch policy** | Operator, outside checkout and enclosing Git trees (`--launch-policy`) | Absolute paths and SHA-256 pins for stdio MCP launchers started by `verify-live` ([launch policy](cli-reference.md#launch-policy)). |

Collection limits (`--limit`) and the binding key are operator runtime settings, never checkout policies. Runtime contracts and `ReferenceGateway` rules live in [runtime contract reference](runtime-contract-reference.md).

## Reports and views

### Risk class, exposure path

A **risk class** (`code-exec`, `write-capable`, `exfil-capable`, `network-egress`, `secret-access`) projects recorded capability fields for display in `graph` without mutating the inventory; unclassified means unknown, not safe. An **exposure path** is the shortest recorded chain from an agent or IDE agent to a sensitive risk class (`code-exec`, `write-capable`, `exfil-capable`, `secret-access`) or a `high`/`critical` finding — indicating potential reach, not proven runtime exploitability ([graph view](graph-view.md#risk-classes)).

### Framework crosswalk, reference

The mapping from finding categories to OWASP Top 10 for LLM Applications (2025/2026), OWASP Top 10 for Agentic Applications, MITRE ATLAS, NIST AI RMF, EU AI Act, ISO/IEC 42001, and CWE. A **reference** denotes a relevant precondition or evidence link — never a confirmed attack, control failure, or legal compliance verdict. Drives SARIF rule tags and `crosswalk` reports ([framework crosswalk](framework-crosswalk.md#what-a-reference-means)).

### Minimum element

One of the 50 elements in the G7 *"Software Bill of Materials for AI – Minimum Elements"* (12 May 2026). `minimum-elements` evaluates each element on a CycloneDX export (`present`, `missing`, `explicit unknown`, `needs producer input`, or `not applicable`) with its denominator. Coverage measurement is not compliance, and `present` means recorded, not verified ([G7 minimum elements](minimum-elements.md#how-each-element-is-evaluated)).
