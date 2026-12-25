# Nexus SymBiote documentation

Every page answers one question: **why** Nexus SymBiote enforces a boundary, **what** exact fields and limits it produces, or **how** to deploy, gate, upgrade, and release it.

> **Version scope:** Documentation on `main` describes `v0.3.0` (Alpha). Review [known limitations](known-limitations.md) and [what results do and do not establish](security-model.md#what-results-do-and-do-not-establish) before using outputs in approval decisions.

## Start by role

| If you are… | Start here |
| --- | --- |
| **Evaluating in 60 seconds** | [README quick start](../README.md#quick-start) · [Offline demo walkthrough](../examples/README.md) |
| **Scanning a real repository** | [Scanning a public agent](tutorials/scanning-a-public-agent.md) · [Glossary](glossary.md) |
| **Reviewing security & threat posture** | [Security model](security-model.md) · [Architecture](architecture.md) · [Threat model](threat-model.md) · [Known limitations](known-limitations.md) |
| **Deploying in CI or production** | [Operational guidance](operational-guidance.md) · [GitHub Action](github-action.md) · [Gate drift in CI](drift-gate.md) · [Container image](container-image.md) |
| **Writing or auditing policies** | [Policy reference](policy-reference.md) · [Finding catalog](finding-catalog.md) · [Credential allowlist](credential-allowlist.md) |
| **Contributing or releasing** | [Contributing](../CONTRIBUTING.md) · [Releasing](releasing.md) · [Repository controls](repository-controls.md) |

**Sections:** [Why: principles and trust model](#why-principles-and-trust-model) · [What: formats, collectors and contracts](#what-formats-collectors-and-contracts) · [How: guides](#how-guides) · [Project records](#project-records)

## Why: principles and trust model

Read these pages — together with [known limitations](known-limitations.md) — before wiring gates into merge or release decisions.

| Page | Answers |
| --- | --- |
| [Security model](security-model.md) | [Design principles](security-model.md#design-principles); four trust states (`declared`, `observed`, `approved`, `mediated`); control tiers; [what results do and do not establish](security-model.md#what-results-do-and-do-not-establish); false-positive and false-negative classes |
| [Architecture](architecture.md) | Pipeline, module map, trust boundaries, failure modes, and how to add a collector |
| [Threat model](threat-model.md) | Protected assets, adversaries, STRIDE threat-to-control matrix, and residual risk |
| [Offline and live modes](offline-and-live-modes.md#why) | Why every command runs offline by default and how the audit-hook tripwire fails closed |
| [Security policy](../SECURITY.md) | Vulnerability reporting, supported versions, security boundaries, platform support, and key limits |
| [Governance](../GOVERNANCE.md) | Decision ownership, single-maintainer continuity risk, and active repository controls |

## What: formats, collectors and contracts

Exact schemas, CLI flags, bounds, and reconciliation rules.

| Page | Covers |
| --- | --- |
| [CLI reference](cli-reference.md) | Every command, flag, exit code, and file format (kept in sync with the CLI by test) |
| [Collector reference](collectors.md) | Every path each of the 9 built-in collectors reads (kept in sync by test) and `ide_agents` settings coverage |
| [Glossary](glossary.md) | Canonical definitions: `AgentBOM`, content digest, collectors, assurance levels, gates, policies, risk classes |
| [Finding catalog](finding-catalog.md) | Every finding category: severity, emitting collector, meaning, remediation, and gate effect |
| [Known limitations](known-limitations.md) | Surface-by-surface catalog of what collectors, gates, exports, and integrations do not cover |
| [Policy reference](policy-reference.md) | `.nexus-symbiote.yaml` and signed `--operator-policy` precedence, settings, fingerprint-bound suppressions, and `policy_weakened` |
| [Credential allowlist](credential-allowlist.md) | The only mechanism to suppress vendor-shaped credential findings: fingerprint or path glob, reason, and audit trail |
| [Collection limits](collection-limits.md) | Every fail-closed size/count bound, its default, failure behavior, and `--limit` overrides |
| [AgentBOM schemas](../schemas/README.md) | Native AgentBOM, `agent.yaml`, and deployment-profile JSON Schemas |
| [Agent manifest](agent-manifest.md) | Optional `agent.yaml`: fields, inventory additions, failure modes, and trust limits |
| [Standard exports](standard-exports.md) | CycloneDX 1.7, SPDX 3.0.1, SARIF 2.1.0, and VEX projections, digest-bound recovery, and SARIF rule catalog |
| [G7 AI SBOM minimum elements](minimum-elements.md) | Evaluation of the 50 G7 elements on CycloneDX exports (coverage measurement, not compliance) |
| [Framework crosswalk](framework-crosswalk.md) | OWASP, MITRE ATLAS, NIST AI RMF, EU AI Act, ISO/IEC 42001, and CWE mappings per finding category |
| [Reproducible inventories](reproducible-inventories.md) | Determinism rules, content digest vs. serial number, and `SOURCE_DATE_EPOCH` |
| [Graph view](graph-view.md) | Exposure-path ranking, risk-class derivation, and CSP-pinned safe HTML rendering |
| [Source binding](verification-source-binding.md) | How MCP, A2A, RAG, and IDE settings bind to source files and reconcile under `--project` |
| [TypeScript inventory](typescript-inventory.md) | Static `tree-sitter` collection of MCP tool registrations in JS/TS: supported SDK forms and gaps |
| [Model integrity](model-integrity.md) | Weight digest binding, format inspection, SafeTensors header checks, and operator signature policy |
| [Registry collector](registry-collector.md) | AI package catalog, lockfile integrity, container digests, and registry redirects |
| [Lockfile evidence](npm-lockfile-evidence.md) | Evidence extracted from npm, pnpm, Yarn, uv, and Poetry lockfiles |
| [Deployment evidence](deployment-evidence.md) | Optional deployment profile and scoped authority claims |
| [Runtime contract reference](runtime-contract-reference.md) | Signed runtime contracts: Ed25519 DSSE envelopes, quorums, revocation, rollback protection, and receipt chains |
| [Security regression corpus](../benchmarks/README.md) | Committed security regression fixtures enforced in CI and what passing them does not prove |
| [Inventory regression corpus](../benchmarks/inventory/README.md) | Labeled MCP tool-inventory benchmark cases with explicit uncertainty bounds |

## How: guides

### Use it

| Guide | When you need to |
| --- | --- |
| [Examples walkthrough](../examples/README.md) | Run scan, validate, risk, export, diff, ShadowScan import, and trace-diff offline on the bundled demo |
| [Scanning a public agent](tutorials/scanning-a-public-agent.md) | Run the full workflow end-to-end on a third-party repository through CI wiring |
| [Operational guidance](operational-guidance.md) | Deploy inside documented security guarantees: sandboxing, timeouts, key placement, and attestations |
| [GitHub Action](github-action.md) | Wire the pinned Action, configure gates, and supply out-of-workspace signer policies or allowlists |
| [Container image](container-image.md) | Verify published image attestations, run offline with `--network none`, or build locally |
| [Gate drift in CI](drift-gate.md) | Protect baselines from PR tampering, bind redacted values, and interpret drift alerts |
| [Inventory attestation](inventory-attestation.md) | Sign and verify inventories with operator-held Ed25519 DSSE envelopes |
| [Trace evidence](trace-evidence.md) | Reconcile declared inventories with OpenTelemetry spans (`reported` evidence) |
| [Offline and live modes](offline-and-live-modes.md#how) | Opt into `discover-mcp`, `advisories`, or `verify-live` safely |
| [ShadowScan integration](shadowscan-integration.md) | Import and cryptographically verify Nexus-ShadowScan discovery reports |
| [Approve agents for ShadowScan reconciliation](shadowscan-inventory-export.md) | Export a reviewed repository agent as an approved simple-list inventory |
| [Runtime assurance](runtime-assurance.md) | Sign snapshots and approvals and mediate tool calls through `ReferenceGateway` |

### Upgrade existing inventories

| Guide | When you need to |
| --- | --- |
| [Tool fingerprint migration](fingerprint-migration.md) | Re-collect tool definitions hashed by an older serializer |
| [Security defaults migration](security-defaults-migration.md) | Handle security fields that now record `unknown` instead of invented defaults |
| [Upgrade existing snapshots](verification-source-binding.md#upgrade-existing-snapshots) | Re-collect MCP snapshots created before source binding |

### Contribute, operate and release

| Guide | When you need to |
| --- | --- |
| [Contributing](../CONTRIBUTING.md) | Install the hash-locked dev environment and meet the security review contract |
| [Repository controls](repository-controls.md) | Verify branch protection, `Verified CI`, and release preflight controls |
| [Releasing](releasing.md) | Build, attest, rehearse on TestPyPI, and publish a release |
| [Support](../SUPPORT.md) | Troubleshoot collection, import, and validation failures |
| [Labels](labels.md) | Pull-request label definitions and requirements |

## Project records

| Record | Contents |
| --- | --- |
| [Changelog](../CHANGELOG.md) | Release history and breaking-change migration notes (including v0.2.0 → v0.3.0) |
| [Decisions](decisions.md) | Where architectural decisions live and how to propose or revise one |
| [Roadmap](../ROADMAP.md) | Release train (`0.2.0`–`1.4`), non-negotiable invariants, and recorded non-goals |

Documentation follows the same review bar as code. CI verifies every local link, absolute self-link, and heading anchor offline via `scripts/check_repository_hygiene.py` (`make hygiene`).
