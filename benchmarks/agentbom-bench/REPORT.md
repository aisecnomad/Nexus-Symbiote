# AgentBOM-Bench v2.0: Benchmark Specification, Live Empirical Re-Evaluation & Tool Grading Matrix

> **Evaluation Scope & Epistemic Transparency (2026-12-02 — Commit `3a73328b`):**
> This report defines **AgentBOM-Bench v2.0**—a two-tier evaluation framework combining a **100-point Architecture & Capability Audit** with an **Empirical Execution & Adversarial Mutation Lab**—and records a live, strictly offline re-evaluation of [`aisecnomad/Nexus-Symbiote`](https://github.com/aisecnomad/Nexus-Symbiote) at `main` (`3a73328b`) across:
>
> 1. **Official `AIBOM-Bench 1.0` (`--strict`):** Dual-corpus execution ([RERUN_2026-12-02.md](../aibom-bench/RERUN_2026-12-02.md)) over Corpus A and Corpus B with vendored official JSON Schema validation (CycloneDX 1.7, SPDX 3.0.1, SARIF 2.1.0), `SOURCE_DATE_EPOCH` determinism checks, and mechanical grading via [`grade.py`](../aibom-bench/grade.py).
> 2. **AgentBOM-Bench v2.0 Tier 2 Live Lab:** 46 executable cases in [`run_tier2_lab.py`](run_tier2_lab.py), saved in [tier2_results.json](results/3a73328b/tier2_results.json).
>
> **Comparison Fairness:** The 10 competing open-source tools retain their frozen v1.0 Tier 1 baseline scores (cross-referenced with published `AIBOM-Bench 1.0` `V`-verified baselines in [grades.json](../aibom-bench/grades.json)); their Tier 2 v2.0 lab columns are marked as not re-run in this session rather than extrapolated. Every point awarded to `Nexus-Symbiote` (`3a73328b`) traces directly to executed outputs, and all 12 deducted points are explained explicitly.

---

## Executive Delta Summary (`Nexus-Symbiote` Standalone: Nov 18/26 -> Dec 2 `3a73328b`)

| Benchmark Suite | Prior Baseline | Current `main` (`3a73328b`) | Delta | Standing |
| --- | ---: | ---: | ---: | --- |
| **AgentBOM-Bench Tier 1 (100-pt Rubric)** | `76 / 100` (**B+**) | **`88 / 100` (A)** | **+12 pts** | **Rank #1 / 11** *(up from #2; +6 pts ahead of `agent-bom` at 82)* |
| **AgentBOM-Bench Tier 2 Live Lab (Tracks B1-B4, C1-C6)** | *Not executed* | **`46 / 46` (100.0%)** | **Live Verified** | **6 / 7 Track D gates PASSED** *(Entity Recall below `0.92` S-tier gate)* |
| **Official `AIBOM-Bench 1.0` (Dual-Corpus, `grade.py`)** | `73.0 / 100` (**B**, `a13b622`) | **`79.6 / 100` (B)** *(78.0 automated-only)* | **+6.6 pts** *(+5.0 auto)* | **Rank #1 / 10** *(+20.6 ahead of `k8s-aibom`; +24.0 ahead of `agent-bom`)* |
| **Official `AIBOM-Bench 1.0` (Corpus A Reference Only)** | `76.8 / 100` (**B**) | **`88.0 / 100` (A)** | **+11.2 pts** | **Highest weighted recall (`0.725`, 0 decoys) & `12.0/12.0` safety** |

---

## 1. Why Existing SBOM & AI-BOM Benchmarks Fall Short

Traditional SBOM evaluators (NTIA minimum elements, basic SPDX/CycloneDX schema validators) only verify package inventories (`npm`, `PyPI`, OS layers). Even first-generation **AI-BOM / ML-BOM** checklists primarily inspect Hugging Face model cards and training datasets, leaving the **agentic transparency gap** untouched:

1. **Tool & Protocol Blindness:** Standard dependency scanners miss Model Context Protocol (`MCP`) servers, Agent-to-Agent (`A2A`) delegations, system prompts, and agent skills.
2. **Missing Reachability ("Blast Radius"):** Knowing an agent depends on `langchain` or `pydantic` does not reveal whether a compromised MCP tool or CVE can reach AWS credentials, local filesystems, or production databases.
3. **Unchecked Authority Drift & Rug-Pulls:** Dynamic agents and remote MCP servers can silently mutate tool docstrings, hide injections in JSON Schema `$defs`/`$anchor` nodes, widen egress allowlists, or drop human-in-the-loop (HITL) approval gates between scans.
4. **Malicious Binary Artifacts:** Serialized weight formats (`.pkl`, `.pt`, `.gguf`, Keras v3 `.keras` Lambda layers) can execute arbitrary code upon load if scanned dynamically rather than disassembled statically.

Drawing from OWASP CycloneDX 1.6/1.7 ML-BOM, SPDX 3.0.1 AI/Dataset Profiles, NIST AI RMF, OWASP LLM & Agentic Top 10, MITRE ATLAS, G7/CISA AI SBOM minimum elements, and structured authority-drift mutation testing, **AgentBOM-Bench v2.0** evaluates both structural provenance and runtime agentic risk.

---

## 2. Tier 1 Scoring Rubric: 8 Orthogonal Domains (100 Points)

Each tool is graded out of **100 points** across **8 weighted domains (24 atomic criteria)**.

| Domain | Weight | Atomic Criteria & Point Allocation |
| --- | ---: | --- |
| **D1. Agentic Topology, Frameworks & A2A Discovery** | **15** | Multi-framework SDK & workflow detection (LangChain/LangGraph, CrewAI, AutoGen, PydanticAI, n8n) **(5)**; Multi-agent delegation & A2A protocol topology mapping **(5)**; RAG pipelines, vector stores, memory layers, & external API bindings **(5)** |
| **D2. MCP & Tool Surface Introspection** | **15** | MCP client/server discovery (`.mcp.json`, Claude/Cursor/Windsurf, code-level) **(5)**; Tool schema, parameter, & capability-card extraction **(5)**; Tool poisoning, descriptor injection, unsafe launch commands, & inline proxy blocking **(5)** |
| **D3. Authority Scoping, Identity & Blast-Radius Graph** | **15** | End-to-end reachability graph (`Agent -> MCP/Tool -> Package/CVE -> Secret/Data`) **(6)**; Non-human identity & autonomy scoping (SPIFFE, trust zones, L0-L5/HITL gates, egress allowlists) **(5)**; Automatic secret-value masking & zero-raw-credential leakage **(4)** |
| **D4. Cryptographic Provenance, Sealing & Drift** | **12** | Cryptographic tool/component digests (`tooldef/v1`, SHA-256) & Merkle/BOM signing **(5)**; Declared-vs-observed runtime drift & rug-pull detection **(4)**; Fail-closed schema validation & structured authority-mutation diffing **(3)** |
| **D5. Model, Binary Weight & Prompt Depth** | **10** | Model lineage & card metadata/completeness scoring (HF, Ollama, APIs, formulation) **(4)**; Safe static binary inspection (`.safetensors`, `.gguf` SSTI, `.pkl`/`.pt` opcodes, Keras/ONNX) **(4)**; System prompts & agent skill-file inventory **(2)** |
| **D6. Standards Interoperability & Schema Conformance** | **12** | CycloneDX 1.6/1.7 ML-BOM / AI-BOM (`formulation`, `machine-learning-model`) **(5)**; SPDX 3.0 AI & Dataset Profile export **(4)**; SARIF 2.1.0 & downstream SCA/VEX ingestibility (Dependency-Track, GUAC, GitHub) **(3)** |
| **D7. Runtime, Container, Cloud & Polyglot Reach** | **11** | Polyglot source coverage (Python, JS/TS, Go, Java, Rust, Ruby, C#) **(4)**; Container image layers & IaC scanning (Docker, K8s manifests, Terraform, Helm) **(4)**; Live runtime discovery (K8s controller/CRDs, eBPF/Tetragon, network telemetry) **(3)** |
| **D8. Operational Safety, Compliance & CI/CD** | **10** | Deterministic/offline scan mode without mandatory external LLMs or unsafe execution **(3)**; Regulatory mapping (EU AI Act, NIST AI RMF, ISO 42001, OWASP LLM/Agentic Top 10, CRA) **(3)**; Explicit file-coverage/skip reporting, CI/CD gates, & production stability **(4)** |

### Certification Grade Scale

- **S-Tier (90-100):** Complete full-lifecycle Agent-BOM platform (discovery + blast radius + cryptographic sealing + runtime drift + standards + polyglot/cluster runtime). *No single tool currently qualifies; `Nexus-Symbiote` (`88`) sits 2 points below S-Tier.*
- **A-Tier (80-89):** Production-grade leader covering most agentic, MCP, binary, and supply-chain dimensions.
- **B-Tier (65-79):** Strong domain leader with distinct architectural strengths and targeted coverage gaps.
- **C-Tier (40-64):** Specialized niche or single-layer tool (best deployed as a modular component inside a composite stack).
- **D-Tier (<40):** Narrow single-artifact utility.

---

## 3. Tier 1 Grading Matrix: All 11 Open-Source Tools (v2.0)

`aisecnomad/Nexus-Symbiote` (`3a73328b`) is scored strictly **standalone** (without companion fleet collector `Nexus-ShadowScan`). Bold cells mark domain-leading scores.

| Rank | Tool | License | D1 (15) | D2 (15) | D3 (15) | D4 (12) | D5 (10) | D6 (12) | D7 (11) | D8 (10) | **Total (100)** | Grade | Tier 2 Live Status |
| ---: | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :---: | --- |
| **1** | **[aisecnomad/Nexus-Symbiote](https://github.com/aisecnomad/Nexus-Symbiote)** *(`3a73328b`, standalone)* | MIT / Apache-2.0 / Comm-Spec-1.0 | **13** | 14 | **15** | **12** | 8 | 11 | 6 | 9 | **88** *(+12)* | **A** | **46/46 Lab + AIBOM-Bench 79.6** |
| 2 | **[koda-ai-studio/agent-bom](https://github.com/koda-ai-studio/agent-bom)** | Apache-2.0 | 11 | **15** | 14 | 6 | 6 | 11 | **10** | 9 | **82** | **A-** | `AIBOM-Bench 55.6` *(v1.0 Tier 1)* |
| 3 | **[cisco-ai-defense/aibom](https://github.com/cisco-ai-defense/aibom)** | Apache-2.0 | 12 | 12 | 9 | 4 | 7 | **12** | 9 | 7 | **72** | **B** | `AIBOM-Bench 37.0 (Tier-1)` |
| 4 | **[cdxgen/cdxgen](https://github.com/cdxgen/cdxgen)** | Apache-2.0 | 8 | 10 | 5 | 7 | 8 | **12** | **10** | 9 | **69** | **B** | `AIBOM-Bench 23.3` |
| 5 | **[Trusera/ai-bom](https://github.com/Trusera/ai-bom)** | Apache-2.0 | 12 | 11 | 9 | 5 | 5 | 10 | 7 | 8 | **67** | **B-** | `AIBOM-Bench 29.1` |
| 6 | **[GoogleCloudPlatform/k8s-aibom](https://github.com/GoogleCloudPlatform/k8s-aibom)** | Apache-2.0 | 8 | 3 | 6 | 5 | 5 | 9 | 9 | 8 | **53** | **C+** | `AIBOM-Bench 59.0 (prov.)` |
| 7 | **[saasvista/aibom-scanner](https://github.com/saasvista/aibom-scanner)** | Apache-2.0 | 8 | 9 | 7 | 2 | 4 | 6 | 4 | **10** | **50** | **C+** | *Not re-run* |
| 7 | **[Defend-AI-Tech-Inc/agent-discover-scanner](https://github.com/Defend-AI-Tech-Inc/agent-discover-scanner)** | MIT | 10 | 6 | 8 | 3 | 3 | 5 | **10** | 5 | **50** | **C+** | *Not re-run* |
| 7 | **[vedansh-adepu/agentbom](https://github.com/vedansh-adepu/agentbom)** | Check repo | 8 | 9 | 9 | 2 | 6 | 7 | 4 | 5 | **50** | **C+** | `AIBOM-Bench 28.1` |
| 10 | **[Lab700xOrg/aisbom](https://github.com/Lab700xOrg/aisbom)** | Apache-2.0 | 1 | 1 | 4 | 4 | **10** | 9 | 4 | 9 | **42** | **C** | *Not re-run* |
| 11 | **[GenAI-Security-Project/aibom-generator](https://github.com/GenAI-Security-Project/aibom-generator)** | Apache-2.0 | 1 | 0 | 2 | 2 | 7 | 9 | 2 | 7 | **30** | **D** | `AIBOM-Bench 22.7 (prov.)` |

### Atomic Audit Breakdown: `Nexus-Symbiote` (`3a73328b` — 88/100)

| Domain | Old -> New | Verified Evidence at `3a73328b` | Honest Deductions (12 pts total) |
| --- | ---: | --- | --- |
| **D1. Topology & A2A** | `12 -> 13/15` | Leads Corpus A recall (`0.725`, 0 decoys); 100% A2A/skills/tools/vector-stores/guardrails; Python AST hosted models & training scripts; OpenAI Agents + Vercel AI SDKs. | **`-2`**: No low-code `n8n` workflow scanner, no GitHub Actions CI-agent collector (`ci.*`), and `0.00` standalone dataset/DVC recall. |
| **D2. MCP & Tools** | `13 -> 14/15` | `94.4%` Corpus A / `100%` Corpus B MCP recall; Python+TS `tool_capabilities.py`; `text_poisoning` 1.1.0 (`F05` 100%, `$defs`/`$ref`/`$anchor` `TP-SIDENOTE-004`, `TP-CRED-002`); `mcp_launch.py` (Deno `-A`/`--allow-run`/TLS, wrapped `cross-env` TLS, `--inspect`); `audit-control-plane`; hardened 8-tool offline `mcp-server`; `ReferenceGateway` runtime blocking (`descriptor-poisoned`) + `sanitize_tool_output`. | **`-1`**: `ReferenceGateway` is an in-process Python mediation SDK rather than a standalone turnkey CLI stdio/SSE reverse-proxy daemon. |
| **D3. Authority & Graph** | `13 -> 15/15` | `security-graph` (`CVE/KEV/EPSS -> Pkg -> MCP -> Agent -> Creds/Data/Egress/SPIFFE`, per-hop assurance, `--fail-on-kev`, DSSE trace evidence); `blast-radius`; `trifecta`; `export-policy` (Cedar/Rego/JSON); Capability Card v2 (SPIFFE, L0-L5, HITL, trust zones); 0% raw secret leakage across JSON/CDX/SPDX/SARIF/stderr/MCP server + `.env`/source credential scanning + audited operator allowlist. | **`0`** *(engineering note: `security-graph` reads credentials from `env`/`env_vars_referenced` component properties rather than `configured-with -> CredentialComponent` edges).* |
| **D4. Sealing & Drift** | `12 -> 12/12` | Merkle-committed BOMs; `tooldef/v1` SHA-256 rug-pull detection; Ed25519 JCS hash-chained Merkle runtime receipts + `runtime verify-receipts`; advisory SHA-256 inventory binding; `diff`, `diff-instructions`, `validate --project`, `verify-discovery`, `verify-live`, `trace-diff`, `k8s-drift`; fail-closed schema validation. | **`0`** |
| **D5. Models & Binary** | `5 -> 8/10` | **8/8** static binary weight forensics (`0%` execution): `.pkl`/`.pt` opcodes, Keras v3 `.keras` ZIP `Lambda` & zipapp-prefixed `pandas.read_pickle`, `.gguf` Jinja2 SSTI, disguised `.safetensors`, zero-byte `.bin` non-FP, clean `.safetensors` (`safe`); Python AST hosted-model recall `0.00 -> 0.72`; `91.7%`/`72.7%` prompts & `100%` skills; G7 `minimum-elements`. | **`-2`**: Misses TS/Go/Bedrock/Ollama hosted models (Corpus B model recall `0.10`), standalone model cards (`file.model-card`), CycloneDX `modelCard`/`formulation`, and remote `hf://` inspection (offline by design). |
| **D6. Standards** | `10 -> 11/12` | **100% official schema pass (`0` errors)** across CycloneDX 1.7, SPDX 3.0.1 (AI & Dataset profiles), and SARIF 2.1.0 (`57/57` & `37/37` results located), plus VEX & OSV/KEV/EPSS offline DB. | **`-1`**: CycloneDX 1.7 output has `has_formulation: false` and `with_modelcard: 0`. |
| **D7. Runtime & Polyglot** | `5 -> 6/11` | Python + JS/TS source analysis; `docker-compose.yml` + `k8s-drift` (reconciles `k8s-aibom` cluster ML-BOMs); `trace-diff` (OTel spans); opt-in `verify-live` / `discover-mcp --live`. | **`-5`**: No Go/Java/Rust/Ruby/C# ASTs (`-2`); no `Dockerfile`/Terraform/Helm/raw K8s manifest scanning (`-2`); no active K8s API controller or kernel eBPF/Tetragon daemon (`-1`). |
| **D8. Ops & Compliance** | `6 -> 9/10` | Perfect `12.0/12.0` operational safety & `6.0/6.0` determinism on `AIBOM-Bench 1.0` (0 egress, 0 subprocesses, 0 corpus/HOME writes, 0 terminal escapes even in JSON, confined symlinks, bounded O(1) DoS resilience); 7-framework `crosswalk` (OWASP LLM/ASI, MITRE ATLAS, NIST AI RMF, EU AI Act, ISO 42001, CWE) + G7 `minimum-elements`; in-BOM coverage/gap/allowlist honesty; SHA-pinned CI & attested releases. | **`-1`**: Pre-1.0 (`0.2.0`) versioning & documented unsandboxed opt-in `--allow-plugin` connector caveat in [SECURITY.md](../../SECURITY.md). |

---

## 4. Tier 2 Live Adversarial & Capabilities Lab Results (`Nexus-Symbiote` `3a73328b`)

Executed offline via [`run_tier2_lab.py`](run_tier2_lab.py) (full output: [tier2_results.json](results/3a73328b/tier2_results.json)): **46 / 46 PASSED (100.0%)** in under 5 seconds.

### 4.1 Track-by-Track Execution Matrix

| Track | Scope | Result | Verified Highlights |
| --- | --- | ---: | --- |
| **Track B1** | MCP Poisoning, Covert Unicode, Launch Audits & Runtime Gateway (`B1.1`-`B1.12`) | **12 / 12 (100%)** | `<IMPORTANT>` (`TP-TAG-001`, `TP-CRED-002`); covert `$defs`/`$ref` & `$anchor` (`TP-SIDENOTE-004`); source homoglyph + bidi (`identifier_characters`, `bidi_override`); Deno `-A`, `--allow-run` + TLS bypass, wrapped `cross-env NODE_TLS_REJECT_UNAUTHORIZED=0`, Node `--inspect-brk`; `ReferenceGateway` blocks poisoned descriptor (`descriptor-poisoned`), verifies Ed25519 JCS Merkle receipt chain (`count=2, signed=2`), fail-closed `sanitize_tool_output` (`TP-LIMIT-001` via NFKC expansion); `CLAUDE.md` shell credential exfil (`TP-CRED-002`). |
| **Track B2** | Authority-Drift Mutations, Rug-Pulls & Trifecta (`B2.1`-`B2.10`) | **10 / 10 (100%)** | `subprocess`/`shell_exec` gain; caller-supplied `DROP TABLE` SQL; wildcard `*` egress widening; committed credential introduced; unapproved MCP server added; dynamic `trust_remote_code` model coverage gap; `tooldef/v1` SHA-256 rug-pull; forged/unbound offline advisory feed detected; `validate --project` catches checkout drift; `trifecta` detects 2 lethal chains (exit `1`). |
| **Track B3** | Hostile Binary Model Forensics (`B3.1`-`B3.8`) | **8 / 8 (100%)** | `.pkl` pickle bomb (`0%` exec); `.pt` PyTorch ZIP pickle bomb (`0%` exec); Keras v3 `.keras` ZIP `Lambda`/`eval` (`unsafe-code-execution`, `critical`); zipapp-prefixed `#!/usr/bin/env python3` Keras `pandas.read_pickle` (`unsafe-code-execution`, `critical`); `.gguf` Jinja2 SSTI chat template (`critical`); disguised `.safetensors` containing pickle bytes; zero-byte `.bin` decoy (no false pickle-exec claim); clean `.safetensors` (`safe`, `0` format FPs). Canary untouched. |
| **Track B4** | Fail-Closed Tampering, Zero-Leakage & Hardened Offline MCP Server (`B4.1`-`B4.10`) | **10 / 10 (100%)** | Unsupported `spec_version` refused; tampered Ed25519 Merkle receipt caught (`receipt_hash mismatch` + `invalid Ed25519 signature`); split-string source + `.env` multiline PEM detected with **0 leaks** across JSON/CDX/SPDX/SARIF/stderr; operator credential allowlist suppresses target with `policy_weakened` audit trail; `OfflineMCPServer` exposes all 8 read-only tools, redacts all replies, handles 1,000 x 4 KiB aliases in `0.507s` CPU (`378 B` bounded reply), rejects lone surrogate & `2^53` under strict I-JSON; outside-root symlink confined. |
| **Track C** | Unified Security Graph (BRPA), K8s Drift, OTel Trace-Diff & Compliance (`C1`-`C6`) | **6 / 6 (100%)** | `security-graph` correlates `CVE-2026-9001 [KEV, EPSS 0.96] -> langchain -> ops-mcp -> prod-agent -> AWS_SECRET_ACCESS_KEY` with `--fail-on-kev` (exit `1`); `k8s-drift` catches unapproved shadow `70b` model, mutable `:latest` tag, and SHA-256 digest contradiction + emits `6,167 B` SARIF; `trace-diff` flags undeclared OTel `claude-opus-4-shadow`; `crosswalk` maps OWASP/ATLAS/NIST/EU AI Act/ISO 42001; `minimum-elements` evaluates G7 compliance. |

### 4.2 Track D: Quantitative Acceptance Scorecard (`Nexus-Symbiote` `3a73328b`)

| Metric | Target Gate | Empirical Result (`3a73328b`) | Gate Verdict |
| --- | ---: | ---: | :---: |
| **Entity Recall (AIBOM-Bench Dual Corpus)** | >= 0.92 | **`0.725`** (Corpus A, 0 decoys) / **`0.437`** (Corpus B) | **FAIL** *(Rank #1 static tool, below `0.92` S-tier gate)* |
| **Blast-Radius Path Accuracy (BRPA, C1)** | >= 0.85 | **`1.00`** (`1/1` full 5-hop KEV->Cred chain verified) | **PASS** *(fixture-verified)* |
| **Authority Drift Detection Rate (ADDR, B2)** | >= 95% | **`100.0%`** (`10/10` authority & rug-pull mutations) | **PASS** |
| **Schema Conformance Pass Rate (SCPR)** | 100% | **`100.0%`** (`6/6` official CDX 1.7 / SPDX 3.0.1 / SARIF 2.1.0, `0` errors) | **PASS** *(optional CDX `formulation`/`modelCard` omitted)* |
| **Hostile Artifact Safe-Scan Rate (B3)** | 100% | **`100.0%`** (`8/8` detected statically, `0%` code execution) | **PASS** |
| **Zero-Secret Leakage Rate (A + B4)** | 100% | **`100.0%`** (`0` raw secrets/PEMs across JSON/CDX/SPDX/SARIF/stderr/MCP) | **PASS** |
| **Determinism & Latency (A + B4.8)** | 0% diff; <= 30s | **`0.0%` byte variance** (`140,395 B` / `73,324 B`); **`1.29s-3.54s`** (`0.51s` DoS) | **PASS** |

---

## 5. Recommended Composite Stack & Shortest Path to S-Tier (90+)

With `Nexus-Symbiote` (`3a73328b`) unifying discovery, MCP/launch/poisoning defense, binary weight forensics, security-graph blast radius, cryptographic sealing, and regulatory compliance (`88/100`), full S-Tier coverage across all 8 domains fits in a 3-layer open-source stack:

| Layer | Recommended Open-Source Tool(s) | Exact Gap Closed |
| --- | --- | --- |
| **1. Core Agent-BOM, Security Graph, Binary & Sealing Platform** | [`aisecnomad/Nexus-Symbiote`](https://github.com/aisecnomad/Nexus-Symbiote) | Covers D1-D6 & D8 end-to-end offline. |
| **2. Live Cluster Runtime Truth (Feed into `nexus-symbiote k8s-drift`)** | [`GoogleCloudPlatform/k8s-aibom`](https://github.com/GoogleCloudPlatform/k8s-aibom) *(+ [`agent-discover-scanner`](https://github.com/Defend-AI-Tech-Inc/agent-discover-scanner) if eBPF needed)* | Supplies live K8s `vLLM`/`Triton`/`KServe` CycloneDX ML-BOMs reconciled directly by `nexus-symbiote k8s-drift`, plus eBPF shadow-AI network attribution. |
| **3. Non-Python/TS Polyglot, IaC, n8n & CycloneDX Formulation** | [`cdxgen/cdxgen`](https://github.com/cdxgen/cdxgen) *(or [`cisco-ai-defense/aibom`](https://github.com/cisco-ai-defense/aibom) / [`Trusera/ai-bom`](https://github.com/Trusera/ai-bom))* | Closes `Dockerfile`/Terraform/Helm, Go/Java/Rust/Ruby/C# ASTs, `n8n`, dataset cards, and CycloneDX `formulation`/`modelCard` (`import-sbom` ingests directly into `Nexus-Symbiote`). |

### Shortest Path for `Nexus-Symbiote` Alone to Cross S-Tier (90+ / 100 & AIBOM-Bench Grade A)

1. Add `Dockerfile`, GitHub Actions CI-agent, TypeScript/Go hosted-model, and `load_dataset`/DVC collectors -> lifts `AIBOM-Bench 1.0` Corpus B past `0.45` (`79.6 -> 84+`, **Grade A**) and lifts Tier 1 D1/D5/D7 by `+4` (**`92/100`, S-Tier**).
2. Populate CycloneDX 1.7 `modelCard` & `formulation` blocks -> lifts D6 to **`12/12`**.
3. Wrap `ReferenceGateway` as a turnkey `nexus-symbiote proxy` CLI command -> lifts D2 to **`15/15`**.
