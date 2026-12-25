# Security model

An inventory that mixes supplier claims with verified measurements turns a bill of materials into a false sense of security. As of `v0.3.0`, Nexus SymBiote separates every component, digest, and decision across four distinct trust states and classifies every control by the strength of its guarantee.

- [Four trust states](#four-trust-states)
- [Control tiers](#control-tiers)
- [Design principles](#design-principles)
- [Reconciling supplier inventories against a checkout](#reconciling-supplier-inventories-against-a-checkout)
- [Known false-positive and false-negative classes](#known-false-positive-and-false-negative-classes)
- [What results do and do not establish](#what-results-do-and-do-not-establish)

## Four trust states

| State | Meaning | Never implies |
| --- | --- | --- |
| **Declared composition** | A repository, supplier, manifest, or imported report claims a component is used. | That the component exists, matches its description, or was verified locally. |
| **Observed composition** | A named collector directly measured bytes (weight, instruction, skill, or static tool-descriptor digest) within a stated scope. | That the bytes are benign, signed by a trusted party, or executed at runtime. |
| **Approved configuration** | An authorized approver accepted a specific configuration, baseline, or capability scope. | That runtime execution actually stays inside the approved scope. |
| **Mediated execution** | An enforcement adapter verified a runtime action against trusted policy and one-use approval before execution. | That unmediated bypass paths do not exist outside the adapter. |

**Core evidence invariants:**

- Every component records `assurance_level` (`observed` vs. `declared`); locally collected components also attach a `repository_presence` claim naming the emitting collector.
- Imports (Nexus-ShadowScan reports, foreign CycloneDX/SPDX BOMs, A2A Agent Cards, IDE settings, extension manifests) stay `declared` until independently verified — an inventory entry never grants permission or proves benign behavior.
- Collectors record coverage gaps, denied reads, unsupported declarations, exclusions, and failures explicitly (`unknown` never collapses to verified absence; completely unrecognized surfaces are listed in [known limitations](known-limitations.md)).
- Secrets are recorded as references, never values; raw prompts, retrieved documents, and tool arguments/results are excluded by default.

## Control tiers

Every security control across the Nexus SymBiote documentation is classified into one of four tiers:

| Tier | Definition | Example in Nexus SymBiote (`v0.3.0`) |
| --- | --- | --- |
| **Enforced** | Cryptographic or deterministic check; bypass requires breaking a cryptographic primitive or compromising the TCB. | Ed25519 DSSE envelope verification, Sigstore/SHA-256 weight pins, POSIX `dir_fd` + `O_NOFOLLOW` confinement, keyed HMAC value binding. |
| **Bounded** | Structural or architectural control; constrains blast radius within stated deployment invariants and supported input forms. | 9 static collectors, `--project` reconciliation, `--no-project-policy`, in-process offline audit hook, fail-closed collection limits. |
| **Detected** | Heuristic or probabilistic signal; assumes false negatives and adversarial evasion; never a standalone permit gate. | Pickle/chat-template prefix sniffing, Unicode/hidden-markup rules, static hook-command scoring, free-text credential pattern redaction. |
| **Assumed** | Environmental prerequisite owned by the operator or platform outside Nexus SymBiote's trust boundary. | OS/container network isolation (`--network none`), `fs.protected_hardlinks=1`, CI job timeouts, `.github/` workflow branch protection, unmediated runtime bypass prevention. |

## Design principles

1. **Never executes what it inspects (`Bounded`).** Static collectors parse with Python `ast`, `tree-sitter`, strict JSON, safe YAML, and TOML — never importing project modules, loading model weights, running hooks, or spawning MCP launchers. Because `tree-sitter` runs native code in-process, scan untrusted checkouts in an isolated worker ([security boundaries](../SECURITY.md#security-boundaries)).
2. **Offline by default, enforced at runtime (`Bounded` + `Assumed`).** `modes.py` installs patched entry points and a CPython audit hook that aborts (`OfflineViolation`, a `BaseException`) on DNS resolution, non-Unix sockets, and process creation unless `--live` is explicitly passed for `discover-mcp`, `verify-live`, or `advisories` ([`tests/test_modes.py`](../tests/test_modes.py)). Pair with OS/container network isolation (`--network none`) for untrusted repositories.
3. **Unknown is not safe (`Bounded`).** Failed reads, omitted collectors, and recognized unsupported declarations record explicit gaps and fail default gates ([`tests/test_coverage_security.py`](../tests/test_coverage_security.py)). Completely unrecognized surfaces produce no gap ([known limitations](known-limitations.md)).
4. **Claims are not evidence (`Enforced` / `Bounded`).** Declared, observed, approved, and mediated states never merge. Supplier labels or adjacent signatures never upgrade trust on their own; `--no-project-policy` blocks untrusted checkouts from weakening gates, and `--operator-policy` sets non-weakening bounds ([`tests/test_mixed_checkout_policy.py`](../tests/test_mixed_checkout_policy.py)).
5. **Standards first (`Enforced` digest binding).** One native inventory exports to CycloneDX 1.7, SPDX 3.0.1, SARIF 2.1.0, and VEX. CycloneDX and SPDX embed the full native inventory inside a digest-bound extension for lossless recovery; SARIF and VEX project findings only ([standard exports](standard-exports.md)).

## Reconciling supplier inventories against a checkout

Never trust a supplier-provided AgentBOM on its own. Reconcile it against the reviewed source checkout with `--project` and `--no-project-policy` ([`tests/test_project_reconciliation.py`](../tests/test_project_reconciliation.py)):

```bash
nexus-symbiote validate inventory.json --project /reviewed/checkout --no-project-policy
nexus-symbiote risk inventory.json --project /reviewed/checkout --no-project-policy --json-output
```

### Valid vs. rejected reconciliation flows

- **Valid flow (reconciled checkout + caller-owned signer policy):** `validate --project` re-runs all 9 static collectors, confirms security-relevant fields, findings, repository agent profile, and local component relationships match, and evaluates any operator `--signature-policy` (outside the workspace). Uncorroborated non-local supplier entries that make no forged local claims are retained separately as `project-reconciled-with-supplier-claims` and never satisfy `validate.minimum_assurance_level: observed`.
- **Rejected attack flow (forged local provenance or injected hashes):** A hostile supplier ships an `inventory.json` claiming `assurance_level: "verified"`, `trust_tier: "internal-verified"`, or falsified collector-owned properties (`hashes`, `collection_mode`, `content_hash_withheld`, `identity_source`, `weight_files`, `config_hash`, `static_value_binding*`, `static_config_hash*`, `static_card_hash*`). Reconciliation detects the mismatch against fresh collection and **fails closed** with `project-reconciliation-failed`, `risk_level: "unknown"`, `overall_score: null`, and exit status `1`.

> **Warning:** Running `validate` or `risk` **without `--project`** checks only the supplied file's internal claims (`supplied-bom`). It cannot detect omitted files, tampered hashes, or hidden components in the repository.

**Runtime mediation and hosted surfaces (`Enforced` + `Assumed`):** Mediated execution requires trusted approvers, snapshot binding, authenticated identities, revocation/rollback checks, and one-use argument-bound approvals — deployments must block unmediated bypass paths. Hosted model aliases are locators (not measured weight identities); retrieval systems must track index versions, ACLs, and invalidation lineage externally.

## Known false-positive and false-negative classes

These rules describe how current **Detected** heuristics classify collected inputs. Surfaces collectors do not read at all are documented in [known limitations](known-limitations.md).

### Model format by extension

| Surface / extension family | Classification rule | Known edge cases |
| --- | --- | --- |
| **Pickle-family names** (`.pkl`, `.pickle`, `.pck`, `.dill`, `.cloudpickle`, `.pt`, `.pth`, `.bin`, `.joblib`, `.ckpt`, `.pdparams`, including up to 2 archive/compression wrappers like `.pth.tar`, `.pkl.gz`, `.joblib.z`) | Inspected by content prefix (64 KiB), not suffix alone. Rated **critical** on pickle opcodes, NumPy object-dtype arrays, ZIP members with pickle/object-dtype payloads, truncated/oversized/unreadable wrappers, or GGUF magic disguised under a pickle-family name (`llama.cpp` opens by magic while chat-template checks run only on `.gguf`). | Files whose first 64 KiB show none of those (e.g., firmware or zero-filled `.bin`) rate **unknown (`high`)** — they do not trip the CLI's default `critical` gate alone. |
| **Unvalidated formats** (`.onnx`, `.gguf`, `.ggml`, `.h5`, `.hdf5`, `.keras`, `.tflite`, `.mlmodel`, `.pte`, `saved_model.pb`) | Rated **unknown** (never safe), escalated to **critical** if content reveals pickle/object-dtype payloads or a GGUF/configured chat template matches Python-internals heuristics. | Heuristic chat-template matching does not prove exploitability and can miss obfuscated or computed names. |
| **Content-discovered files** (`.npy`, `.npz`, `.dat`, or any file under `model`/`models`/`weights`/`checkpoint`/`checkpoints`) | Inventoried by content inspection: **critical** if pickle/object-dtype detected; **unknown** if read bounds truncate inspection. | See [model integrity](model-integrity.md#format-and-model-type) for exact shard and header rules. |

### Risk score scale

- Aggregate risk score is the **uncapped sum of finding weights** (`critical: 10`, `high: 7`, `medium: 4`, `low: 1`, `info: 0`), reported as `gate.score_scale: "unbounded-sum"` in `risk --json-output`. It is not a 0–100 percentage.
- The CLI fails on `critical` by default; the GitHub Action defaults `fail-on-severity` to `high` and bounds `risk-threshold` to `0–100`. Setting `0` or `--no-score-threshold` disables only the numeric threshold — severity, `invalid_safetensors`, completeness, and missing-evidence gates stay active.
- Scanning without `NEXUS_SYMBIOTE_SOURCE_BINDING_KEY` adds low `completeness` findings (+1 each). See the [finding catalog](finding-catalog.md).

### Free-text redaction

- **Mechanism (`Detected`):** Redaction matches both known collected secret values (including overlapping spans) and structural patterns on original and value-masked text simultaneously, collapsing union spans into one marker so adjacent secrets cannot mask delimiters ([`tests/test_redaction_union.py`](../tests/test_redaction_union.py)).
- **Patterns scrubbed:**
  - `name=value` and `name: value` pairs for credential keys (`api_key`, `access_key`, `secret_key`, `private_key`, `account_key`, `token`, `password`, `passwd`, `passphrase`, `pwd`, `secret`, `credential`, `sig`, or `*_key`/`*-key` — excluding `max_tokens`/`tokenizer`).
  - `Authorization` / `Proxy-Authorization` schemes (`Bearer`, `Basic`, `Token`, `Bot`, `ApiKey`, `Api-Key`, `DPoP`, `HOBA`, `Mutual`, `Negotiate`, `NTLM`).
  - PEM private keys and vendor token formats (JWTs, `ghp_`/`github_pat_`/`glpat-`, `xox`/`xapp-`, `sk-`, Stripe, `AKIA`/`ASIA`, `AIza`/`ya29.`, `npm_`, `pypi-`, `hf_`, `pcsk_`, `gsk_`, `r8_`, `pplx-`, `xai-`, `lsv2_*`, `tvly-`, `fw_`, `dckr_pat_`, SendGrid `SG.`, Shopify `sh*`, Twilio `SK`, Databricks `dapi`, Postman `PMAK-`, Doppler `dp.*`).
- **Scope and limits:** MCP configs scrub credential-named env/header/launcher/`oauth`/`auth` values (≥8 chars, excluding references and clear OAuth parameters; objects >20,000 nodes or >64 levels fail collection) across sibling free text/tool lists and withhold token-shaped identity fields as coverage gaps. RAG identifiers containing `:` or non-path `source_uris` redact to `[redacted]`. Free-text URLs and direct VCS/URL dependencies retain only `scheme://host[:port]` (same-origin path/revision edits do not appear in `diff`). Credentials in unrecognized shapes can survive redaction.

### Hard links

Hard-linked files inside the scan root are collected as regular files because confinement enforces lexical symlink resolution (`dir_fd` + `O_NOFOLLOW`), not inode provenance — preserving scans of deduplicated `uv`, conda, and Nix trees. Run collection with content-author privileges on hosts with `fs.protected_hardlinks=1` ([security boundaries](../SECURITY.md#security-boundaries)).

### Hosted CI

A committed workflow file is not evidence that hosted CI ran or enforced the check. Enforce required workflows via organization rulesets or branch protection ([repository controls](repository-controls.md)).

### Hidden characters

- **Unicode controls (`Detected`):** `prompt` and `mcp` (tool definitions and served `verify-live`/`discover-mcp` text, evaluated before redaction) flag Unicode format characters (`Cf`), variation selectors, blank fillers, and unassigned default-ignorable code points: bidi embeddings/overrides/isolates, tag characters, and unassigned plane-14 code points as **critical**; directional marks (LRM/RLM/ALM) as **medium**; others as **high**. Standard emoji ZWJ/variation sequences, regional flags, and leading BOM are exempted. Legitimate RTL, Persian, Indic, or Mongolian text can still trigger findings.
- **Hidden markup (`Detected`):** HTML comments/declarations/CDATA and unused or duplicate Markdown link definitions/footnotes raise `hidden_markup` (**high** when containing URLs, `~/` paths, imperatives, or executable `run` targets; **low** otherwise). Shape-based rules can rate benign URL comments `high` and non-imperative hidden instructions `low` ([known limitations](known-limitations.md#instructions-and-ide-settings)).

### Hook commands

Hook, `statusLine`, `fileSuggestion`, and credential-helper commands are scored statically from text (never executed) (`Detected`): **critical** for download/base64-decode piped, substituted, or saved-and-executed into a shell/interpreter or PowerShell `-EncodedCommand` prefixes (accounting for quoting, escapes, `${IFS}`, wrappers, and argument boundaries); **high** for URL/downloader-bearing commands; **medium** otherwise. See [finding catalog](finding-catalog.md#detailed-classification-rules) for accepted edge cases such as PowerShell `-e` false positives.

### Unsupported surfaces

- Any surface no collector reads leaves zero coverage gap and passes every gate silently.
- Values bound only via `NEXUS_SYMBIOTE_SOURCE_BINDING_KEY` (MCP launch values, IDE settings values, A2A/RAG URL paths, inline RAG documents, withheld prompt imports/templates) carry a low `completeness` finding (or withheld-hash marker) when scanned keyless, causing `diff --fail-on-alert` to fail closed with a **medium** unbound-values alert on every comparison so redacted changes cannot slip through silently. Key-only fields without that risk (such as A2A skill descriptions) still cannot alert without the key ([known limitations](known-limitations.md)).

## What results do and do not establish

A passing scan is an evidence snapshot, never proof that a model is benign, that a tool backend obeys its description, or that runtime actions are mediated. Always inspect exit codes, completeness coverage, exclusions, and scan failures (`0` from informational commands, `--report-only`, or skipped gates is not approval).

### Collection, policy, and source binding

- **Static scope:** Static collection never executes code, hooks, model loaders, or launchers. `registry` parses root `requirements*.txt` (pip 26.3 rules; includes, constraints, editables, URLs, unknown options, and non-UTF-8 record as gaps; `${NAME}` inside option values is unresolved) and Dockerfile `FROM` lines (BuildKit default rules; `ARG`/quoted/escaped images record as gaps). `verify-live` and `discover-mcp` are opt-in live operations that never call tools.
- **Policy precedence:** `scan`, `validate --project`, and `risk --project` automatically apply tightening settings from `.nexus-symbiote.yaml`; relaxations require `--accept-project-policy` (bounded by any signed `--operator-policy`) and are recorded in `policy_weakened` and stderr warnings. `--no-project-policy` ignores checkout files completely ([policy reference](policy-reference.md)).
- **Source binding & reconciliation:** Unkeyed structural digests catch added/removed MCP/A2A/RAG/IDE keys, launchers, pins, origins, and redacted IDE settings shapes; `NEXUS_SYMBIOTE_SOURCE_BINDING_KEY` adds keyed HMACs over raw values without exporting secrets. Tool `definition_hash` and non-OAuth A2A scheme requirements are unkeyed digests (guessable if low-entropy). Non-Markdown prompt imports/targets withhold unkeyed `content_hash` (using keyed HMACs instead), and prompt imports withhold credential-named non-Markdown files such as `.env` and `secrets/*` ([source binding](verification-source-binding.md#files-named-as-holding-credentials)). Legacy snapshots require re-collection.

### Capability evidence summary

| Capability | Control tier | What it establishes | What it does not establish |
| --- | --- | --- | --- |
| **ShadowScan integration** | **Enforced** (with signer policy) / **Bounded** | Source-report digest (auth), normalized content digest (drift), mapped components/edges, explicit projection limits. | Producer authenticity without `verify-discovery --bundle` or `--signature-policy`; commit/time binding unless requested; trust upgrade. |
| **MCP and tools** | **Bounded** / **Enforced** (JCS digest) | Scoped config references and supported Python/JS/TS source declarations with RFC 8785 JCS tool hashes. | Runtime tool descriptors or backend execution behavior. |
| **Model integrity** | **Enforced** (signature/digest pin) / **Detected** (format) | Whole-file weight hashes (ONNX external data, SavedModel vars, shard indexes), config/tokenizer/chat-template digests, SafeTensors header checks, operator Sigstore/digest pins. | Benign model weights or absence of backdoors/trojans. |
| **Instructions and skills** | **Bounded** / **Detected** | Source-bound digests and hidden-character/hidden-markup findings across recognized instruction paths. | Safety of natural-language prompts or coverage of unrecognized files. |
| **Retrieval and registries** | **Bounded** | Declared configs, package catalog pins, lockfile integrity, container image digests. | Actual runtime installation or retrieval ACL enforcement. |
| **A2A and IDE declarations** | **Bounded** / **Detected** | Agent Cards, host permission modes, blanket grants, statically rated hooks, redacted settings digests. | Remote endpoint identity, actual server auth enforcement, or host-level user/managed settings. |
| **Runtime contracts** | **Enforced** (Ed25519 DSSE) / **Assumed** | Signed snapshots, approvals, revocations, rollback protection, and Merkle receipt chains inside `ReferenceGateway`. | Prevention of unmediated calls bypassing the gateway. |
| **Impact analysis & Graph view** | **Bounded** | Potential graph reachability, risk classes, and ranked exposure paths over recorded evidence ([graph view](graph-view.md#what-the-view-shows-and-does-not-show)). | Confirmed runtime exploitability; unclassified means unknown, not safe. |
| **Content digest** | **Enforced** | Identical inventory content across runs and checkouts ([reproducible inventories](reproducible-inventories.md#the-content-digest)). | Producer identity or truthfulness of contents. |
| **Inventory attestation** | **Enforced** | Trusted Ed25519 keys signed exact bytes/content for a stated purpose at signer clock time ([inventory attestation](inventory-attestation.md#what-an-attestation-establishes)). | Accuracy, completeness, safety, or freshness (bound age with `--max-age-days`). |
| **Trace evidence** | **Detected** / **Bounded** | Agent-emitted OTLP spans matched by name/endpoint as `reported` evidence ([trace evidence](trace-evidence.md#trust-model-reported-not-observed)). | Verified `observed` identity; missing spans prove nothing. |
| **Crosswalk & G7 elements** | **Bounded** | Maps findings to compliance framework IDs and measures G7 CycloneDX field coverage with denominator ([crosswalk](framework-crosswalk.md#what-a-reference-means), [minimum elements](minimum-elements.md#limits)). | Legal compliance or confirmed attack path. |
| **ShadowScan approved list** | **Bounded** | Exports the reviewed repository agent for one resource prefix ([ShadowScan approval](shadowscan-inventory-export.md#what-the-export-does-not-establish)). | That the prefix matches the repository or its contents. |
| **GitHub Action** | **Bounded** / **Assumed** | Caller-owned gates, hash-locked runtime, signer policy, optional SARIF/attestation; disabled gates warn and report `skipped`. | Immunity to PR workflow edits on `pull_request` without branch/ruleset protection ([known limitations](known-limitations.md#github-action)). |

### Standard exports, confidentiality, and benchmarks

- **Standard exports (CycloneDX 1.7, SPDX 3.0.1, SARIF 2.1.0, VEX):** CycloneDX and SPDX carry the digest-bound native extension for lossless recovery (recovery fails closed on tampered standard fields or stripped `incomplete` compositions). Even without the extension, conditional edges never export as unconditional relationships and coverage is never marked `complete` (`incomplete` when scoped, failed, excluded, or imported; `unknown`/`noAssertion` otherwise). SARIF marks failed runs unsuccessful (unavailable for standalone ShadowScan imports); VEX marks findings `in_triage` without asserting exploitability ([standard exports](standard-exports.md)).
- **Artifact confidentiality & diagnostics:** Inventories reveal infrastructure topology, permissions, source paths, and instruction digests — restrict access and review before sharing. IDE records retain permission mode, blanket grants, rule/hook counts, findings, and redacted-file hashes (never raw rules or hook commands), while user/managed policy and session flags stay outside static scope. Failures emit fixed diagnostic codes without raw exception text; `--debug` prints error classes and code locations only.
- **Benchmarks:** The committed security and inventory regression corpora verify finite regression fixtures; passing them does not establish field accuracy, complete coverage, or percentile rankings.
