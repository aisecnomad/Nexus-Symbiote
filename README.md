<p align="center">
  <img src="https://raw.githubusercontent.com/aisecnomad/Nexus-Symbiote/main/docs/assets/nexus-symbiote-banner.jpg" alt="Nexus SymBiote: an Agent Bill of Materials for AI agent supply chains">
</p>

<h1 align="center">Nexus SymBiote</h1>

<p align="center">
  <strong>Inventory every component an AI agent is built from. Gate changes on evidence. Catch supply-chain drift before merge.</strong>
</p>

<p align="center">
  <a href="https://pypi.org/project/nexus-symbiote/"><img src="https://img.shields.io/pypi/v/nexus-symbiote?logo=pypi&logoColor=white" alt="PyPI"></a>
  <a href="https://github.com/aisecnomad/Nexus-Symbiote/actions/workflows/ci.yml"><img src="https://github.com/aisecnomad/Nexus-Symbiote/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI"></a>
  <a href="https://github.com/aisecnomad/Nexus-Symbiote/actions/workflows/codeql.yml"><img src="https://github.com/aisecnomad/Nexus-Symbiote/actions/workflows/codeql.yml/badge.svg?branch=main" alt="CodeQL"></a>
  <a href="https://github.com/aisecnomad/Nexus-Symbiote/blob/main/pyproject.toml"><img src="https://img.shields.io/badge/python-3.11%20%7C%203.12%20%7C%203.13%20%7C%203.14-3776AB?logo=python&logoColor=white" alt="Python 3.11 | 3.12 | 3.13 | 3.14"></a>
  <a href="https://github.com/aisecnomad/Nexus-Symbiote/blob/main/LICENSE"><img src="https://img.shields.io/github/license/aisecnomad/Nexus-Symbiote" alt="MIT license"></a>
  <a href="#project-status"><img src="https://img.shields.io/badge/status-alpha-orange" alt="Status: alpha"></a>
  <a href="#what-it-produces"><img src="https://img.shields.io/badge/exports-CycloneDX%201.7%20%7C%20SPDX%203.0.1%20%7C%20SARIF%20%7C%20VEX-0B7285" alt="Exports: CycloneDX 1.7, SPDX 3.0.1, SARIF, VEX"></a>
</p>

<p align="center">
  <a href="#quick-start"><b>Quick start</b></a> ·
  <a href="#why"><b>Why</b></a> ·
  <a href="#how-it-works"><b>How it works</b></a> ·
  <a href="#ci-integration"><b>CI</b></a> ·
  <a href="https://github.com/aisecnomad/Nexus-Symbiote/blob/main/docs/README.md"><b>Docs</b></a> ·
  <a href="#project-status"><b>Status</b></a>
</p>

An MCP server pinned to `@latest` can swap tool definitions after review. An unverified `.pkl` weight file can execute code on load. A single IDE settings edit can enable `bypassPermissions` without touching application code. Traditional SBOMs miss all three.

As of `v0.3.0`, **Nexus SymBiote** generates an **Agent Bill of Materials (AgentBOM)** — an evidence-backed inventory of MCP servers, model weights, instruction files, retrieval sources, A2A cards, IDE agent settings, packages, container images, and source declarations. It inspects projects **statically and offline by default**, gates pull requests on completeness, integrity, risk, and drift, and exports to **CycloneDX 1.7**, **SPDX 3.0.1**, **SARIF 2.1.0**, and **VEX**.

> **Warning (Alpha — v0.3.0):** Interfaces, schemas, and policy defaults may change, and the project currently has a single maintainer. Not related to the 2022 Linux malware *Symbiote*. A passing scan is an inventory snapshot, never proof that a model or tool is benign. Review [known limitations](https://github.com/aisecnomad/Nexus-Symbiote/blob/main/docs/known-limitations.md) and [what results do and do not establish](https://github.com/aisecnomad/Nexus-Symbiote/blob/main/docs/security-model.md#what-results-do-and-do-not-establish) before using outputs in approval decisions.

## Quick start

### Install

Requires **Python 3.11–3.14** on **Linux** or **macOS** (Windows fails closed by design — see [platforms](https://github.com/aisecnomad/Nexus-Symbiote/blob/main/SECURITY.md#platforms)). For production or CI deployments, use the [verified installation](#verified-installation) below instead of a plain `pip install`.

```bash
pip install nexus-symbiote
```

Optional extras:

```bash
pip install "nexus-symbiote[all]"       # Sigstore verification + CycloneDX schema validation
pip install "nexus-symbiote[sigstore]"  # Sigstore signature verification only
pip install "nexus-symbiote[cyclonedx]" # CycloneDX schema validation only
```

- **PyPI index:** Install [v0.3.0 from PyPI](https://pypi.org/project/nexus-symbiote/0.3.0/) only — TestPyPI holds an earlier build under the same version ([release record](https://github.com/aisecnomad/Nexus-Symbiote/blob/main/docs/releasing.md#release-record)).
- **Upgrading from v0.2.0:** Re-baseline existing snapshots ([migration notes](https://github.com/aisecnomad/Nexus-Symbiote/blob/main/CHANGELOG.md#upgrading-from-020)). v0.3.0 adds the ninth collector (`source`); inventories lacking its status fail the default completeness check.
- **Contributors:** Use `make install-locked` ([CONTRIBUTING.md](https://github.com/aisecnomad/Nexus-Symbiote/blob/main/CONTRIBUTING.md)).

### Try it in 60 seconds

From a [reviewed source checkout](#install-from-reviewed-source) (the PyPI wheel excludes `examples/`), inventory the bundled [demo agent](https://github.com/aisecnomad/Nexus-Symbiote/tree/main/examples/demo-agent) completely offline:

```bash
nexus-symbiote scan examples/demo-agent -o demo.json
nexus-symbiote summary demo.json
nexus-symbiote risk demo.json --no-project-policy
nexus-symbiote validate demo.json --project examples/demo-agent --no-project-policy
```

What you observe:

- `scan` and `risk` exit `0`: the scan records 11 components across 9 types and eleven findings (risk score 41, below the default fail threshold of 50).
- `validate` exits `1` intentionally: completeness passes, but the SafeTensors model stays `UNKNOWN` until verified against an operator [signer policy](https://github.com/aisecnomad/Nexus-Symbiote/blob/main/docs/model-integrity.md#operator-signature-policy) — proving that an unverified model cannot silently pass integrity gating.

Next: run the full [offline walkthrough](https://github.com/aisecnomad/Nexus-Symbiote/blob/main/examples/README.md) (exports, drift alerts, ShadowScan import, OTLP traces) or the [public-agent tutorial](https://github.com/aisecnomad/Nexus-Symbiote/blob/main/docs/tutorials/scanning-a-public-agent.md).

### Scan your own agent

Run against an untrusted or unreviewed checkout with `--no-project-policy` so the repository cannot weaken its own gates:

```bash
nexus-symbiote scan /path/to/agent --no-project-policy --accept-default-exclude root:.git -o agentbom.json
nexus-symbiote validate agentbom.json --project /path/to/agent --no-project-policy --accept-default-exclude root:.git
nexus-symbiote risk agentbom.json --project /path/to/agent --no-project-policy --accept-default-exclude root:.git --threshold 50
```

Checkout policies (`.nexus-symbiote.yaml`) automatically apply settings that **tighten** gates; relaxations are withheld unless explicitly accepted with `--accept-project-policy` (and bounded by any signed `--operator-policy`). Generate a starter policy with `nexus-symbiote init`.

## Why

AI agents assemble behavior from surfaces traditional software SBOMs ignore — MCP launchers, model weights, prompt and skill files, retrieval stores, A2A Agent Cards, and IDE permission configs ([OWASP Top 10 for Agentic Applications](https://genai.owasp.org/) ASI04).

As of `v0.3.0`, Nexus SymBiote targets eight supply-chain risk classes. Each control is classified by guarantee strength ([security model](https://github.com/aisecnomad/Nexus-Symbiote/blob/main/docs/security-model.md#control-tiers)):

| Supply-chain risk | Control in v0.3.0 | Control tier |
| --- | --- | --- |
| **Floating dependencies** | Flags unpinned MCP packages (`@latest`), mutable container tags without digest pins, and conflicting lockfile pins | **Bounded** |
| **Tool rug pulls** | Fingerprints static and [live-observed](https://github.com/aisecnomad/Nexus-Symbiote/blob/main/docs/offline-and-live-modes.md#detect-drift-on-a-remote-mcp-server) MCP tool definitions via RFC 8785 JCS; changes fire `critical` drift alerts | **Enforced** (digest match) / **Bounded** (supported forms) |
| **Endpoint & scope widening** | Raises `critical`/`high` drift alerts when MCP/A2A hosts move, transport downgrades to HTTP, or OAuth scopes expand | **Bounded** |
| **Unsafe or unsigned weights** | Inspects weight prefixes and SafeTensors headers without loading weights; integrity stays `UNKNOWN` until verified by an operator [signer policy](https://github.com/aisecnomad/Nexus-Symbiote/blob/main/docs/model-integrity.md#operator-signature-policy) | **Enforced** (signature/digest pin) / **Detected** (format heuristics) |
| **Hidden prompt injection** | Flags Unicode bidi/zero-width/tag characters and hidden HTML/Markdown comments in instructions and tool metadata | **Detected** |
| **Over-broad IDE permissions** | Flags `bypassPermissions`, blanket allow rules (`Bash(*)`), risky hook commands, and unapproved settings drift | **Bounded** (recognized settings) / **Detected** (hook scoring) |
| **Credential exposure** | Records secret names only, scrubs known token shapes, and flags hardcoded literals with audited [credential allowlists](https://github.com/aisecnomad/Nexus-Symbiote/blob/main/docs/credential-allowlist.md) | **Detected** (pattern redaction) / **Enforced** (keyed HMAC binding) |
| **Model declarations in source** | Extracts model and dataset identifiers from supported Python, JS/TS, and Go SDK calls and deployment manifests with file and line | **Bounded** |

Unrecognized files or dynamic indirections leave no gap and pass every gate silently. Read [known limitations](https://github.com/aisecnomad/Nexus-Symbiote/blob/main/docs/known-limitations.md) and the [security model](https://github.com/aisecnomad/Nexus-Symbiote/blob/main/docs/security-model.md) before gating approvals.

## How it works

```text
  Untrusted checkout (read-only)                  Operator inputs (trusted)
  ┌──────────────────────────────┐                ┌─────────────────────────────────┐
  │ Source, configs, weights,    │                │ CLI flags, --operator-policy,   │
  │ prompts, lockfiles, manifests│                │ signer/launch policy, binding   │
  └──────────────┬───────────────┘                │ key, collection limits          │
                 │ POSIX dir_fd + O_NOFOLLOW      └────────────────┬────────────────┘
                 v (size-bounded, never executed)                  │
  ┌────────────────────────────────────────────────────────────────┴────────────────┐
  │ 9 static collectors (offline guard blocks DNS, non-Unix sockets, exec)          │
  │ mcp · model · prompt · rag · registry · a2a · ide_agents · shadowscan · source  │
  └────────────────────────────────────────┬────────────────────────────────────────┘
                                           v
  ┌─────────────────────────────────────────────────────────────────────────────────┐
  │ Native AgentBOM JSON (declared / observed / verified kept strictly separate)    │
  │ components · relationships · findings · coverage claims · gaps & failures       │
  └──────────┬─────────────────────────────┬────────────────────────────┬───────────┘
             v                             v                            v
     validate · risk                     diff                        exports
  fail-closed gates (0/1)        baseline drift alerts     CycloneDX 1.7 · SPDX 3.0.1
  reconciled via --project       (--fail-on-alert)         SARIF 2.1.0 · VEX · Cedar/Rego
```

1. **Collect** — Confined, descriptor-relative, size-bounded reads emit components, findings, and coverage claims without executing code or touching the network.
2. **Assemble** — Merges results into one deterministic AgentBOM keeping `declared`, `observed`, and `verified` trust states strictly separate.
3. **Gate** — `validate` reconciles completeness, digests, bindings, and signer policies; `risk` enforces score thresholds and severity cutoffs; `diff --fail-on-alert` gates drift against a reviewed baseline. Coverage gaps fail closed.
4. **Export** — Projects the exact same inventory to schema-validated CycloneDX 1.7, SPDX 3.0.1, SARIF 2.1.0, and VEX.

### Built-in collectors

| Collector | Surface inspected | Evidence recorded |
| --- | --- | --- |
| `mcp` | MCP clients & servers | Launchers, package pins, transports, endpoints, static tool declarations, capabilities, SQL analysis, RFC 8785 JCS fingerprints |
| `model` | Model weights & manifests | Whole-file SHA-256, serialization safety, SafeTensors header digests, Keras/shard inspection, signature status |
| `prompt` | Instructions & skills | Content digests, `@path` imports, hidden-character and hidden-markup findings |
| `rag` | RAG & vector stores | Retrieval sources, store/index/embedding identities, URI origins, guardrail/eval digests, dataset declarations |
| `registry` | Packages & container images | [AI package catalog](https://github.com/aisecnomad/Nexus-Symbiote/blob/main/docs/registry-collector.md#ai-package-catalog) pins, lockfile integrity, container digests, index redirects |
| `a2a` | A2A Agent Cards | Endpoints, security schemes, OAuth scopes, card signature status |
| `ide_agents` | Coding-agent IDE settings | Permission modes, blanket grants, statically rated hook commands, redacted settings digests |
| `shadowscan` | [ShadowScan](https://github.com/Hunzee-VC/Nexus-ShadowScan) reports | Imported discovery claims kept separate from local evidence |
| `source` | Application source & manifests | Model and dataset declarations in supported Python, JS/TS, Go SDK calls, deployment files, and compiled LangGraph workflows (file and line) |

Omitting any collector via `--scanner` records its status as `unknown` (never clean) and fails default completeness gates. Full path list: [collector reference](https://github.com/aisecnomad/Nexus-Symbiote/blob/main/docs/collectors.md).

### Key commands

| Command | Purpose |
| --- | --- |
| `scan` | Inventory a project into native JSON, CycloneDX, SPDX, or SARIF |
| `validate` · `risk` | Enforce completeness, integrity, [signer policy](https://github.com/aisecnomad/Nexus-Symbiote/blob/main/docs/model-integrity.md#operator-signature-policy), and [policy](https://github.com/aisecnomad/Nexus-Symbiote/blob/main/docs/policy-reference.md) gates |
| `diff` · `diff-instructions` | Gate [supply-chain drift](https://github.com/aisecnomad/Nexus-Symbiote/blob/main/docs/drift-gate.md#what-the-alerts-mean) and instruction-surface changes |
| `summary` · `init` · `baseline` | Summarize an inventory, scaffold `.nexus-symbiote.yaml`, approve a baseline snapshot |
| `digest` · `attest` · `verify-attestation` | Compute [content digests](https://github.com/aisecnomad/Nexus-Symbiote/blob/main/docs/reproducible-inventories.md#the-content-digest) and sign/verify DSSE [inventory attestations](https://github.com/aisecnomad/Nexus-Symbiote/blob/main/docs/inventory-attestation.md) |
| `graph` · `blast-radius` · `trifecta` | Offline [HTML exposure graphs](https://github.com/aisecnomad/Nexus-Symbiote/blob/main/docs/graph-view.md), impact analysis, and toxic capability flows |
| `crosswalk` · `minimum-elements` · `security-graph` | [Framework crosswalk](https://github.com/aisecnomad/Nexus-Symbiote/blob/main/docs/framework-crosswalk.md), [G7 minimum elements](https://github.com/aisecnomad/Nexus-Symbiote/blob/main/docs/minimum-elements.md), and advisory correlation chains |
| `audit-control-plane` · `evidence-profile` | Audit hook/bridge/steering surfaces and per-component evidence profiles |
| `export-standard` · `export-policy` · `vex` · `export-inventory` | Typed CycloneDX/SPDX, default-deny Cedar/Rego policies, VEX triage, and ShadowScan simple-list exports |
| `verify-artifact` · `verify-discovery` | Verify local digests/Sigstore bundles and ShadowScan report integrity |
| `import-shadowscan` · `import-sbom` | Import [ShadowScan](https://github.com/aisecnomad/Nexus-Symbiote/blob/main/docs/shadowscan-integration.md) reports and foreign CycloneDX/SPDX SBOMs |
| `trace-diff` · `k8s-drift` · `mcp-server` | Reconcile [OTLP traces](https://github.com/aisecnomad/Nexus-Symbiote/blob/main/docs/trace-evidence.md) and Kubernetes ML-BOMs; serve offline read-only MCP queries |
| `runtime keygen/sign/verify/…` | Manage signed [runtime contracts](https://github.com/aisecnomad/Nexus-Symbiote/blob/main/docs/runtime-contract-reference.md) and verify receipt chains with `verify-receipts` |
| `discover-mcp` · `verify-live` · `advisories` | Opt-in **live mode**: remote MCP observation, pinned stdio launcher verification, and OSV lookups |

**Exit codes:** `0` passed, `1` gate or input failure, `2` usage error (`--detailed-exit-codes` separates `3` gate failed from `4` collection/input error). Full reference: [CLI reference](https://github.com/aisecnomad/Nexus-Symbiote/blob/main/docs/cli-reference.md).

### What it produces

| Output | Command | Purpose |
| --- | --- | --- |
| **Native AgentBOM JSON** | `scan` (default) | Full-fidelity evidence record ([schemas](https://github.com/aisecnomad/Nexus-Symbiote/blob/main/schemas/README.md)) |
| **CycloneDX 1.7 / SPDX 3.0.1** | `scan -f cyclonedx\|spdx` | Schema-validated SBOM exports with digest-bound native recovery ([standard exports](https://github.com/aisecnomad/Nexus-Symbiote/blob/main/docs/standard-exports.md)) |
| **SARIF 2.1.0** | `scan -f sarif` | GitHub Code Scanning and static analysis viewers |
| **CycloneDX VEX** | `vex` | Triage statements (`in_triage`) and operator VEX decisions |
| **Graph / Crosswalk / Attestation** | `graph` · `crosswalk` · `attest` | Self-contained HTML exposure paths, compliance mappings, Ed25519 DSSE envelopes |
| **Cedar / Rego policies** | `export-policy` | Default-deny authorization policies derived from inventory evidence |

## CI integration

### GitHub Action

Pin the Action to a reviewed 40-character commit SHA, grant `contents: read` only, and always set `timeout-minutes`:

```yaml
name: Agent inventory
on: [push, pull_request]
permissions:
  contents: read
jobs:
  inventory:
    runs-on: ubuntu-latest
    timeout-minutes: 15
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false
      - uses: aisecnomad/Nexus-Symbiote@<reviewed-40-character-commit-sha>
        with:
          scan-path: .
          output-file: agentbom.json
          validate: 'true'
          risk-check: 'true'
          risk-threshold: '50'
          fail-on-severity: 'high'
```

The Action installs its own hash-locked runtime off `PATH`, ignores checkout policies (`--no-project-policy`), filters runner tokens from child processes, and defaults `fail-on-severity` to `high`. On `pull_request`, GitHub runs the workflow from the PR head — protect `.github/` via organization rulesets or code-owner review. Full inputs, signer policies, and SARIF setup: [GitHub Action guide](https://github.com/aisecnomad/Nexus-Symbiote/blob/main/docs/github-action.md) and [action.yml](https://github.com/aisecnomad/Nexus-Symbiote/blob/main/action.yml).

### Gate drift in CI

Approve a baseline on the protected branch and compare every pull request against it using a secret binding key (32+ characters) stored outside the checkout:

```bash
export NEXUS_SYMBIOTE_SOURCE_BINDING_KEY="$AGENTBOM_BINDING_KEY"

# On the protected branch (via a reviewed PR): approve the baseline
mkdir -p .nexus-symbiote
nexus-symbiote baseline . --no-project-policy --accept-default-exclude root:.git -o .nexus-symbiote/reviewed.json

# In the pull-request job: always read the baseline from the base commit, never the PR
BASE_SHA="${BASE_SHA:-origin/main}"
git show "$BASE_SHA:.nexus-symbiote/reviewed.json" > "$RUNNER_TEMP/reviewed.json"
nexus-symbiote scan . --no-project-policy --accept-default-exclude root:.git -o "$RUNNER_TEMP/agentbom.json"
nexus-symbiote diff "$RUNNER_TEMP/reviewed.json" "$RUNNER_TEMP/agentbom.json" --fail-on-alert
```

Without `NEXUS_SYMBIOTE_SOURCE_BINDING_KEY`, redacted arguments, environment values, and same-host paths fail closed with `medium` unbound-value alerts on every diff so silent widening cannot pass. See [source binding](https://github.com/aisecnomad/Nexus-Symbiote/blob/main/docs/verification-source-binding.md), [gate drift in CI](https://github.com/aisecnomad/Nexus-Symbiote/blob/main/docs/drift-gate.md), and [inventory attestation](https://github.com/aisecnomad/Nexus-Symbiote/blob/main/docs/inventory-attestation.md#gate-a-pull-request-on-an-attested-baseline).

### Policy and live mode

- **Offline by default:** Every command fails closed on DNS resolution, non-Unix sockets, and process creation via an in-process audit hook. Only `discover-mcp`, `advisories`, and `verify-live` cross network or process boundaries, and only with `--live` or `NEXUS_SYMBIOTE_MODE=live` ([offline and live modes](https://github.com/aisecnomad/Nexus-Symbiote/blob/main/docs/offline-and-live-modes.md)).
- **Policies:** Supply a signed `--operator-policy` outside the checkout to set non-weakening bounds, or generate a local `.nexus-symbiote.yaml` with `nexus-symbiote init` ([policy reference](https://github.com/aisecnomad/Nexus-Symbiote/blob/main/docs/policy-reference.md)). Optional [pre-commit hooks](https://github.com/aisecnomad/Nexus-Symbiote/blob/main/docs/cli-reference.md#pre-commit-hooks) are a developer convenience, not a security gate.

## Verified installation

For security-critical deployments, install an attestation-verified release wheel or build from a reviewed commit SHA instead of running a plain `pip install`.

<a id="install-a-verified-release"></a>

### Install a verified release

Run the entire block in Bash inside an empty, private directory. Requires Python 3.11–3.14, `git`, `curl`, and the [GitHub CLI](https://cli.github.com/) (`gh auth login`). It verifies that the annotated `v0.3.0` tag resolves to the [published commit](https://github.com/aisecnomad/Nexus-Symbiote/blob/main/docs/releasing.md#release-record), checks the wheel's build provenance attestation for that commit, and installs hash-locked dependencies only:

```bash
(
  set -euo pipefail
  for path in .venv dist requirements-action.lock; do
    [[ ! -e "$path" && ! -L "$path" ]] || { echo "Use a fresh directory" >&2; exit 1; }
  done
  commit="$(git ls-remote https://github.com/aisecnomad/Nexus-Symbiote.git 'refs/tags/v0.3.0^{}' | cut -f1)"
  test "$commit" = 04b32ff93ed3e18efa86c9c3a5dd5d19732d65ae || { echo "Missing or unexpected v0.3.0 tag" >&2; exit 1; }
  python3 -m venv .venv
  .venv/bin/python -m pip download --no-deps --only-binary=:all: nexus-symbiote==0.3.0 -d dist
  gh attestation verify dist/nexus_symbiote-0.3.0-py3-none-any.whl --repo aisecnomad/Nexus-Symbiote \
    --signer-workflow aisecnomad/Nexus-Symbiote/.github/workflows/release.yml \
    --source-ref refs/heads/main --source-digest "$commit" --deny-self-hosted-runners
  curl -fsSL -o requirements-action.lock \
    "https://raw.githubusercontent.com/aisecnomad/Nexus-Symbiote/$commit/requirements-action.lock"
  .venv/bin/python -m pip install --require-hashes --only-binary=:all: -r requirements-action.lock
  .venv/bin/python -m pip install --no-deps dist/nexus_symbiote-0.3.0-py3-none-any.whl
  .venv/bin/nexus-symbiote --version
)
```

For offline attestation verification (`--bundle`) and container image digests, see [releasing](https://github.com/aisecnomad/Nexus-Symbiote/blob/main/docs/releasing.md) and [container image](https://github.com/aisecnomad/Nexus-Symbiote/blob/main/docs/container-image.md).

<a id="install-from-reviewed-source"></a>

### Install from reviewed source

Requires `git` and Python 3.11–3.14. Replace `REVIEWED_COMMIT_SHA` with the 40-character commit SHA you reviewed and run as one block:

```bash
(
  set -euo pipefail
  reviewed_commit='REVIEWED_COMMIT_SHA'
  [[ "$reviewed_commit" =~ ^[0-9a-f]{40}$ ]]
  git clone https://github.com/aisecnomad/Nexus-Symbiote.git
  cd Nexus-Symbiote
  git checkout --detach "$reviewed_commit"
  test "$(git rev-parse HEAD)" = "$reviewed_commit"
  python3 -m venv --clear .venv
  .venv/bin/python -m pip install --require-hashes --only-binary=:all: -r requirements-action.lock
  .venv/bin/python -m pip install --no-deps --no-build-isolation .
  .venv/bin/nexus-symbiote --version
)
```

Activate with `cd Nexus-Symbiote && . .venv/bin/activate`. Optional extras: `.[sigstore]`, `.[cyclonedx]`, or `.[all]`.

## Documentation

Browse the [documentation hub](https://github.com/aisecnomad/Nexus-Symbiote/blob/main/docs/README.md) or jump directly by task:

| Goal | Start here |
| --- | --- |
| **Get hands-on** | [Offline demo](https://github.com/aisecnomad/Nexus-Symbiote/blob/main/examples/README.md) · [Scanning a public agent](https://github.com/aisecnomad/Nexus-Symbiote/blob/main/docs/tutorials/scanning-a-public-agent.md) |
| **Audit trust & boundaries** | [Security model](https://github.com/aisecnomad/Nexus-Symbiote/blob/main/docs/security-model.md) · [Architecture](https://github.com/aisecnomad/Nexus-Symbiote/blob/main/docs/architecture.md) · [Threat model](https://github.com/aisecnomad/Nexus-Symbiote/blob/main/docs/threat-model.md) · [Known limitations](https://github.com/aisecnomad/Nexus-Symbiote/blob/main/docs/known-limitations.md) |
| **Deploy & wire CI** | [Operational guidance](https://github.com/aisecnomad/Nexus-Symbiote/blob/main/docs/operational-guidance.md) · [GitHub Action](https://github.com/aisecnomad/Nexus-Symbiote/blob/main/docs/github-action.md) · [Gate drift in CI](https://github.com/aisecnomad/Nexus-Symbiote/blob/main/docs/drift-gate.md) · [Container image](https://github.com/aisecnomad/Nexus-Symbiote/blob/main/docs/container-image.md) |
| **Reference & contracts** | [CLI reference](https://github.com/aisecnomad/Nexus-Symbiote/blob/main/docs/cli-reference.md) · [Collectors](https://github.com/aisecnomad/Nexus-Symbiote/blob/main/docs/collectors.md) · [Finding catalog](https://github.com/aisecnomad/Nexus-Symbiote/blob/main/docs/finding-catalog.md) · [Policy reference](https://github.com/aisecnomad/Nexus-Symbiote/blob/main/docs/policy-reference.md) · [Collection limits](https://github.com/aisecnomad/Nexus-Symbiote/blob/main/docs/collection-limits.md) |
| **Compliance & exports** | [Standard exports](https://github.com/aisecnomad/Nexus-Symbiote/blob/main/docs/standard-exports.md) · [Framework crosswalk](https://github.com/aisecnomad/Nexus-Symbiote/blob/main/docs/framework-crosswalk.md) · [G7 minimum elements](https://github.com/aisecnomad/Nexus-Symbiote/blob/main/docs/minimum-elements.md) |
| **Discovery & runtime** | [ShadowScan integration](https://github.com/aisecnomad/Nexus-Symbiote/blob/main/docs/shadowscan-integration.md) · [Trace evidence](https://github.com/aisecnomad/Nexus-Symbiote/blob/main/docs/trace-evidence.md) · [Runtime assurance](https://github.com/aisecnomad/Nexus-Symbiote/blob/main/docs/runtime-assurance.md) · [Inventory attestation](https://github.com/aisecnomad/Nexus-Symbiote/blob/main/docs/inventory-attestation.md) |
| **Release & governance** | [Releasing](https://github.com/aisecnomad/Nexus-Symbiote/blob/main/docs/releasing.md) · [Repository controls](https://github.com/aisecnomad/Nexus-Symbiote/blob/main/docs/repository-controls.md) · [Governance](https://github.com/aisecnomad/Nexus-Symbiote/blob/main/GOVERNANCE.md) |

## Project status

**Alpha (`v0.3.0`)** with a single maintainer: APIs, schemas, and policy defaults may evolve. CI tests Python 3.11–3.14 on Linux and macOS against hash-locked dependencies and declared floors, with CodeQL, OSV advisory checks, and attested releases ([releasing](https://github.com/aisecnomad/Nexus-Symbiote/blob/main/docs/releasing.md)). See the [roadmap](https://github.com/aisecnomad/Nexus-Symbiote/blob/main/ROADMAP.md) and [changelog](https://github.com/aisecnomad/Nexus-Symbiote/blob/main/CHANGELOG.md).

Companion discovery engine: [Nexus-ShadowScan](https://github.com/Hunzee-VC/Nexus-ShadowScan) discovers agents across broad infrastructure; Nexus SymBiote verifies local artifacts, builds evidence-backed AgentBOMs, and enforces CI gates.

## Security & contributing

- **Security:** Report vulnerabilities privately via [SECURITY.md](https://github.com/aisecnomad/Nexus-Symbiote/blob/main/SECURITY.md) — never in a public issue.
- **Contributing:** PRs for collector coverage, regression fixtures, and docs are welcome. Read [CONTRIBUTING.md](https://github.com/aisecnomad/Nexus-Symbiote/blob/main/CONTRIBUTING.md), [GOVERNANCE.md](https://github.com/aisecnomad/Nexus-Symbiote/blob/main/GOVERNANCE.md), and the [Code of Conduct](https://github.com/aisecnomad/Nexus-Symbiote/blob/main/CODE_OF_CONDUCT.md).
- **Citation:** Use [CITATION.cff](https://github.com/aisecnomad/Nexus-Symbiote/blob/main/CITATION.cff) or GitHub's **Cite this repository** button.

## License

[MIT](https://github.com/aisecnomad/Nexus-Symbiote/blob/main/LICENSE) © 2026 Emmanuel Dahunsi (AISecNomad). Vendored upstream schemas under `src/nexus_symbiote/generators/schemas/vendor/` retain their licenses: CycloneDX ([Apache-2.0](https://github.com/aisecnomad/Nexus-Symbiote/blob/main/src/nexus_symbiote/generators/schemas/vendor/LICENSE-APACHE-2.0.txt)) and SPDX 3.0.1 ([Community-Spec-1.0 / CC-BY-3.0](https://github.com/aisecnomad/Nexus-Symbiote/blob/main/src/nexus_symbiote/generators/schemas/vendor/LICENSE-SPDX-3.0.1.txt)); see [NOTICE.txt](https://github.com/aisecnomad/Nexus-Symbiote/blob/main/src/nexus_symbiote/generators/schemas/vendor/NOTICE.txt). Package license expression: `MIT AND Apache-2.0 AND Community-Spec-1.0 AND CC-BY-3.0`.
