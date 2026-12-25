# GitHub Action

On `pull_request`, GitHub runs the workflow from the PR's merge commit — so an unguarded workflow lets a pull request lower thresholds or delete its own gate. As of `v0.3.0`, the composite Action installs an isolated hash-locked runtime, enforces `--no-project-policy`, filters runner tokens from child processes, and evaluates collection, completeness, integrity, risk, and drift gates.

All inputs and outputs are declared in [`action.yml`](../action.yml). Enforce branch/ruleset protection before relying on this Action for merge admission ([protect the gate](drift-gate.md#protect-the-gate)).

## Add it to a workflow

Pin to a reviewed 40-character commit SHA (never a mutable tag), keep permissions `contents: read`, and always set `timeout-minutes`:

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
          sarif-upload: 'false'
```

### Runtime isolation and hygiene

| Control | Tier | Guarantee |
| --- | --- | --- |
| **Isolated runtime install** | **Bounded** | Installs hash-locked dependencies (including Sigstore) into a private venv (`--isolated`, `PIP_CONFIG_FILE=/dev/null`, `--no-index`) kept off `PATH` without reading workspace pip configs. |
| **Checkout policy ignored** | **Bounded** | Always passes `--no-project-policy` and fails closed on collection errors. |
| **Log-injection neutralization** | **Bounded** | Wraps child output inside a random `stop-commands` token and writes Action outputs before collection starts so checkout text cannot forge workflow commands. |
| **Default exclusion accounting** | **Bounded** | Records occupied accepted exclusions in `metadata.completeness.unobserved_surfaces`, reconciled during `--project` validation. |
| **Wall-clock timeout** | **Assumed** | Always set `timeout-minutes` on the job: crafted repositories within size limits can still prolong parsing. |

## What each gate checks

**Action outputs:**

- `result`: `passed` or `failed`.
- `aibom-digest`: `sha256:<hex>` of the exported AgentBOM.
- `gates`: JSON object mapping `collection`, `completeness`, `integrity`, `risk`, and `drift` to `passed`, `failed`, `skipped`, or `not-run`. Any gate disabled via input logs a warning.

| Gate / feature | Key inputs | Default & fail-closed behavior |
| --- | --- | --- |
| **Collection & default excludes** | `scan-path`, `accept-default-excludes`, `limits` | Accepts `root:.git` by default (explicit `.git` also accepts nested submodule metadata; `'false'` flags every occupied built-in exclusion). `limits` raises [collection limits](collection-limits.md#set-a-limit) (e.g. `'entries=200000,model-total-bytes=512GiB'`); job-level `NEXUS_SYMBIOTE_LIMITS` is ignored. |
| **Completeness & integrity** | `validate`, `validate-integrity`, `signature-policy`, `allow-unsigned-discovery` | `validate: 'true'` requires complete 9-collector coverage plus at least one verified digest/signature with zero unknown evidence. Models pass only as SafeTensors with every weight signed/pinned in caller-owned `signature-policy` ([model integrity](model-integrity.md#operator-signature-policy)). Unsigned ShadowScan reports fail unless `allow-unsigned-discovery: 'true'` (warns). Instruction digests satisfy integrity without verifying MCP servers ([known limitations](known-limitations.md#gates-and-drift)) — pair with `reviewed-baseline` for MCP governance. Set `validate-integrity: 'false'` for completeness only, or `validate: 'false'` to skip both. |
| **Risk gate** | `risk-check`, `fail-on-severity`, `risk-threshold`, `credential-allowlist` | Always reconciles against `scan-path` with the same signer policy. `fail-on-severity` defaults to **`high`** (stricter than CLI's `critical`; set `none` to disable with warning). `risk-threshold` (`0–100`) gates the uncapped risk sum (`'0'` disables only the score threshold; severity, `invalid_safetensors`, completeness, and missing-evidence checks stay active). |
| **Drift gate** | `reviewed-baseline`, `reviewed-baseline-attestation`, `trusted-keys`, `source-binding-key` | Compares an absolute baseline path **outside `GITHUB_WORKSPACE`** via `diff --fail-on-alert`, exporting `drift-passed` and `drift-alerts`. Requires a ≥32-char `source-binding-key` / `NEXUS_SYMBIOTE_SOURCE_BINDING_KEY` (refuses `reviewed-baseline` without it; warns if absent without baseline). Optionally verifies a DSSE `reviewed` attestation with Ed25519 public key PEMs outside `GITHUB_WORKSPACE` before diffing ([drift gate](drift-gate.md)). |
| **Provenance & SARIF** | `attest`, `sarif-upload`, `artifact-name`, `sarif-category` | `attest: 'true'` signs build provenance via `actions/attest-build-provenance` (requires `id-token: write`, `attestations: write`). `sarif-upload: 'true'` uploads SARIF (requires `security-events: write`; skipped with warning when ShadowScan discovery is merged). Set distinct `artifact-name` and `sarif-category` when running multiple Action steps. |

### Job environment filtering

Before launching `scan`, `validate`, `risk`, or `diff`, the Action strips these variables from child processes:

- `NEXUS_SYMBIOTE_MODE`, `NEXUS_SYMBIOTE_SIGSTORE_TRUST_ROOT`, `NEXUS_SYMBIOTE_SIGSTORE_TRUST_ROOT_SHA256`, `NEXUS_SYMBIOTE_LIMITS` — prevents earlier workflow steps from enabling live mode, swapping the Sigstore trust root, or raising limits.
- `ACTIONS_ID_TOKEN_REQUEST_*`, `ACTIONS_RUNTIME_*`, `ACTIONS_RESULTS_URL`, `ACTIONS_CACHE_URL`, `GITHUB_TOKEN`, `GH_TOKEN` — prevents runner/OIDC token exposure to child processes.

> **Warning:** Environment filtering is **not** a process sandbox. Same-UID processes can still read the parent process environment and custom job secrets (including `NEXUS_SYMBIOTE_SOURCE_BINDING_KEY`).

## Supply the signer policy

Write the signer policy **outside `GITHUB_WORKSPACE`** from a trusted repository or organization variable ([signer policy format](cli-reference.md#signer-policy)):

```yaml
      - name: Write the signer policy
        env:
          SIGNER_POLICY: ${{ vars.NEXUS_SYMBIOTE_SIGNER_POLICY }}
        run: printf '%s' "$SIGNER_POLICY" > "$RUNNER_TEMP/signers.json"
      - uses: aisecnomad/Nexus-Symbiote@<reviewed-40-character-commit-sha>
        with:
          scan-path: .
          signature-policy: ${{ runner.temp }}/signers.json
```

**Placement and ownership rules (fail-closed):**

- Original `signature-policy` and `trusted-keys` files must sit outside `GITHUB_WORKSPACE` and any enclosing Git repository, with zero symlinks or extra hard links.
- On POSIX, the file and every ancestor directory must be owned by the caller or `root`; the file must be owner-writable only (`0600` in a `0700` directory recommended, umask `022`), and any group-/world-writable ancestor must have the sticky bit.
- In `container:` jobs where host UID owns `runner.temp`, mount operator files under a container-owned or `root`-owned directory (for example `/run/nexus-operator/signers.json`) without group write bits (avoid `2775` `fsGroup` volumes).
- The Action stages one private copy into a verified temp directory (`RUNNER_TEMP`, platform temp dir, or `/tmp`), publishes its SHA-256 in `signature-policy-digest`, and verifies Sigstore bundles offline exclusively against the trust root bundled in its hash-locked `sigstore` package.

## Suppress a reviewed credential sample

Because the Action runs with `--no-project-policy`, a `.nexus-symbiote-credential-allowlist.yaml` inside the checkout is never read — a pull request cannot vouch for its own tokens. To suppress a reviewed vendor example key, write an operator [credential allowlist](credential-allowlist.md#an-operators-list) **outside `GITHUB_WORKSPACE`** from a trusted variable:

```yaml
      - name: Write the credential allowlist
        env:
          CREDENTIAL_ALLOWLIST: ${{ vars.NEXUS_SYMBIOTE_CREDENTIAL_ALLOWLIST }}
        run: printf '%s' "$CREDENTIAL_ALLOWLIST" > "$RUNNER_TEMP/credential-allowlist.yaml"
      - uses: aisecnomad/Nexus-Symbiote@<reviewed-40-character-commit-sha>
        with:
          scan-path: .
          credential-allowlist: ${{ runner.temp }}/credential-allowlist.yaml
```

The same placement and ownership rules as `signature-policy` apply (64 KiB file limit). The Action passes one private snapshot to collection, validation, and risk gating; every suppressed or unused entry is logged in `policy_weakened`, retained in the evidence artifact, and included in SARIF run properties.
