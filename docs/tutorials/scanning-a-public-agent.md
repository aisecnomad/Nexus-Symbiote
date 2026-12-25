# Scanning a public agent project

This guide walks through an end-to-end Nexus SymBiote (`v0.3.0`) workflow on a real third-party repository: pinned checkout, offline inventory, intentional deny-path verification, standard BOM exports, keyed drift detection, and pinned CI wiring.

For a self-contained synthetic walkthrough (including ShadowScan import and OTLP trace diffing), see [`examples/README.md`](../../examples/README.md).

> **Scope note:** Findings reflect only what static collectors can read in supported files. A clean scan or passing gate is never a security review or approval of the target repository.

## Prerequisites

- **Linux or macOS** with **Python 3.11–3.14**, `git`, and `jq`.
- **Nexus SymBiote `v0.3.0`** installed via [install from reviewed source](../../README.md#install-from-reviewed-source) or [install a verified release](../../README.md#install-a-verified-release).

Verify the CLI responds before scanning:

```bash
nexus-symbiote --version
```

## 1. Pin a reviewed revision

Clone the target repository and detach to the exact 40-character commit SHA you intend to review (never scan a floating branch when producing a review artifact):

```bash
git clone https://github.com/modelcontextprotocol/servers.git public-mcp-servers
cd public-mcp-servers
git checkout --detach <40-character-commit-sha-you-reviewed>
cd -
```

Any public agent repository works. `modelcontextprotocol/servers` is representative because it ships multiple MCP server packages and package manifests.

## 2. Collect an offline inventory

Static collection runs **offline by default** and never imports project code, loads weights, or spawns MCP launchers. Pass `--no-project-policy` so an untrusted checkout cannot influence gates, and accept Git metadata with `--accept-default-exclude .git`:

```bash
nexus-symbiote scan public-mcp-servers \
  --accept-default-exclude .git \
  --no-project-policy \
  -o public.aibom.json
nexus-symbiote summary public.aibom.json
```

`scan` runs all **nine** built-in collectors (`mcp`, `model`, `prompt`, `rag`, `registry`, `shadowscan`, `a2a`, `ide_agents`, `source`) and prints component counts per collector. Inspect coverage, failures, and exclusions directly:

```bash
jq '.metadata.completeness | {scanner_status, scan_failures, exclusions, surfaces_excluded}' public.aibom.json
```

Zero matches from a collector with status `complete` means the collector searched its supported paths and found none — not a failure.

### Prove the fail-closed coverage gate works

Scope a scan to two collectors with repeated `--scanner` flags:

```bash
nexus-symbiote scan public-mcp-servers \
  --accept-default-exclude .git \
  --no-project-policy \
  --scanner mcp --scanner registry \
  -o public.mcp-only.aibom.json
```

This command writes `public.mcp-only.aibom.json` and **exits `1`**: the seven omitted collectors record `unknown` (never clean), and the default completeness gate requires all nine. Add `--report-only` during exploration, and never treat a scoped scan as an approval.

## 3. Validate and risk-gate

Reconcile the inventory against the checkout and evaluate risk thresholds:

```bash
nexus-symbiote validate public.aibom.json \
  --project public-mcp-servers \
  --accept-default-exclude .git \
  --no-project-policy
nexus-symbiote risk public.aibom.json \
  --project public-mcp-servers \
  --accept-default-exclude .git \
  --no-project-policy
```

Expect exit `1` on most public repositories: unpinned package references, missing container digest pins, and unverified model weights surface as gate failures rather than passing silently. If you modify files inside `public-mcp-servers` between `scan` and `validate`, reconciliation rejects the stale snapshot ([source binding](../verification-source-binding.md)).

## 4. Export standard BOMs

Project the same static collection into CycloneDX 1.7, SPDX 3.0.1, and SARIF 2.1.0:

```bash
nexus-symbiote scan public-mcp-servers --accept-default-exclude .git --no-project-policy -f cyclonedx -o public.cdx.json
nexus-symbiote scan public-mcp-servers --accept-default-exclude .git --no-project-policy -f spdx     -o public.spdx.json
nexus-symbiote scan public-mcp-servers --accept-default-exclude .git --no-project-policy -f sarif    -o public.sarif
```

CycloneDX and SPDX embed a digest-bound native AgentBOM extension for lossless recovery; dropping that extension discards agent-native fields. SARIF exports findings for review only ([standard exports](../standard-exports.md)).

## 5. Catch supply-chain drift on the next revision

Set a secret `NEXUS_SYMBIOTE_SOURCE_BINDING_KEY` (≥32 characters, stored in a CI secret or password manager, never in the repository). The key computes HMACs over redacted MCP launch arguments, environment values, and endpoint paths so `diff` detects value-only changes without exporting secrets:

```bash
# Same >=32-character secret for baseline and every subsequent scan
export NEXUS_SYMBIOTE_SOURCE_BINDING_KEY="$AGENTBOM_BINDING_KEY"

nexus-symbiote scan public-mcp-servers --accept-default-exclude .git --no-project-policy -o reviewed.aibom.json
# ... after the target advances to a new reviewed commit ...
nexus-symbiote scan public-mcp-servers --accept-default-exclude .git --no-project-policy -o current.aibom.json
nexus-symbiote diff reviewed.aibom.json current.aibom.json --fail-on-alert
```

- **Unchanged trees (with key):** Prints `No changes detected.` and exits `0`.
- **Missing key (fail-closed):** `diff --fail-on-alert` exits `1` with `medium` unbound-values alerts even on identical checkouts because redacted values cannot be verified unchanged.
- **Alert triggers (`medium` and above):** Changed MCP launcher package/version, altered npm lockfile integrity (`npm-shrinkwrap.json` included), replaced static MCP tool implementation, A2A URL downgrade to HTTP, broadened IDE allowances, removed component, or coverage regression. See [gate drift in CI](../drift-gate.md#what-the-alerts-mean).

## 6. Wire into CI

Add the GitHub Action to any repository that consumes or ships an agent, pinned to a reviewed 40-character commit SHA with read-only permissions and an explicit timeout:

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

> **Warning:** On `pull_request`, GitHub executes the workflow from the PR's merge commit, so a hostile PR can edit inputs or delete the step. Protect `.github/` and reviewed baselines via organization rulesets or `CODEOWNERS` ([protect the gate](../drift-gate.md#protect-the-gate)).

The Action installs its own hash-locked runtime and passes `--no-project-policy`, so a PR's `.nexus-symbiote.yaml` cannot weaken gates. Enabling `sarif-upload: 'true'` additionally requires `security-events: write` and GitHub Code Scanning entitlement.

## 7. What you have — and what you do not

| Established by this workflow | Not established |
| --- | --- |
| An offline AgentBOM for one pinned commit across all 9 collectors | Proof that models are benign or tool backends obey their descriptions ([security model](../security-model.md)) |
| Standard CycloneDX 1.7, SPDX 3.0.1, and SARIF 2.1.0 exports from one collection | Multi-surface enterprise discovery (use [Nexus-ShadowScan](https://github.com/Hunzee-VC/Nexus-ShadowScan) and import reports) |
| Fail-closed keyed drift detection between revisions | Guarantees about future commits or unrecognized file formats ([known limitations](../known-limitations.md)) |

## Next steps

- Run the synthetic drift, ShadowScan import, and OTLP trace walkthrough in [`examples/README.md`](../../examples/README.md).
- Read [operational guidance](../operational-guidance.md) before enabling CI admission gates, and [runtime assurance](../runtime-assurance.md) for signed runtime contracts.
- File issues for missing collectors or edge cases at [GitHub Issues](https://github.com/aisecnomad/Nexus-Symbiote/issues).
