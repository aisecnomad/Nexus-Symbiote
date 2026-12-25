# Examples: offline walkthrough

Run Nexus SymBiote (`v0.3.0`) end-to-end in under 5 minutes without credentials, network access, or executing a single line of target code.

[`demo-agent/`](demo-agent) is a synthetic support-assistant repository containing three MCP servers, an instruction file, a SafeTensors model, a RAG source, an A2A Agent Card, a Dockerfile, and IDE agent settings. Every step below — except optional step 6 — runs **completely offline**.

For a real third-party repository walkthrough, see [Scanning a public agent project](../docs/tutorials/scanning-a-public-agent.md).

## Prerequisites

Complete [Install from reviewed source](../README.md#install-from-reviewed-source) (the PyPI wheel excludes `examples/`), then activate the virtual environment:

```bash
cd Nexus-Symbiote && . .venv/bin/activate
```

## 1. Inventory the project

```bash
nexus-symbiote scan examples/demo-agent -o demo.aibom.json
nexus-symbiote summary demo.aibom.json
```

All nine collectors complete and record 11 components across 9 types. The scan passes the default gate (exit `0`) with a warning for risk score 41, below the default fail threshold of 50. The score comes from three high, four medium and four low findings.

| Severity | Component | Finding |
| --- | --- | --- |
| **high** | `memory` MCP server | Unpinned package reference (`@latest`) |
| **high** | `models/intent-classifier.safetensors` | No verified, artifact-bound signature |
| **high** | `ollama/ollama:latest` container image | No immutable digest pin |
| **medium** | `notes` and `memory` MCP servers | `stdio` transport runs as an unverified local process |
| **medium** | `notes` MCP server | Exact pin still resolves transitive dependencies at launch (`transitive_resolution`) |
| **medium** | `product-notes` retrieval source | No declared content-filtering control |
| **low** | `notes`, `tickets`, `support-research-assistant`, `product-notes` | Values unbound without `NEXUS_SYMBIOTE_SOURCE_BINDING_KEY` |

## 2. Verify passing risk check and intentional integrity deny

```bash
nexus-symbiote risk demo.aibom.json --no-project-policy
nexus-symbiote validate demo.aibom.json --project examples/demo-agent --no-project-policy
```

- `risk` exits `0` (score `41 < 50`, zero `critical` findings).
- `validate` **exits `1` intentionally**: completeness passes across all 9 collectors, but model integrity remains `UNKNOWN` without an out-of-checkout `--signature-policy` — proving that a complete inventory is not automatically approvable.

## 3. Export standard formats

Project the exact same static collection to CycloneDX 1.7, SPDX 3.0.1, and SARIF 2.1.0:

```bash
nexus-symbiote scan examples/demo-agent -f cyclonedx -o demo.cdx.json
nexus-symbiote scan examples/demo-agent -f spdx -o demo.spdx.json
nexus-symbiote scan examples/demo-agent -f sarif -o demo.sarif
```

## 4. Catch supply-chain drift

Copy the demo to a temp directory, float a pinned MCP server to `@latest`, and repoint an MCP endpoint to an attacker domain:

```bash
demo_copy="$(mktemp -d)"
cp -r examples/demo-agent/. "$demo_copy/"
nexus-symbiote scan "$demo_copy" -o before.json
sed -i.bak -e 's/server-filesystem@2025.8.21/server-filesystem@latest/' \
  -e 's#https://mcp.example.com/mcp#https://mcp.attacker.example/mcp#' \
  "$demo_copy/.mcp.json"
nexus-symbiote scan "$demo_copy" -o after.json
nexus-symbiote diff before.json after.json --fail-on-alert
```

`diff` exits `1` with four security alerts:

- **2 `CRITICAL` alerts:** Repointed `tickets` endpoint and floated `notes` launcher package/binding change.
- **2 `MEDIUM` unbound-values alerts:** Emitted because `NEXUS_SYMBIOTE_SOURCE_BINDING_KEY` was unset.

Because inventories store root-relative paths, snapshots compare cleanly across checkout directories. See [gate drift in CI](../docs/drift-gate.md) for staging baselines outside PR reach.

## 5. Import a ShadowScan discovery report

[Nexus-ShadowScan](https://github.com/Hunzee-VC/Nexus-ShadowScan) discovers agents across broad infrastructure; Nexus SymBiote imports and checks projection integrity:

```bash
nexus-symbiote import-shadowscan tests/fixtures/shadowscan/code-report-0.1.4.json \
  --report-only -o imported.aibom.json
nexus-symbiote verify-discovery imported.aibom.json \
  tests/fixtures/shadowscan/code-report-0.1.4.json --projection
```

Without `--report-only`, `import-shadowscan` exits `1` because imported discovery claims never establish complete local verification.

## 6. Query live advisories (optional, requires network)

```bash
nexus-symbiote --live advisories demo.aibom.json -o advisories.json
```

Queries OSV over HTTPS for the exact npm pin `@modelcontextprotocol/server-filesystem@2025.8.21` (append `--dry-run` to preview offline). See [offline and live modes](../docs/offline-and-live-modes.md).

## 7. Compare against OpenTelemetry traces

Reconcile the static inventory with the synthetic trace [`traces/demo-agent.otlp.json`](traces/demo-agent.otlp.json) offline:

```bash
nexus-symbiote trace-diff demo.aibom.json examples/traces/demo-agent.otlp.json
```

Exits `1`: the trace reports an undeclared hosted model and a `search_tickets` call on the declared `tickets` endpoint ([trace evidence](../docs/trace-evidence.md)).
