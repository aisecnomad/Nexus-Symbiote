# Gate drift in CI

An approved agent can turn hostile in a one-line diff: floating an MCP package to `@latest`, repointing an endpoint to an attacker's host, or removing a deny rule in `.claude/settings.json`. As of `v0.3.0`, `nexus-symbiote diff OLD NEW --fail-on-alert` compares a reviewed baseline against a fresh PR snapshot and fails closed (`exit 1`) on any change rated `medium` or higher.

## Scope and keyless fail-closed behavior

The drift gate compares only what collectors record. Completely unrecognized files or arbitrary local scripts invoked as MCP servers cannot alert ([known limitations](known-limitations.md)).

**Why `NEXUS_SYMBIOTE_SOURCE_BINDING_KEY` is required:** Without the ≥32-character operator binding key, inventories cannot record keyed HMACs over redacted or withheld values — including non-package MCP launch arguments, env/header values, same-host endpoint/index paths, `.npmrc` resolver values, same-depth A2A/RAG URL paths, inline RAG document bodies, withheld-hash prompt imports (non-Markdown `@path` targets), and redacted IDE settings values (`env`, tokens, hook/notify URL paths, command args, headers, permission rule words). Instead of letting silent edits slip through, keyless scans attach a low `completeness` finding to each unbound record, and **`diff --fail-on-alert` fails closed with a `medium` unbound-values alert on every comparison** (even when nothing changed). See [source binding](verification-source-binding.md).

## The trust anchor is the baseline

`baseline` emits an unsigned JSON file, and `diff` checks no signature by itself. The drift gate is only as trustworthy as where the baseline is read from:

```mermaid
flowchart LR
    subgraph trusted["Trusted Base Branch / Maintainer Store"]
        base_rev["Protected base commit<br/>(.nexus-symbiote/reviewed.json)"]
        secret["CI Secret<br/>(NEXUS_SYMBIOTE_SOURCE_BINDING_KEY)"]
        pub_key["Optional Ed25519 pubkey<br/>(outside checkout)"]
    end

    subgraph untrusted["Untrusted Pull Request Checkout"]
        pr_head["PR working tree"]
    end

    subgraph runner["CI Runner Temp ($RUNNER_TEMP)"]
        staged["Staged baseline"]
        cand["Candidate AgentBOM<br/>(scan --no-project-policy)"]
        gate["diff --fail-on-alert<br/>(exit 0 pass / exit 1 alert)"]
    end

    base_rev -->|"git show / gh api"| staged
    pub_key -.->|"verify-attestation<br/>(--max-age-days)"| staged
    pr_head -->|"confined offline scan"| cand
    secret --> cand
    staged --> gate
    cand --> gate
```

- **Read the baseline from the protected base branch (`Assumed`):** Fetch via `git show "$BASE_SHA:.nexus-symbiote/reviewed.json"` or `gh api`, or from a maintainer-only artifact store. Never read from the PR head — an author editing `.mcp.json` could regenerate the baseline in the same commit and pass.
- **Stage both files outside the checkout (`Bounded`):** Write both `reviewed.json` and `agentbom.json` into `$RUNNER_TEMP` (or another directory outside the workspace) so checked-in symlinks cannot swap them.
- **Gate baseline updates (`Assumed`):** Updating the baseline approves everything inside it. Require `CODEOWNERS` review on `.nexus-symbiote/reviewed.json`.
- **Optionally attest the baseline (`Enforced`):** Sign approved baselines with `nexus-symbiote attest --purpose reviewed` and verify with `verify-attestation --max-age-days <N>` using an out-of-checkout Ed25519 public key before `diff` ([attested baseline gate](inventory-attestation.md#gate-a-pull-request-on-an-attested-baseline)). Attestation binds exact bytes to a trusted key, not newest-baseline freshness — always bound age and restrict which file the job selects.
- **Protect the workflow itself (`Assumed`):** Enforce the workflow via a GitHub organization ruleset or `CODEOWNERS` on `.github/` ([protect the gate](#protect-the-gate)). Never check out an untrusted PR head inside `pull_request_target`.

## Take both snapshots the same way

Approve and commit a baseline on the protected branch through a reviewed PR:

```bash
# Same >=32-character secret for the baseline and every later PR scan
export NEXUS_SYMBIOTE_SOURCE_BINDING_KEY="$AGENTBOM_BINDING_KEY"
mkdir -p .nexus-symbiote
nexus-symbiote baseline . --no-project-policy -o .nexus-symbiote/reviewed.json
```

In the PR job, stage the baseline from the base commit and compare it against the fresh PR scan:

```bash
export NEXUS_SYMBIOTE_SOURCE_BINDING_KEY="$AGENTBOM_BINDING_KEY"
BASE_SHA="${BASE_SHA:-origin/main}"
git show "$BASE_SHA:.nexus-symbiote/reviewed.json" > "$RUNNER_TEMP/reviewed.json"
nexus-symbiote scan . --no-project-policy -o "$RUNNER_TEMP/agentbom.json"
nexus-symbiote diff "$RUNNER_TEMP/reviewed.json" "$RUNNER_TEMP/agentbom.json" --fail-on-alert
```

> **Warning:** Taking both snapshots from the same PR checkout compares the PR with itself — that gate can never fail.

### Consistency rules and baseline migrations

| Requirement | Detail |
| --- | --- |
| **Identical policy flags** | Pass `--no-project-policy` (and `--signature-policy`, if used) to both `baseline` and `scan` so checkout policies cannot narrow either snapshot. |
| **Identical binding key** | Use the same ≥32-char `NEXUS_SYMBIOTE_SOURCE_BINDING_KEY` for both snapshots. Mismatched keys alert on every keyed binding; missing keys trigger medium unbound-values alerts and are refused by the Action when `reviewed-baseline` is set. Fork PRs lack secrets — see [protect the gate](#protect-the-gate). |
| **Root-relative paths & agent ID** | Paths are recorded relative to the scan root, so snapshots compare cleanly across checkout locations. Without an [agent manifest](agent-manifest.md) `id`, the repository agent ref is `agent:repository:cdb4ee2aea69cc6a83331bbe` (`repository`). |
| **v1 RAG baselines** | Under RAG structure profile v2, `static_config_hash` changes once per RAG source (`high` diff alert / failed `validate --project`); re-baseline once at the reviewed commit ([RAG sources](verification-source-binding.md#rag-sources)). |
| **Upgrading from `0.1.0` or `0.2.0`** | Re-collect baselines at their reviewed commit: `0.1.0` stored absolute paths and `spec_version` 1.0.0; `0.2.0` (`spec_version` 1.1.0) raises a `high` `spec_version` alert against `v0.3.0` (`spec_version` 1.2.0) and lacks the ninth collector (`source`). |
| **ShadowScan imports** | Compared by normalized content ([compare discovery across reruns](shadowscan-integration.md#compare-discovery-across-reruns)). |

## What the alerts mean

Text output prints security alerts first, followed by notes and component/relationship diffs (`--json-output` emits the same structured records).

| Change | Rating |
| --- | --- |
| Component added | medium (or highest effective finding severity on the added component) |
| Component removed | high for MCP servers/clients, tools, models, instructions/skills, guardrails, IDE agents/extensions, A2A clients/servers, or any record with integrity/pin/binding evidence; medium otherwise |
| MCP endpoint, transport, launch command, launcher package, static source binding, or live-observed tools/instructions/prompts/resource templates changed | critical |
| Tool definition/schema/description/annotations changed; model serialization safety changed to unsafe format/template; `trust_remote_code` set to `true` | critical |
| Security field changed (capabilities, authorizations, claims, endpoints, A2A card URL, `purl`, provider, source URI, signing identity/key ref, permission mode, version pin, `*_ref`/`*_refs`, autonomy level), trust/signing downgraded, or digest removed/changed (including guardrail/eval `config_hash changed.`) | high |
| First content digest binding on a previously unpinned baseline (`Tool definition hash became available — first binding of content the baseline never pinned.`, `Content hash became available — first binding of content the baseline never pinned.`, `File hash (sha256) became available — first binding of content the baseline never pinned.`) | medium |
| Trust tier or signing status raised (unsigned claim requiring review) | medium |
| Risk findings added | medium (or highest added finding severity) |
| Risk findings removed; any other field or producer metadata (`tool_name`, `tool_vendor`) changed | medium |
| Values unbound in either snapshot without `NEXUS_SYMBIOTE_SOURCE_BINDING_KEY` (raised on every comparison, naming no value: `MCP server launch values are unbound in one snapshot; argument, environment and endpoint-path drift is undetectable. Set NEXUS_SYMBIOTE_SOURCE_BINDING_KEY during both collections.` or `Values are unbound in one snapshot without the binding key; a change to them is undetectable and no value is recorded. Set NEXUS_SYMBIOTE_SOURCE_BINDING_KEY during both collections.`) | medium |
| Credential value newly committed (`A value for this credential is now committed in the checkout. Remove it and rotate the credential.`) | high |
| Relationship added | medium; high for `invokes`, `delegates-to`, `acts-as-identity` |
| Relationship removed | medium; high for `uses-guardrail`, `approved-under` |
| Relationship assurance or conditions changed | high |
| Coverage regressed (new failure/gap/exclusion, worse or missing collector status, fewer collectors, changed scope, more unobserved surfaces, lower coverage assurance, or missing completeness claim) | high (naming collector/entries) |
| Scanned surface removed from completeness claim (`1 scanned surface removed (src/old.py): coverage narrowed; components found there are no longer compared.`); added surfaces are info | high |
| Offline advisory receipt narrowed or removed (`Offline advisory coverage narrowed: coverage complete → partial.`): lower `coverage`, fewer `components_checked`, more packages skipped/excluded/unidentified, or changed scope; dropped/garbled counts count as narrowing, while counts absent from older baselines compare as zero (compared semantically, not as a scanned surface) | high |
| Collector newly recorded as non-complete (`Collector 'model' is now recorded as failed; the baseline does not show this gap predates the change.`); newly `complete` is an improvement | high |
| ShadowScan report content/bytes changed without matching digests, worse status, more unmapped entries, new projection limits, or lossy format | high |
| New graph consistency errors (dangling/mistyped refs), `spec_version` mismatch, or unsupported `spec_version` | high |
| IDE settings guardrail removed or widened (`deny_rule_removed`, `sandbox_egress_widened`, `scope_widened`, `malformed_settings_metadata`) | high |

**OAuth scope diffs:** Added and removed scopes are redacted by the [A2A scope rule](verification-source-binding.md#a2a-agent-cards-and-client-entries) and quoted as JSON strings (up to 5 sorted entries per direction plus a count of remaining entries; full sets sit in `capabilities.oauth_scopes`).

**Non-alerting changes and notes:** Added scanned surfaces, coverage improvements, changed `tool_version`, different advisory bundle digests or expanded package counts (emitted as an `info` note naming both bundle digests; recorded advisories compare by receipt presence, not bundle digest), unchanged regenerated ShadowScan reports, and reordered unmapped ShadowScan entries never alert. **Notes** (printed even with zero changes) highlight shared gaps, shared graph issues, reversed timestamps, and absolute-vs-relative path mismatches.

## Exit status

| Exit code | Meaning |
| --- | --- |
| `0` | No security alerts (or `--no-fail-on-alert` explicitly set) |
| `1` | One or more security alerts (`medium` or higher), or unreadable/invalid input |
| `2` | Missing file path or CLI usage error |

The gate (`--fail-on-alert`) is enabled by default; only `--no-fail-on-alert` disables it.

## Protect the gate

On `pull_request`, GitHub runs the workflow from the PR's merge commit, allowing a PR to pass `--no-fail-on-alert` or delete the step unless workflow edits are restricted. Enforce the gate in one of two ways:

1. **GitHub organization (recommended):** Require the workflow through an organization ruleset (*Require workflows to pass before merging*), pinning the gate to a reusable workflow ref outside the PR's reach.
2. **Single repository:** Run on `pull_request` with `contents: read`, fetch the baseline from `github.event.pull_request.base.sha` into `$RUNNER_TEMP`, inject `NEXUS_SYMBIOTE_SOURCE_BINDING_KEY` from a repository secret, require mandatory `CODEOWNERS` review on `.github/` and `.nexus-symbiote/reviewed.json`, and mark the job a required branch-protection check:

```yaml
name: Agent inventory gate
on: pull_request
permissions:
  contents: read
jobs:
  inventory:
    # Fork pull requests receive no secrets, so the keyed comparison runs only for
    # pull requests from this repository.
    if: github.event.pull_request.head.repo.full_name == github.repository
    runs-on: ubuntu-latest
    timeout-minutes: 15
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false
      - name: Stage the reviewed baseline from the base branch
        env:
          GH_TOKEN: ${{ github.token }}
          BASE_SHA: ${{ github.event.pull_request.base.sha }}
        run: >-
          gh api -H 'Accept: application/vnd.github.raw'
          "repos/$GITHUB_REPOSITORY/contents/.nexus-symbiote/reviewed.json?ref=$BASE_SHA"
          > "$RUNNER_TEMP/reviewed.json"
      - uses: aisecnomad/Nexus-Symbiote@<reviewed-40-character-commit-sha>
        env:
          NEXUS_SYMBIOTE_SOURCE_BINDING_KEY: ${{ secrets.AGENTBOM_BINDING_KEY }}
        with:
          scan-path: .
          reviewed-baseline: ${{ runner.temp }}/reviewed.json
```

> **Warning (Avoid `pull_request_target` with untrusted checkouts):** `pull_request_target` runs in the base repository's privileged security context; any build, test, cache, or secret step turns an untrusted fork checkout into secret exfiltration or repository compromise ("pwn request").

- **Same-repository vs. fork PRs:** Fork PRs receive no secrets, so the Action refuses `reviewed-baseline` and keyless `diff --fail-on-alert` fails closed on unbound values. Run keyed comparisons on same-repository PRs and trusted branches.
- **Required-check interaction with `if:`:** A skipped job counts as passed for branch protection. Repositories accepting fork PRs should also run the keyed gate on a trusted pre-merge event such as `merge_group` (merge queue). A separate keyless fork job passes only when no inventory record carries unbound values.
