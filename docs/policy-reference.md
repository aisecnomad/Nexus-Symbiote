# Policy reference

A pull request can edit `.nexus-symbiote.yaml` right alongside the code it introduces. As of `v0.3.0`, Nexus SymBiote treats every checkout policy as **untrusted input from whoever can modify the checkout**: settings that **tighten** gates apply automatically, while settings that **weaken** gates are withheld unless explicitly accepted and remain bounded by any caller-supplied `--operator-policy`.

- [Where the policy comes from](#where-the-policy-comes-from)
- [Signed operator policy](#signed-operator-policy)
- [File format](#file-format)
- [Settings](#settings)
- [Suppressions](#suppressions)
- [What `policy_weakened` reports](#what-policy_weakened-reports)
- [Where the governing policy is recorded](#where-the-governing-policy-is-recorded)
- [Not supported](#not-supported)
- [Common errors](#common-errors)

## Where the policy comes from

| Command | Checkout policy path | Disable checkout policy |
| --- | --- | --- |
| `scan PATH` | `PATH/.nexus-symbiote.yaml` or `PATH/.nexus-symbiote.yml` | `--no-project-policy` |
| `validate`, `risk` | `.nexus-symbiote.yaml` / `.yml` in `--project` root | `--no-project-policy` |
| `baseline` | Scanned directory for collection; staged inventory is then re-gated against the built-in risk policy | `--no-project-policy` |

### Precedence rules (`Bounded`)

1. **Operator floor first:** When `--operator-policy` is supplied (outside the checkout), it sets the governing floor (`src/nexus_symbiote/operator_policy.py`). Otherwise, the built-in policy governs.
2. **Automatic tightening:** Every checkout setting stricter than the governing policy applies automatically, even inside a mixed file. For example, a checkout requesting both a stricter `minimum_assurance_level: "observed"` and a higher `fail_threshold: 80` gets `"observed"` immediately while `fail_threshold` stays capped at `50.0` (`tests/test_mixed_checkout_policy.py`).
3. **Withheld relaxations:** Any setting that weakens a gate or changes `output.default_format` is withheld with a stderr warning unless the caller passes `--accept-project-policy` after reviewing the file. Even with `--accept-project-policy`, a checkout cannot exceed the bounds of a supplied `--operator-policy`.
4. **Explicit bypass of checkout files:** Pass `--no-project-policy` to skip `.nexus-symbiote.yaml` completely. The GitHub Action and pre-commit hooks always set `--no-project-policy`. CI environment variables never alter policy selection.
5. **CLI overrides:** Explicit flags such as `--threshold`, `--fail-on-severity`, and `--scanner` override per run and record source `cli` in `risk --json-output`.

**Failure behavior (fail-closed):** A malformed, empty, ambiguous (both `.yaml` and `.yml` present), symlinked, oversized (>1 MiB), or unreadable checkout policy aborts the command even when `--accept-project-policy` is passed. Exit status is `1` (`4` with `--detailed-exit-codes`; Click rejects an unreadable project root with `2`). `init` requires one unambiguous target.

**Unapplied policy reporting:** When `validate` or `risk` leaves a checkout policy unused, JSON output includes `policy_unapplied` with `reason`: `not-accepted`, `relaxations-not-accepted`, or `project-not-specified` (plus a safely neutralized filename when identifiable). `--no-project-policy` suppresses this field and its warning. Applied relaxations always appear in `policy_weakened`.

## Signed operator policy

As of `v0.3.0`, `scan`, `validate`, and `risk` accept an operator-owned policy file provisioned **outside the scanned checkout and outside every enclosing Git repository** (`Enforced` when DSSE-verified, `Bounded` for placement):

| Flag | Purpose & validation |
| --- | --- |
| `--operator-policy FILE` | Operator policy YAML (same schema as below; max 1 MiB, regular file, no symlinks, no extra hard links, owned by caller/root, not world-writable). Checkout policy may only narrow it. |
| `--operator-policy-attestation FILE` | Ed25519 DSSE envelope (`purpose: policy`, exact-bytes match) over `--operator-policy`. Required unless `--allow-unsigned-operator-policy` is passed. |
| `--operator-policy-key FILE` | Trusted Ed25519 public key PEM outside the checkout/policy/envelope Git tree (repeatable). Required with `--operator-policy-attestation`. |
| `--operator-policy-max-age-days INT` | Maximum attestation age in days (default: `90`; `0` disables age check). |
| `--allow-unsigned-operator-policy` | Explicitly accepts `--operator-policy` without a verified DSSE envelope (mutually exclusive with `--operator-policy-attestation` and `--operator-policy-key`). |

```bash
# Enforce a signed operator policy while ignoring checkout policies
nexus-symbiote scan /path/to/agent \
  --no-project-policy \
  --operator-policy /run/nexus-operator/policy.yaml \
  --operator-policy-attestation /run/nexus-operator/policy.dsse.json \
  --operator-policy-key /run/nexus-operator/policy-signing.pub \
  -o agentbom.json
```

**Failure behavior:** Missing attestation/key (without `--allow-unsigned-operator-policy`), invalid signature, expired attestation, or unsafe placement inside the checkout aborts before scanning (`OperatorPolicyError` / `OperatorPolicyAttestationError`).

## File format

Generate a commented starter file with `nexus-symbiote init`. Parsing is strict and **fails closed**:

- Unknown keys, duplicate keys, and wrong types fail with the exact field path (for example, `invalid or unsupported settings: risk (warn_threshold cannot exceed fail_threshold)`).
- Booleans must be native YAML booleans (`true`, `false`); quoted `"false"` is rejected.
- `version` must be the quoted string `"1.0"`; unquoted `1.0` parses as a float and is rejected.
- YAML anchors and aliases are rejected. Files are capped at 1 MiB and at the maximum YAML node count of a full policy (1,000 suppressions).

The exact built-in default policy (`default_policy()`):

```yaml
version: "1.0"
scan:
  scanners: ["mcp", "model", "prompt", "rag", "registry", "shadowscan", "a2a", "ide_agents", "source"]
  exclude_paths: ["node_modules", ".git", "__pycache__", ".venv"]
  failure_mode: "error"
risk:
  fail_threshold: 50.0
  warn_threshold: 25.0
  fail_on_severity: "critical"
  ignore_categories: []
  suppressions: []
validate:
  require_completeness: true
  require_integrity: true
  minimum_assurance_level: "declared"
  require_discovery_signature: false
output:
  default_format: "json"
```

## Settings

| Key | Type | Default | Security impact & validation |
| --- | --- | --- | --- |
| `version` | `string` | `"1.0"` | Required literal `"1.0"`. Any other value or unquoted float fails closed. |
| `scan.scanners` | `list[string]` | All 9 built-in collectors | Collectors `scan` runs. Omitting any collector marks it `unknown` (partial coverage fails scan/risk gates) and logs in `policy_weakened`. Overridden per run by `--scanner`. |
| `scan.exclude_paths` | `list[string]` | `node_modules`, `.git`, `__pycache__`, `.venv` | Root-relative paths skipped. Built-in names plus `venv` are always skipped (recording a coverage gap if present inside a skill/command/rule/subagent dir). Extra entries that match files record `surfaces_excluded`, fail gates, and log in `policy_weakened`. Absolute paths and `..` are refused. |
| `scan.failure_mode` | `enum` | `"error"` | `"report-only"` exits `0` regardless of scan gate outcome (except `scan --check` still exits `1` on unverified ShadowScan discovery). Logged in `policy_weakened`. |
| `risk.fail_threshold` | `float` | `50.0` | Fails risk gate when the uncapped weight sum (`critical: 10`, `high: 7`, `medium: 4`, `low: 1`, `info: 0`) reaches this value. Must be positive; values >`50.0` log in `policy_weakened`. Overridden by `--threshold` or Action `risk-threshold` (`0–100`; `0` passes `--no-score-threshold`). |
| `risk.warn_threshold` | `float` | `25.0` (capped at `fail_threshold`) | Marks `risk_level: high` and `warning_threshold_exceeded: true` without failing gates. Must be ≤ `fail_threshold`; values >`25.0` log in `policy_weakened`. |
| `risk.fail_on_severity` | `enum` | `"critical"` | Fails on any finding at or above `critical`, `high`, `medium`, `low`, or `info`. `"none"` disables severity gating and logs in `policy_weakened`. Overridden by `--fail-on-severity` (GitHub Action defaults to `high`). |
| `risk.ignore_categories` | `list[string]` | `[]` | Excludes exact finding category names across all components (`ignored_findings`). Prefer fingerprint-bound [suppressions](#suppressions). Logged in `policy_weakened`. |
| `risk.suppressions` | `list[object]` | `[]` | Accepts one reviewed finding by exact SHA-256 fingerprint (max 1,000 entries). Every entry logs in `policy_weakened`. |
| `validate.require_completeness` | `bool` | `true` | `false` skips completeness and `--project` reconciliation in `validate` (`risk --project` still reconciles). Logged in `policy_weakened`. |
| `validate.require_integrity` | `bool` | `true` | `false` skips integrity verification in `validate`. Logged in `policy_weakened`. |
| `validate.minimum_assurance_level` | `enum` | `"declared"` | `"observed"` requires every component to have collector-measured byte identity or local repository presence (hosted-model or supplier-only declarations fail; reconciled ShadowScan reports are exempt). `"verified"` always fails offline. |
| `validate.require_discovery_signature` | `bool` | `false` | Requires `--signature-policy` to verify ShadowScan reports under `--project` (fails without `--project` whenever ShadowScan evidence is present, even with `--allow-unsigned-discovery`). Use `--require-discovery-signature` when running with `--no-project-policy`. |
| `output.default_format` | `enum` | `"json"` | Default `scan` output format (`json`, `cyclonedx`, `spdx`, `sarif`) when `-f` is omitted. Non-`json` values log in `policy_weakened`. |

### Category names

`ignore_categories` and `suppressions` match exact category strings printed by `risk --json-output` (unknown names are ignored with no effect). See [finding catalog](finding-catalog.md#categories) for the full test-verified list in `v0.3.0`.

## Suppressions

A suppression accepts one reviewed false positive without disabling a category or gate globally. Every entry binds to the finding's **SHA-256 fingerprint** (`Enforced` digest match) and an explicit UTC expiry date:

```yaml
risk:
  suppressions:
    - component_ref: "model:fixtures/firmware.bin"
      category: "serialization_format_unknown"
      fingerprint: "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
      reason: "Test fixture, never loaded by the agent"
      owner: "security@example.com"
      expires: 2027-01-31
```

| Field | Required | Validation rule |
| --- | --- | --- |
| `component_ref` | Yes | Exact `component_ref` from `risk --json-output`. Wildcards (`*`) are refused. |
| `category` | Yes | Exact finding category name. |
| `fingerprint` | Yes | `sha256:<64 lowercase hex digits>` copied from `risk` / `risk --json-output`. |
| `reason` | Yes | Non-empty justification for accepting the finding. |
| `owner` | Yes | Accountable reviewer or team identifier. |
| `expires` | Yes | Calendar date `YYYY-MM-DD` (UTC end-of-day). Timestamps and permanent suppressions are rejected. |

> **Note:** Vendor-shaped hardcoded credential findings cannot be suppressed here — they require an explicit [credential allowlist](credential-allowlist.md).

### How fingerprints bind to content

- The fingerprint is the SHA-256 of compact sorted-key ASCII JSON over `{component_ref, category, severity, detail, content}`.
- `content` binds to the component's digest (`content_hash`, `definition_hash`, `schema_hash`, `config_hash`, or `hashes.sha256`), falling back for non-model components to collector binding hashes (`static_value_binding`, `static_config_hash`, `static_card_hash`, `config_hash`, `settings_hashes`).
- Prompt files with withheld `content_hash` (non-Markdown `@path` imports or non-Markdown symlink targets) bind to keyed `static_value_binding` when scanned with `NEXUS_SYMBIOTE_SOURCE_BINDING_KEY`; without the key, no suppression can match them.
- Changing a single byte of the file, configuration, or finding severity invalidates the fingerprint automatically. One malformed entry invalidates the entire policy file.

### Matching and lifecycle

| State | Behavior | Recorded in `risk --json-output` |
| --- | --- | --- |
| **Active match** | Excludes only that exact `(component_ref, category, fingerprint)` from score, severity counts, and gates. | `suppressed_findings` (and `policy_weakened`) |
| **Expired** | After `expires` (UTC), suppresses nothing and **fails the risk gate**. | `suppressions_expired` (`suppression of CATEGORY on REF expired on DATE`) |
| **Stale** | Component/category still has findings with a different fingerprint; suppresses nothing so the reviewer must re-verify. | `suppressions_stale` (includes `current_fingerprints`) |
| **Unused** | Matches no finding in the inventory. | `suppressions_unused` |

**Bypass protection:** `--no-project-policy` ignores all checkout suppressions, and `baseline` always re-gates under the built-in policy so suppressions cannot promote a baseline.

## What `policy_weakened` reports

`policy_weakened` enumerates every active setting that gates less strictly than the built-in policy or alters default output:

| Entry | Reported when |
| --- | --- |
| `validate.require_completeness=false`, `validate.require_integrity=false` | Check is disabled |
| `risk.fail_on_severity=none` | Severity gate is disabled |
| `risk.fail_threshold=VALUE`, `risk.warn_threshold=VALUE` | Threshold exceeds built-in default |
| `risk.ignore_categories=NAMES` | Any category is ignored |
| `risk.suppressions: CATEGORY on REF (FINGERPRINT) until DATE (owner OWNER)` | Once per active suppression |
| `scan.failure_mode=report-only` | Scan gate failures do not fail exit status (`scan --check` still fails on unverified discovery) |
| `scan.scanners=NAMES` | Fewer than all 9 built-in collectors selected |
| `scan.exclude_paths=PATHS` | Any exclusion beyond `node_modules`, `.git`, `__pycache__`, `.venv`, and `venv` |
| `output.default_format=FORMAT` | Default export format is not `json` |

Tighter values (lower thresholds or `fail_on_severity: "high"`) are never flagged as weakened. Human-readable `scan`, `validate`, and `risk` print every `policy_weakened` entry to stderr as a warning.

## Where the governing policy is recorded

- **`scan`:** Writes `policy_source` (`built-in`, `project:.nexus-symbiote.yaml`, or `project:.nexus-symbiote.yml`) and `policy_weakened` into inventory `metadata` so exported artifacts remain self-auditing.
- **`risk --json-output`:** Emits `policy_source`, `policy_weakened`, and a `gate` object listing effective `fail_threshold`, `warn_threshold`, `fail_on_severity`, `ignore_categories`, and suppression count — each tagged with its source (`cli`, `project policy`, or `built-in`; a `warn_threshold` lowered automatically to match a project's `fail_threshold` still reports `built-in`).
- **`validate`:** Prints `Policy:` naming the governing policy source.

## Not supported

- **Allow/deny rules on hosts, registries, transports, or model providers.** Express those with an external policy engine (such as Cedar or OPA/Rego via `nexus-symbiote export-policy`) over the native AgentBOM and `risk --json-output`.
- **Wildcards or path globs** inside `risk.suppressions` or `risk.ignore_categories`.
- **Silent exclusion acceptance.** Any matched path in `exclude_paths` beyond built-in defaults records a coverage gap and fails default gates.

## Common errors

| Error message | Cause & fix |
| --- | --- |
| `invalid or unsupported settings: risk (warn_threshold cannot exceed fail_threshold)` | Lower `warn_threshold` so it is ≤ `fail_threshold`. |
| `invalid or unsupported settings: version` | Quote `"1.0"` as a YAML string (`version: "1.0"`). |
| `invalid or unsupported settings: risk.suppressions.0.expires` | Use a bare `YYYY-MM-DD` date with no timestamp. |
| `invalid or unsupported settings: risk.suppressions.0.fingerprint` | Copy the exact `sha256:<64 hex>` fingerprint printed by `risk --json-output`. |
| `both .nexus-symbiote.yaml and .nexus-symbiote.yml exist` | Delete one of the two policy files. |
| `Scan gate failed` after adding `exclude_paths` | Extra matched exclusions create a coverage gap; remove the exclusion or inspect `surfaces_excluded`. |
| `Operator policy must be provisioned outside the scanned project...` | Move `--operator-policy`, its attestation, and `--operator-policy-key` outside the checkout and any enclosing Git tree. |
