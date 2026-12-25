# Operational guidance

Nexus SymBiote's deterministic gates hold only inside specific host, CI, and key-placement invariants. A `pull_request` workflow without branch protection can delete its own gate; an SPDX export without a job timeout can run for hours; a native `tree-sitter` memory bug inside an unisolated runner inherits the runner's network and credentials.

As of `v0.3.0`, this guide lists the **Required** (`Assumed` environmental prerequisites) and **Recommended** practices that keep a deployment inside its documented guarantees. Read the [security model](security-model.md), [threat model](threat-model.md), and [known limitations](known-limitations.md) first.

## Required practices

Every item below is an **Assumed** environmental prerequisite owned by the operator:

| Practice | Action | What breaks if omitted | Reference |
| --- | --- | --- | --- |
| **Ignore or review checkout relaxations** | Pass `--no-project-policy` in CI (the GitHub Action and pre-commit hooks do this automatically). Locally, inspect `.nexus-symbiote.yaml` before passing `--accept-project-policy`. | Checkout tightenings apply automatically, but accepting an unreviewed file can raise thresholds, ignore categories, or switch to `report-only`. | [Policy reference](policy-reference.md) · [GitHub Action](known-limitations.md#github-action) |
| **Enforce job and command timeouts** | Set `timeout-minutes` on every CI job (for example, `15`) and a wall-clock timeout on local scans of untrusted repos. | Collection limits bound **size**, not **time**. Within default size bounds, an SPDX export of a crafted repository can run for hours. | [Resource use](known-limitations.md#resource-use) |
| **Sandbox untrusted scans** | Run untrusted scans inside an unprivileged container or VM with `--network none`, read-only checkout mount, and zero deployment/publication credentials. | `modes.py` is an in-process Python tripwire, not an OS sandbox. Native `tree-sitter` C code or direct syscalls bypass Python audit hooks. | [Security boundaries](../SECURITY.md#security-boundaries) · [Container image](container-image.md) |
| **Isolate operator inputs from PRs** | Store `--operator-policy`, `--signature-policy`, launch policies, trusted Ed25519 keys, and `reviewed-baseline` outside the checkout (owner-writable only). Inject `NEXUS_SYMBIOTE_SOURCE_BINDING_KEY` from a secret manager, never a repo file. Read baselines from the protected base commit or maintainer-only store. | A PR that controls its own baseline or signer policy can approve its own malicious change. Commands fail closed when policies/keys sit inside the scanned project or enclosing Git tree. | [Model integrity](model-integrity.md#operator-signature-policy) · [Drift gate](drift-gate.md) · [Launch policy](cli-reference.md#launch-policy) |
| **Treat passing gates as evidence, not safety proof** | Combine AgentBOM gates with code review, runtime mediation, and external vulnerability management. | Surfaces no collector reads pass every gate silently. A passing scan never proves a model is benign or a tool backend obeys its description. | [What results do and do not establish](security-model.md#what-results-do-and-do-not-establish) |

## Recommended practices

- **Hard-link and archive hygiene (`Assumed`):** Run collection with content-author privileges (never `root`) on Linux hosts with `fs.protected_hardlinks=1`. Unpack untrusted archives only with link-safe extractors (GNU `tar` or Python `tarfile` with `filter='data'`).
- **External sandbox for `verify-live` (`Assumed`):** Run pinned stdio launchers in a dedicated isolated worker with strict CPU/memory, filesystem, identity, and network limits. Executable SHA-256 pins do not cover the OS, interpreter, or shared libraries.
- **Protect CI workflows from PR edits (`Assumed`):** Require the AgentBOM workflow through a GitHub organization ruleset, or require `CODEOWNERS` review for `.github/` and the reviewed baseline ([protect the gate](drift-gate.md#protect-the-gate)).
- **Attest reviewed baselines with expiry (`Enforced`):** Sign approved baselines with `nexus-symbiote attest --purpose reviewed` and verify them via `verify-attestation --max-age-days <N>` using an Ed25519 public key outside the checkout before running `diff` ([gate a PR on an attested baseline](inventory-attestation.md#gate-a-pull-request-on-an-attested-baseline)).
- **Review high-impact surfaces directly:** Manually review changes to instruction files, launcher commands, and unrecognized file formats outside collector coverage.
- **Use verified distributions (`Enforced`):** Install via the [attestation-verified wheel flow](../README.md#install-a-verified-release) or a digest-pinned [container image](container-image.md) instead of plain `pip install`.

## Fast triage for common gate failures

| Observed failure | First read-only check | Fix |
| --- | --- | --- |
| `validate` fails with `UNKNOWN` model integrity | `nexus-symbiote summary agentbom.json` | Provide a caller-owned `--signature-policy` outside the checkout (models require SafeTensors + verified signature/pin). |
| `diff --fail-on-alert` exits `1` on identical trees | Inspect alerts for `unbound` value notices | Export the same ≥32-char `NEXUS_SYMBIOTE_SOURCE_BINDING_KEY` for both baseline and PR scans. |
| `scan` fails with coverage gap on `.git` or custom exclude | `jq '.metadata.completeness' agentbom.json` | Pass `--accept-default-exclude root:.git` (do not add ad-hoc `exclude_paths` if you require complete coverage). |
| `verify-live` exits `1` (`isolation-unavailable`) | Confirm OS is Linux and unprivileged user namespaces are enabled | Run on a Linux worker permitting user namespaces, or isolate externally before evaluating `--no-isolation`. |
| Policy error (`exit 1` / `4`) on checkout | Check stderr for `policy_weakened` or `invalid or unsupported settings` | Pass `--no-project-policy` in CI, or fix strict YAML typing (e.g., quoted `version: "1.0"`). |

## Continuity

As of `v0.3.0`, Nexus SymBiote has a **single maintainer**. Organizations with supplier-continuity requirements should record this as an open operational risk until a second administrator is added to the repository, the PyPI project, and security contacts ([governance](../GOVERNANCE.md#continuity)).

## Planned engineering items (not yet implemented)

The items below are **Planned** roadmap work and are **not** part of `v0.3.0` security guarantees (see [roadmap](../ROADMAP.md)):

- Broader collector coverage (or explicit gap reporting) for high-value unrecognized forms.
- Optional tighter wall-clock time budgets or progressive timeout signaling.
- Sandboxed or pure-Python alternative to in-process `tree-sitter` parsing.
- Additional runtime mediation adapters beyond `ReferenceGateway`.

Roadmap status does not relax current guarantees: any bypass of a documented `v0.3.0` control belongs in a [private vulnerability report](../SECURITY.md#reporting-a-vulnerability).