# Security policy

As of `v0.3.0`, Nexus SymBiote is alpha Agent Bill of Materials (AgentBOM) tooling (not related to the 2022 Linux malware *Symbiote*). Inventory, signature verification, and policy decisions remain strictly separate: a clean scan or low risk score never proves that an agent, model, dataset, or tool is benign.

## Reporting a vulnerability

Report security defects privately through GitHub's **Security → Report a vulnerability** form: [open a private advisory](https://github.com/aisecnomad/Nexus-Symbiote/security/advisories/new). Never post credentials, private inventories, exploit payloads, or customer data in a public issue.

| Field | Expectation |
| --- | --- |
| **Required report details** | Affected commit SHA or package version, OS and Python version, minimal synthetic reproduction, expected vs. observed behavior, and the trust boundary crossed. |
| **Response targets** | Best-effort, single maintainer: **7 days** acknowledgement; **90 days** default coordinated disclosure (or earlier upon fix release, or another mutually agreed date). Fixes ship in a new release named in the advisory. |
| **Escalation if unanswered** | No second security contact exists yet ([continuity](GOVERNANCE.md#continuity)). If a report goes unacknowledged for 7 days (or the form is unavailable), open a public issue titled `"Security report awaiting acknowledgement"` containing only the submission date and zero technical details. |
| **In scope** | Any bypass of a documented guarantee: a gate passing when it must fail; collection executing code, reaching the network, or reading outside the scan root; secret leakage into inventories, exports, or logs; or terminal/CI log injection. New bypass consequences of public [known limitations](docs/known-limitations.md) are also in scope. |

## Supported versions

| Version | Supported |
| --- | --- |
| Latest release on PyPI (`v0.3.0`) and `main` HEAD | **Yes** — security fixes ship in the next release |
| Earlier releases | **No** — upgrade to the newest release |

Only the latest alpha revision is maintained (no LTS branch). Verify release attestations and source revisions before deploying published distributions ([verified installation](README.md#verified-installation)).

## Security boundaries

Controls below use the four-tier taxonomy defined in [security model](docs/security-model.md#control-tiers): **Enforced**, **Bounded**, **Detected**, and **Assumed**.

### Static collection and confinement

- **No execution (`Bounded`):** Static collectors never execute project code, model loaders, repository hooks, or MCP launchers. Treat repositories, model weights, tool metadata, lockfiles, imported BOMs, attestations, and OTLP traces as hostile input; run scans read-only without deployment or publication credentials.
- **Fail-closed collection limits (`Bounded`):** Every [collection limit](docs/collection-limits.md) is operator-controlled (`--limit` or `NEXUS_SYMBIOTE_LIMITS`) and fails closed when exceeded; checked-in project files cannot raise limits.
- **In-process native parsing (`Bounded` + `Assumed`):** TypeScript/JavaScript files referencing the MCP SDK are parsed in-process with `tree-sitter` under byte, AST-node, and time bounds. Because native parser memory-safety bugs run with scanner privileges, scan untrusted repositories in an isolated worker (`--network none`).
- **POSIX confinement and hard links (`Enforced` + `Assumed`):** Confined reads require POSIX descriptor-relative (`dir_fd`) and `O_NOFOLLOW` primitives and fail closed where absent ([platforms](#platforms)). Hard links inside the scan root are regular files and are hashed normally; run collection with content-author privileges (never `root`) on hosts with `fs.protected_hardlinks=1`, and unpack untrusted archives with link-safe extractors (GNU `tar` or Python `tarfile` with `filter='data'`).

### Imported discovery evidence

Treat ShadowScan reports, foreign CycloneDX/SPDX imports, A2A Agent Cards, IDE settings, and extension manifests as untrusted `declared` inputs. Never grant deployment or publication credentials to import jobs.

- **Signed ShadowScan reports (`Enforced`):** Enforce producer verification via an out-of-checkout `--signature-policy` passed to `validate --project` / `risk --project` ([ShadowScan CI guide](docs/shadowscan-integration.md#require-a-signed-report-in-ci)) or `validate.require_discovery_signature: true`.
- **Fail-closed in CI (`Bounded`):** Without same-run producer verification, `import-shadowscan`, `validate`, and `risk` mark discovery evidence unverified — warning locally and failing in CI (`CI` / `GITHUB_ACTIONS`) unless `--allow-unsigned-discovery` is explicitly set.
- **Offline Sigstore trust root (`Enforced`):** Offline verification trusts only a user-private cached trust root or an explicit `--trust-root` / `NEXUS_SYMBIOTE_SIGSTORE_TRUST_ROOT` (optionally SHA-256 pinned; see [signature limits](docs/known-limitations.md#signatures)).

### Live verification isolation (`verify-live`)

`verify-live` executes operator-approved stdio MCP launchers under explicit `--live` mode and never invokes MCP tools:

- **Operator launch policy (`Enforced` + `Bounded`):** Must live outside the scanned project and every enclosing Git repository, be owner-writable only, and pin exact executable SHA-256 digests ([launch policy](docs/cli-reference.md#launch-policy)). Approved bytes stage privately with cleared environment (default `PATH` only), private working directory, and zero project arguments.
- **Default PID-namespace containment on Linux (`Bounded`):** Runs the launcher as PID 1 inside `unshare --user --map-root-user --pid --fork --kill-child`, synchronized via a minimal `-I -S` exec wrapper so cleanup holds a `pidfd` before launcher code starts. Teardown sends `SIGKILL` via `pidfd` and waits up to 5 s for the namespace tree to exit, failing closed with `isolation-unavailable` or `isolation-teardown-failed` otherwise. Inside the namespace the launcher sees uid/gid 0 mapped to the caller (no added host privilege); hosts blocking unprivileged user namespaces (for example, Ubuntu 24.04 AppArmor restrictions) fail closed with `isolation-unavailable`.
- **Linux opt-out (`--no-isolation` / `isolation_off()`) (`Bounded`):** Uses a Linux-only `PR_SET_CHILD_SUBREAPER` wrapper (non-dumpable, signals ignored) to adopt and kill descendants (including `setsid` double-forks and `CLONE_PARENT` children) via `/proc` tree sweeps and, where available, a private cgroup v2 — failing with `isolation-teardown-failed` if containment cannot be verified. Refused off Linux (`isolation-unavailable`).
- **Residual boundaries (`Assumed`):** Neither mode is a filesystem, network, or credential sandbox, nor does it kill processes delegated to external host services (`systemd-run --user`, `at`, D-Bus) or verify the OS, interpreter, or shared libraries. Always run `verify-live` inside an externally isolated worker. HTTP MCP servers are out of scope for `verify-live`; observe them with `discover-mcp --record` and gate with `diff`.

### Signatures and evidence confidentiality

- **Signature scope (`Enforced`):** A valid signature proves authorized key material signed specific bytes under the verifier's policy — never that content is accurate or benign. Matching tool descriptors never prove backend behavior. Enforcement adapters govern only mediated calls.
- **Inventory confidentiality (`Assumed`):** Exported AgentBOMs reveal infrastructure topology, permissions, endpoints, and instruction digests. Restrict artifact access and keep raw credentials out of BOMs, logs, and issue reports.

## Platforms

| Platform | Static collection & gates | `verify-live` & pinned stdio runtime | Failure behavior & verification |
| --- | --- | --- | --- |
| **Linux** | **Supported** (`Verified CI` tests Ubuntu on Python 3.11–3.14) | **Supported** (requires unprivileged user namespaces by default) | Fails closed (`isolation-unavailable` / `isolation-teardown-failed`) if namespace or teardown checks fail. |
| **macOS** | **Supported** (`Verified CI` tests macOS 15 on Python 3.12) | **Unsupported** (fails closed, including with `--no-isolation`) | Exits `1` (`isolation-unavailable`) because Linux PID-namespace and subreaper primitives are absent. |
| **Windows** | **Unsupported by design** | **Unsupported by design** | Every command (except `--help` and `--version`) exits `1` (`unsupported platform`) before reading files ([`tests/test_platform_support.py`](tests/test_platform_support.py)). |

Windows lacks POSIX `dir_fd` and `O_NOFOLLOW` primitives required to prevent symlink and rename TOCTOU races. On Windows, run the Linux [container image](docs/container-image.md) (WSL 2 runs Linux but is not tested in CI).

## Known limitations

<a id="known-limitations-in-010"></a>

Gates and `diff` evaluate only what collectors record. Key limits are summarized below; see [known limitations](docs/known-limitations.md) for the complete surface-by-surface catalog:

| Limitation | Failure behavior | Operator mitigation |
| --- | --- | --- |
| **Unrecognized surfaces** | **Fail-open:** Unrecognized files or indirections (e.g., external tsconfig `paths` aliases, `.vscode/settings.json`, host-level user/managed settings, nested `CLAUDE.local.md`) emit no gap and pass every gate. | Review changes outside supported collector paths manually. |
| **Keyless value drift** | **Fail-closed on diff:** Without `NEXUS_SYMBIOTE_SOURCE_BINDING_KEY`, `diff` cannot detect value-only edits in redacted MCP args/env/headers, redacted IDE values, or same-host URL paths; `diff --fail-on-alert` raises `medium` unbound-values alerts on every run. | Provision a ≥32-char `NEXUS_SYMBIOTE_SOURCE_BINDING_KEY` outside the checkout. |
| **Unclassified launchers** | Named launchers only; unknown commands record as local programs without parsing scripts they execute. | Review local launcher scripts and use `verify-live` in an external sandbox. |
| **Opt-in verification scope** | OpenSSF Model Signing bundles are not verified; ShadowScan producer checks require a bundle or `--signature-policy` (failing in CI unless `--allow-unsigned-discovery` is set) and check repo/commit/age only when requested; `validate`/`risk` without `--project` inspect only the inventory's own claims. | Always pass `--project` and caller-owned `--signature-policy` in CI. |
| **PR self-weakening** | On `pull_request`, a PR can edit `.nexus-symbiote.yaml` or its own workflow file. | Pass `--no-project-policy` (Action default) and protect `.github/` via org rulesets or `CODEOWNERS`. |
| **Legacy baselines (`0.1.0`, `0.2.0`)** | `0.1.0` snapshots fail on format/binding changes; `0.2.0` snapshots lack the ninth collector (`source`) and fail default completeness. | Re-collect baselines under `v0.3.0` from a reviewed commit. |
| **Size bounds, not time bounds** | Crafted inputs within size limits (especially SPDX exports) can run for hours. | Enforce `timeout-minutes` on every CI job and local scan. |
