# Container image

Scanning an untrusted repository on a developer laptop or Windows host exposes host credentials or fails closed on missing POSIX confinement primitives. From `v0.2.0` onward, every PyPI release publishes an attested container image at `ghcr.io/aisecnomad/nexus-symbiote` containing the exact release wheel and hash-locked Action runtime.

Use this image with `--network none --read-only` to isolate untrusted scans or run Nexus SymBiote on unsupported hosts such as Windows ([platforms](../SECURITY.md#platforms)).

## What is in it

[`Dockerfile`](../Dockerfile) builds an unprivileged virtual environment on a digest-pinned Debian `python:3.12.16-slim-trixie` base:

| Component | Build & runtime property |
| --- | --- |
| **Dependencies** | Every pin from `requirements-action.lock` installed with `--require-hashes --only-binary=:all:`, verified with `pip check`. |
| **Package wheel** | Exact release wheel installed with `--no-index --no-deps` so nothing else resolves. |
| **OS security updates** | Runtime stage runs `apt-get upgrade` at build time to include published Debian fixes. |
| **Least privilege** | Runs as unprivileged UID/GID `10001`; installed venv is owned by `root`; entrypoint is `nexus-symbiote`. |
| **Build context** | Holds only `Dockerfile`, `requirements-action.lock`, and the wheel. |

> **Warning:** The CLI runs offline unless `--live` is passed, but the image cannot enforce OS-level egress isolation on its own (`Assumed`). Always pass `--network none --read-only` when scanning untrusted repositories.

## Verify and run a published image

Always resolve a version tag to its immutable `sha256` digest, verify its GitHub build provenance attestation (`Enforced`), and run **only by digest** (a tag can be overwritten if a release job reruns; a digest cannot). The first published image (`v0.2.0`) is `ghcr.io/aisecnomad/nexus-symbiote@sha256:a136271cb72e31d4abfcfcdb5e76a949d0747db57cb883a9cb8a8f06342898ef`; check release notes for newer versions.

```bash
gh auth login
docker buildx imagetools inspect ghcr.io/aisecnomad/nexus-symbiote:<version>
gh attestation verify oci://ghcr.io/aisecnomad/nexus-symbiote@<digest> \
  --repo aisecnomad/Nexus-Symbiote \
  --signer-workflow aisecnomad/Nexus-Symbiote/.github/workflows/release.yml \
  --source-ref refs/heads/main --source-digest <release-commit-sha> \
  --deny-self-hosted-runners
docker run --rm --network none --read-only --user "$(id -u):$(id -g)" \
  -v "$PWD:/work:ro" ghcr.io/aisecnomad/nexus-symbiote@<digest> \
  scan /work --no-project-policy -f cyclonedx > agent.cdx.json
```

**What attestation establishes:** Binds the exact OCI digest to `release.yml` on `main` at the release commit. It does not prove the upstream Debian base image or GitHub runner was uncompromised. Mounting `/work:ro` as your own UID limits reads to files you can already read; pass `-o` pointing at a separate writable mount if you prefer file output over stdout.

## Build it yourself

From a reviewed checkout with `make install-locked` installed:

```bash
context="$(mktemp -d)"
python -m build --no-isolation --wheel --outdir "$context"
cp Dockerfile requirements-action.lock "$context/"
docker build --tag nexus-symbiote:local "$context"
docker run --rm --network none nexus-symbiote:local --version
docker run --rm --network none --read-only -v "$PWD/examples/demo-agent:/work:ro" \
  nexus-symbiote:local scan /work --no-project-policy -f cyclonedx > demo.cdx.json
```

The container scan produces identical bytes to `nexus-symbiote scan examples/demo-agent --no-project-policy -f cyclonedx` on the host.

## Limits

| Limit | Detail |
| --- | --- |
| **Architecture** | Published for `linux/amd64` only. |
| **Base-image reproducibility** | Base digest bumps only via reviewed PRs (Dependabot), but `apt-get upgrade` pulls current Debian packages at build time, so two builds of the same commit can differ at the OS layer. Published images are not rebuilt for later Debian advisories — upgrade to the next release image. |
| **Tag mutability** | The image pushes after the PyPI upload; rerunning the image job updates the version tag to a new digest. Always pin and run by `@sha256:<digest>`. |
