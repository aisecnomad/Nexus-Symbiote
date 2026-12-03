# Container image

Each PyPI release from 0.2.0 on also publishes the CLI as a container image,
`ghcr.io/aisecnomad/nexus-symbiote`, tagged with the version. It contains the same
wheel that went to PyPI, installed on the hash-locked runtime the GitHub Action uses,
with its own build-provenance attestation. Use it where the CLI cannot run directly,
such as on Windows ([platforms](../SECURITY.md#platforms)).

## What is in it

The [`Dockerfile`](../Dockerfile) installs into a virtual environment on the Debian
`python:3.12.16-slim-trixie` base, pinned by digest:

- every pin of `requirements-action.lock` with `--require-hashes --only-binary=:all:`,
  followed by `pip check`;
- the release wheel with `--no-index --no-deps`, so nothing else is resolved.

The runtime stage then runs `apt-get upgrade` on the base, so the image carries the
Debian security updates published when it was built, including ones newer than the
pinned base.

The build context holds only the `Dockerfile`, the lock and the wheel. The image runs as
the unprivileged user and group 10001, its installed environment is owned by root, and
its entry point is `nexus-symbiote`. The CLI is offline unless `--live` is given; the image cannot
take the network away by itself, so run it with `--network none`.

## Verify and run a published image

The first published image is 0.2.0's:
`ghcr.io/aisecnomad/nexus-symbiote@sha256:a136271cb72e31d4abfcfcdb5e76a949d0747db57cb883a9cb8a8f06342898ef`.
Take the digest from the release notes, or resolve the version's tag to its digest, and
use only the digest from then on: a tag can be pushed again, a digest cannot change.

```bash
gh auth login
docker buildx imagetools inspect ghcr.io/aisecnomad/nexus-symbiote:<version>
gh attestation verify oci://ghcr.io/aisecnomad/nexus-symbiote@<digest> \
  --repo aisecnomad/Nexus-Symbiote \
  --signer-workflow aisecnomad/Nexus-Symbiote/.github/workflows/release.yml \
  --source-ref refs/heads/main --source-digest <release commit SHA> \
  --deny-self-hosted-runners
docker run --rm --network none --read-only --user "$(id -u):$(id -g)" \
  -v "$PWD:/work:ro" ghcr.io/aisecnomad/nexus-symbiote@<digest> \
  scan /work --no-project-policy -f cyclonedx > agent.cdx.json
```

The attestation binds the image digest to `release.yml` on `main` at the release commit;
it does not show that the base image or runner was uncompromised. Mount the project
read-only and run as yourself, so the scan reads only what you can read. Use `-o` with
a path on a writable mount to write a file instead of standard output.

## Build it yourself

From a checkout, in the environment `make install-locked` installed:

```bash
context="$(mktemp -d)"
python -m build --no-isolation --wheel --outdir "$context"
cp Dockerfile requirements-action.lock "$context/"
docker build --tag nexus-symbiote:local "$context"
docker run --rm --network none nexus-symbiote:local --version
docker run --rm --network none --read-only -v "$PWD/examples/demo-agent:/work:ro" \
  nexus-symbiote:local scan /work --no-project-policy -f cyclonedx > demo.cdx.json
```

The scan of the demo agent in the image writes the same bytes as
`nexus-symbiote scan examples/demo-agent --no-project-policy -f cyclonedx` on the host.

## Limits

- The image is built for `linux/amd64` only.
- The base image changes only when a reviewed pull request moves its digest; Dependabot
  proposes those. Its Debian packages are whatever `deb.debian.org` served when the image
  was built, so two builds of the same commit can differ there. A published image is not
  rebuilt when Debian publishes a fix, so take the next release's image.
- The release pushes the image after the PyPI upload. An image job that is run again
  pushes a new digest under the same tag, which is why the commands above verify and run
  a digest.
