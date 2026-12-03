# The nexus-symbiote CLI on the hash-locked runtime that the GitHub Action installs.
# Build it from a context that holds only this file, requirements-action.lock and one
# release wheel (docs/container-image.md); the release workflow pushes and attests it.
# Both stages use the same base, pinned by digest; Dependabot proposes its updates.
FROM python:3.12.16-slim-trixie@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016 AS install
COPY requirements-action.lock nexus_symbiote-*-py3-none-any.whl /tmp/build/
RUN python -m venv /opt/nexus-symbiote \
    && /opt/nexus-symbiote/bin/python -m pip install --no-cache-dir --disable-pip-version-check \
        --require-hashes --only-binary=:all: -r /tmp/build/requirements-action.lock \
    && /opt/nexus-symbiote/bin/python -m pip install --no-cache-dir --disable-pip-version-check \
        --only-binary=:all: --no-index --no-deps /tmp/build/nexus_symbiote-*-py3-none-any.whl \
    && /opt/nexus-symbiote/bin/python -m pip check

FROM python:3.12.16-slim-trixie@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016
LABEL org.opencontainers.image.title="nexus-symbiote" \
      org.opencontainers.image.licenses="MIT AND Apache-2.0 AND Community-Spec-1.0 AND CC-BY-3.0"
# The pinned base can predate Debian security updates (libzstd, shadow); take them here.
RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get upgrade --yes --no-install-recommends \
    && apt-get clean \
    && rm -rf /var/lib/apt/lists/*
RUN groupadd --system --gid 10001 symbiote \
    && useradd --system --uid 10001 --gid 10001 --home-dir /home/symbiote --create-home \
        --shell /usr/sbin/nologin symbiote
COPY --from=install /opt/nexus-symbiote /opt/nexus-symbiote
ENV PATH=/opt/nexus-symbiote/bin:$PATH \
    PYTHONDONTWRITEBYTECODE=1
# The installed environment is root's and read-only to the user that runs the CLI. The
# CLI is offline unless --live is given; run the image with --network none as well.
USER 10001:10001
WORKDIR /home/symbiote
ENTRYPOINT ["/opt/nexus-symbiote/bin/nexus-symbiote"]
CMD ["--help"]
