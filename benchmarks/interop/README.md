# Offline consumer qualification

Use a fresh probe for each GUAC or Dependency-Track deployment, release and
CycloneDX version. The checker only reads and writes local files. It never
contacts a deployment or accepts credentials. The automated tests cover the
checker with synthetic inputs. No live compatibility result ships here.

## Prepare one probe

Run from the repository root with Nexus SymBiote installed. Keep the same
checkout and environment for both commands. Use a new directory for each run.

```sh
mkdir run
python -m benchmarks.interop.qualify prepare --spec 1.7 --out run/probe.cdx.json > run/probe.sha256
```

This invokes the standard CycloneDX exporter with projection 3. The two npm
package names contain a fresh random identifier. The app at version 1.0.0
depends on the tool at version 2.0.0. Both are synthetic declarations. There
is nothing to install. Keep the printed SHA-256 pin with the run record before
import. Use a separate probe with `--spec 1.6` to test that export.

## Capture one real observation

Import the unchanged probe through the deployment's normal ingestion path into
an empty, isolated test project or graph. Wait for processing to finish.
Record the exact server version, build or image digest, UTC time, project or
graph identifier, ingestion outcome and export settings or query. Retain the
original response bytes without headers or credentials. Record a rejected
upload separately as a failed ingestion. Without a readback there is no
passing receipt.

### Dependency-Track

Export a fresh CycloneDX JSON BOM **from the processed project** into
`run/readback.json`, including components and dependencies. The checker
requires a Dependency-Track entry in `metadata.tools` or
`metadata.tools.components` with the recorded version. It resolves the
export's own component references. A project root may be added. Both package
names, versions and purls must match exactly and the sole package-to-package
edge must run from app to tool. A copy of the original probe fails.

### GUAC

Capture the raw GraphQL JSON response in `run/readback.json`. Select the
dependency records for this isolated graph, including the full package tree
for both endpoints. Use the selection below as a template. Adapt the root
arguments and field aliases to the deployed schema. Preserve the response
names shown here. Do not filter by the expected edge direction or exclude
unexpected results. If pagination is required or these fields cannot be
selected, record the run as unsupported.

```graphql
query ReadProbe {
  isDependency(isDependencySpec: {}) {
    package { ...ProbePackage }
    dependencyPackage { ...ProbePackage }
  }
}
fragment ProbePackage on Package {
  type
  namespaces {
    namespace
    names {
      name
      versions { version subpath qualifiers { key value } }
    }
  }
}
```

The checker expects exactly one record in `data.isDependency`. It matches
the app and tool at their respective endpoints, each with a single unscoped
npm identity, exact version, empty subpath and no qualifiers. GraphQL errors,
extra edges and ambiguous identities fail. The GUAC version is supplied by
the operator. Preserve its independent build evidence with the receipt.

## Check and archive

Set `CONSUMER` to `dependency-track` or `guac` and `VERSION` to the recorded
release. Use the exact Dependency-Track version string from the re-export.

```sh
python -m benchmarks.interop.qualify check \
  --consumer "$CONSUMER" --consumer-version "$VERSION" \
  --canary run/probe.cdx.json --canary-sha256 "$(cat run/probe.sha256)" \
  --readback run/readback.json --out run/receipt.json
```

The checker verifies the original bytes against the pin and regenerates the
probe before evaluating the readback. Exit 0 writes a PASS receipt. Exit 1
writes a FAIL receipt for a mismatch or malformed response. Exit 2 indicates
a setup or file error, including an altered probe or an existing output.
Inputs must be regular files up to 16 MiB. Keep all run files and capture
notes together. Receipts include the expected directed relationship, producer
and consumer versions, projection, specification and SHA-256 digests of the
canary, readback and checker.

A PASS establishes that the supplied bytes contain the expected package
identities and directed relationship for this probe. The checker cannot
authenticate the origin of a file or prove ingestion independently. It does
not assess other CycloneDX fields, extension retention, SPDX, whole-inventory
recovery or compatibility with other releases.
