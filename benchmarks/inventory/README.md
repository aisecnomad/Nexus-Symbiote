# Inventory regression corpus

From a Nexus SymBiote development install run `python benchmarks/inventory/run_inventory.py`. The command prints per-case predictions, missed and unexpected tool names, control outcomes and counts. It returns nonzero on any mismatch. Run offline. Cases extract declared tools without executing repository code.

The source fixtures in `fixtures/upstream` are unmodified and accompanied by their licenses. Corpus v3 samples three public implementations. The manifest pins the upstream revisions and blobs, and the runner checks each source file's SHA-256 before collection.

| Upstream source | Expected tools | Explicit decoys | Label evidence |
| --- | ---: | ---: | --- |
| MCP TypeScript filesystem server | 14 | 0 | Upstream test enumerates the tool names. |
| MCP Python SDK quickstart | 1 | 2 | Manual review of the tool, resource and prompt decorators. |
| Microsoft MarkItDown MCP server | 1 | 3 | The upstream README names its sole tool, `convert_to_markdown`. The source defines three undecorated module-level functions that serve as decoys. [Upstream README](https://github.com/microsoft/markitdown/blob/7482c092d9c0074a89803c9fdb63a969e7fe17fc/packages/markitdown-mcp/README.md) |

The MarkItDown fixture exercises a separately maintained application beyond the two reference projects. The remaining seven cases are hand-labeled regressions. One case checks equivalent TypeScript bracket registrations and ensures that prompt and resource registrations remain outside the tool inventory. These are convenience samples of static source. Fourteen of the sixteen upstream tool labels come from the filesystem server. They cannot establish held-out accuracy, deployment behavior or a production error rate.

Tool confusion counts include only explicit expected tools and explicit decoys. A predicted name outside both label sets is reported separately as `unexpected_unlabeled` and fails the case pending review; it is not silently added to the false-positive denominator. The report totals these names under `unlabeled_predictions`. Labels must be unique and disjoint. No assertion that an unlabeled name is a true negative or a false positive is implied. Collection failures or relevant MCP exclusions make unobserved positive and negative labels unknown and exclude them from scored denominators. Per-collector status and relevant exclusions remain visible.

The MCP collector records an absent config as a scanned surface, not an exclusion, so a source-only case needs no config. Any MCP exclusion makes a labeled case's collection incomplete. The registration-decoys case intentionally contains two ambiguous registrations; the manifest records those exact expected exclusions and their rationale. The case can pass as a control when those omissions are reported exactly, but its missing labels remain unknown. An additional unexpected exclusion fails the case. A passing regression control therefore does not mean all labels were scored or that collection was complete.

Each case includes `tool_counts` and `label_bounds`; the aggregate report includes
`counts` and `label_bounds`.
The recall interval treats every unobserved positive label first as missed, then
as detected; the specificity interval treats every unobserved negative first as
incorrectly detected, then as correctly absent. Each interval includes its full
explicit-label count, observed count, and unknown count. A zero denominator is
reported as null, not perfect performance. These are worst/best case bounds for
the selected labels, not statistical confidence intervals. Names with no label
are still reported separately, not assigned to either bound. Aggregate counts
are case-label occurrences: repeated names across cases are not distinct real
deployments. The release statement binds the new results to the corpus and scanner
materials, and the release workflow attests the archive that holds them.

The manifest's `version` identifies the corpus and labels, not the result wire
format; it changes only when cases or labels change. Result fields may be added
without changing it. Consumers that reject unknown JSON fields must update
their parser. New result bytes require a new evidence statement and signature;
previously signed results remain verifiable using their original statement.

## Independent effectiveness evaluation

These regression fixtures do not establish a field baseline. To build one,
independently select a versioned and appropriately licensed sample across agent
frameworks and sources before examining predictions; record inclusion criteria,
collection date, source revision, exclusions, and intended deployment population.
Have reviewers label tool declarations and explicit decoys against a written
protocol, blinded to scanner results, and record disagreements and adjudication.
Reserve a held-out set that is not used to tune the scanner or fixture assertions.
Run a fixed built artifact against each snapshot and retain input hashes, scanner
revision, configuration, raw outputs, coverage failures and unmapped labels.
Report per-surface confusion counts and unknowns, as well as the selection
process and limits; do not treat this regression corpus as that held-out set.
No representative sample or independently adjudicated performance claim is
provided by this repository today.

### Upstream-labelled MCP pilot

The [pilot manifest](upstream-manifest.json) pins four MCP projects across Python, JavaScript,
and Go to revisions committed before 1 October 2026 UTC. Three pins are the default branch's
last commit before that date. The `mcp-time` pin `2b97691` is the last commit before that date
on the project's `v2/main` line. It is not an ancestor of `f46d957`, the default branch's tip
at the cutoff, and first reached the default branch in `c003d0d` on 10 October 2026. The
`mcp-time` case gives the same counts at `f46d957`. The sample covers a protocol reference
server, two cloud-provider implementations, and one Go toolset. The time, AWS and GitHub labels
are the tool names their maintainers document. The Cloud Run labels are the eight names its
code registers at the pin. Its README spells seven of them with hyphens (`deploy-file-contents`)
and omits `deploy_container_image`; no hyphenated name occurs in the scanned source. The case's
`label_note` records this. The Cloud Run README's two prompt names are the only explicit
negatives. The projects, source paths, and label sources were set before running the scanner
and were kept after seeing the results, with one exception: review found that the first Cloud
Run labels, the README spellings, name no registered tool, and they were replaced by the
registered names.

The [recorded run](upstream-results-v1.json) evaluated the scanner package of `3a73328b` with
the locked development environment on Linux and Python 3.13.18. It found 6 of 19 labelled
tools, with 11 silent misses and 2 unknowns due to a reported collection gap. That gives
31.6%–42.1% recall over these labels. Both prompt decoys were left out and there were zero
unlabeled predictions. Two successive runs wrote byte-identical output.

| Surface | Expected tools | Detected | Silent misses | Unknown |
| --- | ---: | ---: | ---: | ---: |
| MCP Time reference server | 2 | 0 | 0 | 2 |
| AWS Documentation server (global and China registrations) | 6 | 6 | 0 | 0 |
| Google Cloud Run server (local and remote registrations) | 8 | 0 | 8 | 0 |
| GitHub MCP server (Context toolset) | 3 | 0 | 3 | 0 |

Each case records the snapshot it scanned: the revision's root `tree`, and the number, total
size and SHA-256 of the files read. That SHA-256 covers the compact, key-sorted JSON map from
each path to the SHA-256 of its bytes. The runner reads the blobs with `git cat-file` and
`--no-replace-objects`, and each blob must hash to its tree entry. Replace refs and
`.gitattributes` (`export-ignore`, `export-subst`) therefore cannot change the bytes scanned.
The receipt also records the SHA-256 of the runner and of `run_inventory.py`, which scores it.

This is a convenience sample of labelled static MCP tool names. The historical run
predates Go support. It contains neither independently
adjudicated undocumented labels nor a representative agent population. Use the results to
compare scanner revisions on these fixed inputs. The report keeps exclusions, failures,
and unlabeled predictions visible and does not impose a passing score.

Fetch the manifest's pinned Git objects into a scratch directory using network access:

```bash
snapshot_dir=$(mktemp -d)
python - "$snapshot_dir" <<'PY'
import json
import subprocess
import sys
from pathlib import Path

dest = Path(sys.argv[1])
manifest = json.loads(Path('benchmarks/inventory/upstream-manifest.json').read_text())
for case in manifest['cases']:
    snapshot = dest / case['id']
    subprocess.run(['git', 'init', '--bare', str(snapshot)], check=True, timeout=30)
    subprocess.run(
        ['git', '--git-dir', str(snapshot), 'fetch', '--no-tags', '--depth=1',
         'https://github.com/' + case['repository'] + '.git', case['revision']],
        check=True, timeout=300,
    )
PY
```

Then run from a checkout with its locked dependencies. The runner reads the pinned blobs from
the local object stores and scans them with the offline guard enabled. `PYTHONPATH=src`
evaluates the checkout's own scanner:

```bash
PYTHONPATH=src python benchmarks/inventory/run_upstream_inventory.py "$snapshot_dir"
```

The recorded run used this runner with the scanner of `3a73328b`, which predates the pilot.
`scanner_materials_sha256` identifies that package:

```bash
git worktree add "$snapshot_dir/scanner" 3a73328b16830e9f68ea9a6e059812c5a75ba314
PYTHONPATH="$snapshot_dir/scanner/src" python benchmarks/inventory/run_upstream_inventory.py "$snapshot_dir"
```

### Check the installed candidate

Run the gate from the repository root with a wheel installed into a clean
environment. Use the bare repositories prepared above for an offline replay.

```bash
python -I benchmarks/inventory/check_upstream.py --installed --snapshots "$snapshot_dir" --out upstream-inventory.json
```

With network access, replace `--snapshots "$snapshot_dir"` with `--fetch`. This
stages four public commits before offline collection. No upstream code is executed.
The gate pins the manifest digest, revisions and per-case content hashes. Review
changes to labels and input bytes together. Fetch or identity errors stop the run.
A passing result requires all 19 labelled names, both explicit negatives and zero
unexpected names, missed or unknown labels, or collection failures. Inspect the
remaining coverage notes for unverified dispatch and runtime behaviour.

These are public regression cases used to develop the collectors. Use the
[blinded evaluation protocol](../holdout/README.md) for independent estimates.

### Sign and check a result outside a release

Releases use the workflow attestation described in the next section. For a result you
produce yourself, install the project's Sigstore extra, prepare the evidence directory
on a trusted checkout and sign the statement with your authorized OIDC identity.
Consumers can verify the exact result bytes offline with their own signer and issuer
policy.

```sh
python benchmarks/inventory/evidence.py prepare run
python -m sigstore sign --bundle run/statement.sigstore.json run/statement.json
python benchmarks/inventory/evidence.py verify run --identity "$EXPECTED_SIGNER" --issuer "$EXPECTED_ISSUER"
```

The statement binds the output, the corpus, the runner, and every file of the installed
scanner package, its vendored schemas included. It records the Python version and the
version of every installed distribution except pip, setuptools and wheel. Add
`--compare-installation` to require the local scanner, fixtures, runner and installed
distributions to match. Publish `results.json`, `statement.json`, and the signature
bundle together.

The harness calls installed static MCP and model collectors directly with their
confined collection boundary. It does not execute repository code or apply the
fixture's project policy to the benchmark runner. Policy rejection is a separate
CLI control. Tool TP/FP/FN/TN count literal expected tools and explicit decoys;
model format, signature uncertainty, scoping and secret redaction are reported
separately as controls. A collection failure makes the case fail and remains
visible. Run `python benchmarks/inventory/run_inventory.py` to inspect results for each
case and its excluded labels.

## Verify a release candidate's inventory benchmark

The manual release workflow runs the public corpus against the built wheel on
`main`. The `release-evidence` artifact includes `inventory-benchmark.tar.gz`.
The archive contains the per-case results, the in-toto statement binding those
results to the corpus and installed scanner sources, and the SHA-256 of the
tested wheel. A separate job attests the archive with GitHub's workflow identity.

Download the archive from the candidate run and set `RELEASE_COMMIT` to the full
commit you intend to verify. Check the provenance before extracting the archive.

```sh
gh attestation verify inventory-benchmark.tar.gz \
  --repo aisecnomad/Nexus-Symbiote \
  --signer-workflow aisecnomad/Nexus-Symbiote/.github/workflows/release.yml \
  --source-ref refs/heads/main --source-digest "${RELEASE_COMMIT:?set the expected commit}" \
  --deny-self-hosted-runners
```

For a retained copy of the attestation, download `inventory-benchmark-attestation`
from that run and supply its file to `gh attestation verify` with `--bundle`.
Compare the candidate wheel against `wheel.sha256` before using the results for
that distribution. The archive has no Sigstore bundle of its own; once its
attestation verifies, check that the statement binds the results, and, in an
environment where that wheel is installed with `requirements-action.lock`, that it
binds that installation. Run the check from a checkout of `RELEASE_COMMIT`: the corpus
and runner it compares are read from that checkout's `benchmarks/inventory`.

```sh
mkdir inventory && tar -xzf inventory-benchmark.tar.gz -C inventory
python benchmarks/inventory/evidence.py check inventory --compare-installation
```

The comparison covers the installed package files and every installed distribution
except pip, setuptools and wheel, which the tool that created the environment adds at
its own version and no lock pins.

The counts describe the versioned public fixtures.
