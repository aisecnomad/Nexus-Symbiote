# AIBOM-Bench

A benchmark for AI bill-of-materials tools across data, models, tools and
agent components, with the tool's own safety as a scored dimension.

| File | Purpose |
| --- | --- |
| [SPEC.md](SPEC.md) | Dimensions, criteria, weights, evidence labels, hard gates |
| [REPORT.md](REPORT.md) | Graded results for ten tools (`2026-11-18`, commit `a13b622`), with evidence |
| [Installed candidate at f5ae3a85](receipts/f5ae3a85/README.md) | Fresh, strict A and B measurements with separate MCP and LangGraph regression receipts |
| [RERUN_2026-12-02.md](RERUN_2026-12-02.md) | Dated `--strict` dual-corpus re-run on `main` (`3a73328b`) with recomputed `grade.py` files under `results/rerun-3a73328b/` |
| `build_corpus.py` | Materializes the deterministic ground-truth corpus |
| `ground_truth.json` | Expected components, decoys, secrets, digests, pins, findings |
| `build_corpus_b.py`, `ground_truth_b.json` | Materialize and label the TypeScript-led analytics project used for Corpus B |
| `corpus.manifest.json` | SHA-256 of every corpus file from the graded run |
| `run_tools.sh` | Runs each tool with strace, a no-network namespace and a corpus diff |
| `cisco_tier1.py` | Drives Cisco AI BOM's Tier-1 scanners without its LLM stage |
| `corpus_delta.py` | Reports files a tool wrote into the corpus |
| `score.py` | Automated scoring; `review_overrides.json` holds reviewer corrections |
| `schemas/`, `SOURCES.json`, `fetch_schemas.py` | The CycloneDX, SARIF and SPDX schemas `score.py` validates against, vendored with their licences and digests so scoring runs offline; `fetch_schemas.py --refresh` compares them with upstream |
| `results/` | Raw outputs per tool and mode (traces omitted), plus `scores.json` |

See [SPEC.md](SPEC.md#running-the-benchmark) for how to run it, and [ROADMAP.md](../../ROADMAP.md) for how benchmark gaps feed into the release train.

## Fresh checks on both corpora

Run `make precision` from the repository root. The [precision gate](../../scripts/check_precision_gate.py)
builds A and B in separate temporary directories. It scans each project offline into native JSON
and scores it against its own labels with strict matching and no manual corrections. Both corpora
contain intentional collection failures, so the scanner can return status 1 with an inventory.

Read `aibom_bench_corpora` in `precision-gate.json` for each project's class recall, thresholds,
weighted recall, label counts and matched decoys. Each class with positive labels must meet
its own floor. A covers 76 labels across 15 classes. B covers 53 across 13 classes and has
no A2A or skill labels. Missing measurements, inconsistent label counts and new decoy matches
fail the gate. The only tolerated match is B's existing soft decoy `decoy.vendored-mcp`.
These checks quantify matches on two synthetic projects. They cannot establish field accuracy.

For a non-editable wheel in an isolated environment, run
`python -I scripts/check_precision_gate.py --fresh --installed` from the checkout.
The scripts still read the checkout's fixtures, while the scanner comes from the installation.
The historical `--scores FILE` mode checks only the original Corpus A class floors.
The older report field `aibom_bench_fresh_class_recall` retains that set of classes for A.

## Offline advisory acceptance

With `nexus-symbiote` installed, replay the companion advisory check from this directory.

```bash
result_parent=$(mktemp -d)
python replay_advisories.py --out "$result_parent/advisories"
```

The check scans synthetic PyPI and npm manifests and runs the advisory CLI against an operator-side OSV bundle. It expects two matches and a failing gate for the affected pins, zero matches and a passing gate for the fixed pins, and the exact PyPI package identity diagnostic for a floating version. It verifies the exact package queries in each case and requires each report to bind both the scanned inventory and the advisory bundle by digest. The output includes the fixture inputs, individual reports, and `summary.json`.

The fixture packages and CVE identifiers are synthetic. This check supplements the leaderboard's existing criteria. Set `--operator-dir` when the host's default temporary directory would put the operator feed inside a repository enclosing the output directory.
