# Synthetic security regression corpus

This small, committed corpus checks named security conditions and control contracts. It is not a representative sample of production agents, does not estimate population efficacy, and supports no competitive ranking or percentile claim.

Each case has an inspectable label, rationale, task, and SHA-256 manifest of exact inputs. The harness calls the Nexus SymBiote scanners and validators it imports (the checkout's `src` with the command below). Detection outcomes are computed from their outputs, not from the label. Labels are used only after evaluation for confusion counts. No fixture launches a tool, loads a model, or contacts a service. The SafeTensors fixture is a valid single zero-valued F32 tensor, not a trained model; pickle fixtures contain only inert serialized data and are never deserialized.

Run from a reviewed checkout with its dependencies installed:

```bash
PYTHONPATH=src python scripts/benchmark_security.py --out benchmark-results.json
```

The default corpus is `benchmarks/manifest.json`. `--manifest` selects another manifest under the same schema. A file hash mismatch, symlink, undeclared input file, invalid case, or duplicate case ID fails the run instead of quietly modifying the denominator. The output records corpus and runner digests, imported source digests, tool version, source Git revision and dirty state, platform, elapsed time, and Python traced peak allocation. Traced allocation is not whole-process resident memory.

Detection metrics include TP, FP, TN, FN, precision, recall, F1, specificity, and their denominators. A missing prerequisite or incomplete collection yields `unknown`; unknown predictions are excluded explicitly, and the report records their known labels separately so recall cannot conceal abstentions. Metrics are additionally separated by condition kind. Different kinds test different policies and their aggregate is only a regression summary.

Credential disclosure and collection-failure coverage are control contracts, reported separately from detection metrics. Their outcomes must not inflate TP/TN. The plaintext fixture secret is a public synthetic sentinel; tests check that this literal is absent from actual native, CycloneDX, SPDX, and SARIF exports.

The corpus is intentionally finite. Blind spots include real signed provider bundles, undocumented hosted-model revisions, deployed endpoint authentication, runtime revocation races, multi-tenant retrieval ACLs, framework diversity, and adversarial obfuscation beyond these fixtures. Expanding the corpus requires reviewed labels, independent fixture hashes, negative controls, and a documented sampling rationale. A perfect result on this corpus is not a safety or completeness certificate.

## AIBOM-Bench

`aibom-bench/` is a separate, tool-agnostic benchmark for AI bill-of-materials
tools: a generated ground-truth corpus of an agentic project, a scored
specification ([SPEC.md](aibom-bench/SPEC.md)), a runner that traces each
tool, a graded report of ten tools ([REPORT.md](aibom-bench/REPORT.md)), and
a dated `--strict` dual-corpus re-run on `main` (`3a73328b`) in
[RERUN_2026-12-02.md](aibom-bench/RERUN_2026-12-02.md).
Unlike the corpus above, it does compare tools, and its report says for every
score whether it was verified by a run, read from source, or taken from
documentation.

## AgentBOM-Bench v2.0

`agentbom-bench/` holds the two-tier AgentBOM-Bench v2.0 specification,
11-tool Tier 1 grading matrix ([REPORT.md](agentbom-bench/REPORT.md)), and the
offline 46-case Tier 2 adversarial and capabilities lab
([README.md](agentbom-bench/README.md), [`run_tier2_lab.py`](agentbom-bench/run_tier2_lab.py)).

## Agent BOM regression fixture

`agent-bom-fixture/` is the 109-item, ten-decoy fixture of the external ten-tool Agent BOM
benchmark, stored as data and materialized on demand
([README](agent-bom-fixture/README.md)). `tests/test_agent_bom_fixture.py` checks that no
decoy is reported and that discovery holds its recorded floors on every run.
