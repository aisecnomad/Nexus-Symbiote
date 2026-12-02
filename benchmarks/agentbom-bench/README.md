# AgentBOM-Bench v2.0

A two-tier evaluation framework for Agent-BOM and AI-BOM security platforms combining:

1. **Tier 1 (100-point Architecture & Capability Rubric):** 8 orthogonal domains (24 atomic criteria) covering agentic topology/A2A, MCP & tool introspection, blast-radius/identity/secret masking, cryptographic provenance & drift, model/binary weight forensics, standards conformance, runtime/polyglot reach, and operational safety/compliance.
2. **Tier 2 (Live Offline Adversarial & Capabilities Lab):** 46 executable cases in [`run_tier2_lab.py`](run_tier2_lab.py) paired with the dual-corpus official [`AIBOM-Bench 1.0`](../aibom-bench/SPEC.md) strict run.

| File | Purpose |
| --- | --- |
| [REPORT.md](REPORT.md) | Full AgentBOM-Bench v2.0 specification, Tier 1 leaderboard (11 tools), Tier 2 live lab results (`46/46`), official AIBOM-Bench 1.0 delta, and honest gap audit |
| [`run_tier2_lab.py`](run_tier2_lab.py) | Self-contained, strictly offline 46-case Tier 2 adversarial, drift, binary-forensics, MCP-server, security-graph, K8s-drift, OTel trace-diff, and compliance runner |
| [results/3a73328b/tier2_results.json](results/3a73328b/tier2_results.json) | Machine-readable output captured on `main` (`3a73328b`) |

## Reproducing the Tier 2 Lab

From the repository root with development dependencies installed:

```bash
PYTHONPATH=src python benchmarks/agentbom-bench/run_tier2_lab.py \
  --out /tmp/tier2_results.json
```

The harness runs strictly offline in an isolated temporary directory, constructs all synthetic tokens and hostile model payloads in memory/tmp without touching host files, verifies zero arbitrary code execution (`0%` canary activation), and exits `0` only when all 46 cases pass.

The regression test [`tests/test_agentbom_bench.py`](../../tests/test_agentbom_bench.py) runs the full 46-case lab and checks the committed `AIBOM-Bench 1.0` re-run artifacts in CI.
