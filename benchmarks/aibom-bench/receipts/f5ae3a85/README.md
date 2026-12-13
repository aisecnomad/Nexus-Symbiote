# Installed-wheel inventory replay

On 13 December 2026 the candidate at [f5ae3a85](https://github.com/aisecnomad/Nexus-Symbiote/commit/f5ae3a851bbc0a803e0552e9237b7860fb39b917) was built and tested locally on Linux x86-64 with Python 3.12.16.
These unsigned results describe static declarations in known regression cases.
The four external projects and two LangGraph applications informed development.
They cannot establish accuracy on unseen projects or prove that any tool runs.

| Evidence | Observed | Limits |
| --- | --- | --- |
| [Synthetic A and B](precision.json) | Strict weighted recall of 83.0% on A and 78.6% on B. Matched 61 of 76 and 40 of 53 labels respectively. | Weights differ by class and label. Lexical matches can include paths. A matched no decoys. B matched one soft decoy, a vendored MCP config. B has no A2A or skill labels and missed its guardrail label. |
| [Pinned MCP projects](upstream.json) | 19 of 19 labelled names and both explicit negatives correct, with zero additional names. | Read each case's coverage gaps. Low-level Python dispatch, AWS request contexts and Go runtime registration remain unresolved. |
| [LangGraph applications](workflows.json) | Four expected components and two declared tool links identified. | Two negative component labels and two negative link labels remain unknown under incomplete model coverage. |
| [Bundled MCP cases](inventory.json) | 21 of 21 positive labels and seven scored negatives correct. | Five negative labels are unknown. The fixture includes deliberate controls for incomplete coverage. |

## Inputs and reproducibility

Two builds from the same source export produced byte-identical wheels and source
archives. The wheel contained all 148 package Python files, byte-for-byte.
The installed runtime used the 45 distributions from `requirements-action.lock`
with hash enforcement. Dependency consistency passed before and after installation.
The build and development tools were locally provisioned. This was a local replay
outside the hosted release workflow.

| Material | Digest |
| --- | --- |
| Git tree | `1ad56ddf22f656142570fbb6902d8d00ba2e863f` |
| Action lock SHA-256 | `6ea0101dec8e5835c9e9c9803be14afe12cd987ca0f65d48e5d114aed8275360` |
| Wheel SHA-256 | `a55b71902185a556e647210026630d55052f7e615413795d11fc93f7f064d698` |
| Source archive SHA-256 | `5ae5c89947ee0ae008d52976a03f153d7de1fc4e57fa588be5ee08a3173d5ff4` |

Use an isolated development environment with the repository build dependencies.
Start in a clean checkout of the recorded commit. Prepare the
[pinned bare snapshots](../../../inventory/README.md#upstream-labelled-mcp-pilot)
in advance and set `SNAPSHOTS` to their absolute parent directory. This run used
local Git objects. Fetching directly from GitHub was unavailable in the test environment.

```bash
set -euo pipefail
export SOURCE_DATE_EPOCH=1700000000 TZ=UTC
run=$(mktemp -d)
mkdir "$run/source"
git archive HEAD | tar -x -C "$run/source"
python -m build --no-isolation --outdir "$run/dist" "$run/source"
sha256sum "$run"/dist/*
python -m venv "$run/runtime"
bin="$run/runtime/bin"
export PATH="$bin:$PATH"
"$bin/python" -m pip install --require-hashes --only-binary=:all: -r requirements-action.lock
"$bin/python" -m pip check
"$bin/python" -m pip install --no-index --no-deps "$run"/dist/*.whl
"$bin/python" -m pip check
"$bin/python" -I scripts/check_precision_gate.py --fresh --installed --out "$run/precision.json"
"$bin/python" -I benchmarks/inventory/check_upstream.py --installed \
  --snapshots "${SNAPSHOTS:?Provide the four local Git snapshots}" --out "$run/upstream.json"
"$bin/python" benchmarks/inventory/run_inventory.py > "$run/inventory.json"
"$bin/python" benchmarks/aibom-bench/workflow-ownership/upstream_pilot.py \
  --nexus "$(command -v nexus-symbiote)" > "$run/workflows.json"
```

All four JSON reports were byte-identical across two runs. The
[ReAct](react-agent.json) and [Memory](memory-agent.json) inventories can
also be rescored with `upstream_pilot.py --inventories` and this receipt
directory. On the same wheel the 25 committed security contracts and the
installed scan, export and risk smoke check passed. The separate development
environment ran all 376 wheel acceptance cases successfully.

The [independent evaluation](../../../holdout/README.md) and
[downstream readback](../../../interop/README.md) procedures require separate
observations. No independent review, live consumer result or release attestation
is claimed here.
