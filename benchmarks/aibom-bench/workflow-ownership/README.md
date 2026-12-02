# Workflow ownership acceptance

Check whether a static inventory records a compiled LangGraph workflow and correctly
attributes its chat model, callable tool, and prompt. The fixture uses the Agent BOM
Benchmark 1.0 LangGraph source. This check specifically requires the compiled
workflow name at its compile site. It also includes an unregistered example to check
that a nearby declaration earns no workflow relationship.

Run with the installed CLI, or provide the path to a candidate executable.

```sh
python benchmarks/aibom-bench/workflow-ownership/replay.py \
  --nexus nexus-symbiote --out /tmp/workflow-ownership.json
```

The replay invokes `scan` offline. It reads the fixture as source and does not import
it or install the SDKs it names. To score a previously captured native inventory, use
`--bom inventory.json` in place of `--nexus`. The score records four criteria, the
resolved source and target references, and the inventory digest. A saved inventory
can be scored independently of how it was collected. Exit 0 means all four
criteria pass and no decoy is attributed to the workflow. Exit 1 means an acceptance
check failed. Exit 2 means the scan failed or the input could not be scored because
it was unreadable, its scored graph was invalid, or it records a collection failure.
`scan --report-only` exits 0 when a collector fails, so the replay reads the failure
from the inventory's `metadata.completeness`.

Check the scorer with the included synthetic known-positive inventory and its negative
controls.

```sh
python -m pytest -q benchmarks/aibom-bench/workflow-ownership/test_replay.py
```

This is a manual acceptance check for the source collector. Nexus SymBiote 0.2.0 is
the released control and scores 0/4 on this fixture. The four checks remain separate
from the published leaderboard scores.

## Upstream workflow pilot

Run the offline pilot with the scanner build under evaluation installed. It stages
the two applications' exact Python sources and LangGraph manifests, invokes
only the selected scanner and prints a JSON receipt. No upstream dependencies
or credentials are needed. A successful command means the measurement finished.
The pilot has no minimum detection score.

```sh
python benchmarks/aibom-bench/workflow-ownership/upstream_pilot.py --nexus nexus-symbiote
```

The convenience sample covers two public templates from one organization.
The labels below refer to the pinned upstream declarations. Receipt version 2
includes each label set and the SHA-256 of its compact, key-sorted JSON encoding.
A changed name, declaration line or helper label changes this digest. Earlier
receipts did not bind labels. The sample has no independent human adjudication.
Re-use as a regression fixture consumes its value as a future holdout.

| Pinned application | Positive component and ownership labels | Explicit negative |
| --- | --- | --- |
| [ReAct Agent](https://github.com/langchain-ai/react-agent/tree/1aed783f714f37ede61c78101438775e2203a191) | The named graph is compiled at `src/react_agent/graph.py:116`. Its tool node at line 73 takes `TOOLS`, whose sole callable is `search` at `tools.py:17,29`. | `utils.py:8` defines the `get_message_text` helper. The tool list excludes it. |
| [Memory Agent](https://github.com/langchain-ai/memory-agent/tree/d825fc518761b53f62faf7605d205df22a380b24) | `src/memory_agent/graph.py:113–114` compiles and names `MemoryAgent`. At line 54 its model binds `upsert_memory`, declared at `tools.py:10`. | `utils.py:7` defines the `load_chat_model` helper. The tool binding excludes it. |

Both projects publish under MIT. The source slices, licenses, revision pins and
SHA-256 manifests are under `upstream/`. Inputs exclude dependencies, tests and
deployment environments. Each case scores three component labels (workflow, tool,
helper-as-tool) and two directed ownership labels (workflow to tool, workflow to
helper). Component matches require the expected type, name and declaration site.
An edge needs unique endpoints and a typed `invokes`, `configured-with` or owner
`tool_refs` link. Repository-wide associations do not qualify. Unlabelled
components and edges are outside the denominator. The pilot reports per-label
outcomes and both confusion matrices, retaining unknown positive and negative
counts. If source collection is partial or a surface was excluded, every
unobserved label remains unknown. Duplicate plausible endpoints also make the
edge unknown.

Against scanner commit `3a73328b16830e9f68ea9a6e059812c5a75ba314`, two
successive runs returned identical receipts. Neither run observed any of the
four positive components or the two positive edges. Each application reported
partial source collection for a dynamically configured model in `utils.py`.
The four positive and two negative component labels and the two positive and
two negative edge labels consequently remained unknown. The scored denominator
was zero for both dimensions. The receipts expose each coverage reason and bind
each source slice and scanned inventory by digest.
