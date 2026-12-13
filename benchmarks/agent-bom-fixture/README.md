# Agent BOM regression fixture

A synthetic customer-support agent monorepo with **109 labelled components in ten
categories** (agents, MCP servers, models, tools, prompts, skills, credentials, data
sources, frameworks, infrastructure) and **ten decoys**: references that are not components,
such as a Django `models.py`, a human `SupportAgent` dataclass, an example MCP config, a
vendored `node_modules` package, a test model stub and a commented-out JSONC server. It also
plants three known-vulnerable pins (`pillow==9.0.0`, `PyYAML==5.3.1`, `lodash@4.17.15`),
dangerous permission settings, hidden-Unicode and skill-injection cases, an unsafe pickle
name and a JSONC file. `ground_truth.json` lists every item, decoy and expectation.

It is the fixture of the external ten-tool Agent BOM benchmark described on the merge
coordination ledger ([#200](https://github.com/aisecnomad/Nexus-Symbiote/issues/200)),
version 1.1, with one change for this repository: the three planted secret values are
public synthetic sentinels (`SYMBIOTE_PUBLIC_SYNTHETIC_SECRET_SENTINEL_01` to `_03`) instead
of fake vendor-shaped tokens, so value-shape detectors do not fire on them. Several
collector heads were developed or measured against this fixture, so it is **not** a blind
corpus for any of them; use it as a regression and decoy check, not as a ranking.

## Why it is stored as data

`corpus.json` holds every file with its SHA-256, and `build_fixture.py` writes them out.
The repository therefore tracks no `requirements.txt`, `package.json` or lockfile that pins
the deliberately vulnerable packages, so dependency scanners raise no alert on the
repository, and no agent or editor configuration that a tool would treat as live. The
pickle is an inert dictionary (no import or call opcodes) and nothing in the fixture is
executed by a scanner that behaves.

```bash
python benchmarks/agent-bom-fixture/build_fixture.py --out /tmp/agent-bom-fixture
nexus-symbiote scan /tmp/agent-bom-fixture --no-project-policy --accept-default-excludes --report-only -o bom.json
```

The output directory must not exist, and its parent must be one no one else can change:
yours and writable only by you, or a sticky directory such as `/tmp`. The builder opens that parent without following a symbolic
link, creates the output under it with mode 0700, and writes every directory and file
relative to descriptors it opened, without following symbolic links or replacing an
existing entry, setting each file's mode on its open descriptor. A path that would leave it, a digest mismatch, an unknown
encoding or an oversized file stops the build before anything is written.

## What the test checks

`tests/test_agent_bom_fixture.py` materializes the fixture, scans it once per export
format (native, CycloneDX, SARIF) and applies the benchmark's rule: an item or decoy is
found when one of its identifiers appears in any string of the exports. It asserts that no
decoy is reported and that MCP servers (17 of 17), models (14 of 17), prompts (12 of 13),
skills (3 of 3), frameworks (10 of 10), tools (9 of 15) and data (3 of 7) stay at their recorded floors.
The test also verifies that the native BOM records `banking77` as declared at
`training/train_intent.py:7`. A hard collection failure or a sentinel reaching an export
fails the test. The coverage check expects five specific gaps.

- `acme_agents/billing.py` launches an MCP server from application code. Its launcher remains unresolved.
- `acme_support/intent.py:13` supplies two model arguments whose identifiers the source collector cannot resolve.
- `acme_agents/triage.py:65` registers `ToolNode(tools)` using a mutable list that also goes to `bind_tools`. One of its callables is imported from another module. The collector records the unresolved registration.
- `acme_agents/triage.py:70` calls `graph.compile()` without supplying a literal workflow name. `triage_agent` is the Python variable receiving the result.
- `training/train_intent.py:8` passes a private file to the JSON loader. The collector records the gap and withholds the file name from every export. The format alone cannot identify the dataset.

Review every change to this set against the fixture source. Raise a discovery floor when its collector improves. Explain the regression whenever a floor is lowered.
