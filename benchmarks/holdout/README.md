# Independent MCP tool evaluation

This offline workflow scores tool names on held-out source snapshots. It contains
no field labels or field results. An independent study coordinator must recruit
reviewers, keep the data private and record the freeze before any predictions exist.

## Prepare a study

1. Select previously unused, appropriately licensed snapshots without seeing
   scanner output. Exclude the project's training, tuning, pilot and regression
   fixtures. Record the population, sampling method, surface definitions, revision
   pins, scope, exclusions, label rules, evaluator revision, scanner configuration
   and retention policy in a protocol. Save each disjoint source slice as an
   immutable archive and retain the exact wheel to evaluate.
2. Create `study.json` with `protocol_sha256`, `scanner_sha256` (the wheel)
   and `cases`. Each case ID maps to an object with `surface` and a unique
   `snapshot_sha256` (the archive). Use SHA-256 of exact file bytes in lowercase
   hexadecimal. IDs for people, cases and surfaces use `[a-z0-9][a-z0-9_.-]{0,63}`.
3. Two independent human reviewers inspect the same snapshots separately, blind
   to predictions and each other's work. Each writes a private JSON file with
   `reviewer` (a distinct pseudonym), `study_sha256` and `cases`. Each case ID
   maps tool names to `"positive"` for a declared tool or `"negative"` for an
   explicit non-tool such as a resource or helper. Record source references in
   private review notes. Require every case, at least one label per case, and both
   classes across the study. Tool names are case-sensitive and match
   `[A-Za-z0-9_.-]{1,128}`. Keep each JSON input within 4 MiB.
4. For disagreements, including names listed by just one reviewer, a third
   blinded human provides a decision file in the same format with an additional
   `rationale_sha256` for the written decision record. Include exactly the disputed
   cases and names. Omit the decision file when the reviewers agree.

## Freeze, measure and score

Run from the repository root in a reviewed environment. Keep inputs, outputs
and review notes in a private directory outside the checkout. Use the same
review files and decision argument for both commands.

```bash
set -euo pipefail
umask 077
study_dir="${STUDY_DIR:?Set STUDY_DIR to the private study directory}"
reviews=("$study_dir/study.json" "$study_dir/left.json" "$study_dir/right.json")
if [[ -f "$study_dir/decision.json" ]]; then
  reviews+=(--adjudication "$study_dir/decision.json")
fi
python -m benchmarks.holdout.evaluate freeze "${reviews[@]}" --out "$study_dir/manifest.json"
```

Store the printed manifest SHA-256 in an independently controlled, timestamped
record. Give the operator the digest, case IDs, protocol, snapshots and fixed
wheel. Keep the labels and manifest private. The coordinator must verify the
human identities, blinding, timing and provenance separately. Digests alone
cannot establish those facts.

The operator checks the wheel and snapshot hashes, then runs the installed
scanner offline on the agreed source slices. Retain the original inventories,
errors and configuration. In `predictions.json`, supply `manifest_sha256`,
`scanner_sha256` and `cases`. Each case ID maps to `snapshot_sha256`, `status`
and `tools` (the unique tool names explicitly reported by the MCP collector).
Use `complete` only for full coverage, `partial` for gaps, `failed` for collection
errors and `unknown` when the collector did not run. Include every case even
when `tools` is empty. Never infer predictions from log text.

The coordinator retrieves the original pin in the same Bash session.

```bash
python -m benchmarks.holdout.evaluate score "${reviews[@]}" \
  --manifest-sha256 "${FROZEN_SHA256:?Supply the independently recorded digest}" \
  --predictions "$study_dir/predictions.json" --out "$study_dir/report.json"
```

Scoring reconstructs the frozen manifest and rejects mismatched inputs. Each
surface reports counts, precision among labelled predictions and worst/best
recall and specificity bounds. On incomplete cases absent labels remain unknown.
Unlabelled predictions stay separate for review. Undefined rates are null.
Completion supplies a measurement only. Retire the holdout after disclosure.
