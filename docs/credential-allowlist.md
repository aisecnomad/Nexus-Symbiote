# Credential allowlist

A vendor-shaped token is a `credential_exposure` finding even when its body looks like an example: placeholder words such as `your`, `here`, `replace`, `changeme`, `sample`, `test`, `fake`, `example` or `dummy`, a low-entropy run, or a vendor-documented example such as `AKIAIOSFODNN7EXAMPLE`. That is the maintainer decision on [issue 200](https://github.com/aisecnomad/Nexus-Symbiote/issues/200#issuecomment-7217003342). Nothing is suppressed because it looks fake.

Strings that are not tokens stay quiet: `<YOUR_API_KEY>`, `sk-...`, `xxxx`, and any shape shorter than the vendor minimum in the existing shape table. MCP launch arguments, headers and env values also use the generic `sk-` shape (`sk-` and at least 20 more characters), so `sk-your-openai-api-key-here` and `xoxb-your-bot-token` in a committed MCP config are findings; a path entry such as `.mcp.json` or `docs/**` covers a reviewed example config.

## The file

Suppression is a file at the scan root, not a key in `.nexus-symbiote.yaml` (that schema refuses unknown keys):

- `.nexus-symbiote-credential-allowlist.yaml`, or
- `.nexus-symbiote-credential-allowlist.yml`

A checkout can request credential suppressions. Pass `--accept-project-policy` to apply a reviewed allowlist to `scan`, `validate --project`, and `risk --project`. An operator policy withholds checkout credential suppressions, and so does `baseline`, whose built-in gate a project policy cannot relax; `baseline` applies only an [operator's list](#an-operators-list). The MCP collector still redacts recognized literals from output, including reviewed samples.

A missing file suppresses nothing. A case variant of either filename, both names at once, a file over 64 KiB, undecodable bytes, or a document that is not the mapping below suppresses nothing and is a collection failure. When an [operator's list](#an-operators-list) replaces the file, such a defect is a warning instead, since the file is not applied. `--no-project-policy` does not load the file.

## An operator's list

A checkout that vouches for its own tokens is not a review. When the gate runs with `--no-project-policy`, as the GitHub Action does, pass a list kept outside the checkout instead:

```bash
nexus-symbiote scan . --no-project-policy --credential-allowlist "$RUNNER_TEMP/credential-allowlist.yaml" -o aibom.json
```

```bash
nexus-symbiote risk aibom.json --project . --no-project-policy --credential-allowlist "$RUNNER_TEMP/credential-allowlist.yaml"
```

`--credential-allowlist` takes the same YAML as the checkout file. `scan`, `baseline`, `validate --project` and `risk --project` accept it; `validate` and `risk` refuse it without `--project`. The file must sit outside the scanned project and every repository that holds it, and is read with the same checks as `--operator-policy`: no symlinks, no hard links, a regular file of at most 64 KiB. A defect in it (unreadable, invalid YAML, an unknown key, a refused glob) stops the command with exit code 2; it never becomes an empty list. It replaces the checkout's list, which is then not applied, with a warning.

In the Action, set the `credential-allowlist` input to a path the workflow writes under `RUNNER_TEMP` from a trusted source ([GitHub Action](github-action.md#suppress-a-reviewed-credential-sample)).

## What the run records

A suppressed finding leaves the inventory, so each command records what the list did in `policy_weakened`: the inventory's `metadata.policy_weakened`, and the `policy_weakened` field of the `validate` and `risk` JSON reports. The first line names the list, `project credential allowlist` or `operator credential allowlist`. Then each entry gets one line, by position and kind:

```text
operator credential allowlist entry 1 (path "CLAUDE.md"): suppressed 1 distinct vendor token(s) in 1 file(s)
operator credential allowlist entry 2 (fingerprint): unused
```

A glob is quoted, so its text cannot read as another line. A fingerprint is not repeated, and no token appears. A token counts once however often, and in however many files, it repeats; the file count says how many files held one. An `unused` entry is a candidate for removal. When a collector did not run or did not complete, for instance under `scan --scanner model`, or a file was refused, the line says `unused in a partial collection` instead.

The counts cover the collection that command ran: `scan` records its own pass, and `validate --project` and `risk --project` record the pass they repeat against the checkout. `validate` repeats it when completeness is required or `--all-packages` or `--advisory-db` is given. When a command collects nothing, for instance `validate` under a policy that skips completeness and with neither option, the record says `not evaluated, nothing was collected` instead of calling an entry unused. A file a collector refuses adds no finding with or without the list, so what the list matched there is not counted. Every shape counts toward the limit of 32 per file, suppressed or not, so a file over it is refused and is a collection failure even when a path entry names it: move such samples into files of at most 32 shapes each, or out of the checkout.

The record is shown where a person reads the result, not only in JSON: `scan` prints each line to stderr, after a warning that an operator list is applied; the `validate` and `risk` text, Markdown and JUnit reports list them (JUnit in `system-out`, not as a failure), and so do the Action's logs and step summary, which shows the scan's own record when neither `validate` nor `risk-check` runs; SARIF output carries them in `runs[0].properties.credentialAllowlist`. Only the record's own lines are shown: those that start with `operator credential allowlist` or `project credential allowlist`.

```yaml
allow:
  - fingerprint: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
    reason: "Reviewed fixture token, rotated 2026-11-27."
  - path: "docs/examples/**"
    reason: "Checked-in documentation samples."
```

Each entry has a `reason` (one line, at most 200 characters, with at least one letter, digit, punctuation mark or symbol, and no control, format, private-use or unassigned character) and exactly one of:

| Field | Matches |
| --- | --- |
| `fingerprint` | 64 lowercase hex digits. SHA-256 of the token after NFKC and after format characters, spaces and variation selectors are removed. The finding does not print this digest. |
| `path` | A relative glob. `*` is one path segment, `**` is any number of segments. No absolute path, backslash, `.` or `..` segment, empty segment, control or format character, or vendor token shape, including one glued to the word before it, split by spaces or written in compatibility forms (the glob is printed in every record). At least one segment must be a plain name without `*` or `?`: `docs/**`, `**/README.md` and `docs/**/*.md` are accepted; `**`, `*`, `**/*`, `**/*.*`, `**/.*` and `*.md` are refused, because each reaches nearly every file. |

A path entry suppresses every vendor-shaped token in each matching file, including in MCP launch arguments, headers and env values of a matching config; other credential findings there, such as a generic secret in an env value, stay. A fingerprint entry suppresses that spelling in every collected file. At most 256 entries.

The finding still does not contain the token. An allowlist entry does not either: it names a digest or a path.

Fingerprint entries are portable and use an unkeyed digest. Anyone with the allowlist can test guesses offline. Use fingerprints only for reviewed, publicly known sample tokens. A narrowly scoped path entry lets a reviewer allow a fixture without publishing a fingerprint.
