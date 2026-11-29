# Credential allowlist

A vendor-shaped token is a `credential_exposure` finding even when its body looks like an example (`test`, `fake`, `example`, `dummy`, or a low-entropy run). That is the maintainer decision on [issue 200](https://github.com/aisecnomad/Nexus-Symbiote/issues/200#issuecomment-7217003342). Nothing is suppressed because it looks fake.

Strings that are not tokens stay quiet: `<YOUR_API_KEY>`, `sk-...`, `xxxx`, and any shape shorter than the vendor minimum in the existing shape table.

## The file

Suppression is a file at the scan root, not a key in `.nexus-symbiote.yaml` (that schema refuses unknown keys):

- `.nexus-symbiote-credential-allowlist.yaml`, or
- `.nexus-symbiote-credential-allowlist.yml`

A checkout can request credential suppressions. Pass `--accept-project-policy` to apply a reviewed allowlist to `scan`, `validate --project`, and `risk --project`. An operator policy withholds checkout credential suppressions. The MCP collector still redacts recognized literals from output, including reviewed samples.

A missing file suppresses nothing. A case variant of either filename, both names at once, a file over 64 KiB, undecodable bytes, or a document that is not the mapping below suppresses nothing and is a collection failure. `--no-project-policy` does not load the file.

## An operator's list

A checkout that vouches for its own tokens is not a review. When the gate runs with `--no-project-policy`, as the GitHub Action does, pass a list kept outside the checkout instead:

```bash
nexus-symbiote scan . --no-project-policy --credential-allowlist "$RUNNER_TEMP/credential-allowlist.yaml" -o aibom.json
```

```bash
nexus-symbiote risk aibom.json --project . --no-project-policy --credential-allowlist "$RUNNER_TEMP/credential-allowlist.yaml"
```

`--credential-allowlist` takes the same YAML as the checkout file. `scan`, `validate --project` and `risk --project` accept it; `validate` and `risk` refuse it without `--project`. The file must sit outside the scanned project and every repository that holds it, and is read with the same checks as `--operator-policy`: no symlinks, no hard links, a regular file of at most 64 KiB. A defect in it (unreadable, invalid YAML, an unknown key, a refused glob) stops the command with exit code 2; it never becomes an empty list. It replaces the checkout's list, which is then not applied, with a warning.

In the Action, set the `credential-allowlist` input to a path the workflow writes under `RUNNER_TEMP` from a trusted source ([GitHub Action](github-action.md#suppress-a-reviewed-credential-sample)).

## What the run records

A suppressed finding leaves the inventory, so each command records what the list did in `policy_weakened`: the inventory's `metadata.policy_weakened`, and the `policy_weakened` field of the `validate` and `risk` JSON reports. The first line names the list, `project credential allowlist` or `operator credential allowlist`. Then each entry gets one line, by position and kind:

```text
operator credential allowlist entry 1 (path CLAUDE.md): suppressed 1 vendor token finding(s) in 1 file(s)
operator credential allowlist entry 2 (fingerprint): unused
```

A fingerprint is not repeated, and no token appears. An `unused` entry is a candidate for removal. The counts cover the collection that command ran: `scan` records its own pass, and `validate --project` and `risk --project` record the pass they repeat against the checkout.

```yaml
allow:
  - fingerprint: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
    reason: "Reviewed fixture token, rotated 2026-11-27."
  - path: "docs/examples/**"
    reason: "Checked-in documentation samples."
```

Each entry has a `reason` (one line, at most 200 characters, not blank) and exactly one of:

| Field | Matches |
| --- | --- |
| `fingerprint` | 64 lowercase hex digits. SHA-256 of the token after NFKC and after format characters, spaces and variation selectors are removed. The finding does not print this digest. |
| `path` | A relative glob. `*` is one path segment, `**` is any number of segments. No absolute path, backslash, `..`, or control or format character. At least one segment must be a plain name without `*` or `?`: `docs/**`, `**/README.md` and `docs/**/*.md` are accepted; `**`, `*`, `**/*`, `**/*.*`, `**/.*` and `*.md` are refused, because each reaches nearly every file. |

A path entry suppresses every vendor-shaped token in each matching file. A fingerprint entry suppresses that spelling wherever the active file path is set. At most 256 entries.

The finding still does not contain the token. An allowlist entry does not either: it names a digest or a path.

Fingerprint entries are portable and use an unkeyed digest. Anyone with the allowlist can test guesses offline. Use fingerprints only for reviewed, publicly known sample tokens. A narrowly scoped path entry lets a reviewer allow a fixture without publishing a fingerprint.

## `.env` files

A `.env*` file is reported by path, line, key name and vendor type. Its value is not hashed: many of those values are low-entropy passwords, and a published unsalted SHA-256 can be attacked. A source finding does not publish an unkeyed digest either. With `NEXUS_SYMBIOTE_SOURCE_BINDING_KEY` set it records a keyed HMAC; otherwise it says the value is unbound.

`.env.example`, `.env.sample` and `.env.template` are templates. They use that same commitment, and still never include the token.

A path-glob allowlist entry suppresses a `.env` file. Fingerprint entries apply only to vendor shapes in templates. Store assignments use path entries exclusively, so matching a store never needs a digest of its value.

If a path or key contains an assignment value from any scanned `.env` file,
the finding displays `an env file` or `a key name`. Allowlisted assignments
also protect these labels. Collection diagnostics and exclusions withhold
sensitive locations. When an input is incomplete or the comparison budget is
exhausted, the collector withholds all file and key names in its findings.
`validate --project` and `risk --project` repeat this collection when checking
an inventory against its checkout.

A key name is exported only when it reads as a name: one case (`OPENAI_API_KEY`,
`http_proxy`), at most 64 characters, and words of at most 15 characters between
underscores. Any other is shown as `a key name`.

Loaders and shells do not agree on where every value ends, and a value that runs
on puts its own text before an `=` on a later line. The reader treats these as
values whose end is in doubt: a value written across lines without quotes, a
backtick-quoted value, a backslash before a closing quote, text after a closing
quote, an unquoted value that ends in a backslash or holds an unpaired quote, a
`$(` or a `<<`. When a file has one of them, or a line that is neither blank, a
comment nor an assignment, every finding in that file shows `a key name`. From
that point each line that has the form of an assignment is reported on its own,
so no assignment is hidden inside a value.

A symlink must point to the same kind of file. Store-to-store and
template-to-template links inside the checkout are supported. A link that
crosses those categories or leads to another file type is a collection failure.
