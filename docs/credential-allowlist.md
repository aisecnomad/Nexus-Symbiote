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
operator credential allowlist entry 2 (path "deploy/.env"): suppressed 1 env file(s)
operator credential allowlist entry 3 (fingerprint): unused
```

A glob is quoted, so its text cannot read as another line. A fingerprint is not repeated, and no token appears. A token counts once however often, and in however many files, it repeats; the file count says how many files held one. An env store counts once, whatever number of its assignments the entry withheld. An `unused` entry is a candidate for removal. When a collector did not run or did not complete, for instance under `scan --scanner model`, or a file was refused, the line says `unused in a partial collection` instead.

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

## `.env` files

A `.env*` file is reported by path, line, key name and vendor type. Its value is not hashed: many of those values are low-entropy passwords, and a published unsalted SHA-256 can be attacked. A source finding does not publish an unkeyed digest either. With `NEXUS_SYMBIOTE_SOURCE_BINDING_KEY` set it records a keyed HMAC; otherwise it says the value is unbound.

`.env.example`, `.env.sample` and `.env.template` are templates. They use that same commitment, and still never include the token.

A path-glob allowlist entry suppresses a `.env` file. Fingerprint entries apply only to vendor shapes in templates. Store assignments use path entries exclusively, so matching a store never needs a digest of its value. A store a path entry names is no collection failure when its text cannot be read, as an encrypted `.env.gpg` cannot, or when it is over the size or line bound; its values are then unknown, so the findings of that run show `an env file` and `a key name` for every file and key.

If a path or key contains an assignment value from any scanned `.env` file,
including the text python-dotenv puts in place of `${...}` such as a
`${NAME:-default}` default, the finding displays `an env file` or `a key name`. Allowlisted assignments
also protect these labels. Collection diagnostics and exclusions withhold
sensitive locations. When an input is incomplete or the comparison budget is
exhausted, the collector withholds all file and key names in its findings.
`validate --project` and `risk --project` repeat this collection when checking
an inventory against its checkout.

A key name is exported only when it reads as a name: one case (`OPENAI_API_KEY`,
`http_proxy`), at most 64 characters, and words of at most 15 characters between
underscores. Any other is shown as `a key name`, and so is a name with nothing after
the `=`, or only a comment: that is how the last line of a wrapped value reads. An
unquoted `EMPTY=` therefore loses its name, and `EMPTY=""` keeps it. For this privacy
check, any leading whitespace before `#` counts, including non-breaking spaces and form
feeds, and so does a value that holds only whitespace, `=` padding and at least one
character that shows as nothing (a control, a zero-width or other format character, a Hangul
filler, the blank Braille pattern), up to its first `#` or, when it has none, to its end, whatever
follows the `#`. A value with a visible character before its `#`, a quoted value and a
value that starts with a literal `#` keep their names, as loaders read them as a value. A later line of a
wrapped value that has text after an `=` (`name=value` inside a value) still shows `name`,
never the value; base32 and base64 pad only at the end, so wrapped encodings do not reach
that case, but a secret with an `=` inside it can show up to 15 characters of one case
before each such `=`.

Loaders and shells do not agree on where every value ends, and a value that runs
on puts its own text before an `=` on a later line. The reader treats these as
values whose end is in doubt:

- a value written across lines without quotes, or a backtick left open at the end of
  its line;
- a backslash before a closing quote, any text after a closing quote, and a `#`
  right after it (a comment to python-dotenv, value text to a shell);
- an unquoted value that ends in a backslash, holds a quote a shell leaves open after
  an escaped quote, holds `$'` (which bash and dash read differently), `$(`, `<<`,
  `$[`, `<(` or `>(`, starts with `(` (a bash array), or leaves a `${` open;
- a `$(`, `${` or backtick still open at the quote that would close a double-quoted
  value, or holding a quote, `#`, `<<` or `case`, which this reader does not follow;
- a `#` after whitespace other than a space or tab, such as a no-break space or a
  form feed, which python-dotenv takes for a comment and a shell does not; a space and
  `#` inside quotes in an unquoted value, as in `K=prefix" # token"`, are value text to a
  shell, which reads the token as part of the value;
- a key a shell does not take for a name (letters, digits and `_`), such as
  `BAD KEY="...` or `x"=1`: python-dotenv refuses or binds it, while a shell may read
  a quote or a here-document on from that line;
- a carriage return with more text after it on its line, which loaders take for a line
  end and a shell does not, or a NUL byte, which a shell deletes before it reads the file.

When a file has one of them, or a line that is neither blank, a comment nor an
assignment, every finding in that file shows `a key name`. From that point each
line that has the form of an assignment is reported on its own, so no assignment is
hidden inside a value. A byte order mark at the start of a file is not part of its
first line. A line of a store that assigns nothing, a comment for instance, is still
checked, and a vendor shape on it is reported with the key withheld. A shell
assignment not written `NAME=value`, such as `for NAME in ...` or `read NAME`, is
reported only when its line holds a vendor shape.

Every line of a template is checked for every vendor shape on it, comments included,
however a loader or a shell reads the file. Shapes are matched as in collected
source: whitespace separates words, so `Bearer sk-...` keeps its token. A token is
also found after an escape python-dotenv decodes such as `\n`, after a zero-width
character, and wrapped over the lines of a quoted value. The finding names the line
that holds the token, or for a wrapped one the line that opens the value.

A quote after `=` opens a value whatever its key, so a line a loader refuses (`BAD
KEY="open`), a backtick, or an earlier value on the same line cannot hide a later one;
the value then runs to the next quote like it. A value that never closes on a line a
loader accepts (`A="open`) is the exception: where it ends is not known, so the whole
template is a collection failure and reports no finding. A value over several lines is
read twice: as written, and with each line break made a space, so a token
wrapped over any number of lines joins as one written across spaces inside the quotes
does in source files, with the credential name those files need before it. What source
files do not join, these do not either:

- a piece that starts another vendor prefix (a wrapped token whose next line begins
  `SK…` is read as two), and an all-letter piece in the middle of a token wrapped over
  three lines or more, which is the end of the quoted value only for the last piece;
- a wrapped token that directly follows `-` or `_`, as in `${NAME:-ghp_…` over two lines,
  which is found on one line;
- a token split by a space in a value that is neither quoted nor assigned to a credential
  name: `GITHUB_TOKEN=ghp_… …` and `K="ghp_… …"` are findings, `K=ghp_… …` and a comment
  `# ghp_… …` are not. Reading them would find `sk-` and the words after it in prose.

A shape that
only looks like a token, or one an entry names, does not hide a later one: each distinct
shape on a line is a finding of its own with its own commitment, and every shape, suppressed
or not, counts toward the limit of 32 per file, as in source files.

A symlink must point to the same kind of file. Store-to-store and
template-to-template links inside the checkout are supported. A link that
crosses those categories or leads to another file type is a collection failure.
