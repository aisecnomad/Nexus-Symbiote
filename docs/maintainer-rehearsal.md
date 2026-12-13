# Second maintainer and release rehearsal

**Status — open.** The [access register](../MAINTAINERS.md#access-and-continuity)
lists one maintainer. No independent rehearsal is recorded here. This checklist
grants no access or release approval. Keep the [continuity risk](../GOVERNANCE.md#continuity)
open until the roles, controls and independent exercise have evidence.

## Onboarding

- [ ] The lead and a willing second human review the [maintainer criteria](../MAINTAINERS.md#becoming-a-maintainer),
  agree responsibilities and record the appointment decision. Each uses their
  own accounts, multifactor authentication, recovery method and signing key.
- [ ] After separate authorization, verify accepted roles from the second account.
  Check repository administration, merge access, ownership on **both** package
  indexes and reviewer access to **both** release environments. Record each
  holder and date. If repository administration cannot be delegated under the
  current owner, record that blocker. Never share the owner's account.
- [ ] Verify the second signer's registered public key and any signer allowlist.
  Confirm backup routes for [security](../SECURITY.md#reporting-a-vulnerability)
  and [conduct](../CODE_OF_CONDUCT.md) reports privately using harmless test
  messages. Record receipt without disclosing messages or private addresses.
- [ ] Review a PR updating the register, contact routes and **every** applicable
  [CODEOWNERS](../.github/CODEOWNERS) rule, including path overrides. Once both
  humans can review, have an administrator apply the [target profile](repository-controls.md#branch-protection-profiles)
  and enable *Prevent self-review* on both environments. Verify live settings and
  an independent code-owner review on a subsequent PR.

## Independent candidate rehearsal

The second maintainer operates without the lead's credentials or intervention.
A different human checks the result. Coordinate a time outside any live release.

- [ ] Record the full `main` SHA and its successful `Verified CI` run. Follow
  [release steps 1 and 2](releasing.md#each-release) for candidate checks only.
  Dispatch `release.yml` on `main` with `publish=none` and an empty `soak_override`.
  This creates hosted artifacts and attestations. Create no tag or deployment.
- [ ] Confirm the run used the recorded SHA. Check the wheel and sdist against
  `SHA256SUMS` and verify each attestation using the workflow, ref, commit and
  runner constraints in release step 6. Check the evidence bundle and test
  the verified wheel in a clean environment outside the checkout.
- [ ] Run the [read-only administrator check](repository-controls.md#apply-the-outstanding-controls)
  at that same head with `--publish testpypi --verify-bypass-actors`. This is a
  preflight script flag. Selecting `testpypi` in the workflow uploads real files.
- [ ] Have the reviewer independently verify the digests and provenance and
  explain [recovery after a partial upload](releasing.md#rollback-and-incidents).
  Confirm the publication and image jobs were skipped. Record live approval,
  package upload and image publication as **untested** by this exercise.

## Evidence to retain

Copy these fields into a dated review record. Keep sensitive evidence private.

| Record | Required evidence |
| --- | --- |
| People and access | UTC date, operator, distinct reviewer, appointment and access review references, remaining gaps |
| Controls | Settings review date, independent PR review link, preflight result |
| Candidate | Full SHA, CI and candidate run URLs and attempts, wheel and sdist SHA-256 values, retained attestation bundles |
| Decision | Verification and install results, recovery answer, reviewer sign-off, unresolved items with owner and retest date |

Mark missing evidence or a changed head **blocked** and any mismatch **failed**.
Repeat after correction. A pass covers only the checks actually exercised.
