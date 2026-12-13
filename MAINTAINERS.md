# Maintainers

## Current maintainers

| Name | GitHub | Role | Since |
| --- | --- | --- | --- |
| Emmanuel Dahunsi | [@aisecnomad](https://github.com/aisecnomad) | Lead maintainer | 2026 |

## Responsibilities

The lead maintainer owns pull-request reviews and merges, issue and security-report triage, PyPI/TestPyPI and container releases, CI and branch-protection maintenance, dependency lock regeneration, and roadmap direction. Live status of repository and release controls is tracked in [repository controls](docs/repository-controls.md#operator-prerequisites).

## Access and continuity

Every privilege currently has a single holder; [GOVERNANCE.md](GOVERNANCE.md#continuity) documents the continuity risk and remaining actions to add a second maintainer.

| Privilege | Holder | Backup |
| --- | --- | --- |
| Merge to `main` and repository administration | @aisecnomad | None yet |
| Approve `testpypi` and `pypi` release environments | @aisecnomad | None yet |
| `nexus-symbiote` ownership on PyPI and TestPyPI | Maintainer's index account | None yet |
| Repository account ownership (`aisecnomad`) | @aisecnomad | Personal account; add repo admin backup |
| Receive private vulnerability reports | Repository administrators | None yet |
| Sign release tags | @aisecnomad | None yet |

Add second holders with dates here as soon as they are onboarded. Follow the [independent rehearsal checklist](docs/maintainer-rehearsal.md) and retain the reviewed evidence before closing the continuity risk.

## Becoming a maintainer

Contributors who demonstrate sustained, high-quality participation — strong grasp of the [security model](docs/security-model.md), careful supply-chain hygiene, thorough reviews, and responsive community engagement — may be invited to join as maintainers. Start with [CONTRIBUTING.md](CONTRIBUTING.md) and open issues.
