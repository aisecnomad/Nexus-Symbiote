"""Near misses of the signed-report binding: each would pass a check that fails open."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner, Result

from nexus_symbiote.cli import main
from nexus_symbiote.utils.crypto import VerificationResult

REPO, COMMIT = "acme/widgets", "abcd" * 10
IDENTITY = "https://github.com/acme/discovery/.github/workflows/scan.yml@refs/heads/main"
ISSUER = "https://token.actions.githubusercontent.com"
MINIMAL: dict[str, Any] = {
    "version": "0.1.4",
    "started_at": "2026-01-01T00:00:00Z",
    "finished_at": "2026-01-01T00:00:01Z",
    "summary": {"complete": True, "declared_omissions": 0, "tolerated_gaps": 0},
    "stats": [
        {
            "connector": "code.filesystem",
            "started_at": "2026-01-01T00:00:00Z",
            "finished_at": "2026-01-01T00:00:01Z",
            "errors": [],
            "skipped": False,
            "incomplete": False,
        }
    ],
    "findings": [
        {
            "id": "ss-1",
            "kind": "agent",
            "surface": "code",
            "confidence": 0.5,
            "first_seen": None,
            "last_seen": "2026-01-01T00:00:01Z",
        }
    ],
}


@pytest.fixture(autouse=True)
def _verifier(monkeypatch: pytest.MonkeyPatch) -> None:
    def verify(
        digest_hex: str, bundle_json: str, identity: str, issuer: str, **kwargs: Any
    ) -> VerificationResult:
        return VerificationResult(
            True, identity=identity, issuer=issuer, details={"artifact_digest": digest_hex}
        )

    monkeypatch.setattr("nexus_symbiote.utils.crypto.verify_sigstore_digest", verify)
    for name in ("CI", "GITHUB_ACTIONS", "SOURCE_DATE_EPOCH"):
        monkeypatch.delenv(name, raising=False)


def _import(
    tmp_path: Path, report: dict[str, Any], *bound: str, env: dict[str, str] | None = None
) -> Result:
    path, bundle = tmp_path / "report.json", tmp_path / "bundle.json"
    path.write_text(json.dumps(report), encoding="utf-8")
    bundle.write_text("{}", encoding="utf-8")
    signer = ["--bundle", str(bundle), "--signer-identity", IDENTITY, "--issuer", ISSUER]
    command = ["import-shadowscan", str(path), "-o", str(tmp_path / "bom.json"), "--report-only"]
    return CliRunner().invoke(main, [*command, *signer, *bound], env=env)


@pytest.mark.parametrize(
    ("repository", "commit", "option", "message"),
    [
        # A longer name, a name that contains the expected one, another case and another
        # spelling of the URL are other repositories: the match is exact.
        ("acme/widgets-evil", COMMIT, "--expected-repository", "expected_repository"),
        ("other/acme/widgets", COMMIT, "--expected-repository", "expected_repository"),
        ("Acme/Widgets", COMMIT, "--expected-repository", "expected_repository"),
        ("acme/widgets.git", COMMIT, "--expected-repository", "expected_repository"),
        # A report that names no commit cannot meet an expected one, and every character
        # of the object ID counts, the last one too.
        (REPO, None, "--expected-commit", "expected_commit"),
        (REPO, COMMIT[:39] + "0", "--expected-commit", "expected_commit"),
    ],
)
def test_signed_binding_rejects_near_misses_and_missing_fields(
    tmp_path: Path, repository: str, commit: str | None, option: str, message: str
) -> None:
    report = dict(MINIMAL, repository=repository, finished_at=datetime.now(UTC).isoformat())
    if commit is not None:
        report["commit"] = commit
    value = REPO if option == "--expected-repository" else COMMIT
    result = _import(tmp_path, report, option, value)
    assert result.exit_code == 1 and message in result.output, result.output


def test_report_age_uses_the_real_clock_not_source_date_epoch(tmp_path: Path) -> None:
    # SOURCE_DATE_EPOCH fixes the time an inventory records; it is not the verifier's clock.
    observed = datetime.now(UTC) - timedelta(days=30)
    report = dict(MINIMAL, repository=REPO, commit=COMMIT, finished_at=observed.isoformat())
    env = {"SOURCE_DATE_EPOCH": str(int(observed.timestamp()) + 60)}
    result = _import(tmp_path, report, "--max-report-age-seconds", "3600", env=env)
    assert result.exit_code == 1 and "max_report_age_seconds" in result.output, result.output
