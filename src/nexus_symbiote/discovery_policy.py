"""Operator expectations for the repository, revision and time in a signed discovery report."""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING

from nexus_symbiote.utils.terminal import UNSAFE_TEXT

if TYPE_CHECKING:
    from nexus_symbiote.core.models import DiscoveryVerification

REPORT_PATHS = (".shadowscan/report.json", "shadowscan-report.json", "shadowscan.json")
_COMMIT = re.compile(r"(?:[0-9a-fA-F]{40}|[0-9a-fA-F]{64})")
# fromisoformat accepts minute overflow in offset fields, so validate the wire shape first.
_REPORT_TIME = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}"
    r"(?:\.(?P<fraction>[0-9]{1,9}))?(?:Z|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])"
)


@dataclass(frozen=True)
class DiscoveryExpectations:
    expected_repository: str | None = None
    expected_commit: str | None = None
    max_report_age_seconds: int | None = None

    def __post_init__(self) -> None:
        repository = self.expected_repository
        if repository is not None and (
            not isinstance(repository, str)
            or not 0 < len(repository) <= 4096
            or repository != repository.strip()
            or repository.lower() == "unknown"
            or UNSAFE_TEXT.search(repository)
            or not repository.isprintable()
        ):
            raise ValueError("expected_repository must name a repository with a clean identifier")
        if self.expected_commit is not None and (
            not isinstance(self.expected_commit, str) or not _COMMIT.fullmatch(self.expected_commit)
        ):
            raise ValueError("expected_commit must be a full 40- or 64-character Git object ID")
        if self.max_report_age_seconds is not None and (
            type(self.max_report_age_seconds) is not int or self.max_report_age_seconds < 1
        ):
            raise ValueError("max_report_age_seconds must be a positive integer")

    def problem(
        self,
        record: DiscoveryVerification | None,
        *,
        conflicts: frozenset[str] = frozenset(),
        now: datetime | None = None,
    ) -> str | None:
        """Check metadata extracted from the report whose exact bytes the signer verified."""
        if record is None:
            return "ShadowScan report has no source binding."
        if self.expected_repository is not None and "repository" in conflicts:
            return "ShadowScan report has conflicting repository declarations."
        if self.expected_commit is not None and "commit" in conflicts:
            return "ShadowScan report has conflicting commit declarations."
        if self.expected_repository is not None and self.expected_repository != record.repository:
            return "ShadowScan report repository differs from the operator's expected_repository."
        if (
            self.expected_commit is not None
            and self.expected_commit.lower() != record.commit.lower()
        ):
            return "ShadowScan report commit differs from the operator's expected_commit."
        if self.max_report_age_seconds is None:
            return None
        match = _REPORT_TIME.fullmatch(record.report_time)
        if match is None:
            return "ShadowScan report has no valid observation time."
        try:
            observed = datetime.fromisoformat(record.report_time)
        except ValueError:
            return "ShadowScan report has no valid observation time."
        # datetime truncates nanoseconds. Keep the discarded part for exact boundary checks.
        trailing_ns = int((match.group("fraction") or "")[6:].ljust(3, "0"))
        elapsed = (now or datetime.now(UTC)) - observed
        age_ns = (elapsed // timedelta(microseconds=1)) * 1000 - trailing_ns
        if age_ns < 0:
            return "ShadowScan report observation time is in the future."
        if age_ns > self.max_report_age_seconds * 1_000_000_000:
            return "ShadowScan report exceeds the operator's max_report_age_seconds."
        return None
