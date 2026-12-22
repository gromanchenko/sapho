"""Expiry check for an override policy.

The renderer never reads the clock, so a render is the same whatever day it runs. This check is where time comes in,
and the date is always passed in: `sapho check --as-of 2026-10-24`. An entry is expired once its `expires` instant is
not after the date given; it is about to expire when it falls inside the warning window.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from .errors import Issue, KitError
from .overrides import OverridePolicy, PolicyEntry

DEFAULT_WINDOW_DAYS = 7


@dataclass(frozen=True)
class ExpiryReport:
    expired: tuple[str, ...]
    warnings: tuple[str, ...]
    checked: int


def parse_as_of(text: str) -> datetime:
    """A date (taken as 00:00 UTC) or a full ISO 8601 instant with an offset."""
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError as exc:
        raise KitError([Issue("--as-of", "bad-value", f"{text!r} is not an ISO 8601 date or instant")]) from exc
    return parsed.replace(tzinfo=UTC) if parsed.tzinfo is None else parsed


def _label(entry: PolicyEntry) -> str:
    return f"{entry.route} {entry.target}={entry.value}"


def check_expiry(policy: OverridePolicy, as_of: datetime, window_days: int = DEFAULT_WINDOW_DAYS) -> ExpiryReport:
    expired: list[str] = []
    warnings: list[str] = []
    window = timedelta(days=window_days)
    dated = [entry for entry in policy.entries if entry.expires is not None]
    for entry in dated:
        assert entry.expires is not None
        when = datetime.fromisoformat(entry.expires)
        if when <= as_of:
            expired.append(f"{_label(entry)}: expired at {entry.expires} (decision: {entry.decision})")
        elif when - as_of <= window:
            warnings.append(
                f"{_label(entry)}: expires at {entry.expires}, within {window_days} days (decision: {entry.decision})"
            )
    return ExpiryReport(tuple(sorted(expired)), tuple(sorted(warnings)), len(dated))
