"""Typed access to TOML tables that records a finding instead of raising. Shared by every file the kit reads."""

from __future__ import annotations

import tomllib
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any

from .errors import Issue


class Reader:
    """Typed access to one TOML table that records a finding instead of raising."""

    def __init__(self, data: Mapping[str, Any], where: str, issues: list[Issue]) -> None:
        self.data = data
        self.where = where
        self.issues = issues

    def issue(self, code: str, message: str) -> None:
        self.issues.append(Issue(self.where, code, message))

    def unknown(self, allowed: Iterable[str]) -> None:
        for key in sorted(set(self.data) - set(allowed)):
            self.issue("unknown-key", f"unknown key {key!r}")

    def string(self, key: str, *, required: bool = True, default: str = "") -> str:
        if key not in self.data:
            if required:
                self.issue("missing-key", f"missing key {key!r}")
            return default
        value = self.data[key]
        if not isinstance(value, str) or (required and not value.strip()):
            self.issue("bad-type", f"{key!r} must be a non-empty string")
            return default
        return value

    def boolean(self, key: str, *, default: bool = False) -> bool:
        if key not in self.data:
            return default
        value = self.data[key]
        if not isinstance(value, bool):
            self.issue("bad-type", f"{key!r} must be true or false")
            return default
        return value

    def integer(
        self, key: str, *, required: bool = True, default: int = 0, low: int | None = None, high: int | None = None
    ) -> int:
        if key not in self.data:
            if required:
                self.issue("missing-key", f"missing key {key!r}")
            return default
        value = self.data[key]
        if isinstance(value, bool) or not isinstance(value, int):
            self.issue("bad-type", f"{key!r} must be an integer")
            return default
        if (low is not None and value < low) or (high is not None and value > high):
            if low is None:
                limit = f"at most {high}"
            elif high is None:
                limit = f"at least {low}"
            else:
                limit = f"between {low} and {high}"
            self.issue("bad-value", f"{key!r} must be {limit}")
            return default
        return value

    def number(self, key: str) -> float:
        value = self.data.get(key)
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            self.issue("bad-type", f"{key!r} must be a number")
            return 0.0
        return float(value)

    def strings(self, key: str, *, required: bool = False, minimum: int = 0) -> tuple[str, ...]:
        if key not in self.data:
            if required:
                self.issue("missing-key", f"missing key {key!r}")
            return ()
        value = self.data[key]
        if not isinstance(value, list) or not all(isinstance(item, str) and item.strip() for item in value):
            self.issue("bad-type", f"{key!r} must be a list of non-empty strings")
            return ()
        if len(value) < minimum:
            self.issue("bad-value", f"{key!r} needs at least {minimum} entr{'y' if minimum == 1 else 'ies'}")
        if len(set(value)) != len(value):
            self.issue("duplicate-entry", f"{key!r} lists an entry more than once")
        return tuple(value)

    def table(self, key: str, *, required: bool = True) -> Mapping[str, Any]:
        if key not in self.data:
            if required:
                self.issue("missing-key", f"missing table {key!r}")
            return {}
        value = self.data[key]
        if not isinstance(value, dict):
            self.issue("bad-type", f"{key!r} must be a table")
            return {}
        return value


def read_toml(
    path: Path, root: Path, issues: list[Issue], sources: dict[str, bytes] | None = None
) -> dict[str, Any] | None:
    rel = path.relative_to(root).as_posix()
    try:
        raw = path.read_bytes()
        if sources is not None:
            sources[rel] = raw
        return tomllib.loads(raw.decode("utf-8"))
    except OSError as exc:
        issues.append(Issue(rel, "unreadable-file", f"cannot read TOML input ({type(exc).__name__})"))
        return None
    except (UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        issues.append(Issue(rel, "toml-syntax", str(exc)))
        return None
