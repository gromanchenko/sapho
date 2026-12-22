"""Durable dispatch evidence of cloud and local API trials, outside the capture directory."""

from __future__ import annotations

import hashlib
import json
import os
import re
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from uuid import uuid4

from ..errors import Issue, KitError
from .binding import binding_digest
from .capture import Capture, _sync_directory, capture_name, dump_capture

DIRECTORY = ".cloud-attempts"
LOCAL_DIRECTORY = ".local-attempts"
ATTEMPT_ID = re.compile(r"[0-9a-f]{32}")


def _encode(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def _write_once(path: Path, value: object) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(_encode(value))
        stream.flush()
        os.fsync(stream.fileno())
    _sync_directory(path.parent)


def _digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _read(path: Path) -> bytes:
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"{path.name} is not a regular ledger member")
    return path.read_bytes()


def capture_started(capture: Capture) -> bool:
    """A failed capture counts when its dispatch may have reached the service."""
    sent = any(capture.binding.get(key) is True for key in ("cost_unknown", "local_dispatched"))
    return capture.error is None or sent


@dataclass(frozen=True)
class Accounting:
    """A count and evidence identity, plus whether every charged attempt has a capture."""

    starts: int | None
    basis: str | None
    captures_complete: bool


@dataclass(frozen=True)
class DispatchLedger:
    path: Path
    binding: str
    key: str  # the per-call binding field that names a capture's ledger entry

    @classmethod
    def open(cls, directory: Path, binding: str, *, fresh: bool = False, local: bool = False) -> DispatchLedger:
        path = directory / (LOCAL_DIRECTORY if local else DIRECTORY)
        if fresh and not os.path.lexists(path):
            path.mkdir(mode=0o700)
            _write_once(path / "binding.json", {"binding": binding, "schema": 1})
            _sync_directory(directory)
        if (
            path.is_symlink()
            or not path.is_dir()
            or json.loads(_read(path / "binding.json"))
            != {
                "binding": binding,
                "schema": 1,
            }
        ):
            raise ValueError("dispatch ledger is missing or belongs to a different trial")
        return cls(path, binding, "local_attempt_id" if local else "cloud_attempt_id")

    def start_intent(self, case: str) -> str:
        identifier = uuid4().hex
        _write_once(self.path / f"{identifier}.intent", {"binding": self.binding, "case": case})
        return identifier

    def outcome(self, identifier: str, *, started: bool, capture_bytes: bytes | None) -> None:
        if started and capture_bytes is None:
            raise ValueError("a started dispatch requires a capture digest")
        _write_once(
            self.path / f"{identifier}.outcome",
            {"started": started, "capture_sha256": _digest(capture_bytes) if capture_bytes is not None else None},
        )

    def account(self, captures: Sequence[Capture]) -> Accounting:
        members = {member.name: member for member in self.path.iterdir()}
        metadata = _read(members.pop("binding.json"))
        reserved: dict[str, bytes] = {}
        outcomes: dict[str, bytes] = {}
        for name, member in members.items():
            ident, dot, kind = name.partition(".")
            if not dot or not ATTEMPT_ID.fullmatch(ident) or kind not in {"intent", "outcome"}:
                raise ValueError("unexpected ledger member")
            (reserved if kind == "intent" else outcomes)[ident] = _read(member)
        if not outcomes.keys() <= reserved.keys():
            raise ValueError("dispatch outcome has no intent")
        captured: dict[str, Capture] = {}
        for capture in captures:
            ident = capture.binding.get(self.key)
            if not isinstance(ident, str) or ident not in outcomes or ident in captured:
                raise ValueError("capture has no unique durable dispatch outcome")
            captured[ident] = capture
        complete = outcomes.keys() == reserved.keys()
        starts = 0
        expected_captures: set[str] = set()
        for ident, raw in outcomes.items():
            intent = json.loads(reserved[ident])
            outcome = json.loads(raw)
            if (
                set(intent) != {"binding", "case"}
                or intent["binding"] != self.binding
                or not isinstance(intent["case"], str)
            ):
                raise ValueError("invalid dispatch intent binding")
            if set(outcome) != {"started", "capture_sha256"} or type(outcome["started"]) is not bool:
                raise ValueError("invalid dispatch outcome")
            started = outcome["started"]
            starts += started
            expected = outcome["capture_sha256"]
            if started and expected is None:
                raise ValueError("a started dispatch requires a capture digest")
            if expected is not None:
                if not isinstance(expected, str) or re.fullmatch(r"[a-f0-9]{64}", expected) is None:
                    raise ValueError("invalid capture digest in dispatch outcome")
                expected_captures.add(ident)
            if ident in captured:
                capture = captured[ident]
                if (
                    binding_digest(capture.binding) != self.binding
                    or capture_name(capture.probe, capture.variant, capture.run) != intent["case"]
                    or _digest(dump_capture(capture).encode()) != expected
                    or capture_started(capture) != started
                ):
                    raise ValueError("capture differs from the durable dispatch outcome")
        basis = _digest(
            _encode(
                [
                    _digest(metadata),
                    sorted((key, _digest(value)) for key, value in reserved.items()),
                    sorted((key, _digest(value)) for key, value in outcomes.items()),
                ]
            )
        )
        return Accounting(starts if complete else None, basis, complete and expected_captures == captured.keys())


def cloud_accounting(
    directory: Path, binding: str, captures: Sequence[Capture], *, require_captures: bool = True
) -> Accounting:
    """Never infer zero from absent or invalid dispatch records."""
    try:
        account = DispatchLedger.open(directory, binding).account(captures)
    except (OSError, KeyError, TypeError, ValueError, RecursionError) as exc:
        if require_captures:
            raise KitError(
                [Issue("captures", "uncertain-dispatch", "cloud accounting evidence cannot be read")]
            ) from exc
        return Accounting(None, None, False)
    if require_captures and not account.captures_complete:
        raise KitError([Issue("captures", "uncertain-dispatch", "cloud capture inventory cannot be reconciled")])
    return account
