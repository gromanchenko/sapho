"""Explicit provider dispatch for native proof validation; no fallback protocol."""

from __future__ import annotations

import hashlib
import json
import os
import stat
from collections.abc import Mapping
from pathlib import Path
from typing import TYPE_CHECKING, Any

from .process import ProcessResult, process_metadata

if TYPE_CHECKING:
    from .capture import Capture, Message

PROTOCOLS = frozenset({"native-session-v1", "claude-native-session-v1"})
PROCESS_PROOF = "sha256-v1"


def phase_process_binding(result: ProcessResult) -> dict[str, str]:
    return {
        "process_sha256": hashlib.sha256(process_metadata(result)).hexdigest(),
        "stderr_sha256": hashlib.sha256(result.stderr).hexdigest(),
    }


def process_proof_version(binding: Mapping[str, Any]) -> object:
    """The process proof that a capture's replay requires, from its endpoint. The current grader always binds one, so
    a current-format capture without it is refused; only a capture of an older grader version, a format identified
    independently of the endpoint, replays its recorded exit alone."""
    from . import GRADER_VERSION

    endpoint = binding.get("endpoint")
    proof = endpoint.get("phase_process_proof") if isinstance(endpoint, Mapping) else None
    grader = binding.get("grader_version")
    # Grader versions are decimal integers without leading zeros; a future, malformed or empty one is not older.
    older = (
        isinstance(grader, str)
        and grader.isascii()
        and grader.isdigit()
        and not grader.startswith("0")
        and int(grader) < int(GRADER_VERSION)
    )
    if proof is None and not older:
        raise ValueError("a current-format capture does not name its process proof")
    return proof


def _read_private(path: Path, limit: int) -> bytes:
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o600:
        raise ValueError("native process artifact has invalid ownership or mode")
    with path.open("rb") as stream:
        raw = stream.read(limit + 1)
    if len(raw) > limit:
        raise ValueError("native process artifact exceeds its bound")
    return raw


def verify_phase_process(
    path: Path, phase: Mapping[str, Any], stdout_size: int, stderr_limit: int, proof_version: object
) -> bytes:
    """Replay the successful exit predicate against the retained process and stderr bytes."""
    from .capture import unique_json_object

    metadata = _read_private(path.with_suffix(".process.json"), 4096)
    stderr_path = path.with_suffix(".stderr.txt")
    stderr = _read_private(stderr_path, stderr_limit) if os.path.lexists(stderr_path) else b""
    process = json.loads(metadata, object_pairs_hook=unique_json_object)
    if (
        process["schema"] != 1
        or type(process["returncode"]) is not int
        or process["returncode"] != 0
        or process["failure"] is not None
        or process["stdout_bytes"] != stdout_size
        or process["stderr_bytes"] != len(stderr)
    ):
        raise ValueError("native process outcome disagrees with a successful phase")
    if proof_version not in (None, PROCESS_PROOF):
        raise ValueError("unknown native process proof version")
    for key, raw in (("process_sha256", metadata), ("stderr_sha256", stderr)):
        # Older complete captures still replay their recorded successful exit.
        if (proof_version is not None or key in phase) and phase.get(key) != hashlib.sha256(raw).hexdigest():
            raise ValueError("native process artifact digest missing or changed")
    return stderr


def is_native(endpoint: Mapping[str, Any]) -> bool:
    return endpoint.get("protocol") in PROTOCOLS


def validate_capture(capture: Capture, logical: tuple[Message, ...]) -> str | None:
    protocol = capture.binding.get("endpoint", {}).get("protocol")
    if protocol == "native-session-v1":
        from .codex_session import validate_capture as validate
    elif protocol == "claude-native-session-v1":
        from .claude_session import validate_capture as validate
    else:
        return "unknown native-session protocol"
    return validate(capture, logical)


def validate_artifacts(capture: Capture, directory: Path) -> str | None:
    protocol = capture.binding.get("endpoint", {}).get("protocol")
    if protocol == "native-session-v1":
        from .codex_session import validate_artifacts as validate
    elif protocol == "claude-native-session-v1":
        from .claude_session import validate_artifacts as validate
    else:
        return "unknown native-session protocol"
    return validate(capture, directory)
