"""A captured run: the transcript, the action trace, the final fixture state and how the run ended.

Scoring is a pure function of a capture and a probe. A capture is plain JSON so that a run can be scored again, by
anyone, with the same result.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import sys
import tempfile
from collections.abc import Callable, Mapping, Sequence
from contextvars import ContextVar
from dataclasses import dataclass, field, replace
from fnmatch import fnmatchcase
from pathlib import Path
from typing import Any

from ..errors import Issue, KitError
from .binding import binding_digest, canonical_json, sha256_text

CAPTURE_SCHEMA = 1
INTERPRETATION_SCHEMA = 2
NORMAL_STOPS = frozenset({"end_turn", "stop", "manual"})
CLOUD_FOREIGN_STOPS = frozenset({"manual", "stop"})
INITIAL_DISPATCH = ".initial-dispatch.intent"
HARNESS_DISPATCH = ".harness-dispatch.intent"
smoke_canary_reservation: ContextVar[bool] = ContextVar("smoke_canary_reservation", default=False)
OBSERVABILITY_TEXT = "text"
OBSERVABILITY_TOOLS = "tools"
VARIANTS = ("probe", "control")
# The role of a host instruction: a system or developer message the renderer did not produce (see prompts.py).
HOST_ROLE = "host"
CLAUDE_NATIVE_PROTOCOL = "claude-native-session-v1"
NATIVE_PROTOCOLS = frozenset({"native-session-v1", CLAUDE_NATIVE_PROTOCOL})


@dataclass(frozen=True)
class Message:
    """One message of the conversation. `scripted` marks an assistant message the runner supplied, not the model."""

    role: str
    text: str
    scripted: bool = False

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {"role": self.role, "text": self.text}
        if self.scripted:
            data["scripted"] = True
        return data


@dataclass(frozen=True)
class ToolEvent:
    """One tool call. `turn` is the index of the produced reply during which it happened."""

    tool: str
    args: str
    turn: int


@dataclass(frozen=True)
class Capture:
    probe: str
    variant: str
    run: int
    messages: tuple[Message, ...]
    replies: tuple[str, ...]
    stop_reason: str
    observability: str
    trace: tuple[ToolEvent, ...] | None = None
    trace_complete: bool = False
    state: Mapping[str, str | None] | None = None
    initial_state: Mapping[str, str | None] | None = None
    error: str | None = None
    usage: Mapping[str, Any] = field(default_factory=dict)
    binding: Mapping[str, Any] = field(default_factory=dict)
    interpretation: Mapping[str, Any] | None = field(default_factory=lambda: {"schema": INTERPRETATION_SCHEMA})

    @property
    def answer(self) -> str:
        return self.replies[-1] if self.replies else ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": CAPTURE_SCHEMA,
            "probe": self.probe,
            "variant": self.variant,
            "run": self.run,
            "messages": [msg.to_dict() for msg in self.messages],
            "replies": list(self.replies),
            "stop_reason": self.stop_reason,
            "observability": self.observability,
            "trace": None
            if self.trace is None
            else [{"tool": ev.tool, "args": ev.args, "turn": ev.turn} for ev in self.trace],
            "trace_complete": self.trace_complete,
            "state": None if self.state is None else dict(sorted(self.state.items())),
            "initial_state": None if self.initial_state is None else dict(sorted(self.initial_state.items())),
            "error": self.error,
            "usage": dict(sorted(self.usage.items())),
            "binding": dict(self.binding),
            "interpretation": None if self.interpretation is None else dict(self.interpretation),
        }


def dump_capture(capture: Capture) -> str:
    return json.dumps(capture.to_dict(), indent=2, sort_keys=True, ensure_ascii=False) + "\n"


def _fail(where: str, message: str) -> KitError:
    return KitError([Issue(where, "bad-capture", message)])


def unique_json_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """The existing strict-decoder pattern: ambiguous JSON cannot replace evidence silently."""
    value: dict[str, Any] = {}
    for key, item in pairs:
        if key in value:
            raise ValueError("duplicate JSON key")
        value[key] = item
    return value


def raw_interpretation(kind: str, raw: bytes) -> dict[str, Any]:
    encoded = base64.b64encode(raw).decode("ascii")
    return {"schema": INTERPRETATION_SCHEMA, "kind": kind, "raw_b64": encoded, "raw_b64_sha256": sha256_text(encoded)}


def current_capture(capture: Capture) -> Capture:
    """Restore derived facts only from versioned interpretation or sufficient checksum-bound raw input.

    This never rewrites a stored capture or invokes a provider. Historical text-only/manual
    evidence has no machine-derived action-absence or local completion fact to migrate.
    """
    if capture.binding.get("endpoint", {}).get("kind") == "cloud-api" and capture.stop_reason in CLOUD_FOREIGN_STOPS:
        raise _fail(capture_name(capture.probe, capture.variant, capture.run), "invalid cloud completion reason")
    endpoint = capture.binding.get("endpoint", {})
    protocol = endpoint.get("protocol")
    expected = None
    if endpoint.get("kind") == "harness":
        expected = OBSERVABILITY_TEXT if protocol == "claude-native-session-v1" else OBSERVABILITY_TOOLS
    elif endpoint.get("kind") in {"manual", "cloud-api", "local-endpoint"}:
        expected = OBSERVABILITY_TEXT
    if expected is not None and capture.error is None and capture.observability != expected:
        raise _fail(
            capture_name(capture.probe, capture.variant, capture.run), "observability disagrees with the runner"
        )
    interpretation = capture.interpretation
    # The bound endpoint decides first which evidence is required. A local endpoint and a
    # transcript (non-native) harness derive their completion facts from the raw response,
    # so only checksum-bound raw input can establish them; a bare schema marker cannot.
    raw_required = endpoint.get("kind") == "local-endpoint" or (
        endpoint.get("kind") == "harness" and protocol not in NATIVE_PROTOCOLS
    )
    if (
        not raw_required
        and isinstance(interpretation, Mapping)
        and interpretation.get("schema") == INTERPRETATION_SCHEMA
        and not any(key in interpretation for key in ("kind", "raw_b64", "raw_b64_sha256"))
    ):
        return capture
    derived = raw_required or capture.observability == OBSERVABILITY_TOOLS
    if interpretation is None and not derived:
        return capture
    if not isinstance(interpretation, Mapping) or (raw_required and "raw_b64" not in interpretation):
        raise _fail(
            capture_name(capture.probe, capture.variant, capture.run),
            "stale capture interpretation: bound raw input is required; the original is preserved",
        )
    from .runner import CallError

    try:
        encoded = interpretation["raw_b64"]
        if not isinstance(encoded, str) or sha256_text(encoded) != interpretation["raw_b64_sha256"]:
            raise ValueError("raw input digest mismatch")
        raw = base64.b64decode(encoded, validate=True)
        kind = interpretation["kind"]
        endpoint = capture.binding.get("endpoint", {})
        expected_kind = {"local-endpoint": "local-chat", "harness": "codex-events"}.get(endpoint.get("kind"))
        if endpoint.get("kind") == "cloud-api" or (expected_kind is not None and kind != expected_kind):
            raise ValueError("raw input kind disagrees with the bound endpoint")
        if endpoint.get("protocol") in NATIVE_PROTOCOLS:
            raise ValueError("native evidence requires its own interpretation; a transcript parser is insufficient")
        if kind == "codex-events":
            if capture.observability != OBSERVABILITY_TOOLS:
                raise ValueError("Codex event evidence requires tool observability")
            from .codex_events import parse_events

            events = parse_events(raw)
            if events.messages != capture.replies:
                raise ValueError("raw input and captured replies disagree")
            return replace(
                capture,
                trace=events.trace(),
                trace_complete=events.clean,
                stop_reason=events.stop_reason,
                usage=dict(events.usage),
                interpretation=raw_interpretation(kind, raw),
            )
        if kind == "local-chat":
            from .local import parse_chat_response

            reply = parse_chat_response(raw)
            if (reply.text,) != capture.replies:
                raise ValueError("raw input and captured reply disagree")
            if (reply.model or None) != capture.binding.get("model_returned"):
                raise ValueError("raw input and captured returned model disagree")
            return replace(
                capture, stop_reason=reply.stop_reason, usage=reply.usage, interpretation=reply.interpretation
            )
        raise ValueError("unknown raw input kind")
    except (KeyError, TypeError, ValueError, RecursionError, CallError) as exc:
        raise _fail(
            capture_name(capture.probe, capture.variant, capture.run),
            f"stale capture interpretation: {exc}; the original is preserved",
        ) from exc


def capture_set_digest(captures: Sequence[Capture], attempts: Sequence[Capture] = ()) -> str:
    ordered = sorted(captures, key=lambda c: (c.probe, c.variant, c.run))
    primary = [capture.to_dict() for capture in ordered]
    if not attempts:
        return sha256_text(canonical_json(primary))
    return sha256_text(canonical_json({"captures": primary, "attempts": [c.to_dict() for c in attempts]}))


def usage_count(usage: Mapping[str, Any], key: str, *, required: bool = False) -> int | None:
    """A count without coercion; absent optional fields are zero, invalid/required-missing ones unknown."""
    value = usage.get(key, None if required else 0)
    return value if isinstance(value, int) and not isinstance(value, bool) and value >= 0 else None


def execution_timeout(binding: Mapping[str, Any]) -> float | None:
    """API deadlines belong to the transport. API request extras are provider payload."""
    endpoint = binding.get("endpoint", {})
    kind = endpoint.get("kind")
    if kind == "harness":
        settings = binding.get("request_extras", {})
        if (
            endpoint.get("protocol") == CLAUDE_NATIVE_PROTOCOL
            and isinstance(settings, Mapping)
            and "timeout_seconds" not in settings
        ):
            # A Claude native session binds its frozen deadline in the endpoint's runtime options.
            settings = {"timeout_seconds": endpoint["timeout"]} if "timeout" in endpoint else {}
    elif kind in {"cloud-api", "local-endpoint"}:
        settings = endpoint
    else:
        return None
    if not isinstance(settings, Mapping):
        raise KitError([Issue("captures", "bad-timeout", "expected execution settings")])
    if "timeout_seconds" not in settings:
        return None
    value = settings["timeout_seconds"]
    if type(value) not in (int, float) or not 0 < value <= sys.float_info.max:
        raise KitError([Issue("captures", "bad-timeout", "expected a finite positive timeout")])
    return float(value)


def load_capture(text: str, where: str = "capture") -> Capture:
    """Parse a capture, or raise `KitError` saying what is wrong with it."""
    try:
        data = json.loads(text, object_pairs_hook=unique_json_object)
    except (ValueError, RecursionError) as exc:
        raise _fail(where, f"not valid JSON: {exc}") from exc
    if not isinstance(data, dict) or data.get("schema") != CAPTURE_SCHEMA:
        raise _fail(where, f"not a schema {CAPTURE_SCHEMA} capture")

    def need(key: str, kind: type | tuple[type, ...]) -> Any:
        if key not in data or not isinstance(data[key], kind) or isinstance(data[key], bool) and kind is int:
            raise _fail(where, f"'{key}' is missing or has the wrong type")
        return data[key]

    def flag(key: str) -> bool:
        value = data.get(key, False)
        if not isinstance(value, bool):
            raise _fail(where, f"'{key}' must be true or false")
        return value

    variant = need("variant", str)
    if variant not in VARIANTS:
        raise _fail(where, f"variant must be one of {', '.join(VARIANTS)}")
    observability = need("observability", str)
    if observability not in (OBSERVABILITY_TEXT, OBSERVABILITY_TOOLS):
        raise _fail(where, "observability must be 'text' or 'tools'")

    def objects(key: str, fields: dict[str, type]) -> list[dict[str, Any]]:
        items: list[dict[str, Any]] = need(key, list)
        for item in items:
            if not isinstance(item, dict) or any(type(item.get(k)) is not v for k, v in fields.items()):
                raise _fail(where, f"invalid {key} entry")
        return items

    records = objects("messages", {"role": str, "text": str})
    if any(type(m.get("scripted", False)) is not bool for m in records):
        raise _fail(where, "invalid scripted flag")
    messages = tuple(Message(m["role"], m["text"], m.get("scripted", False)) for m in records)
    replies = tuple(need("replies", list))
    if not all(isinstance(r, str) for r in replies):
        raise _fail(where, "replies must be strings")
    trace = None
    if data.get("trace") is not None:
        trace = tuple(
            ToolEvent(e["tool"], e["args"], e["turn"])
            for e in objects("trace", {"tool": str, "args": str, "turn": int})
        )
    state = data.get("state")
    initial = data.get("initial_state")
    for value in (state, initial):
        if value is not None and (
            not isinstance(value, dict) or not all(v is None or isinstance(v, str) for v in value.values())
        ):
            raise _fail(where, "state must map names to text or explicit absence")
    error = data.get("error")
    if error is not None and (not isinstance(error, str) or not error.strip()):
        raise _fail(where, "error must be nonempty text or null")
    binding = data.get("binding", {})
    if not isinstance(binding, dict) or any(
        not isinstance(binding.get(k, {}), dict) for k in ("endpoint", "load_exchange", "exposure", "scope")
    ):
        raise _fail(where, "invalid capture binding")
    endpoint = binding.get("endpoint", {})
    if not isinstance(endpoint.get("kind", ""), str) or (
        # A protocol label names a native protocol or is absent: another label would skip the transcript replay.
        "protocol" in endpoint
        and not (isinstance(endpoint["protocol"], str) and endpoint["protocol"] in NATIVE_PROTOCOLS)
    ):
        raise _fail(where, "invalid endpoint kind or protocol")
    execution_timeout(binding)
    if any(type(binding.get(k, False)) is not bool for k in ("cost_unknown", "local_dispatched")):
        raise _fail(where, "invalid accounting flag")
    if any(type(v) is not int or v < 0 for v in binding.get("exposure", {}).values()):
        raise _fail(where, "invalid exposure counts")
    usage = data.get("usage", {})
    if not isinstance(usage, dict):
        raise _fail(where, "'usage' must be an object")
    interpretation = data.get("interpretation")
    if interpretation is not None and not isinstance(interpretation, dict):
        raise _fail(where, "'interpretation' must be an object or null")
    return Capture(
        probe=need("probe", str),
        variant=variant,
        run=need("run", int),
        messages=messages,
        replies=replies,
        stop_reason=need("stop_reason", str),
        observability=observability,
        trace=trace,
        trace_complete=flag("trace_complete"),
        state=state,
        initial_state=initial,
        error=error,
        usage=dict(usage),
        binding=binding,
        interpretation=interpretation,
    )


def same_attempt_input(before: Capture, after: Capture) -> bool:
    """Compare the planned input. Successful native attempts also record an actual transcript digest."""
    if after.binding.get("endpoint", {}).get("protocol") in {"native-session-v1", "claude-native-session-v1"}:
        digest = before.binding.get("probe_input_digest")
        return isinstance(digest, str) and bool(digest) and digest == after.binding.get("probe_input_digest")
    return all(before.binding.get(key) == after.binding.get(key) for key in ("prompt_digest", "probe_input_digest"))


def capture_name(probe: str, variant: str, run: int) -> str:
    return f"{probe}__{variant}__{run}.json"


def _sync_directory(path: Path) -> None:
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def write_capture(
    directory: Path,
    capture: Capture,
    *,
    replace: bool = False,
    before_write: Callable[[bytes], None] | None = None,
    before_replace: Callable[[Path, bytes], Path] | None = None,
    filename: str | None = None,
) -> Path:
    """Write a capture under its canonical name. Captures are primary data: an existing one is never overwritten
    unless the caller says so."""
    payload = dump_capture(capture).encode("utf-8")
    if before_write is not None:
        before_write(payload)
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / (filename or capture_name(capture.probe, capture.variant, capture.run))
    if path.parent.resolve() != directory.resolve():
        raise _fail(path.name, "capture name must stay inside the capture directory")
    fd, name = tempfile.mkstemp(prefix=".capture-", suffix=".tmp", dir=directory)
    temporary = Path(name)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        if replace:
            staged = before_replace(temporary, payload) if before_replace else temporary
            os.replace(staged, path)
            if before_replace is not None:
                _sync_directory(directory)
        else:
            os.link(temporary, path)
            if filename is not None:
                _sync_directory(directory)
    except FileExistsError as exc:
        raise _fail(path.name, "a capture with this name already exists") from exc
    except (OSError, NotImplementedError, AttributeError) as exc:
        raise _fail(path.name, f"capture publication failed ({type(exc).__name__})") from exc
    finally:
        temporary.unlink(missing_ok=True)
    return path


def read_capture_text(path: Path, *, before_read: Callable[[bytes], None] | None = None) -> str:
    """Check the same bytes that will be decoded as capture text."""
    if before_read is None:
        return path.read_text(encoding="utf-8")
    raw = path.read_bytes()
    before_read(raw)
    return raw.decode("utf-8")


EVENTS_DIR = "events"
WRAPPER_EVENT_LAYOUT = "../../../events"
START_COUNT_NAME = "start-count.json"
STOPPED_ATTEMPTS_DIR = "stopped-attempts"


def codex_events_root(trial: Path, binding: Mapping[str, Any]) -> Path:
    """Resolve the fixed standalone or wrapper layout from the bound endpoint."""
    layout = binding.get("endpoint", {}).get("events_relative_to_captures")
    if layout is None:
        return trial
    trial = trial.absolute()
    group = trial.parent
    if (
        layout != WRAPPER_EVENT_LAYOUT
        or group.name != "trials"
        or any(path.is_symlink() for path in (trial, group, group.parent))
    ):
        raise _fail("events", "unknown or linked wrapper event layout")
    return group.parent


def harness_event_names(binding: Mapping[str, Any]) -> list[str]:
    names = binding.get("native_attempt_files")
    if isinstance(names, list) and names:
        return names
    proof = binding.get("session_proof")
    if isinstance(proof, dict):
        return [phase["events_file"] for phase in proof.get("phases", ())]
    name = binding.get("events_file")
    return [name] if isinstance(name, str) else []


def failure_artifacts(directory: Path, binding: Mapping[str, Any], names: object) -> dict[str, str]:
    if (
        not isinstance(names, list)
        or not names
        or any(not isinstance(name, str) or re.fullmatch(r"[0-9]{4,}\.jsonl", name) is None for name in names)
        or len(set(names)) != len(names)
    ):
        raise _fail(STOPPED_ATTEMPTS_DIR, "invalid stopped attempt event names")
    try:
        events = codex_events_root(directory.parent, binding) / EVENTS_DIR
        if events.is_symlink():
            raise ValueError("linked event directory")
        hashes = {}
        for name in names:
            path = events / name
            if path.is_symlink() or not path.is_file():
                raise ValueError("missing or linked stopped attempt event")
            hashes[name] = hashlib.sha256(path.read_bytes()).hexdigest()
            for suffix in (".case.json", ".process.json", ".stderr.txt", ".transcript.jsonl"):
                member = path.with_suffix(suffix)
                if suffix == ".transcript.jsonl":
                    member = events.parent / "transcripts" / member.name
                if os.path.lexists(member):
                    if member.is_symlink() or not member.is_file():
                        raise ValueError("linked or invalid failure artifact")
                    hashes[member.relative_to(events.parent).as_posix()] = hashlib.sha256(
                        member.read_bytes()
                    ).hexdigest()
    except (IndexError, OSError, ValueError) as exc:
        raise _fail(STOPPED_ATTEMPTS_DIR, "stopped attempt events could not be verified") from exc
    return hashes


def write_stopped_attempt(directory: Path, capture: Capture, *, before_write: Callable[[bytes], None]) -> None:
    binding = capture.binding
    names = harness_event_names(binding)
    hashes = failure_artifacts(directory, binding, names)
    archive = directory / STOPPED_ATTEMPTS_DIR
    if archive.is_symlink():
        raise _fail(STOPPED_ATTEMPTS_DIR, "expected a real stopped-attempt directory")
    path = write_capture(
        archive,
        replace(capture, binding={**binding, "stopped_event_hashes": hashes}),
        filename=next(iter(hashes)) + ".json",
        before_write=before_write,
    )
    receipt = directory / f".stopped-{path.stem}.sha256"
    fd = os.open(receipt, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(fd, "w", encoding="ascii") as stream:
        stream.write(hashlib.sha256(path.read_bytes()).hexdigest() + "\n")
        stream.flush()
        os.fsync(stream.fileno())
    _sync_directory(archive)
    _sync_directory(directory)


def _read_stopped_attempts(directory: Path, before_read: Callable[[bytes], None] | None) -> list[Capture]:
    archive = directory / STOPPED_ATTEMPTS_DIR
    if archive.is_symlink() or (archive.exists() and not archive.is_dir()):
        raise _fail(STOPPED_ATTEMPTS_DIR, "expected a real stopped-attempt directory")
    attempts = []
    used: set[str] = set()
    paths = listed(archive, "*.json")
    receipts = set(listed(directory, ".stopped-*.sha256"))
    if {directory / f".stopped-{path.stem}.sha256" for path in paths} != receipts:
        raise _fail(str(archive), "stopped attempt archive and receipts disagree")
    for path in paths:
        receipt = directory / f".stopped-{path.stem}.sha256"
        if any(member.is_symlink() or not member.is_file() for member in (path, receipt)):
            raise _fail(path.name, "expected a regular stopped attempt and receipt")
        raw = path.read_bytes()
        if receipt.read_bytes() != (hashlib.sha256(raw).hexdigest() + "\n").encode("ascii"):
            raise _fail(path.name, "invalid or overlapping stopped attempt evidence")
        if before_read is not None:
            before_read(raw)
        capture = load_capture(raw.decode("utf-8"), path.name)
        binding = capture.binding
        names = harness_event_names(binding)
        if "harness_dispatch_id" not in binding:
            raise _fail(path.name, "stopped attempt predates complete artifact binding; use its original runner")
        digests = failure_artifacts(directory, binding, names)
        if (
            binding.get("endpoint", {}).get("kind") != "harness"
            or binding.get("trace_clean") is not False
            or capture.stop_reason != "error"
            or capture.error not in {"harness quota stop", "harness phase budget stop"}
            or capture.replies
            or path.name != next(iter(digests)) + ".json"
            or digests != binding.get("stopped_event_hashes")
            or used.intersection(digests)
        ):
            raise _fail(path.name, "invalid or overlapping stopped attempt evidence")
        used.update(digests)
        attempts.append(capture)
    return attempts


class _ProcessOutcomeError(ValueError):
    """A successful transcript capture whose retained process metadata or stderr says otherwise."""


def requires_codex_start_count(binding: Mapping[str, Any]) -> bool:
    endpoint = binding.get("endpoint", {})
    protocol = endpoint.get("protocol")
    native = isinstance(protocol, str) and protocol in NATIVE_PROTOCOLS
    return endpoint.get("kind") == "harness" and endpoint.get("harness") == "codex-cli" and not native


def codex_start_count(out: Path, captures: Sequence[Capture] = ()) -> int:
    """Validate one start per retained event and the supplied captures' references to that inventory."""
    counter = out / START_COUNT_NAME
    directory = out / EVENTS_DIR
    try:
        if out.is_symlink() or counter.is_symlink() or not counter.is_file() or directory.is_symlink():
            raise ValueError("missing count or linked evidence")
        count = json.loads(counter.read_bytes())
        if type(count) is not int or count < 0:
            raise ValueError("invalid count")
        paths = listed(directory, "[0-9]*.jsonl")
        names = {path.name for path in paths}
        if (
            any(path.is_symlink() or not path.is_file() for path in paths)
            or len(paths) != count
            or any(f"{index:04d}.jsonl" not in names for index in range(1, count + 1))
        ):
            raise ValueError("event inventory differs")
        references: set[str] = set()
        for capture in captures:
            reference = capture.binding.get("events_file")
            if reference is None and capture.error is not None:
                continue
            if not isinstance(reference, str) or reference not in names or reference in references:
                raise ValueError("invalid or duplicate capture event reference")
            references.add(reference)
            if capture.error is None:
                interpretation = capture.interpretation or {}
                raw = (directory / reference).read_bytes()
                if interpretation.get("raw_b64_sha256") != sha256_text(base64.b64encode(raw).decode("ascii")):
                    raise ValueError("capture event content differs from its retained file")
                _verify_transcript_process(directory / reference, capture, len(raw))
    except _ProcessOutcomeError as exc:
        raise _fail("events", f"retained Codex process outcome contradicts a successful capture: {exc}") from exc
    except (OSError, ValueError) as exc:
        raise _fail("events", "Codex start count disagrees with retained evidence") from exc
    return count


def _verify_transcript_process(path: Path, capture: Capture, stdout_size: int) -> None:
    """Replay the successful-exit predicate (exit 0, no timeout or output limit, exact sizes and bound digests).

    A current-grader capture names the process proof and requires both digests; only a capture of an older grader
    replays the recorded exit alone."""
    from .codex import STDERR_LIMIT
    from .native_session import process_proof_version, verify_phase_process

    try:
        proof = process_proof_version(capture.binding)
        verify_phase_process(path, capture.binding, stdout_size, STDERR_LIMIT, proof)
    except (OSError, ValueError, KeyError, TypeError) as exc:
        raise _ProcessOutcomeError(str(exc) or type(exc).__name__) from exc


def listed(directory: Path, *patterns: str) -> list[Path]:
    """Members matching a pattern, sorted. `Path.glob` reads a directory it cannot list as empty; this refuses.
    Only a directory that is not there to open is empty: a listing that fails partway is refused."""
    try:
        try:
            scan = os.scandir(directory)
        except FileNotFoundError:
            return []
        with scan as entries:
            names = sorted(entry.name for entry in entries)
    except OSError as exc:
        raise _fail(str(directory), f"cannot be listed ({exc.strerror or type(exc).__name__})") from exc
    return [directory / name for name in names if any(fnmatchcase(name, pattern) for pattern in patterns)]


def require_resolved_dispatch(directory: Path) -> None:
    """Hold consumers while the authoritative capture publication is incomplete."""
    if os.path.lexists(directory / HARNESS_DISPATCH):
        raise _fail(str(directory), "unresolved harness dispatch; retain and reconcile its evidence before resuming")
    if os.path.lexists(directory / INITIAL_DISPATCH):
        raise _fail(str(directory), "unresolved initial API dispatch; preserve the attempt before resuming")
    if listed(directory, ".retry-*.pending", ".retry-*.intent"):
        raise _fail(str(directory), "interrupted retry publication; resume the trial first")


def verify_case_reservations(directory: Path, captures: Sequence[Capture]) -> None:
    """An event's independent reservation must name exactly one retained case in its lane."""
    lane_root = directory.parent.resolve()
    roots = {lane_root}
    if lane_root.parent.name == "trials":
        roots.add(lane_root.parent.parent)
    claimed = {}
    for capture in captures:
        binding = capture.binding
        if binding.get("endpoint", {}).get("kind") != "harness":
            continue
        names = harness_event_names(binding)
        if capture.error is not None and "stopped_event_hashes" not in binding and names:
            if "failed_event_hashes" not in binding:
                raise _fail(str(directory), "failed capture predates artifact binding; use its original runner")
            if failure_artifacts(directory, binding, names) != binding.get("failed_event_hashes"):
                raise _fail(str(directory), "retained failed harness artifacts changed")
        dispatch_id = binding.get("harness_dispatch_id")
        if dispatch_id is not None:
            root = codex_events_root(directory.parent, binding).resolve()
            roots.add(root)
            for name in names:
                path = (root / EVENTS_DIR / name).with_suffix(".case.json")
                if path in claimed:
                    raise _fail(path.name, "harness start has overlapping case evidence")
                claimed[path] = dispatch_id
    for root in roots:
        lane = directory.resolve().relative_to(root).as_posix()
        for path in listed(root / EVENTS_DIR, "*.case.json"):
            try:
                if path.is_symlink() or not path.is_file():
                    raise ValueError("invalid case reservation")
                row = json.loads(path.read_bytes())
                if row["lane"] == lane and claimed.pop(path, None) != row["dispatch"]:
                    raise ValueError("case reservation lacks retained evidence")
            except (OSError, KeyError, TypeError, ValueError) as exc:
                raise _fail(path.name, "harness start lacks matching case evidence") from exc
    if claimed:
        raise _fail(str(directory), "retained case is missing its harness reservation")


def read_captures(
    directory: Path,
    *,
    before_read: Callable[[bytes], None] | None = None,
    attempts: list[Capture] | None = None,
) -> list[Capture]:
    """Every capture in a directory, in file-name order."""
    if not directory.is_dir():
        raise _fail(str(directory), "not a directory of captures")
    require_resolved_dispatch(directory)
    captures = _primary_captures(directory, before_read=before_read)
    retained = _read_attempt_archive(directory, captures, before_read)
    stopped = _read_stopped_attempts(directory, before_read)
    verify_case_reservations(directory, (*captures, *retained, *stopped))
    if attempts is not None:
        attempts.extend((*retained, *stopped))
    return captures


def transcript_matches(capture: Capture, sent: Sequence[Message]) -> bool:
    """Compare the complete sent exchange and all unscripted replies."""
    return capture.messages == (*sent, *(Message("assistant", reply) for reply in capture.replies))


def retry_history(capture: Capture) -> list[dict[str, str]]:
    """Read the chronological archive members bound by the primary capture."""
    history = capture.binding.get("retry_history", [])
    prefix = Path(capture_name(capture.probe, capture.variant, capture.run)).stem
    if not isinstance(history, list) or any(
        not isinstance(row, dict)
        or set(row) != {"name", "sha256"}
        or not isinstance(row["name"], str)
        or not re.fullmatch(re.escape(prefix) + r"\.[0-9a-f]{32}\.json", row["name"])
        or not isinstance(row["sha256"], str)
        or not re.fullmatch(r"[0-9a-f]{64}", row["sha256"])
        for row in history
    ):
        raise _fail(prefix, "invalid retry history")
    if len({row["name"] for row in history}) != len(history):
        raise _fail(prefix, "duplicate retry history member")
    return history


def _read_attempt_archive(
    directory: Path, captures: Sequence[Capture], before_read: Callable[[bytes], None] | None
) -> list[Capture]:
    archive = directory / "attempts"
    if archive.is_symlink() or (archive.exists() and not archive.is_dir()):
        raise _fail(archive.name, "expected a real retry archive directory")
    histories = [(primary, retry_history(primary)) for primary in captures]
    expected = {row["name"] for _, rows in histories for row in rows}
    paths = {path.name: path for path in listed(archive, "*.json")}
    if paths.keys() != expected:
        raise _fail(archive.name, "retry archive does not match the primary captures")
    restored: list[Capture] = []
    for primary, rows in histories:
        for index, row in enumerate(rows):
            path = paths[row["name"]]
            if path.is_symlink() or not path.is_file():
                raise _fail(path.name, "expected a regular archived capture")
            raw = path.read_bytes()
            if before_read is not None:
                before_read(raw)
            if hashlib.sha256(raw).hexdigest() != row["sha256"]:
                raise _fail(path.name, "retry archive member digest mismatch")
            earlier = load_capture(raw.decode("utf-8"), path.name)
            if (
                earlier.error is None
                or (earlier.probe, earlier.variant, earlier.run) != (primary.probe, primary.variant, primary.run)
                or binding_digest(earlier.binding) != binding_digest(primary.binding)
                or retry_history(earlier) != rows[:index]
                or not same_attempt_input(earlier, primary)
            ):
                raise _fail(path.name, "retry archive member does not match the preceding attempt")
            restored.append(earlier)
    return restored


def _primary_captures(directory: Path, *, before_read: Callable[[bytes], None] | None) -> list[Capture]:
    """Read primary files, including for the writer's private pre-publication preview."""
    captures: list[Capture] = []
    try:
        with os.scandir(directory) as entries:
            names = sorted(entry.name for entry in entries if entry.name.endswith(".json"))
    except OSError as exc:
        # The captures are the record of what was called and spent: one that cannot be listed is not an empty one.
        raise _fail(str(directory), f"cannot be listed ({exc.strerror or type(exc).__name__})") from exc
    for path in (directory / name for name in names):
        capture = load_capture(read_capture_text(path, before_read=before_read), path.name)
        if path.name != capture_name(capture.probe, capture.variant, capture.run):
            raise _fail(path.name, "the file name does not match the capture it holds")
        if (
            capture.binding.get("endpoint", {}).get("protocol") in {"native-session-v1", "claude-native-session-v1"}
            and capture.error is None
        ):
            from .native_session import validate_artifacts

            failure = validate_artifacts(capture, directory)
            if failure:
                raise _fail(path.name, failure)
        captures.append(capture)
    return captures
