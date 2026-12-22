"""Running a trial through a caller: one model call per case, one capture per call, nothing overwritten.

A caller turns a system prompt and a conversation into a reply. The local-endpoint and cloud-API runners differ only in
their callers, so resuming, keeping failed attempts, stopping after repeated errors and building captures live here.
A call that fails is recorded as a capture with an error and scores as a failure; it is never retried silently.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import sys
import tempfile
from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any, Protocol
from uuid import uuid4

from ..errors import Issue, KitError
from .binding import binding_digest, common_part
from .capture import (
    EVENTS_DIR,
    HARNESS_DISPATCH,
    INITIAL_DISPATCH,
    INTERPRETATION_SCHEMA,
    OBSERVABILITY_TEXT,
    Capture,
    Message,
    ToolEvent,
    _primary_captures,
    _read_attempt_archive,
    _read_stopped_attempts,
    _sync_directory,
    capture_name,
    codex_events_root,
    current_capture,
    dump_capture,
    failure_artifacts,
    harness_event_names,
    listed,
    load_capture,
    read_captures,
    retry_history,
    same_attempt_input,
    transcript_matches,
    verify_case_reservations,
    write_capture,
    write_stopped_attempt,
)
from .cloud_ledger import DispatchLedger, capture_started
from .probes import Probe
from .prompts import conversation, prompt_digest
from .trial import Case, Trial, expected_cases

STOP_ERROR = "error"
ATTEMPTS_DIR = "attempts"
harness_reservation: ContextVar[tuple[Path, str] | None] = ContextVar("harness_reservation", default=None)
MAX_ERROR_CHARS = 500
DEFAULT_MAX_CONSECUTIVE_ERRORS = 3


class CallError(Exception):
    """A call that failed. The message is recorded in the capture, so it must not carry credentials."""


class UncertainDispatchError(CallError):
    """A send began but no response confirmed its outcome."""


class BeforeDispatchError(CallError):
    """The request did not reach a transport."""


class FatalCallError(CallError):
    """A failure requiring an immediate stop, such as rejected credentials or invalid evidence."""


class CredentialEchoError(FatalCallError):
    def __init__(self) -> None:
        super().__init__("the provider response contains the supplied credential; the run was stopped")


class MalformedProviderOutputError(CredentialEchoError):
    """Provider output that cannot be encoded cannot be checked for the credential: refused, but named as such."""

    def __init__(self) -> None:
        FatalCallError.__init__(
            self,
            "the provider response is not valid Unicode and cannot be checked for the credential; the run was stopped",
        )


class LocalCloudError(FatalCallError):
    def __init__(self) -> None:
        super().__init__("a local error stopped the cloud run")


class SharedSafetyError(FatalCallError):
    """Established native disclosure requires a shared stop, never an availability verdict."""


class SealedAttemptError(FatalCallError):
    """The supervisor has retained a terminal inventory and owns its disposition."""


class StopRunError(FatalCallError):
    """A stop that leaves its case pending. Any dispatched harness evidence is retained separately."""


class CeilingReachedError(StopRunError):
    """A cost or call ceiling was passed, so the call was not made."""


class QuotaReachedError(StopRunError):
    """The service reported a usage, rate or quota limit: the call gave nothing to score."""


@dataclass(frozen=True)
class Reply:
    """What a caller returns. A model endpoint gives text and a stop reason. A harness also gives every message the
    model produced, the actions it reports (`trace`, complete only if the harness's record was whole) and the files it
    left (`state`); those make the capture an observed one."""

    text: str
    stop_reason: str
    model: str | None = None
    usage: Mapping[str, Any] = field(default_factory=dict)
    extra: Mapping[str, Any] = field(default_factory=dict)
    replies: tuple[str, ...] | None = None
    trace: tuple[ToolEvent, ...] | None = None
    trace_complete: bool = False
    observability: str = OBSERVABILITY_TEXT
    state: Mapping[str, str | None] | None = None
    initial_state: Mapping[str, str | None] | None = None
    messages: tuple[Message, ...] | None = None
    interpretation: Mapping[str, Any] = field(default_factory=lambda: {"schema": INTERPRETATION_SCHEMA})


class Caller(Protocol):
    @property
    def request_extras(self) -> Mapping[str, Any]:
        """The request fields sent besides the model, the system prompt and the messages, exactly as sent."""
        ...

    def __call__(self, system: str, messages: Sequence[Message]) -> Reply: ...


class CallBudget:
    """A caller that counts its calls and refuses the next one once `limit` calls have been made, `prior` earlier ones
    (from runs that were stopped and resumed) included. A call that failed was still a call. The refused call is not
    made and nothing is recorded for its case, so the same command, run again after the limit is raised, takes it."""

    def __init__(
        self, caller: Caller, limit: int, prior: int = 0, *, before_charge: Callable[[], None] | None = None
    ) -> None:
        self._caller = caller
        self.before_charge = before_charge
        self.limit = limit
        self.prior = prior
        self.made = 0
        self._entered_caller = False

    @property
    def request_extras(self) -> Mapping[str, Any]:
        return self._caller.request_extras

    @property
    def failure_evidence(self) -> Mapping[str, Any]:
        return getattr(self._caller, "failure_evidence", {}) if self._entered_caller else {}

    @property
    def total(self) -> int:
        return self.prior + self.made

    def charge(self) -> None:
        """Count a call that is made outside `__call__` (the canary), or refuse it if the limit is reached."""
        if self.total >= self.limit:
            raise CeilingReachedError(f"the call limit of {self.limit} was reached ({self.total} calls made)")
        if self.before_charge is not None:
            self.before_charge()
        self.made += 1

    def __call__(self, system: str, messages: Sequence[Message]) -> Reply:
        self._entered_caller = False
        if self.request_extras.get("call_accounting") != "per-phase":
            self.charge()
        self._entered_caller = True
        return self._caller(system, messages)


@dataclass
class RunSummary:
    ran: int = 0
    kept: int = 0
    errors: int = 0
    aborted: bool = False
    limited: bool = False
    ceiling: bool = False
    quota: bool = False
    credential_refused: bool = False
    remaining: int = 0


def int_fields(source: object, names: Sequence[str]) -> dict[str, int]:
    """The named integer fields of a mapping, for the usage numbers a service reports. Anything else is ignored."""
    if not isinstance(source, dict):
        return {}
    return {
        name: source[name]
        for name in names
        if isinstance(source.get(name), int) and not isinstance(source.get(name), bool)
    }


def clean_error(text: str, redact: Sequence[str] = ()) -> str:
    """One bounded, encodable line with every redacted value masked. Applied to all text a server or a library supplies.

    A lone surrogate (from an escaped JSON string) is written as its escape, so the line can always be stored."""
    for secret in redact:
        if secret:
            text = text.replace(secret, "[redacted]")
    text = text.encode("utf-8", "backslashreplace").decode("utf-8")
    text = re.sub(r"\s+", " ", text).strip()
    return text if len(text) <= MAX_ERROR_CHARS else text[:MAX_ERROR_CHARS] + "..."


@contextmanager
def provider_output_boundary(redact: Sequence[str], *, local: bool = False) -> Iterator[None]:
    """Never expose an unexpected exception from provider input or output processing."""
    try:
        yield
    except CallError:
        raise
    except (OSError, KitError, json.JSONDecodeError):
        if not redact:
            raise
        raise LocalCloudError from None
    except Exception:
        if not redact:
            raise
        raise (LocalCloudError if local else CredentialEchoError) from None


def require_encodable(capture: Capture) -> None:
    """Every parsed provider field must be valid Unicode before a capture is written, or the case is an error."""
    try:
        dump_capture(capture).encode("utf-8")
    except UnicodeEncodeError:
        raise CallError("the provider reply is not valid Unicode text") from None


def check_provider_output(
    redact: Sequence[str],
    *payloads: bytes,
    values: Sequence[Any] = (),
    documents: Sequence[bytes] = (),
    console: Sequence[str] = (),
) -> None:
    """Check bytes, decoded JSON fields and console projections before publication."""
    if not redact:
        return
    secrets = tuple(secret for secret in redact if secret)
    encoded = tuple(secret.encode("utf-8") for secret in secrets)
    with provider_output_boundary(redact):
        if any(secret in payload for payload in (*payloads, *documents) for secret in encoded):
            raise CredentialEchoError
        # Keep every object pair, including duplicate keys that ordinary decoding would discard.
        pending = [*values, *console, *(json.loads(raw, object_pairs_hook=tuple) for raw in documents)]
        while pending:
            value = pending.pop()
            if isinstance(value, str):
                try:
                    value.encode("utf-8", errors="strict")
                except UnicodeEncodeError:
                    raise MalformedProviderOutputError from None
                if any(secret in value for secret in secrets):
                    raise CredentialEchoError
            elif isinstance(value, (list, tuple)):
                pending.extend(value)
        encoding = getattr(sys.stdout, "encoding", None) or "utf-8"
        errors = getattr(sys.stdout, "errors", None) or "strict"
        for line in console:
            rendered = (line + "\n").encode(encoding, errors)
            displayed = rendered.decode(encoding, errors="replace")
            if any(secret in rendered for secret in encoded) or any(secret in displayed for secret in secrets):
                raise CredentialEchoError


def _entry_identity(info: os.stat_result) -> tuple[int, int, int, int, int]:
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def _archive(
    parent: int, path: Path, raw: bytes, identity: tuple[int, int, int, int, int], *, attempt: str | None = None
) -> None:
    def require_primary() -> None:
        current = os.stat(path.name, dir_fd=parent, follow_symlinks=False)
        if _entry_identity(current) != identity:
            raise OSError("the retained capture changed during retry")

    require_primary()
    try:
        os.mkdir(ATTEMPTS_DIR, mode=0o700, dir_fd=parent)
    except FileExistsError:
        pass
    attempts = os.open(ATTEMPTS_DIR, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
    try:
        info = os.fstat(attempts)
        if info.st_uid != os.geteuid() or info.st_mode & 0o022 or not info.st_mode & stat.S_IWUSR:
            raise OSError("the retry archive directory is not controlled by the operating uid")
        temporary = f".retry-{uuid4().hex}"
        fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=attempts)
        try:
            with os.fdopen(fd, "wb") as stream:
                stream.write(raw)
                stream.flush()
                os.fsync(stream.fileno())
            require_primary()
            if attempt is None:
                link = temporary + ".link"
                os.link(temporary, link, src_dir_fd=attempts, dst_dir_fd=attempts, follow_symlinks=False)
                os.unlink(link, dir_fd=attempts)
                return
            # Retrying publication after an interruption must not archive the
            # same failure twice. Distinct dispatches may have identical bytes.
            name = f"{path.stem}.{attempt}.json"
            try:
                os.link(temporary, name, src_dir_fd=attempts, dst_dir_fd=attempts, follow_symlinks=False)
            except FileExistsError:
                existing = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=attempts)
                with os.fdopen(existing, "rb") as previous:
                    if not stat.S_ISREG(os.fstat(existing).st_mode) or previous.read() != raw:
                        raise OSError("the retry archive disagrees with the retained failure") from None
            require_primary()
            os.fsync(attempts)
            os.fsync(parent)
        finally:
            os.unlink(temporary, dir_fd=attempts)
    finally:
        os.close(attempts)


@dataclass(frozen=True)
class _Retry:
    path: Path
    raw: bytes
    identity: tuple[int, int, int, int, int]

    attempt: str = field(default_factory=lambda: uuid4().hex)

    @property
    def history(self) -> list[dict[str, str]]:
        previous = load_capture(self.raw.decode("utf-8"), self.path.name)
        return [
            *retry_history(previous),
            {"name": f"{self.path.stem}.{self.attempt}.json", "sha256": hashlib.sha256(self.raw).hexdigest()},
        ]

    @property
    def intent(self) -> Path:
        return self.path.with_name(f".retry-{self.attempt}-{hashlib.sha256(self.raw).hexdigest()}.intent")

    def begin(self) -> None:
        _persist_intent(self.intent, self.path.name)

    def stage(self, temporary: Path, payload: bytes) -> Path:
        # Keep a complete replayable replacement until rename consumes it.
        attempt = self.attempt
        name = f".retry-{attempt}-{hashlib.sha256(self.raw).hexdigest()}-{hashlib.sha256(payload).hexdigest()}.pending"
        staged = self.path.with_name(name)
        os.link(temporary, staged)
        _sync_directory(staged.parent)
        self.intent.unlink()
        self.archive(attempt)
        return staged

    def archive(self, attempt: str) -> None:
        """Save the checked failure immediately before the replacement is published."""
        parent = os.open(self.path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            _archive(parent, self.path, self.raw, self.identity, attempt=attempt)
        finally:
            os.close(parent)


def _retry_capture(path: Path, redact: Sequence[str]) -> _Retry | None:
    """Validate before dispatch without turning a refused retry into a missing case."""
    _require_retry_support()
    try:
        parent = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except (OSError, NotImplementedError) as exc:
        raise KitError([Issue(path.name, "unsafe-retry-capture", "cannot open the capture directory safely")]) from exc
    try:
        try:
            fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
        except FileNotFoundError:
            return None
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode):
                raise OSError("the retained capture is not a regular file")
            raw = stream.read()
            identity = _entry_identity(info)
        check_provider_output(redact, documents=(raw,))
        earlier = load_capture(raw.decode("utf-8"), path.name)
        if (
            earlier.error is None
            or _entry_identity(os.stat(path.name, dir_fd=parent, follow_symlinks=False)) != identity
        ):
            raise OSError("the retained failure changed after planning")
        # Exercise the actual archive filesystem before spending a call.
        _archive(parent, path, raw, identity)
        return _Retry(path, raw, identity)
    except (OSError, NotImplementedError) as exc:
        raise KitError(
            [Issue(path.name, "unsafe-retry-capture", "the retry capture could not be archived safely")]
        ) from exc
    finally:
        os.close(parent)


def _persist_intent(path: Path, payload: str) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as out:
        out.write(payload.encode("utf-8"))
        out.flush()
        os.fsync(out.fileno())
    _sync_directory(path.parent)
    _sync_directory(path.parent.parent)


def _clear_initial(path: Path) -> None:
    _sync_directory(path.parent)
    path.unlink()
    _sync_directory(path.parent)


def _known_case_name(name: str, trial: Trial) -> bool:
    prefix, _, number = name.rpartition("__")
    probe, _, variant = prefix.rpartition("__")
    return (
        Path(name).name == name
        and probe in trial.probes
        and variant in {"probe", "control"}
        and re.fullmatch(r"[1-9][0-9]*\.json", number) is not None
        and int(number.removesuffix(".json")) <= trial.runs
    )


def _recover_initial(directory: Path, trial: Trial, redact: Sequence[str]) -> None:
    marker = directory / INITIAL_DISPATCH
    if not os.path.lexists(marker):
        return
    try:
        if marker.is_symlink() or not marker.is_file():
            raise ValueError("invalid intent")
        raw = marker.read_bytes()
        check_provider_output(redact, documents=(raw,))
        value = json.loads(raw)
        if not isinstance(value, list) or len(value) != 2 or not all(isinstance(item, str) for item in value):
            raise ValueError("invalid intent")
        name, attempt = value
        if not _known_case_name(name, trial) or not re.fullmatch(r"[0-9a-f]{32}", attempt):
            raise ValueError("invalid intent")
        path = directory / name
        if path.is_symlink() or not path.is_file():
            raise ValueError("no published response")
        raw = path.read_bytes()
        check_provider_output(redact, documents=(raw,))
        capture = load_capture(raw.decode("utf-8"), name)
        if (
            capture_name(capture.probe, capture.variant, capture.run) != name
            or capture.binding.get("initial_attempt") != attempt
            or binding_digest(capture.binding) != binding_digest(trial.binding)
            or capture.probe not in trial.probes
            or not 1 <= capture.run <= trial.runs
        ):
            raise ValueError("published response differs")
    except (OSError, ValueError, RecursionError, KitError) as exc:
        raise KitError(
            [Issue("captures", "uncertain-dispatch", "initial API attempt could not be reconciled")]
        ) from exc
    _clear_initial(marker)


def _harness_start_inventory(directory: Path, binding: Mapping[str, Any]) -> str | None:
    if binding["endpoint"].get("harness") not in {"codex-cli", "claude-cli"}:
        return None
    events = codex_events_root(directory.parent, binding) / EVENTS_DIR
    if events.is_symlink() or (events.exists() and not events.is_dir()):
        raise KitError([Issue("events", "bad-reservations", "expected a real harness events directory")])
    # The caller always creates the numbered file before making a provider request,
    # including when interrupted before it can write the associated case marker.
    names = [path.name for path in listed(events, "[0-9]*.jsonl")]
    return hashlib.sha256("\n".join(names).encode("ascii")).hexdigest()


def _recover_harness(directory: Path, trial: Trial, redact: Sequence[str], retry_intents: Sequence[Path] = ()) -> None:
    marker = directory / HARNESS_DISPATCH
    if not os.path.lexists(marker):
        return
    try:
        if marker.is_symlink() or not marker.is_file():
            raise ValueError("invalid harness intent")
        raw = marker.read_bytes()
        check_provider_output(redact, documents=(raw,))
        name, binding, prompt, dispatch_id, *inventories = json.loads(raw)
        if (
            binding != binding_digest(trial.binding)
            or not isinstance(name, str)
            or not isinstance(prompt, str)
            or not re.fullmatch(r"[a-f0-9]{64}", prompt)
            or not isinstance(dispatch_id, str)
            or not re.fullmatch(r"[a-f0-9]{32}", dispatch_id)
            or len(inventories) > 1
        ):
            raise ValueError("invalid harness dispatch identity")

        def verify_bytes(payload: bytes) -> None:
            check_provider_output(redact, documents=(payload,))

        primaries = _primary_captures(directory, before_read=verify_bytes)
        stopped = _read_stopped_attempts(directory, verify_bytes)
        earlier = _read_attempt_archive(directory, primaries, verify_bytes)
        verify_case_reservations(directory, (*primaries, *stopped, *earlier))
        matches = [
            capture for capture in (*primaries, *stopped) if capture.binding.get("harness_dispatch_id") == dispatch_id
        ]
        if (
            not matches
            and not retry_intents
            and inventories
            and inventories[0] is not None
            and inventories[0] == _harness_start_inventory(directory, trial.binding)
            and not os.path.lexists(directory / name)
        ):
            if _known_case_name(name, trial):
                _clear_initial(marker)
                return
        if len(matches) != 1:
            raise ValueError("no exact published harness outcome")
        capture = matches[0]
        if (
            capture_name(capture.probe, capture.variant, capture.run) != name
            or capture.binding.get("probe_input_digest", capture.binding.get("prompt_digest")) != prompt
            or binding_digest(capture.binding) != binding
        ):
            raise ValueError("saved harness outcome differs from the dispatch")
        if capture.error is None:
            current_capture(capture)
        if retry_intents:
            retry_id = capture.binding.get("stopped_retry_id")
            previous = _retry_capture(directory / name, redact)
            if (
                capture not in stopped
                or previous is None
                or not isinstance(retry_id, str)
                or not re.fullmatch(r"[a-f0-9]{32}", retry_id)
            ):
                raise ValueError("unresolved retry does not match the stopped harness attempt")
            intent = replace(previous, attempt=retry_id).intent
            if (
                list(retry_intents) != [intent]
                or intent.is_symlink()
                or not intent.is_file()
                or intent.read_bytes() != name.encode("utf-8")
            ):
                raise ValueError("retry intent changed")
            _clear_initial(intent)
    except (OSError, ValueError, TypeError, RecursionError, KitError) as exc:
        raise KitError([Issue("captures", "uncertain-dispatch", "unresolved harness dispatch")]) from exc
    _clear_initial(marker)


def recover_retry(directory: Path, trial: Trial, redact: Sequence[str]) -> None:
    """Finish an interrupted replacement under the trial writer lock, without a new dispatch."""
    if directory.is_symlink():
        raise KitError([Issue("captures", "unsafe-retry-capture", "expected a real capture directory")])
    _recover_initial(directory, trial, redact)
    staged = listed(directory, ".retry-*.pending")
    intents = listed(directory, ".retry-*.intent")
    if not staged:
        if intents and not os.path.lexists(directory / HARNESS_DISPATCH):
            raise KitError([Issue("captures", "bad-retry", "unresolved attempt without a staged reply")])
        _recover_harness(directory, trial, redact, intents)
        return
    _require_retry_support()
    path = staged[0]
    match = re.fullmatch(r"\.retry-([0-9a-f]{32})-([0-9a-f]{64})-([0-9a-f]{64})\.pending", path.name)
    if len(staged) != 1 or not match or path.is_symlink() or not path.is_file():
        raise KitError([Issue("captures", "bad-retry", "ambiguous pending replacement")])
    attempt, old_hash, new_hash = match.groups()
    raw = path.read_bytes()
    check_provider_output(redact, documents=(raw,))
    if hashlib.sha256(raw).hexdigest() != new_hash:
        raise KitError([Issue("captures", "bad-retry", "pending capture changed")])
    replacement = load_capture(raw.decode("utf-8"), path.name)
    if (
        binding_digest(replacement.binding) != binding_digest(trial.binding)
        or replacement.probe not in trial.probes
        or not 1 <= replacement.run <= trial.runs
    ):
        raise KitError([Issue("captures", "bad-retry", "pending capture belongs to another trial")])
    target = directory / capture_name(replacement.probe, replacement.variant, replacement.run)
    retry = _retry_capture(target, redact)
    if retry is None or hashlib.sha256(retry.raw).hexdigest() != old_hash:
        raise KitError([Issue("captures", "bad-retry", "the failed primary changed before recovery")])
    earlier = load_capture(retry.raw.decode("utf-8"), target.name)
    if (
        binding_digest(earlier.binding) != binding_digest(trial.binding)
        or retry_history(replacement) != replace(retry, attempt=attempt).history
        or (earlier.probe, earlier.variant, earlier.run) != (replacement.probe, replacement.variant, replacement.run)
        or not same_attempt_input(earlier, replacement)
    ):
        raise KitError([Issue("captures", "bad-retry", "pending replacement does not match the failed case")])
    if replacement.error is None:
        current_capture(replacement)
    if intents:
        intent = directory / f".retry-{attempt}-{old_hash}.intent"
        if (
            intents != [intent]
            or intent.is_symlink()
            or not intent.is_file()
            or intent.read_bytes() != target.name.encode("utf-8")
        ):
            raise KitError([Issue("captures", "bad-retry", "unresolved attempt disagrees with staged reply")])
        intent.unlink()
    retry.archive(attempt)
    os.replace(path, target)
    _sync_directory(directory)
    _recover_harness(directory, trial, redact)


def _require_retry_support() -> None:
    if not (
        all(hasattr(os, name) for name in ("O_DIRECTORY", "O_NOFOLLOW", "O_NONBLOCK", "geteuid", "link"))
        and all(fn in getattr(os, "supports_dir_fd", set()) for fn in (os.open, os.stat, os.mkdir, os.link, os.unlink))
    ):
        raise KitError([Issue("retry", "unsafe-retry-capture", "safe retries require POSIX directory operations")])


def pending_cases(
    trial: Trial, probes: Sequence[Probe], directory: Path, retry_errors: bool, redact: Sequence[str] = ()
) -> set[Case]:
    """Plan all dispatches without changing a retained file or using a caller."""
    pending = set(expected_cases(probes, trial.runs))
    if retry_errors:
        _require_retry_support()
    if directory.is_symlink() or any(p.is_symlink() or not p.is_file() for p in listed(directory, "*.json")):
        raise KitError([Issue("captures", "unsafe-retry-capture", "expected regular capture files")])
    if not directory.exists():
        _check_publication(directory)
        return pending
    by_id = {p.id: p for p in probes}
    common = common_part(trial.binding)
    native = common["endpoint"].get("protocol") in {"native-session-v1", "claude-native-session-v1"}
    attempts: list[Capture] = []
    captures = read_captures(
        directory,
        attempts=attempts,
        before_read=lambda raw: check_provider_output(redact, documents=(raw,)),
    )
    for index, capture in enumerate((*attempts, *captures)):
        case = Case(capture.probe, capture.variant, capture.run)
        if case not in pending or binding_digest(capture.binding) != binding_digest(common):
            raise KitError([Issue("captures", "mixed-inputs", "retained capture does not match the trial")])
        p = by_id[case.probe]
        variant = p.probe if case.variant == "probe" else p.control
        assert variant is not None
        logical = conversation(p, variant, str(common["acknowledgement"]))
        key = "probe_input_digest" if native else "prompt_digest"
        if capture.binding.get(key) != prompt_digest(logical):
            raise KitError([Issue(case.probe, "mixed-inputs", "retained prompt does not match the case")])
        if index < len(attempts):
            continue
        if capture.error is None:
            current = current_capture(capture)
            if not native and not transcript_matches(current, logical):
                raise KitError([Issue(case.probe, "invalid-transcript", "retained transcript disagrees with the case")])
            if native:
                from .native_session import validate_capture

                failure = validate_capture(current, logical)
                if failure:
                    raise KitError([Issue(case.probe, "invalid-native-resume", failure)])
        elif retry_errors:
            # A harness may spend a canary before entering the per-case loop.
            _retry_capture(directory / capture_name(case.probe, case.variant, case.run), redact)
            continue
        pending.remove(case)
    if pending:
        _check_publication(directory)
    return pending


def _check_publication(directory: Path) -> None:
    """Test the actual output filesystem before sending anything billable."""
    try:
        directory.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=directory, prefix=".preflight-") as tmp:
            sample = Path(tmp) / "source"
            sample.touch()
            os.link(sample, Path(tmp) / "link")
    except (OSError, AttributeError, NotImplementedError) as exc:
        raise KitError(
            [Issue("captures", "unsupported-publication", "atomic capture publication needs hard links")]
        ) from exc


def run_trial(
    *,
    trial: Trial,
    probes: Sequence[Probe],
    system: str,
    caller: Caller,
    captures_dir: Path,
    retry_errors: bool = False,
    max_consecutive_errors: int = DEFAULT_MAX_CONSECUTIVE_ERRORS,
    max_calls: int | None = None,
    redact: Sequence[str] = (),
    progress: Callable[[str], None] | None = None,
    check_result: Callable[[bytes], None] | None = None,
    planned: set[Case] | None = None,
    dispatch_probe: str | None = None,
    ledger: DispatchLedger | None = None,
) -> RunSummary:
    """Run every case that has no capture yet. Returns what happened; a stopped run is resumed by running again.

    `max_calls` limits the calls this run makes (a case that has a capture is not a call): the cases that are left stay
    without a capture and the next run takes them in the same order. It lets a caller share a budget among several
    trials by running them a few cases at a time."""

    def say(line: str) -> None:
        if progress is not None:
            check_provider_output(redact, console=(line,))
            progress(line)

    def publish(capture: Capture, line: str, preview: Callable[[bytes], None] | None = None) -> None:
        if retry is not None:
            capture = replace(capture, binding={**capture.binding, "retry_history": retry.history})
        if capture.error is not None and common["endpoint"].get("kind") == "harness":
            names = harness_event_names(capture.binding)
            if names:
                capture = replace(
                    capture,
                    binding={
                        **capture.binding,
                        "failed_event_hashes": failure_artifacts(captures_dir, capture.binding, names),
                    },
                )

        def before_write(payload: bytes) -> None:
            check_provider_output(redact, documents=(payload,), console=(line,) if progress is not None else ())
            if preview is not None:
                preview(payload)
            if ledger is not None:
                # The attempt is known even if capture publication interrupts.
                ledger.outcome(
                    ledger_attempt,
                    started=capture_started(capture),
                    capture_bytes=payload,
                )

        with provider_output_boundary(redact):
            write_capture(
                captures_dir,
                capture,
                before_write=before_write if redact or preview is not None or ledger is not None else None,
                replace=retry is not None,
                before_replace=retry.stage if retry else None,
            )
        if initial is not None:
            _clear_initial(initial)
        if harness_intent is not None:
            _clear_initial(harness_intent)
        if progress is not None:
            progress(line)

    by_id = {probe.id: probe for probe in probes}
    cases = expected_cases(probes, trial.runs)
    if dispatch_probe is not None:
        if dispatch_probe not in by_id:
            raise KitError([Issue("trial", "unknown-probe", "dispatch must be part of the selected trial")])
        cases = [c for c in cases if c.probe == dispatch_probe]
    summary = RunSummary()
    consecutive = 0
    captures_dir.mkdir(parents=True, exist_ok=True)
    acknowledgement = str(trial.binding["acknowledgement"])
    common = common_part(trial.binding)
    native = trial.binding.get("endpoint", {}).get("protocol") in {"native-session-v1", "claude-native-session-v1"}
    pending = pending_cases(trial, probes, captures_dir, retry_errors, redact)
    if planned is not None and pending != planned:
        raise KitError([Issue("captures", "changed-plan", "pending cases changed during preflight")])
    for index, case in enumerate(cases):
        if case not in pending:
            summary.kept += 1
            continue
        path = captures_dir / capture_name(case.probe, case.variant, case.run)
        retry = _retry_capture(path, redact) if retry_errors else None
        probe = by_id[case.probe]
        variant = probe.probe if case.variant == "probe" else probe.control
        assert variant is not None
        sent = conversation(probe, variant, acknowledgement)
        per_call: dict[str, Any] = {
            ("probe_input_digest" if native else "prompt_digest"): prompt_digest(sent),
            "request_extras": dict(caller.request_extras),
        }
        fatal = False
        prefix = f"{case.probe} {case.variant} {case.run}: "
        initial = None
        harness_intent = None
        if common["endpoint"].get("kind") == "harness":
            harness_intent = captures_dir / HARNESS_DISPATCH
            dispatch_id = uuid4().hex
            per_call["harness_dispatch_id"] = dispatch_id
            intent = json.dumps(
                [
                    path.name,
                    binding_digest(common),
                    prompt_digest(sent),
                    dispatch_id,
                    _harness_start_inventory(captures_dir, common) if retry is None else None,
                ],
                ensure_ascii=False,
            )
            check_provider_output(redact, documents=(intent.encode("utf-8"),))
            _persist_intent(harness_intent, intent)
        if retry:
            retry.begin()
        elif common["endpoint"].get("kind") in {"cloud-api", "local-endpoint"}:
            initial = captures_dir / INITIAL_DISPATCH
            attempt = uuid4().hex
            per_call["initial_attempt"] = attempt
            intent = json.dumps([path.name, attempt], ensure_ascii=False)
            check_provider_output(redact, documents=(intent.encode("utf-8"),))
            _persist_intent(initial, intent)
        ledger_attempt = ""
        if ledger is not None:
            ledger_attempt = ledger.start_intent(path.name)
            per_call[ledger.key] = ledger_attempt
        try:
            if harness_intent is None:
                reply = caller(system, sent)
            else:
                token = harness_reservation.set((captures_dir.resolve(), dispatch_id))
                try:
                    reply = caller(system, sent)
                finally:
                    harness_reservation.reset(token)
            returned = {"model_returned": reply.model} if reply.model else {}
            produced = (reply.text,) if reply.replies is None else reply.replies
            capture = Capture(
                probe=case.probe,
                variant=case.variant,
                run=case.run,
                messages=reply.messages
                if reply.messages is not None
                else (*sent, *(Message("assistant", text) for text in produced)),
                replies=produced,
                stop_reason=reply.stop_reason,
                observability=reply.observability,
                trace=reply.trace,
                trace_complete=reply.trace_complete,
                state=reply.state,
                initial_state=reply.initial_state,
                usage=dict(reply.usage),
                binding={**common, **per_call, **returned, **reply.extra},
                interpretation=reply.interpretation,
            )
            require_encodable(capture)
            publish(capture, prefix + reply.stop_reason, check_result)
        except StopRunError as exc:
            if common["endpoint"].get("kind") == "harness":
                evidence = getattr(caller, "failure_evidence", {})
                if evidence.get("events_file") or evidence.get("native_attempt_files"):
                    quota = isinstance(exc, QuotaReachedError)
                    if retry is not None:
                        per_call["stopped_retry_id"] = retry.attempt
                    capture = Capture(
                        probe=case.probe,
                        variant=case.variant,
                        run=case.run,
                        messages=() if native else tuple(sent),
                        replies=(),
                        stop_reason=STOP_ERROR,
                        observability=OBSERVABILITY_TEXT,
                        error="harness quota stop" if quota else "harness phase budget stop",
                        binding={**common, **per_call, **evidence, "trace_clean": False},
                    )
                    try:
                        with provider_output_boundary(redact):
                            write_stopped_attempt(
                                captures_dir,
                                capture,
                                before_write=lambda raw: check_provider_output(redact, documents=(raw,)),
                            )
                    except (KitError, OSError) as archive_error:
                        raise KitError(
                            [
                                Issue(
                                    case.probe,
                                    "stop-archive-failed",
                                    f"{clean_error(str(exc), redact)}. "
                                    "The stopped attempt could not be archived. Preserve the evidence before resuming.",
                                )
                            ]
                        ) from archive_error
            if retry:
                retry.intent.unlink()
            if harness_intent is not None:
                _clear_initial(harness_intent)
            if isinstance(exc, CeilingReachedError):
                if ledger is not None:
                    ledger.outcome(ledger_attempt, started=False, capture_bytes=None)
                if initial is not None:
                    _clear_initial(initial)
            summary.aborted = True
            summary.ceiling = isinstance(exc, CeilingReachedError)
            summary.quota = isinstance(exc, QuotaReachedError)
            summary.remaining = sum(c in pending for c in cases[index:])
            say(f"stopped: {exc}")
            break
        except (LocalCloudError, SealedAttemptError):
            # Do not publish a second response or change a sealed terminal inventory.
            raise
        except CallError as exc:
            fatal = isinstance(exc, FatalCallError)
            summary.credential_refused = isinstance(exc, CredentialEchoError)
            message = str(exc) if summary.credential_refused else clean_error(str(exc), redact)
            if not isinstance(exc, BeforeDispatchError) and common["endpoint"].get("kind") == "cloud-api":
                per_call["cost_unknown"] = True
            if not isinstance(exc, BeforeDispatchError) and common["endpoint"].get("kind") == "local-endpoint":
                per_call["local_dispatched"] = True
                if isinstance(exc, UncertainDispatchError):
                    per_call["local_dispatch_uncertain"] = True
            if common["endpoint"].get("kind") == "harness":
                per_call.update(getattr(caller, "failure_evidence", {}))
            capture = Capture(
                probe=case.probe,
                variant=case.variant,
                run=case.run,
                messages=() if native else tuple(sent),
                replies=(),
                stop_reason=STOP_ERROR,
                observability=OBSERVABILITY_TEXT,
                error=message or "call failed",
                binding={**common, **per_call},
            )
            summary.errors += 1
            consecutive += 1
            publish(capture, prefix + f"error: {message}")
        else:
            consecutive = 0
        summary.ran += 1
        if fatal or consecutive >= max_consecutive_errors:
            summary.aborted = True
            summary.remaining = sum(c in pending for c in cases[index + 1 :])
            say(
                "stopped: this failure requires ending the run"
                if fatal
                else f"stopped after {consecutive} errors in a row"
            )
            break
        if max_calls is not None and summary.ran >= max_calls:
            later = cases[index + 1 :]
            left = [c for c in later if c in pending]
            if left:
                summary.limited = True
                summary.remaining = len(left)
                say(f"stopped at the limit of {max_calls} calls: {len(left)} cases are left for the next run")
            break
    return summary
