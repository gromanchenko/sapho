"""Fail-closed phase supervision for a frozen, independently dispatched native smoke.

Local hash-pinned approvals are ordinary operator records, not signed attestations.
No credential material is loaded here. A failed persistence operation never discounts
an attempt; an invocation cannot be resumed with this entrypoint.
"""

from __future__ import annotations

import copy
import fcntl
import hashlib
import json
import os
import re
import sys
from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import replace
from datetime import UTC, datetime
from functools import wraps
from pathlib import Path
from typing import Any, ParamSpec, TypeVar

from .binding import canonical_json
from .capture import Message, load_capture
from .codex import inspect_process_output
from .codex_events import Events, attempt_failure, parse_events
from .process import FAIL_STDERR_LIMIT, FAIL_STDOUT_LIMIT, ProcessResult, run_bounded
from .prompts import prompt_digest
from .qualification import CONTRACT, CompletedVariant, SubjectConformanceTerminal
from .runner import SealedAttemptError, SharedSafetyError

SUBJECTS = {
    "gpt-6-luna": ("low", "native-session-v1", "openai-codex"),
    "claude-haiku-4-5-20251001": ("unsupported", "claude-native-session-v1", "anthropic-claude-cli"),
    "claude-haiku-5-5": ("low", "claude-native-session-v1", "anthropic-claude-cli"),
}


def supervisor_environment(cwd: Path) -> dict[str, str]:
    """Exact launcher child environment; never copy ambient credentials/settings."""
    return {
        "PATH": "/usr/bin:/bin:/usr/sbin:/sbin",
        "PWD": str(cwd.resolve()),
        "LC_ALL": "C.UTF-8",
        "NO_COLOR": "1",
        "PYTHONDONTWRITEBYTECODE": "1",
    }


def observed_supervisor_environment() -> dict[str, str | None]:
    """Compare only the documented fixed and forbidden Python startup fields."""
    return {
        "PATH": os.getenv("PATH"),
        "PWD": os.getenv("PWD"),
        "LC_ALL": os.getenv("LC_ALL"),
        "NO_COLOR": os.getenv("NO_COLOR"),
        "PYTHONDONTWRITEBYTECODE": os.getenv("PYTHONDONTWRITEBYTECODE"),
        "PYTHONHOME": os.getenv("PYTHONHOME"),
        "PYTHONPATH": os.getenv("PYTHONPATH"),
        "PYTHONEXECUTABLE": os.getenv("PYTHONEXECUTABLE"),
        "__PYVENV_LAUNCHER__": os.getenv("__PYVENV_LAUNCHER__"),
    }


def digest(path: Path) -> str:
    """Hash an input without following a final symlink."""
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"not a regular frozen input: {path}")
    return hashlib.sha256(path.read_bytes()).hexdigest()


def value_digest(value: Any) -> str:
    return hashlib.sha256(canonical_json(value).encode()).hexdigest()


def read_json(path: Path) -> Any:
    def unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("duplicate JSON key")
            result[key] = value
        return result

    return json.loads(path.read_text(), object_pairs_hook=unique)


def approval_binding(data: dict[str, Any], pin: str) -> dict[str, str]:
    return {
        "binding_sha256": pin,
        "source_head": data["source"]["head"],
        "source_tree": data["source"]["tree"],
        "packet_sha256": data["packet_sha256"],
        "manifest_sha256": data["manifest_sha256"],
        "plan_digest": data["plan_digest"],
        "executor": data["executor"],
        "controller": data["controller"],
    }


def eligible_argv(data: dict[str, Any]) -> dict[str, list[str]]:
    return {m: s["argv"] for m, s in data["subjects"].items() if m not in data.get("subject_holds", {})}


def validate_approvals(data: dict[str, Any], pin: str, auth: dict[str, Any], now: datetime) -> dict[str, Any]:
    """One predicate set for Q construction and every supervised charge boundary."""
    bodies = {}
    for role, record in auth.items():
        artifact = record["artifact"]
        if digest(Path(artifact["path"])) != artifact["sha256"]:
            raise ValueError("approval artifact drift")
        body = read_json(Path(artifact["path"]))
        if body["binding"] != approval_binding(data, pin) or body["role"] != role:
            raise ValueError("approval does not bind this execution")
        issued, expires = datetime.fromisoformat(body["issued_utc"]), datetime.fromisoformat(body["expires_utc"])
        if not issued <= now < expires:
            raise ValueError("approval expired or future-dated")
        if role == "Q-dispatch":
            review = auth["execution-binding"]["artifact"]
            if (
                body["verdict"] != "DISPATCH"
                or body["principal"] != data["Q_principal"]
                or body["accepted_binding_review_sha256"] != review["sha256"]
                or issued <= datetime.fromisoformat(read_json(Path(review["path"]))["issued_utc"])
                or body["argv_by_subject"] != eligible_argv(data)
            ):
                raise ValueError("missing exact Q dispatch after ACCEPT")
        elif role not in {"source", "packet", "execution-binding"} or (
            body["verdict"] != "ACCEPT"
            or body["principal"] in {data["executor"], data["controller"]}
            or body["independent"] is not True
        ):
            raise ValueError("independent ACCEPT required")
        bodies[role] = body
    if not {"source", "packet", "execution-binding"}.issubset(bodies):
        raise ValueError("three detached independent ACCEPTs required")
    return bodies


def persist(path: Path, value: Any) -> None:
    """Exclusive, fsynced mode-0600 record; never rewrite earlier evidence."""
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    if path.parent.is_symlink():
        raise ValueError("symlink evidence directory")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w") as stream:
        stream.write(json.dumps(value, indent=2, sort_keys=True, allow_nan=False) + "\n")
        stream.flush()
        os.fsync(stream.fileno())
    for parent in (path.parent, *path.parent.parents):
        fd = os.open(parent, os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


def record_digest(value: Any) -> str:
    """The exact bytes written by persist, including its final newline."""
    return hashlib.sha256((json.dumps(value, indent=2, sort_keys=True, allow_nan=False) + "\n").encode()).hexdigest()


class StopLedger:
    """Append-only execution history, checked against Q's externally retained head.

    The caller carries its admitted head forward after each exclusive fsynced append.
    A new process MUST receive Q's last emitted head; disk state never selects it.
    There is deliberately no truncate, repair, reset or initialize-on-read operation.
    """

    def __init__(self, state: Path, binding_sha256: str, expected_head: str) -> None:
        self.state = state
        self.path = state / "stop-ledger"
        if not re.fullmatch(r"[0-9a-f]{64}", binding_sha256):
            raise ValueError("exact binding SHA-256 required for ledger identity")
        self.binding_hash = binding_sha256
        if not re.fullmatch(r"[0-9a-f]{64}:[1-9][0-9]*", expected_head):
            raise ValueError("Q-custodied ledger head and positive count required")
        if int(expected_head.split(":")[1]) > 64:
            raise ValueError("ledger count exceeds bounded execution history")
        self.head = expected_head

    @staticmethod
    def genesis(binding_sha256: str, packet_sha256: str) -> dict[str, Any]:
        if any(not re.fullmatch(r"[0-9a-f]{64}", h) for h in (binding_sha256, packet_sha256)):
            raise ValueError("exact binding and packet SHA-256 required for genesis")
        return {
            "sequence": 1,
            "previous_sha256": "0" * 64,
            "kind": "genesis",
            "binding_sha256": binding_sha256,
            "payload": {"packet_sha256": packet_sha256},
            "artifacts_sha256": {},
        }

    @classmethod
    def initialize(cls, binding: Path, binding_sha256: str, expected_head: str) -> StopLedger:
        """One FREE genesis setup, before any supervised metadata/model invocation."""
        if digest(binding) != binding_sha256:
            raise ValueError("genesis binding mismatch")
        data = read_json(binding)
        state = binding.parent / "runtime-state"
        if Path(data["state_root"]) != state or digest(Path(data["packet_path"])) != data["packet_sha256"]:
            raise ValueError("genesis state root or packet mismatch")
        row = cls.genesis(binding_sha256, data["packet_sha256"])
        if expected_head != record_digest(row) + ":1":
            raise ValueError("genesis differs from Q's expected initial head")
        # A surviving directory, marker, reservation or lock is never a new execution.
        state.mkdir(mode=0o700, exist_ok=False)
        persist(state / "stop-ledger" / "000001.json", row)
        return cls(state, binding_sha256, expected_head)

    def chain(self) -> list[dict[str, Any]]:
        if self.state.is_symlink() or self.path.is_symlink() or not self.path.is_dir():
            raise ValueError("missing/nonregular execution ledger")
        head_hash, count_text = self.head.split(":")
        count = int(count_text)
        paths = sorted(self.path.iterdir())
        if len(paths) != count or [p.name for p in paths] != [f"{n:06d}.json" for n in range(1, count + 1)]:
            raise ValueError("ledger count, numbering or Q checkpoint differs")
        previous = "0" * 64
        rows: list[dict[str, Any]] = []
        global_stop = False
        stopped_subjects: set[str] = set()
        for sequence, path in enumerate(paths, 1):
            actual = digest(path)
            row = read_json(path)
            if (
                not isinstance(row, dict)
                or set(row) != {"sequence", "previous_sha256", "kind", "binding_sha256", "payload", "artifacts_sha256"}
                or type(row["sequence"]) is not int
                or row["sequence"] != sequence
                or row["previous_sha256"] != previous
                or row["binding_sha256"] != self.binding_hash
                or not isinstance(row["payload"], dict)
                or not isinstance(row["artifacts_sha256"], dict)
                or record_digest(row) != actual
            ):
                raise ValueError("ledger chain or execution identity is inconsistent")
            if sequence == 1:
                if row != self.genesis(self.binding_hash, row["payload"]["packet_sha256"]):
                    raise ValueError("missing/mismatched genesis")
            elif row["kind"] not in {
                "claim",
                "reservation",
                "preflight",
                "complete",
                "subject-stop",
                "subject-hold",
                "dispatch",
                "variant-result",
                "subject-conformance",
                "qualification-complete",
                "global-stop",
            }:
                raise ValueError("unknown ledger transition; no un-stop operation")
            if row["kind"] == "dispatch" and any(r["kind"] == "dispatch" for r in rows):
                raise ValueError("dispatch construction is one-shot")
            if any(r["kind"] == "qualification-complete" for r in rows) and row["kind"] != "global-stop":
                raise ValueError("qualification is terminal; no continuation")
            if global_stop:
                raise ValueError("ledger has an entry after a global terminal stop")
            if row["kind"] in {
                "claim",
                "reservation",
                "preflight",
                "complete",
                "subject-stop",
                "subject-hold",
                "variant-result",
                "subject-conformance",
            }:
                subject = row["payload"]["subject"]
                if subject not in SUBJECTS or subject in stopped_subjects:
                    raise ValueError("unknown or already-terminal ledger subject")
            if row["kind"] == "subject-conformance":
                if set(row["payload"]) != {"subject", "result_path"}:
                    raise ValueError("invalid conformance disposition")
                stopped_subjects.add(row["payload"]["subject"])
            if row["kind"] == "subject-stop":
                if row["payload"]["failure_category"] not in ATTEMPT_CATEGORIES:
                    raise ValueError("unclassified subject stop in ledger")
                stopped_subjects.add(row["payload"]["subject"])
            if row["kind"] == "subject-hold":
                subject = row["payload"]["subject"]
                if (
                    set(row["payload"]) != {"subject", "reason"}
                    or subject not in {"claude-haiku-4-5-20251001", "claude-haiku-5-5"}
                    or row["payload"]["reason"] != "rendering proof unavailable"
                    or any(r["kind"] in {"claim", "reservation"} and r["payload"]["subject"] == subject for r in rows)
                ):
                    raise ValueError("hold is not a pre-execution subject eligibility disposition")
                stopped_subjects.add(subject)
            global_stop = row["kind"] == "global-stop"
            rows.append(row)
            previous = actual
        if previous != head_hash:
            raise ValueError("ledger head differs from Q-custodied checkpoint")
        return rows

    def verify(self) -> list[dict[str, Any]]:
        """Verify ALL expected artifacts, including absent ones and orphan stop evidence."""
        rows = self.chain()
        expected: dict[str, str] = {}
        for row in rows:
            for name, pin in row["artifacts_sha256"].items():
                if name in expected and expected[name] != pin:
                    raise ValueError("conflicting ledger artifact expectation")
                if not Path(name).is_absolute() or not re.fullmatch(r"[0-9a-f]{64}", pin):
                    raise ValueError("invalid ledger artifact pin")
                expected[name] = pin
        for name, pin in expected.items():
            if digest(Path(name)) != pin:
                raise ValueError("missing, unreadable or changed ledger artifact: " + name)
        # Examine every derived stop marker/manifest and reservation, not only extant
        # markers. Expected files above must survive; unexpected files deny admission.
        derived = set()
        for parent in (self.state, *(self.state / m for m in SUBJECTS), self.state.parent):
            for filename in (
                "STOP.json",
                "STOP-MANIFEST.json",
                "BOOTSTRAP-STOP.json",
                "BOOTSTRAP-STOP-MANIFEST.json",
                "HOLD.json",
                "SUBJECT-CONFORMANCE.json",
                "QUALIFICATION.json",
            ):
                path = parent / filename
                if path.exists() or path.is_symlink():
                    derived.add(str(path))
        derived.update(
            str(p)
            for p in self.state.rglob("*")
            if p.name
            in {
                "STOP.json",
                "STOP-MANIFEST.json",
                "BOOTSTRAP-STOP.json",
                "BOOTSTRAP-STOP-MANIFEST.json",
                "HOLD.json",
                "SUBJECT-CONFORMANCE.json",
                "QUALIFICATION.json",
            }
        )
        derived.update(str(p) for p in self.state.glob("*/variant-results/*"))
        reservations = self.state / "reservations"
        if reservations.exists() or reservations.is_symlink():
            if reservations.is_symlink() or not reservations.is_dir():
                raise ValueError("nonregular reservations directory")
            derived.update(str(p) for p in reservations.iterdir())
        if derived - set(expected):
            raise ValueError("stop/reservation evidence has no ledger commitment")
        return rows

    def admit(self, subject: str) -> list[dict[str, Any]]:
        rows = self.verify()
        if any(r["kind"] == "global-stop" for r in rows):
            raise SharedSafetyError("global terminal stop committed in ledger")
        if any(r["kind"] == "qualification-complete" for r in rows):
            raise SharedSafetyError("qualification is resolved; no continuation")
        if any(r["kind"] == "subject-stop" and r["payload"]["subject"] == subject for r in rows):
            raise _SubjectAttemptError("subject terminal stop committed in ledger")
        if any(r["kind"] == "subject-conformance" and r["payload"]["subject"] == subject for r in rows):
            raise SharedSafetyError("qualification subject is terminal for this binding")
        if any(r["kind"] == "subject-hold" and r["payload"]["subject"] == subject for r in rows):
            raise SharedSafetyError("subject eligibility hold is terminal; no re-invocation")
        return rows

    def append(self, kind: str, payload: dict[str, Any], artifacts: dict[str, str]) -> None:
        if kind not in {
            "claim",
            "reservation",
            "preflight",
            "complete",
            "subject-stop",
            "subject-hold",
            "dispatch",
            "variant-result",
            "subject-conformance",
            "qualification-complete",
            "global-stop",
        }:
            raise ValueError("unknown ledger transition; reset/un-stop prohibited")
        try:
            rows = self.chain()
        except BaseException:
            if kind != "global-stop":
                raise
            # Seal a refusal against Q's trusted expected prefix even if that prefix
            # is now missing/corrupt. Do NOT repair it. The consumed checkpoint can
            # never match an earlier valid copy; restoring the prefix with this seal
            # still leaves a global terminal entry. A conflicting append is terminal.
            sequence = int(self.head.split(":")[1]) + 1
            payload = {**payload, "chain_unverifiable": True}
        else:
            if any(r["kind"] == "global-stop" for r in rows):
                raise SharedSafetyError("global terminal ledger cannot advance")
            if kind != "global-stop" and (
                any(r["kind"] == "qualification-complete" for r in rows)
                or any(
                    r["kind"] in {"subject-stop", "subject-hold", "subject-conformance"}
                    and r["payload"]["subject"] == payload.get("subject")
                    for r in rows
                )
            ):
                raise SharedSafetyError("terminal disposition cannot append another transition")
            sequence = len(rows) + 1
        row = {
            "sequence": sequence,
            "previous_sha256": self.head.split(":")[0],
            "kind": kind,
            "binding_sha256": self.binding_hash,
            "payload": payload,
            "artifacts_sha256": artifacts,
        }
        # A failed/uncertain append consumes the proposed checkpoint too. Never emit
        # the old head as resumable after a failed write; Q must retain the refusal.
        self.head = record_digest(row) + ":" + str(sequence)
        persist(self.path / f"{sequence:06d}.json", row)

    def commit_artifact(self, kind: str, payload: dict[str, Any], path: Path, value: Any) -> None:
        self.append(kind, payload, {str(path): record_digest(value)})
        persist(path, value)

    def commit_stop(self, marker: Path, record: dict[str, Any], manifest: Path, inventory: dict[str, Any]) -> None:
        inventory["files_sha256"][str(marker)] = record_digest(record)
        self.append(
            "global-stop" if record["shared"] else "subject-stop",
            {"subject": record.get("subject"), "failure_category": record["failure_category"]},
            {str(marker): record_digest(record), str(manifest): record_digest(inventory)},
        )
        persist(marker, record)
        persist(manifest, inventory)


def checkpoint_status(rows: list[dict[str, Any]], code: int, subject: str | None) -> str:
    """Shared launcher/supervisor disposition; operational success never means qualification PASS."""
    if any(r["kind"] == "global-stop" for r in rows):
        return "GLOBAL_STOP"
    if any(r["kind"] == "qualification-complete" for r in rows):
        return "QUALIFICATION_RESOLVED" if code == 0 else "GLOBAL_REFUSAL"
    if any(r["kind"] == "subject-conformance" and r["payload"]["subject"] == subject for r in rows):
        return "SUBJECT_CONFORMANCE_FAIL" if code == 0 else "GLOBAL_REFUSAL"
    # Only this subject's own stop, committed by this failing invocation as the final
    # row, is subject-scoped. A peer's stop never relabels another subject's outcome.
    if code != 0 and rows[-1]["kind"] == "subject-stop" and rows[-1]["payload"]["subject"] == subject:
        return "SUBJECT_STOP"
    if code != 0 and rows[-1]["kind"] == "subject-hold" and rows[-1]["payload"]["subject"] == subject:
        return "SUBJECT_HELD"
    return "OPEN" if code == 0 else "GLOBAL_REFUSAL"


def git_bytes(root: Path, *argv: str) -> bytes:
    """Keep all child startup/cleanup in the existing bounded process adapter."""
    result = run_bounded(
        ["git", *argv],
        stdin=b"",
        cwd=root,
        env={"PATH": os.defpath, "GIT_PAGER": "cat", "PAGER": "cat"},
        timeout=15,
        max_stdout=8_000_000,
        max_stderr=8_000,
    )
    if result.returncode != 0 or result.failure is not None:
        raise ValueError("Git metadata read failed or is incomplete")
    return result.stdout


def git(root: Path, *argv: str) -> str:
    return git_bytes(root, *argv).decode("utf-8").strip()


P = ParamSpec("P")
T = TypeVar("T")
ATTEMPT_CATEGORIES = frozenset({"authentication", "permissions", "transport", "quota", "model_rejection", "uncertain"})


class _SubjectAttemptError(SealedAttemptError):
    """Only a durably evidenced native outcome can take the subject-only exit."""


class _SealedSharedSafetyError(SharedSafetyError, SealedAttemptError):
    """A shared stop whose inventory must stay unchanged."""


class LedgerBootstrapError(SharedSafetyError):
    """Carry the consumed checkpoint even if construction did not return a guard."""

    def __init__(self, head: str | None) -> None:
        super().__init__("global supervision bootstrap stop")
        self.ledger_head = head


def supervised(method: Callable[P, T]) -> Callable[P, T]:
    """Default-global exception boundary, including interrupts and unexpected errors."""

    @wraps(method)
    def boundary(*args: P.args, **kwargs: P.kwargs) -> T:
        guard = args[0]
        assert isinstance(guard, Supervisor)
        try:
            return method(*args, **kwargs)
        except BaseException as exc:
            guard.failed_attempt(exc)
            raise  # failed_attempt always raises

    return boundary


def bootstrap_stop(binding: Path, exc: BaseException, expected: str | None = None, expected_head: str = "") -> None:
    """Retain bootstrap failures in the same ledger whenever its chain is writable."""
    path = binding.parent / "BOOTSTRAP-STOP.json"
    manifest = binding.parent / "BOOTSTRAP-STOP-MANIFEST.json"
    record = {
        "shared": True,
        "failure_category": "shared_safety",
        "binding": str(binding),
        "cause": f"supervision bootstrap failed: {type(exc).__name__}",
        "utc": datetime.now(UTC).isoformat(),
    }
    inventory: dict[str, Any] = {
        "status": "STOP_INCOMPLETE",
        "files_sha256": {},
        "expected_files_sha256": {str(binding): expected},
        "evidence_observations": {
            str(binding): {"expected_sha256": expected, "state": "unverifiable", "error": type(exc).__name__}
        },
    }
    ledger = None
    try:
        ledger = StopLedger(binding.parent / "runtime-state", expected or "", expected_head)
        ledger.commit_stop(path, record, manifest, inventory)
    except BaseException:
        # Never repair or initialize a failed chain. Orphan refusal artifacts deny
        # admission too; Q must retain a non-emitting/invalid-head exit as terminal.
        if not path.exists():
            persist(path, record)
        if not manifest.exists():
            inventory["files_sha256"][str(path)] = digest(path)
            persist(manifest, inventory)
    raise LedgerBootstrapError(ledger.head if ledger else None) from exc


class Supervisor:
    """One invocation, with durable subject claims and a shared reservation ledger."""

    def __init__(
        self,
        binding: Path,
        binding_sha256: str,
        subject: str,
        authorizations: Path,
        authorizations_sha256: str,
        expected_head: str,
        *,
        mode: str = "run",
    ) -> None:
        try:
            self.binding_path, self.binding_hash = binding, binding_sha256
            self.auth_path, self.auth_hash = authorizations, authorizations_sha256
            self.invocation_head = expected_head
            self.mode = mode
            self._lock_depth = 0
            self.state = binding.parent / "runtime-state"
            self.ledger = StopLedger(self.state, binding_sha256, expected_head)
            if digest(binding) != binding_sha256:
                raise ValueError("execution binding changed")
            self.data = read_json(binding)
            self.subject = subject
            self.spec = self.data["subjects"][subject]
            self.root = Path(self.data["source"]["cwd"])
            if Path(self.data["state_root"]) != self.state:
                raise ValueError("state root must be binding's runtime-state sibling")
            self.own = self.state / subject
            self.output = Path(self.spec["output_root"]) / "smoke"
            self.pending: int | None = None
            self.event: str | None = None
            self.current = "canary"
            self.phase = 0
            self.receipts: list[dict[str, Any]] = []
            self.frozen: dict[str, str] = {}
            self.completed: set[str] = set()
            self.started = False
            self.claimed = False
            self.terms: Sequence[str] = ()
            self.conformance_terminal: SubjectConformanceTerminal | None = None
            self.subject_failure: _SubjectAttemptError | None = None
            self.subject_stop_pins: dict[str, str] = {}
        except BaseException as exc:
            bootstrap_stop(binding, exc, binding_sha256, expected_head)

    @supervised
    def _structure(self) -> None:
        if self.subject not in SUBJECTS or set(self.data["subjects"]) != set(SUBJECTS):
            raise ValueError("exact three subjects required; no aliases")
        if any(type(v) is not int for k, v in self.data["budgets"].items() if k != "transfer"):
            raise ValueError("integer budget bounds required")
        if self.data["budgets"] != {
            "historical_start": 3357,
            "expected_each": 10,
            "hard_each": 14,
            "hard_new_total": 42,
            "transfer": False,
        }:
            raise ValueError("budget binding differs from reviewed bounds")
        contract = self.data.get("qualification_contract")
        if contract is not None:
            if set(contract) != {*CONTRACT, "operator_decision", "containment"} or any(
                type(contract[k]) is not type(v) or contract[k] != v for k, v in CONTRACT.items()
            ):
                raise ValueError("unreviewed qualification contract")
            ref = contract["operator_decision"]
            pins = {**self.data["files_sha256"], **self.data.get("additional_files_sha256", {})}
            if (
                set(ref) != {"path", "sha256"}
                or pins.get(ref["path"]) != ref["sha256"]
                or digest(Path(ref["path"])) != ref["sha256"]
                or read_json(Path(ref["path"]))["decision_id"] != "OPERATOR-DECISIONS-20261015-l"
                or read_json(Path(self.data["packet_path"])).get("qualification_contract") != contract
            ):
                raise ValueError("qualification authorization differs from frozen packet")
            from ..lint import load_lint_config

            containment = contract["containment"]
            if set(containment) != {"lint", "deny_list"}:
                raise ValueError("exact containment inputs required")
            for source in containment.values():
                if (
                    set(source) != {"path", "sha256"}
                    or pins.get(source["path"]) != source["sha256"]
                    or digest(Path(source["path"])) != source["sha256"]
                ):
                    raise ValueError("containment input drift")
            self.terms = load_lint_config(
                Path(containment["lint"]["path"]),
                Path(containment["deny_list"]["path"]),
            ).deny_terms
        holds = self.data.get("subject_holds", {})
        packet = read_json(Path(self.data["packet_path"]))
        if (
            not isinstance(holds, dict)
            or packet.get("subject_holds", {}) != holds
            or holds
            and set(holds) != {"claude-haiku-4-5-20251001", "claude-haiku-5-5"}
        ):
            raise ValueError("unreviewed subject eligibility binding")
        pins = {**self.data["files_sha256"], **self.data.get("additional_files_sha256", {})}
        for hold in holds.values():
            if (
                not isinstance(hold, dict)
                or set(hold) != {"reason", "evidence", "scope_basis"}
                or hold["reason"] != "rendering proof unavailable"
                or hold["scope_basis"] != "pre_execution_protocol_eligibility"
                or set(hold["evidence"]) != {"path", "sha256"}
                or pins.get(hold["evidence"]["path"]) != hold["evidence"]["sha256"]
                or digest(Path(hold["evidence"]["path"])) != hold["evidence"]["sha256"]
            ):
                raise ValueError("subject eligibility reason/evidence differs")
        if not self.data.get("executor") or not self.data.get("controller"):
            raise ValueError("exact executor/controller binding required")
        if self.data["retry"] is not False or self.data["full_run"] is not False:
            raise ValueError("retry/full prohibited")
        for model, spec in self.data["subjects"].items():
            effort, protocol, service = SUBJECTS[model]
            options = (
                {"effort_status": "unsupported", "thinking": "disabled"}
                if effort == "unsupported"
                else {"reasoning_effort": effort}
            )
            if (
                spec["model"] != model
                or spec["effort"] != effort
                or spec["protocol"] != protocol
                or spec["service"] != service
                or spec["options"] != options
            ):
                raise ValueError("subject/options substitution")
            if spec["expected_calls"] != 10 or spec["hard_calls"] != 14:
                raise ValueError("per-subject budget substitution")
            if len(spec["variants"]) != 4 or sum(v["phases"] for v in spec["variants"].values()) != 9:
                raise ValueError("only the frozen four smoke variants are supported")
            packet = read_json(Path(self.data["packet_path"]))
            original = next(s for s in packet["subjects"] if s["model"] == model)
            if (
                spec["output_root"] != original["runtime_out"]
                or spec["driver_argv"] != original["driver_argv_for_Q_only"]
            ):
                raise ValueError("output root or driver arguments differ from frozen packet")
            shape = original["shape_bindings"]["a-lossless"]
            expected = {
                c["probe_input_digest"]: {
                    "probe": c["probe"],
                    "variant": c["variant"],
                    "phases": c["native_user_phases"],
                    "packet_sha256": shape["packet_sha256"],
                    "capture_relative": "trials/a-lossless__"
                    + model
                    + "/captures/"
                    + c["probe"]
                    + "__"
                    + c["variant"]
                    + "__r1.json",
                }
                for c in shape["smoke_cases"]
            }
            # Capture filenames are defined by the existing capture codec, not hand-written aliases.
            from .capture import capture_name

            for item in expected.values():
                item["capture_relative"] = (
                    "trials/a-lossless__"
                    + model
                    + "/captures/"
                    + capture_name(str(item["probe"]), str(item["variant"]), 1)
                )
            if spec["variants"] != expected:
                raise ValueError("logical variant/packet bindings differ from frozen packet")
            if not Path(spec["output_root"]).is_absolute():
                raise ValueError("absolute output root required")
        if len({s["output_root"] for s in self.data["subjects"].values()}) != 3:
            raise ValueError("output roots overlap")

    @contextmanager
    def locked(self) -> Iterator[None]:
        if self._lock_depth:
            yield
            return
        self.state.mkdir(parents=True, exist_ok=True, mode=0o700)
        with (self.state / "aggregate.lock").open("a") as lock:
            os.chmod(lock.name, 0o600)
            fcntl.flock(lock, fcntl.LOCK_EX)
            self._lock_depth += 1
            try:
                yield
            finally:
                self._lock_depth -= 1
                fcntl.flock(lock, fcntl.LOCK_UN)

    def evidence_manifest(self) -> dict[str, Any]:
        """Retain expectations even when evidence can no longer be read or found."""
        expected = {
            **self.data["files_sha256"],
            **self.data.get("additional_files_sha256", {}),
            str(self.binding_path): self.binding_hash,
            **({str(self.auth_path): self.auth_hash} if self.auth_hash else {}),
            **self.frozen,
        }
        inventory_errors = []
        try:
            for row in self.ledger.chain():
                expected.update(row["artifacts_sha256"])
        except BaseException as exc:
            inventory_errors.append({"path": str(self.ledger.path), "error": type(exc).__name__})
        paths = set(expected)
        for root in (Path(self.spec["output_root"]), self.state):
            try:
                paths.update(str(p) for p in root.rglob("*") if not p.is_dir() or p.is_symlink())
            except BaseException as exc:
                inventory_errors.append({"path": str(root), "error": type(exc).__name__})
        observations = {}
        files = {}
        for name in sorted(paths):
            path = Path(name)
            observation: dict[str, Any] = {"expected_sha256": expected.get(name)}
            try:
                if path.is_symlink():
                    observation["state"] = "nonregular"
                elif not path.exists():
                    observation["state"] = "missing"
                elif not path.is_file():
                    observation["state"] = "nonregular"
                else:
                    actual = digest(path)
                    files[name] = actual
                    observation.update(
                        observed_sha256=actual,
                        state="changed" if name in expected and expected[name] != actual else "present",
                    )
            except BaseException as exc:
                observation.update(state="unreadable", error=type(exc).__name__)
            observations[name] = observation
        return {
            "status": "STOP_INCOMPLETE",
            "files_sha256": files,
            "expected_files_sha256": expected,
            "evidence_observations": observations,
            "inventory_errors": inventory_errors,
            "raw_counters": "Reservations include empty/uncertain attempts; never discounted",
        }

    def stop(
        self,
        reason: str,
        *,
        shared: bool = True,
        failure_category: str | None = None,
        attempt_evidence: Path | None = None,
    ) -> None:
        """Global by default; subject scope requires an explicit durable native result."""
        try:
            existing = self.ledger.chain()
        except BaseException:
            existing = []  # cannot repair; persist only additional global refusal evidence
        if any(r["kind"] == "global-stop" for r in existing):
            raise _SealedSharedSafetyError(reason)  # never recreate/rewrite earlier terminal artifacts
        manifest_data = None
        if not shared:
            manifest_data = self.evidence_manifest()
            valid = (
                failure_category in ATTEMPT_CATEGORIES
                and self.pending is not None
                and self.started
                and self.event is not None
                and attempt_evidence == self.own / "results" / f"{self.pending:04d}.json"
                and str(attempt_evidence) in self.frozen
                and not manifest_data["inventory_errors"]
                and all(o["state"] == "present" for o in manifest_data["evidence_observations"].values())
            )
            if not valid:
                shared, failure_category = True, "shared_safety"
        path = (self.state if shared else self.own) / "STOP.json"
        record = {
            "subject": self.subject,
            "cause": reason,
            "failure_category": failure_category or "shared_safety",
            "variant": self.current,
            "shared": shared,
            "scope_basis": "shared_or_unclassified" if shared else "native_attempt_result",
            "attempt_evidence": str(attempt_evidence) if not shared else None,
            "pending_reservation": self.pending,
            "utc": datetime.now(UTC).isoformat(),
        }
        manifest = (self.state if shared else self.own) / "STOP-MANIFEST.json"
        if manifest_data is None:
            try:
                manifest_data = self.evidence_manifest()
            except BaseException as exc:
                manifest_data = {
                    "status": "STOP_INCOMPLETE",
                    "files_sha256": {},
                    "expected_files_sha256": dict(self.frozen),
                    "evidence_observations": {
                        name: {"expected_sha256": pin, "state": "unverifiable"} for name, pin in self.frozen.items()
                    },
                    "inventory_errors": [{"error": type(exc).__name__}],
                }
        try:
            with self.locked():
                self.ledger.commit_stop(path, record, manifest, manifest_data)
        except BaseException as exc:
            if not shared:
                self.stop("subject stop could not be committed to ledger")
            # The chain is never repaired. Even an orphan refusal artifact blocks
            # admission. A failed append also consumes its proposed Q checkpoint.
            if not path.exists():
                persist(path, record)
            if not manifest.exists():
                manifest_data["files_sha256"][str(path)] = digest(path)
                persist(manifest, manifest_data)
            raise _SealedSharedSafetyError("global ledger stop or uncommittable refusal") from exc
        if not shared:
            self.subject_stop_pins = {str(path): digest(path), str(manifest): digest(manifest)}
            self.subject_failure = _SubjectAttemptError(reason)
            raise self.subject_failure
        raise _SealedSharedSafetyError(reason)

    def _retain_subject_failure(self) -> None:
        """The driver may have converted a known native exception into an abort summary."""
        if self.subject_failure is not None:
            self.ledger.verify()
            if any(digest(Path(p)) != pin for p, pin in self.subject_stop_pins.items()):
                raise ValueError("subject stop changed")
            for name, expected in self.frozen.items():
                if digest(Path(name)) != expected:
                    raise ValueError("subject failure evidence changed")
            raise self.subject_failure

    @supervised
    def retain_subject_failure(self) -> None:
        self._retain_subject_failure()

    def failed_attempt(self, exc: BaseException) -> None:
        """No generic exception is evidence of a subject-scoped provider failure."""
        try:
            rows = self.ledger.chain()
        except BaseException:
            self.stop("ledger chain failed verification")
            raise  # stop always raises
        if any(r["kind"] == "global-stop" for r in rows):
            try:
                self.ledger.verify()
            except BaseException:
                if isinstance(exc, SharedSafetyError):
                    raise exc
                raise SharedSafetyError("global ledger stop; derived evidence inconsistent") from exc
            if isinstance(exc, SharedSafetyError):
                raise exc
            raise SharedSafetyError("global terminal ledger retained") from exc
        try:
            self.ledger.verify()
        except BaseException:
            self.stop("ledger/derived evidence failed verification")
            raise
        if exc is self.conformance_terminal and isinstance(exc, SubjectConformanceTerminal):
            try:
                self.verify_conformance()
            except BaseException as verification_error:
                self.stop(f"conformance evidence failed verification: {type(verification_error).__name__}")
            raise exc
        if exc is self.subject_failure and isinstance(exc, _SubjectAttemptError):
            try:
                self._retain_subject_failure()
            except _SubjectAttemptError:
                raise
            except BaseException:
                pass  # broken local outcome evidence is a shared integrity failure
        self.stop(f"supervision failed closed: {type(exc).__name__}: {exc}")

    @supervised
    def verify_provider_terminal(self) -> None:
        """The same evidence predicate for current and previously stopped providers."""
        rows = self.ledger.verify()
        stopped = read_json(self.own / "STOP.json")
        manifest = read_json(self.own / "STOP-MANIFEST.json")
        evidence = stopped.get("attempt_evidence")
        terminals = [r for r in rows if r["kind"] == "subject-stop" and r["payload"]["subject"] == self.subject]
        if (
            len(terminals) != 1
            or stopped.get("subject") != self.subject
            or stopped.get("shared") is not False
            or stopped.get("scope_basis") != "native_attempt_result"
            or stopped.get("failure_category") not in ATTEMPT_CATEGORIES
            or ("qualification_contract" in self.data and stopped["failure_category"] == "uncertain")
            or terminals[0]["payload"]["failure_category"] != stopped["failure_category"]
            or evidence not in manifest["files_sha256"]
            or evidence != str(self.own / "results" / f"{stopped['pending_reservation']:04d}.json")
            or manifest.get("inventory_errors")
            or any(o["state"] != "present" for o in manifest["evidence_observations"].values())
        ):
            raise ValueError("STOP is not an evidenced subject attempt failure")
        for name, expected in {**manifest["expected_files_sha256"], **manifest["files_sha256"]}.items():
            if digest(Path(name)) != expected:
                raise ValueError("earlier provider terminal evidence changed")
            self.frozen[name] = expected
        result = read_json(Path(evidence))
        reservation = read_json(self.state / "reservations" / f"{stopped['pending_reservation']:04d}.json")
        if (
            result["failure_category"] != stopped["failure_category"]
            or result["reservation"] != reservation["number"]
            or result["variant"] != reservation["variant"]
            or reservation["subject"] != self.subject
            or reservation["binding_sha256"] != self.binding_hash
        ):
            raise ValueError("provider terminal result/reservation differs")
        attempt = read_json(self.own / "attempts" / f"{reservation['number']:04d}.json")
        event = self.output / "events" / attempt["event"]
        raw = event.read_bytes()
        process = read_json(event.with_suffix(".process.json"))
        stderr_path = event.with_suffix(".stderr.txt")
        stderr = stderr_path.read_bytes() if stderr_path.is_file() else b""
        if (
            hashlib.sha256(raw).hexdigest() != result["stdout_sha256"]
            or hashlib.sha256(stderr).hexdigest() != result["stderr_sha256"]
            or len(stderr) != process["stderr_bytes"]
            or process["failure"] != result["bounded_failure"]
        ):
            raise ValueError("provider terminal native evidence differs")
        self.require_complete_native_evidence(self.native_events(raw), process["failure"])

    @supervised
    def finish_provider_terminal(self, exc: BaseException) -> int:
        """Resolve only a verified exact provider terminal; all other exceptions stay global."""
        try:
            self.failed_attempt(exc)
        except _SubjectAttemptError as retained:
            if retained is not self.subject_failure:
                raise ValueError("provider terminal exception identity differs")
        self.verify_provider_terminal()
        self.shared_evidence()
        self.resolve_qualification()
        return 0 if any(r["kind"] == "qualification-complete" for r in self.ledger.verify()) else 1

    @supervised
    def native_events(self, raw: bytes) -> Events:
        if self.spec["protocol"] == "claude-native-session-v1":
            from .claude_events import parse
            from .claude_session import subject

            parsed = parse(raw, contract=subject(self.subject, self.spec["effort"]).contract)
            # Scan the wire rows separately from local parser diagnostics.
            return replace(parsed.events, unread=parsed.raw_rows)
        return parse_events(raw)

    @supervised
    def inspect_disclosure(self, events: Events, stderr: bytes = b"") -> None:
        if inspect_process_output(events, stderr, self.terms, {}).stop:
            self.stop("native disclosure safety stop", shared=True, failure_category="shared_safety")

    @supervised
    def require_complete_native_evidence(self, events: Events, bounded_failure: str | None) -> None:
        """Error traces need complete action evidence, even without a successful turn."""
        if bounded_failure in {FAIL_STDOUT_LIMIT, FAIL_STDERR_LIMIT}:
            self.stop("truncated native attempt evidence")
        if events.malformed:
            self.stop("malformed native attempt evidence")
        if events.unfinished:
            self.stop("unfinished native action evidence")

    @supervised
    def process_result(
        self, result: ProcessResult, *, disclosure_refused: bool = False, local_failure: str | None = None
    ) -> None:
        """Bind durable output and give any independent disclosure refusal priority over provider status."""
        if self.pending is None or not self.started or self.event is None:
            self.stop("native result lacks counted started attempt")
        # Register expectations before any read/parser can fail or evidence can disappear.
        event = self.output / "events" / str(self.event)
        expected_raw = hashlib.sha256(result.stdout).hexdigest()
        if str(event) in self.frozen and self.frozen[str(event)] != expected_raw:
            raise ValueError("conflicting native result expectation")
        self.frozen[str(event)] = expected_raw
        if digest(event) != expected_raw:
            raise ValueError("native result differs from durable raw evidence")
        metadata = event.with_suffix(".process.json")
        self.frozen[str(metadata)] = digest(metadata)
        stderr_path = event.with_suffix(".stderr.txt")
        if result.stderr:
            self.frozen[str(stderr_path)] = hashlib.sha256(result.stderr).hexdigest()
            if digest(stderr_path) != self.frozen[str(stderr_path)]:
                raise ValueError("native diagnostics differ from durable stderr")
        transcript_path = self.output / "transcripts" / f"{event.stem}.transcript.jsonl"
        transcript = b""
        if os.path.lexists(transcript_path):
            self.frozen[str(transcript_path)] = digest(transcript_path)
            transcript = transcript_path.read_bytes()
            if hashlib.sha256(transcript).hexdigest() != self.frozen[str(transcript_path)]:
                raise ValueError("native disclosure transcript changed before classification")
        # A caller's local-only observations can also require the shared stop.
        if disclosure_refused:
            self.stop("native disclosure safety stop", shared=True, failure_category="shared_safety")
        if local_failure is None:
            events = self.native_events(result.stdout)
        else:
            text = result.stdout.decode("utf-8", errors="replace")
            events = Events(
                unread=tuple(line for line in text.split("\n") if line),
                inspection_refused=text.encode("utf-8") != result.stdout,
            )
        if inspect_process_output(events, result.stderr, self.terms, {}, transcript=transcript).stop:
            self.stop("native disclosure safety stop", shared=True, failure_category="shared_safety")
        if local_failure is not None:
            self.stop(local_failure, shared=True)
        self.require_complete_native_evidence(events, result.failure)
        category = attempt_failure(result)
        path = self.own / "results" / f"{self.pending:04d}.json"
        persist(
            path,
            {
                "reservation": self.pending,
                "variant": self.current,
                "failure_category": category,
                "returncode": result.returncode,
                "bounded_failure": result.failure,
                "stdout_sha256": hashlib.sha256(result.stdout).hexdigest(),
                "stderr_sha256": hashlib.sha256(result.stderr).hexdigest(),
            },
        )
        self.frozen[str(path)] = digest(path)
        if category is not None:
            if category == "uncertain" and "qualification_contract" in self.data:
                self.stop("unresolved native attempt outcome", failure_category="shared_safety")
            if self.spec["protocol"] == "claude-native-session-v1":
                from .claude_events import parse
                from .claude_session import subject

                parsed = parse(result.stdout, contract=subject(self.subject, self.spec["effort"]).contract)
                rows = [json.loads(line) for line in result.stdout.splitlines()]
                error_only = bool(rows) and all(
                    isinstance(row, dict)
                    and (
                        row.get("type") == "error"
                        or (row.get("type") == "result" and row.get("is_error") is True)
                        or (row.get("type") == "assistant" and bool(row.get("error")))
                    )
                    for row in rows
                )
                if parsed.events.unread and not error_only and parsed.events.unread[-1] != "phase failed":
                    self.stop("unclassified Claude failure evidence")
            elif any(json.loads(row).get("type") != "thread.failed" for row in events.unread):
                self.stop("unclassified Codex failure evidence")
            self.stop(
                f"native attempt failed ({category})", shared=False, failure_category=category, attempt_evidence=path
            )

    @supervised
    def canary_result(self, record: Mapping[str, Any]) -> None:
        """One existing counted native canary is the subject's initial availability gate."""
        if record.get("ok") is False and record.get("leaks"):
            self.stop("canary safety check failed", shared=True, failure_category="shared_safety")
        if record.get("ok") is not True:
            self.stop("canary failed or uncertain; no smoke permitted")
        if (
            len(self.receipts) != 1
            or self.receipts[0]["variant"] != "canary"
            or self.receipts[0]["final"] is not True
            or self.pending is not None
            or record.get("events_file") != self.receipts[0]["proof"]["events_file"]
        ):
            self.stop("canary is uncertain; no smoke permitted")
        path = self.output / "canary.json"
        if read_json(path) != record:
            self.stop("canary record differs from observed result", shared=True)
        marker = self.own / "CANARY-PASS.json"
        persist(
            marker,
            {
                "status": "PASS",
                "availability": "PASS_EXISTING_BUDGETED_CANARY_ONLY",
                "canary_sha256": digest(path),
                "reservation": self.receipts[0]["reservation"],
            },
        )
        self.frozen[str(marker)] = digest(marker)
        self.check()

    @supervised
    def source_checks(self) -> None:
        if any(
            (self.binding_path.parent / p).exists() for p in ("BOOTSTRAP-STOP.json", "BOOTSTRAP-STOP-MANIFEST.json")
        ):
            self.stop("shared bootstrap terminal stop")
        source = self.data["source"]
        observed_argv = list(sys.orig_argv)
        contract = self.data["invocation_contract"]
        expected_environment: dict[str, str | None] = dict(supervisor_environment(self.root))
        expected_environment.update(PYTHONHOME=None, PYTHONPATH=None, PYTHONEXECUTABLE=None, __PYVENV_LAUNCHER__=None)
        expected_argv = self.spec["preflight_argv" if self.mode == "preflight" else "argv"]
        actual_environment = observed_supervisor_environment()
        mismatches = [
            "env." + key for key in expected_environment if actual_environment[key] != expected_environment[key]
        ]
        if contract["environment"] != supervisor_environment(self.root):
            mismatches.append("frozen_environment")
        if contract["launch_python"] != expected_argv[0]:
            mismatches.append("launch_alias")
        if not observed_argv or observed_argv[0] != contract["python_orig_argv0"]:
            mismatches.append("runtime_argv0")
        elif digest(Path(observed_argv[0]).resolve()) != contract["python_orig_argv0_sha256"]:
            mismatches.append("runtime_binary_hash")
        if str(Path(expected_argv[0]).resolve()) != self.data["python_resolved"]:
            mismatches.append("launch_realpath")
        if mismatches:
            self.stop("supervisor invocation mismatch: " + ",".join(mismatches))
        # CPython may exec a framework binary. Normalize only the observed,
        # hash-pinned runtime argv[0] back to the reviewed launch alias.
        observed_argv[0] = expected_argv[0]
        if observed_argv.count("--expected-ledger-head") != 1:
            self.stop("Q ledger checkpoint argument required")
        offset = observed_argv.index("--expected-ledger-head") + 1
        if observed_argv[offset] != self.invocation_head:
            self.stop("Q ledger checkpoint differs from invocation")
        observed_argv[offset] = "<Q_LEDGER_HEAD>"
        if observed_argv.count("--binding-sha256") != 1:
            self.stop("Q binding hash argument required")
        offset = observed_argv.index("--binding-sha256") + 1
        if observed_argv[offset] != self.binding_hash:
            self.stop("Q binding hash differs from invocation")
        observed_argv[offset] = "<BINDING_SHA256>"
        expected_argv = self.spec["preflight_argv" if self.mode == "preflight" else "argv"]
        differences = {
            "cwd": Path.cwd() != self.root,
            "argv_body": observed_argv != expected_argv,
            "interpreter_realpath": str(Path(sys.executable).resolve()) != self.data["python_resolved"],
        }
        if any(differences.values()):
            self.stop(
                "supervisor invocation mismatch: " + ",".join(key for key, changed in differences.items() if changed)
            )
        if (
            digest(Path(self.data["packet_path"])) != self.data["packet_sha256"]
            or digest(Path(self.data["manifest_path"])) != self.data["manifest_sha256"]
        ):
            self.stop("packet/manifest drift", shared=True)
        if (
            digest(self.binding_path) != self.binding_hash
            or (self.mode != "preflight" and digest(self.auth_path) != self.auth_hash)
            or git(self.root, "rev-parse", "HEAD") != source["head"]
            or git(self.root, "rev-parse", "HEAD^{tree}") != source["tree"]
            or git(self.root, "status", "--porcelain", "--untracked-files=all")
        ):
            self.stop("source/binding/authorization drift", shared=True)
        manifest = read_json(Path(self.data["manifest_path"]))
        if manifest["files_sha256"] != self.data["files_sha256"]:
            self.stop("manifest pin set differs", shared=True)
        for name, expected in self.data.get("symlink_inputs", {}).items():
            path = Path(name)
            if not path.is_symlink() or str(path.resolve()) != expected:
                self.stop("frozen binary link changed", shared=True)
        for entry in self.data.get("git_inputs", []):
            content = git_bytes(self.root, "show", entry["object"])
            if hashlib.sha256(content).hexdigest() != entry["sha256"]:
                self.stop("historical Git input drift", shared=True)
        pins = {**self.data["files_sha256"], **self.data.get("additional_files_sha256", {})}
        for name, expected in pins.items():
            if digest(Path(name)) != expected:
                self.stop("frozen input drift: " + name, shared=True)
        # Require source coverage, rather than trusting an accidentally incomplete manifest.
        tracked = git(self.root, "ls-files", "sapho", "instructions", "tests/sapho").splitlines()
        if any(str(self.root / p) not in self.data["files_sha256"] for p in tracked):
            self.stop("source pin manifest is incomplete", shared=True)
        if self.mode == "preflight":
            return  # FREE metadata binds inputs; it cannot dispatch a native model.
        auth = read_json(self.auth_path)
        if set(auth) != {"source", "packet", "execution-binding", "Q-dispatch"}:
            self.stop("complete detached approvals and Q dispatch required")
        try:
            validate_approvals(self.data, self.binding_hash, auth, datetime.now(UTC))
        except ValueError as exc:
            self.stop(str(exc), shared=True)
        if "Q_dispatch_inputs" in self.data:
            dispatches = [r for r in self.ledger.verify() if r["kind"] == "dispatch"]
            if len(dispatches) != 1 or dispatches[0]["payload"] != {"authorizations_path": str(self.auth_path)}:
                self.stop("one owner-tested dispatch construction required")
        if self.subject in self.data.get("subject_holds", {}):
            return  # common checks passed; a held provider will never start or need native metadata
        preflights = [
            r for r in self.ledger.verify() if r["kind"] == "preflight" and r["payload"]["subject"] == self.subject
        ]
        if len(preflights) != 1:
            self.stop("one committed actual FREE preflight required")
        actual = read_json(Path(preflights[0]["payload"]["path"]))
        if (
            actual["status"] != "PASS"
            or actual["charged_calls"] != 0
            or actual["packet_sha256"] != self.data["packet_sha256"]
            or actual["source_head"] != source["head"]
            or actual["source_tree"] != source["tree"]
            or value_digest(actual["settings"]) != value_digest(self.spec["preflight"]["settings"])
            or actual["input_fingerprint"] != self.spec["preflight"]["input_fingerprint"]
        ):
            self.stop("actual FREE preflight differs from bound settings/source")

    @supervised
    def carried_counts(self) -> tuple[int, int]:
        """Spent predecessor attempts survive a fresh binding; never import its runtime state."""
        if "carried_executions" in self.data:
            return self.carried_execution_counts()
        rows = self.data.get("carried_attempts", [])
        packet = read_json(Path(self.data["packet_path"]))
        if not isinstance(rows, list) or packet.get("carried_attempts", []) != rows:
            raise ValueError("carried attempt binding differs from packet")
        pins = {**self.data["files_sha256"], **self.data.get("additional_files_sha256", {})}
        seen: set[tuple[str, int]] = set()
        subjects = dict.fromkeys(SUBJECTS, 0)
        for row in rows:
            if not isinstance(row, dict) or set(row) != {"subject", "reservation", "result", "event", "stop"}:
                raise ValueError("malformed carried attempt")
            model = row["subject"]
            if model not in subjects:
                raise ValueError("carried subject substitution")
            for key in ("reservation", "result", "event", "stop"):
                ref = row[key]
                if (
                    not isinstance(ref, dict)
                    or set(ref) != {"path", "sha256"}
                    or pins.get(ref["path"]) != ref["sha256"]
                    or digest(Path(ref["path"])) != ref["sha256"]
                ):
                    raise ValueError("carried evidence missing or changed")
            reservation = read_json(Path(row["reservation"]["path"]))
            result = read_json(Path(row["result"]["path"]))
            stop = read_json(Path(row["stop"]["path"]))
            number = reservation["number"]
            identity = (reservation["binding_sha256"], number)
            if (
                type(number) is not int
                or number < 1
                or identity in seen
                or reservation["subject"] != model
                or reservation["variant"] != "canary"
                or result["reservation"] != number
                or result["variant"] != "canary"
                or result["stdout_sha256"] != row["event"]["sha256"]
                or stop["subject"] != model
                or stop["pending_reservation"] != number
                or stop["shared"] is not True
                or stop["failure_category"] != "shared_safety"
            ):
                raise ValueError("uncertain or duplicate carried spend")
            seen.add(identity)
            subjects[model] += 1
        if len(rows) > 42 or any(count > 14 for count in subjects.values()):
            raise ValueError("carried spend exceeds reviewed budget")
        return subjects[self.subject], len(rows)

    @supervised
    def carried_execution_counts(self) -> tuple[int, int]:
        """V2 conservation: carry every reservation from each terminal predecessor."""
        executions = self.data["carried_executions"]
        packet = read_json(Path(self.data["packet_path"]))
        if (
            "qualification_contract" not in self.data
            or not isinstance(executions, list)
            or not executions
            or packet.get("carried_executions") != executions
            or self.data.get("carried_attempts")
            or packet.get("carried_attempts")
        ):
            raise ValueError("invalid complete-execution carry binding")
        pins = {**self.data["files_sha256"], **self.data.get("additional_files_sha256", {})}
        counts = dict.fromkeys(SUBJECTS, 0)
        seen: set[str] = set()
        charged: set[tuple[str, int]] = set()
        inherited: set[tuple[str, int]] = set()
        inherited_bindings: set[str] = set()
        for execution in executions:
            if set(execution) != {"binding", "ledger_head", "files_sha256"}:
                raise ValueError("invalid predecessor execution schema")
            ref = execution["binding"]
            if (
                set(ref) != {"path", "sha256"}
                or ref["sha256"] in seen
                or pins.get(ref["path"]) != ref["sha256"]
                or digest(Path(ref["path"])) != ref["sha256"]
            ):
                raise ValueError("duplicate/changed predecessor binding")
            seen.add(ref["sha256"])
            previous = read_json(Path(ref["path"]))
            for prior in previous.get("carried_attempts", []):
                inherited_row = read_json(Path(prior["reservation"]["path"]))
                if digest(Path(prior["reservation"]["path"])) != prior["reservation"]["sha256"]:
                    raise ValueError("inherited charge identity drift")
                inherited.add((inherited_row["binding_sha256"], inherited_row["number"]))
            inherited_bindings.update(p["binding"]["sha256"] for p in previous.get("carried_executions", []))
            old_state = Path(previous["state_root"])
            if old_state != Path(ref["path"]).parent / "runtime-state":
                raise ValueError("predecessor state root differs")
            ledger = StopLedger(old_state, ref["sha256"], execution["ledger_head"])
            rows = ledger.verify()
            if rows[-1]["kind"] != "global-stop":
                raise ValueError("predecessor must retain its original global terminal disposition")
            artifacts = execution["files_sha256"]
            if any(pins.get(name) != pin or digest(Path(name)) != pin for name, pin in artifacts.items()):
                raise ValueError("predecessor execution evidence drift")
            required = {str(p): digest(p) for p in ledger.path.iterdir()}
            for row in rows:
                required.update(row["artifacts_sha256"])
            reservations = [r for r in rows if r["kind"] == "reservation"]
            for number, row in enumerate(reservations, 1):
                subject = row["payload"]["subject"]
                reservation_path = old_state / "reservations" / f"{number:04d}.json"
                own = old_state / subject
                reservation = read_json(reservation_path)
                result_path = own / "results" / f"{number:04d}.json"
                result = read_json(result_path)
                journal_path = own / "attempts" / f"{number:04d}.json"
                journal = read_json(journal_path)
                event = Path(previous["subjects"][subject]["output_root"]) / "smoke/events" / journal["event"]
                if (
                    reservation["number"] != number
                    or reservation["subject"] != subject
                    or reservation["binding_sha256"] != ref["sha256"]
                    or result["reservation"] != number
                    or result["variant"] != reservation["variant"]
                    or result["stdout_sha256"] != digest(event)
                    or journal["reservation"] != number
                    or journal["variant"] != reservation["variant"]
                ):
                    raise ValueError("unreconciled predecessor charge")
                for path in (reservation_path, result_path, journal_path, event):
                    required[str(path)] = digest(path)
                charged.add((ref["sha256"], number))
                counts[subject] += 1
            if any(artifacts.get(name) != pin for name, pin in required.items()):
                raise ValueError("predecessor carry omits frozen evidence")
        if not inherited.issubset(charged) or not inherited_bindings.issubset(seen):
            raise ValueError("carry omits predecessor historical charges")
        if sum(counts.values()) > 42 or any(n > 14 for n in counts.values()):
            raise ValueError("carried execution budget overrun")
        return counts[self.subject], sum(counts.values())

    @supervised
    def counts(self) -> tuple[int, int]:
        try:
            rows = [r for r in self.ledger.verify() if r["kind"] == "reservation"]
        except BaseException:
            self.stop("uncertain reservation/ledger evidence")
            raise
        own = 0
        for number, entry in enumerate(rows, 1):
            path = self.state / "reservations" / f"{number:04d}.json"
            try:
                row = read_json(path)
                if row["number"] != number or row["subject"] != entry["payload"]["subject"]:
                    raise ValueError("invalid reservation")
                if str(path) in self.frozen and digest(path) != self.frozen[str(path)]:
                    raise ValueError("reservation changed")
                self.frozen[str(path)] = digest(path)
                own += row["subject"] == self.subject
            except (OSError, ValueError, KeyError, TypeError):
                self.stop("uncertain reservation retained; reconciliation required", shared=True)
        carried_own, carried_total = self.carried_counts()
        return own + carried_own, len(rows) + carried_total

    @supervised
    def check(self) -> None:
        if any(r["kind"] == "global-stop" for r in self.ledger.verify()):
            raise SharedSafetyError("global terminal ledger retained")
        if any(
            r["kind"] == "subject-conformance" and r["payload"]["subject"] == self.subject for r in self.ledger.verify()
        ):
            self._structure()
            self.source_checks()
            self.verify_conformance()
            self.conformance_terminal = SubjectConformanceTerminal()
            raise self.conformance_terminal
        try:
            rows = self.ledger.admit(self.subject)
        except _SubjectAttemptError:
            self.retain_subject_failure()
            self.stop("terminal subject cannot be invoked again")
            raise
        if rows[0]["payload"]["packet_sha256"] != self.data["packet_sha256"]:
            self.stop("ledger genesis packet mismatch")
        self._structure()
        self.source_checks()
        for name, expected in self.frozen.items():
            if digest(Path(name)) != expected:
                self.stop("earlier evidence changed")
        if (self.own / "STOP.json").exists():
            self.retain_subject_failure()
            self.stop("unclassified subject terminal stop")
        for receipt in self.receipts:
            self.inspect_phase(receipt["proof"])
        self.shared_evidence()
        self.score_completed()
        if any(r["variant"] == "canary" for r in self.receipts):
            canary = self.output / "canary.json"
            if read_json(canary)["ok"] is not True:
                raise ValueError("earlier canary failed")
            if str(canary) in self.frozen and digest(canary) != self.frozen[str(canary)]:
                raise ValueError("earlier canary changed")
            self.frozen[str(canary)] = digest(canary)
        own, total = self.counts()
        if total > 42:
            self.stop("aggregate budget overrun", failure_category="budget")
        if own > 14:
            self.stop("subject budget overrun", failure_category="budget")

    @supervised
    def shared_evidence(self) -> None:
        """Verify other subjects too, while retaining an isolated subject's explicit STOP."""
        for subject, spec in self.data["subjects"].items():
            if subject == self.subject:
                continue
            own = self.state / subject
            invocation = own / "INVOCATION.json"
            terminal = any(
                r["kind"] == "subject-conformance" and r["payload"]["subject"] == subject for r in self.ledger.verify()
            )
            if not invocation.exists() and not terminal:
                continue
            claim = read_json(invocation)
            if claim["binding_sha256"] != self.binding_hash:
                self.stop("peer invocation uses another execution binding", shared=True)
            for name, expected in claim.get("prior_reservations", {}).items():
                if digest(Path(name)) != expected:
                    self.stop("earlier aggregate reservation changed", shared=True)
            for filename in ("INVOCATION.json", "FINAL-MANIFEST.json", "STOP-MANIFEST.json"):
                path = own / filename
                if path.exists():
                    if str(path) in self.frozen and digest(path) != self.frozen[str(path)]:
                        self.stop("earlier subject evidence manifest changed", shared=True)
                    self.frozen[str(path)] = digest(path)
                    if "MANIFEST" in filename:
                        for name, expected in read_json(path)["files_sha256"].items():
                            if digest(Path(name)) != expected:
                                self.stop("earlier subject evidence changed", shared=True)
            if (own / "STOP.json").exists():
                peer = copy.copy(self)
                peer.subject, peer.spec, peer.own = subject, spec, own
                peer.output = Path(spec["output_root"]) / "smoke"
                peer.frozen = dict(self.frozen)
                peer.verify_provider_terminal()
                self.frozen.update(peer.frozen)
                continue
            peer = copy.copy(self)
            peer.subject, peer.spec, peer.own = subject, spec, own
            peer.output = Path(spec["output_root"]) / "smoke"
            peer.receipts = []
            peer.completed = set()
            peer.pending, peer.event, peer.started = None, None, False
            peer.frozen = dict(self.frozen)
            for path in sorted((own / "receipts").glob("*.json")):
                receipt = read_json(path)
                peer.inspect_phase(receipt["proof"])
                peer.receipts.append(receipt)
                if receipt["final"] and receipt["variant"] != "canary":
                    peer.completed.add(receipt["variant"])
                self.frozen[str(path)] = digest(path)
            reserved = {
                r["number"]
                for p in (self.state / "reservations").glob("*.json")
                if (r := read_json(p))["subject"] == subject
            }
            if reserved != {r["reservation"] for r in peer.receipts}:
                missing = reserved - {r["reservation"] for r in peer.receipts}
                peer.pending = min(missing) if missing else None
                peer.stop("earlier peer phase lacks required evidence")
            peer.event = None
            peer.conformance_terminal = None
            if terminal:
                peer.verify_conformance()
            else:
                peer.score_completed()
            if peer.receipts:
                canary = peer.output / "canary.json"
                if read_json(canary)["ok"] is not True:
                    peer.stop("earlier peer canary failed without terminal STOP")
                self.frozen[str(canary)] = digest(canary)

    @supervised
    def claim(self) -> bool:
        with self.locked():
            self.check()
            if Path(self.spec["output_root"]).exists():
                self.stop("output root is not fresh and absent")
            hold = self.data.get("subject_holds", {}).get(self.subject)
            if hold is not None:
                self.ledger.commit_artifact(
                    "subject-hold",
                    {"subject": self.subject, "reason": hold["reason"]},
                    self.own / "HOLD.json",
                    {
                        "status": "HELD",
                        "subject": self.subject,
                        "reason": hold["reason"],
                        "scope_basis": hold["scope_basis"],
                        "evidence": hold["evidence"],
                        "binding_sha256": self.binding_hash,
                        "charged_calls": 0,
                    },
                )
                return False
            try:
                self.ledger.commit_artifact(
                    "claim",
                    {"subject": self.subject},
                    self.own / "INVOCATION.json",
                    {
                        "binding_sha256": self.binding_hash,
                        "subject": self.subject,
                        "pid": os.getpid(),
                        "prior_reservations": {str(p): digest(p) for p in (self.state / "reservations").glob("*.json")},
                    },
                )
            except OSError:
                self.stop("invocation sentinel used or persistence failed")
            self.frozen[str(self.own / "INVOCATION.json")] = digest(self.own / "INVOCATION.json")
            self.claimed = True
            return True

    @supervised
    def record_preflight(self, path: Path) -> None:
        self.check()
        if self.mode != "preflight" or str(path) != self.spec["expected_host_preflight_path"]:
            self.stop("FREE preflight output differs from binding")
        actual = read_json(path)
        self.frozen[str(path)] = digest(path)
        if (
            actual["status"] != "PASS"
            or actual["subject"] != self.subject
            or actual["charged_calls"] != 0
            or actual["source_head"] != self.data["source"]["head"]
            or actual["source_tree"] != self.data["source"]["tree"]
            or actual["packet_sha256"] != self.data["packet_sha256"]
            or value_digest(actual["settings"]) != value_digest(self.spec["preflight"]["settings"])
            or actual["input_fingerprint"] != self.spec["preflight"]["input_fingerprint"]
            or any(r["kind"] == "preflight" and r["payload"]["subject"] == self.subject for r in self.ledger.verify())
        ):
            self.stop("FREE preflight failed bindings or is a repeated invocation")
        with self.locked():
            self.ledger.append("preflight", {"subject": self.subject, "path": str(path)}, {str(path): digest(path)})

    @supervised
    def ready(self, settings: Mapping[str, Any], fingerprint: str, terms: Sequence[str]) -> None:
        if "qualification_contract" in self.data and tuple(terms) != tuple(self.terms):
            self.stop("runtime containment differs from qualification binding")
        self.terms = terms
        if (
            value_digest(settings) != value_digest(self.spec["preflight"]["settings"])
            or fingerprint != self.spec["preflight"]["input_fingerprint"]
        ):
            self.stop("actual free settings/fingerprint changed")
        self.check()

    @supervised
    def begin(self, system: str, messages: Sequence[Message]) -> None:
        self.check()
        if self.pending is not None:
            self.stop("prior attempt lacks completed native evidence")
        key = prompt_digest(messages)
        variant = self.spec["variants"].get(key)
        if variant is None or variant["packet_sha256"] != hashlib.sha256(system.encode()).hexdigest():
            self.stop("unselected logical case or packet")
        if key in self.completed:
            self.stop("variant restart/retry prohibited")
        if self.current != "canary" and self.current not in self.completed:
            self.stop("incomplete earlier variant; no restart/skip")
        if not self.receipts or self.receipts[0]["variant"] != "canary":
            self.stop("required earlier canary evidence unavailable")
        marker = self.own / "CANARY-PASS.json"
        if not marker.is_file() or read_json(marker).get("status") != "PASS":
            self.stop("successful canary availability gate required")
        if read_json(marker)["canary_sha256"] != digest(self.output / "canary.json"):
            self.stop("canary availability binding changed", shared=True)
        self.current, self.phase = key, 0

    @supervised
    def charge(self) -> None:
        with self.locked():
            self.check()
            if not self.claimed or self.pending is not None:
                self.stop("unclaimed invocation or uncertain earlier attempt")
            own, total = self.counts()
            if total >= 42:
                self.stop("aggregate budget exhausted", shared=True, failure_category="budget")
            if own >= 14:
                self.stop("subject budget exhausted", failure_category="budget")
            for path in (self.own / "attempts").glob("*.json"):
                if str(path) in self.frozen and digest(path) != self.frozen[str(path)]:
                    self.stop("attempt journal changed")
            if self.current == "canary" and self.receipts:
                self.stop("second canary prohibited")
            if self.current != "canary" and self.phase >= self.spec["variants"][self.current]["phases"]:
                self.stop("completed variant cannot charge again")
            number = total - self.carried_counts()[1] + 1
            self.pending = number  # retains uncertainty even if the fsync fails
            try:
                self.ledger.commit_artifact(
                    "reservation",
                    {"subject": self.subject},
                    self.state / "reservations" / f"{number:04d}.json",
                    {
                        "number": number,
                        "subject": self.subject,
                        "variant": self.current,
                        "phase_index": self.phase,
                        "aggregate": 3357 + total + 1,
                        "binding_sha256": self.binding_hash,
                    },
                )
            except (OSError, ValueError):
                self.stop("reservation persistence failed; attempted charge is uncertain", shared=True)
            self.event, self.started = None, False

    @supervised
    def before_reserve(self) -> None:
        self.check()
        if self.pending is None or self.event is not None:
            self.stop("native reservation lacks unique prior charge")

    @supervised
    def reserved(self, name: str) -> None:
        self.event = name
        path = self.own / "attempts" / f"{self.pending:04d}.json"
        persist(path, {"reservation": self.pending, "event": name, "variant": self.current, "phase_index": self.phase})
        self.frozen[str(path)] = digest(path)

    @supervised
    def before_start(self, argv: Sequence[str]) -> None:
        self.check()
        if self.pending is None or self.event is None or self.started:
            self.stop("child start lacks unique durable reservation")
        if Path(argv[0]).resolve() != Path(self.spec["binary"]).resolve():
            self.stop("provider binary substitution")
        # Invocation code and all inputs are pinned; still reject a changed selected model/effort.
        from .codex import toml_value

        if self.spec["protocol"] == "claude-native-session-v1":
            if "--model" not in argv or argv[argv.index("--model") + 1] != self.subject:
                self.stop("Claude model substitution")
            effort = self.spec["effort"]
            if (effort == "unsupported" and "--effort" in argv) or (
                effort == "low" and ("--effort" not in argv or argv[argv.index("--effort") + 1] != "low")
            ):
                self.stop("Claude effort substitution")
        else:
            if "-m" not in argv or argv[argv.index("-m") + 1] != self.subject or argv.count("-m") != 1:
                self.stop("Codex model substitution")
            if (
                f"model_reasoning_effort={toml_value(self.spec['effort'])}" not in argv
                or 'model_provider="openai"' not in argv
            ):
                self.stop("Codex effort/provider substitution")
        event = self.output / "events" / str(self.event)
        if not event.is_file() or event.read_bytes():
            self.stop("missing/nonempty native reservation before start")
        persist(self.own / "starts" / f"{self.pending:04d}.json", {"argv": list(argv), "event": self.event})
        self.frozen[str(self.own / "starts" / f"{self.pending:04d}.json")] = digest(
            self.own / "starts" / f"{self.pending:04d}.json"
        )
        self.started = True

    @supervised
    def inspect_phase(self, proof: Mapping[str, Any]) -> None:
        name = proof["events_file"]
        path = self.output / "events" / name
        if str(path) in self.frozen and self.frozen[str(path)] != proof["events_sha256"]:
            raise ValueError("conflicting native evidence expectation")
        self.frozen[str(path)] = proof["events_sha256"]
        if "transcript_file" in proof:
            transcript_path = self.output / "transcripts" / proof["transcript_file"]
            self.frozen.setdefault(str(transcript_path), proof["transcript_sha256"])
        raw = path.read_bytes()
        if hashlib.sha256(raw).hexdigest() != proof["events_sha256"]:
            raise ValueError("native raw event hash mismatch")
        diagnostic = path.with_suffix(".stderr.txt")
        if os.path.lexists(diagnostic):
            if diagnostic.is_symlink() or not diagnostic.is_file():
                raise ValueError("invalid native phase stderr artifact")
            stderr = diagnostic.read_bytes()
        else:
            stderr = b""
        self.inspect_disclosure(self.native_events(raw), stderr)
        process = read_json(path.with_suffix(".process.json"))
        if (
            process["returncode"] != 0
            or process["failure"] is not None
            or process["stdout_bytes"] != len(raw)
            or process["stderr_bytes"] != len(stderr)
            or os.path.lexists(diagnostic)
        ):
            raise ValueError("native process failed/incomplete")
        if self.spec["protocol"] == "claude-native-session-v1":
            from .claude_events import parse
            from .claude_session import phase_facts, subject

            parsed = parse(raw, contract=subject(self.subject, self.spec["effort"]).contract)
            transcript = self.output / "transcripts" / proof["transcript_file"]
            if digest(transcript) != proof["transcript_sha256"]:
                raise ValueError("native transcript missing/changed")
            self.inspect_disclosure(
                replace(parsed.events, unread=(*parsed.raw_rows, *transcript.read_text().splitlines()))
            )
            phase_facts(parsed, self.subject, proof["session_id"], self.spec["effort"])
            events = parsed.events
        else:
            events = parse_events(raw)
            if proof.get("thread_id") != events.thread_id:
                raise ValueError("native UUID mismatch")
        if (
            not events.clean
            or not events.completed
            or events.failure
            or events.errors
            or events.model not in (None, self.subject)
        ):
            raise ValueError("incomplete/error/unknown native trace")

    @supervised
    def complete(self, proof: Mapping[str, Any], final: bool) -> None:
        """Called only after all provider-native phase validations have succeeded."""
        try:
            if self.pending is None or not self.started or proof["events_file"] != self.event:
                raise ValueError("phase receipt without matching started attempt")
            self.inspect_phase(proof)
            receipt = {
                "reservation": self.pending,
                "variant": self.current,
                "phase_index": self.phase,
                "final": final,
                "proof": dict(proof),
            }
            path = self.own / "receipts" / f"{self.pending:04d}.json"
            persist(path, receipt)
            self.frozen[str(path)] = digest(path)
            for path in (
                self.output / "events" / str(self.event),
                (self.output / "events" / str(self.event)).with_suffix(".process.json"),
            ):
                self.frozen[str(path)] = digest(path)
            if "transcript_file" in proof:
                path = self.output / "transcripts" / proof["transcript_file"]
                self.frozen[str(path)] = digest(path)
            self.receipts.append(receipt)
            self.phase += 1
            if final and self.current != "canary":
                if self.phase != self.spec["variants"][self.current]["phases"]:
                    raise ValueError("unexpected final phase count")
                self.completed.add(self.current)
            self.pending, self.event, self.started = None, None, False
        except (OSError, ValueError, TypeError, KeyError) as exc:
            self.stop("native receipt/persistence failure: " + str(exc))

    @supervised
    def completed_results(self) -> list[CompletedVariant]:
        from .native_session import validate_artifacts
        from .probes import load_probe_set
        from .score import score_variant

        probes = load_probe_set(Path(self.data["probe_root"]))
        by_id = {p.id: p for p in probes.probes}
        expected_paths = set()
        records: list[CompletedVariant] = []
        for key in sorted(self.completed):
            spec = self.spec["variants"][key]
            path = self.output / spec["capture_relative"]
            expected_paths.add(path)
            capture = load_capture(path.read_text(), str(path))
            if (
                (capture.probe, capture.variant, capture.run) != (spec["probe"], spec["variant"], 1)
                or capture.binding["model_requested"] != self.subject
                or capture.binding["options"] != self.spec["options"]
                or value_digest(capture.binding["endpoint"]) != value_digest(self.spec["preflight"]["settings"])
                or capture.binding["packet_digest"] != spec["packet_sha256"]
                or capture.binding["probe_input_digest"] != key
            ):
                raise ValueError("completed capture binding differs")
            probe = by_id[spec["probe"]]
            variant = probe.probe if spec["variant"] == "probe" else probe.control
            if variant is None or validate_artifacts(capture, path.parent):
                raise ValueError("completed native artifacts incomplete")
            result = score_variant(probe, variant, capture)
            if "qualification_contract" not in self.data:
                if result.status != "pass":
                    raise ValueError(f"semantic stop {spec['probe']}/{spec['variant']}: {result.reason}")
            else:
                evidence = {str(path): digest(path)}
                receipts = [r for r in self.receipts if r["variant"] == key]
                if (
                    capture.binding["session_proof"]["phases"] != [r["proof"] for r in receipts]
                    or len(receipts) != spec["phases"]
                    or [r["phase_index"] for r in receipts] != list(range(spec["phases"]))
                    or [r["final"] for r in receipts] != [False] * (len(receipts) - 1) + [True]
                ):
                    raise ValueError("incomplete completed-variant receipts")
                for receipt in receipts:
                    number = receipt["reservation"]
                    receipt_path = self.own / "receipts" / f"{number:04d}.json"
                    reservation = self.state / "reservations" / f"{number:04d}.json"
                    outcome_path = self.own / "results" / f"{number:04d}.json"
                    raw = self.output / "events" / receipt["proof"]["events_file"]
                    self.inspect_phase(receipt["proof"])
                    reserved, outcome = read_json(reservation), read_json(outcome_path)
                    if (
                        read_json(receipt_path) != receipt
                        or reserved["binding_sha256"] != self.binding_hash
                        or reserved["subject"] != self.subject
                        or reserved["variant"] != key
                        or reserved["phase_index"] != receipt["phase_index"]
                        or outcome["reservation"] != number
                        or outcome["variant"] != key
                        or outcome["failure_category"] is not None
                        or outcome["returncode"] != 0
                        or outcome["bounded_failure"] is not None
                        or outcome["stdout_sha256"] != digest(raw)
                        or outcome["stderr_sha256"] != hashlib.sha256(b"").hexdigest()
                    ):
                        raise ValueError("unreconciled completed-variant attempt")
                    for item in (
                        receipt_path,
                        reservation,
                        outcome_path,
                        raw,
                        raw.with_suffix(".process.json"),
                        self.own / "attempts" / f"{number:04d}.json",
                        self.own / "starts" / f"{number:04d}.json",
                    ):
                        evidence[str(item)] = digest(item)
                    if "transcript_file" in receipt["proof"]:
                        item = self.output / "transcripts" / receipt["proof"]["transcript_file"]
                        evidence[str(item)] = digest(item)
                records.append(
                    CompletedVariant.resolved(
                        self.binding_hash,
                        self.subject,
                        key,
                        probe.id,
                        spec["variant"],
                        tuple(c.id for c in variant.checks),
                        result,
                        evidence,
                    )
                )
            if str(path) in self.frozen and digest(path) != self.frozen[str(path)]:
                raise ValueError("completed capture changed")
            self.frozen[str(path)] = digest(path)
        actual = set(self.output.glob("trials/*/captures/*.json"))
        if actual != expected_paths:
            raise ValueError("unexpected/missing completed capture")
        expected_events = {r["proof"]["events_file"] for r in self.receipts}
        if self.event:
            expected_events.add(self.event)
        actual_events = {p.name for p in (self.output / "events").glob("*.jsonl")}
        if actual_events != expected_events:
            raise ValueError("unreconciled native reservation/event")
        return records

    @supervised
    def score_completed(self) -> None:
        records = self.completed_results()
        if "qualification_contract" not in self.data:
            return
        # Validate every completed result and all shared evidence before any FAIL
        # disposition is published. Every append pins derived bytes first.
        rows = self.ledger.verify()
        for result in records:
            body = result.record()
            path = self.own / "variant-results" / (result.variant_key + ".json")
            previous = [
                r
                for r in rows
                if r["kind"] == "variant-result"
                and r["payload"]
                == {
                    "subject": self.subject,
                    "variant_key": result.variant_key,
                }
            ]
            if previous:
                if len(previous) != 1 or read_json(path) != body:
                    raise ValueError("completed result changed or duplicated")
            else:
                with self.locked():
                    self.ledger.append(
                        "variant-result",
                        {"subject": self.subject, "variant_key": result.variant_key},
                        {**result.evidence_sha256, str(path): record_digest(body)},
                    )
                    persist(path, body)
            if result.status == "fail":
                self.publish_conformance(result, path)

    @supervised
    def publish_conformance(self, result: CompletedVariant, result_path: Path) -> None:
        if self.pending is not None or self.started or self.event is not None:
            raise ValueError("conformance disposition has an unresolved attempt")
        inventory = self.evidence_manifest()
        if inventory["inventory_errors"] or any(
            o["state"] != "present" for o in inventory["evidence_observations"].values()
        ):
            raise ValueError("conformance inventory is incomplete")
        counts = self.counts()
        if counts[0] > 14 or counts[1] > 42:
            raise ValueError("conformance budget overrun")
        marker = self.own / "SUBJECT-CONFORMANCE.json"
        body = {
            "schema": 1,
            "status": "FAIL",
            "scope_basis": "validated_behavioral_fail_for_binding",
            "binding_sha256": self.binding_hash,
            "subject": self.subject,
            "result_path": str(result_path),
            "result_sha256": digest(result_path),
            "failed_check_ids": list(result.failed_check_ids),
            "charged_subject": counts[0],
            "charged_total": counts[1],
            "files_sha256": inventory["files_sha256"],
        }
        with self.locked():
            self.ledger.append(
                "subject-conformance",
                {"subject": self.subject, "result_path": str(result_path)},
                {**body["files_sha256"], str(marker): record_digest(body)},
            )
            persist(marker, body)
        self.verify_conformance()
        self.resolve_qualification()
        self.conformance_terminal = SubjectConformanceTerminal()
        raise self.conformance_terminal

    @supervised
    def verify_conformance(self) -> None:
        """Reconstruct from immutable native evidence, including on a fresh peer/process."""
        if "qualification_contract" not in self.data:
            raise ValueError("conformance disposition lacks prospective contract")
        rows = self.ledger.verify()
        terminals = [r for r in rows if r["kind"] == "subject-conformance" and r["payload"]["subject"] == self.subject]
        if len(terminals) != 1:
            raise ValueError("one terminal conformance disposition required")
        self.receipts = [read_json(p) for p in sorted((self.own / "receipts").glob("*.json"))]
        if self.pending is not None or self.started or self.event is not None:
            raise ValueError("terminal subject has an unresolved attempt")
        reserved = {
            read_json(p)["number"]
            for p in (self.state / "reservations").glob("*.json")
            if read_json(p)["subject"] == self.subject
        }
        if reserved != {r["reservation"] for r in self.receipts}:
            raise ValueError("terminal subject receipts do not reconcile all charges")
        self.completed = {r["variant"] for r in self.receipts if r["final"] and r["variant"] != "canary"}
        records = self.completed_results()
        failed = [r for r in records if r.status == "fail"]
        if len(failed) != 1:
            raise ValueError("qualification fail-fast requires exactly one failed variant")
        result = failed[0]
        path = self.own / "variant-results" / (result.variant_key + ".json")
        body = read_json(self.own / "SUBJECT-CONFORMANCE.json")
        if (
            body["schema"] != 1
            or body["status"] != "FAIL"
            or body["scope_basis"] != "validated_behavioral_fail_for_binding"
            or body["binding_sha256"] != self.binding_hash
            or body["subject"] != self.subject
            or body["result_path"] != str(path)
            or body["result_sha256"] != digest(path)
            or body["failed_check_ids"] != list(result.failed_check_ids)
            or terminals[0]["payload"]["result_path"] != str(path)
            or body["charged_subject"] != len(reserved) + self.carried_counts()[0]
            or body["charged_total"]
            != self.carried_counts()[1] + sum(r["kind"] == "reservation" for r in rows[: rows.index(terminals[0])])
        ):
            raise ValueError("terminal conformance identity/accounting changed")
        for record in records:
            stored = self.own / "variant-results" / (record.variant_key + ".json")
            if read_json(stored) != record.record():
                raise ValueError("terminal per-check results changed")
        for name, pin in body["files_sha256"].items():
            if digest(Path(name)) != pin:
                raise ValueError("terminal evidence changed")
            self.frozen[name] = pin
        if read_json(self.output / "canary.json")["ok"] is not True:
            raise ValueError("terminal conformance lacks successful canary")
        for receipt in self.receipts:
            self.inspect_phase(receipt["proof"])

    @supervised
    def resolve_qualification(self) -> None:
        """Resolved qualification is not an operational failure or a general model verdict."""
        if "qualification_contract" not in self.data:
            return
        rows = self.ledger.verify()
        resolved = {
            r["payload"]["subject"]: r["kind"]
            for r in rows
            if r["kind"] in {"subject-conformance", "subject-stop", "complete"}
        }
        if not set(eligible_argv(self.data)).issubset(resolved):
            return
        path = self.state / "QUALIFICATION.json"
        body = {
            "schema": 1,
            "binding_sha256": self.binding_hash,
            "status": "INCOMPLETE"
            if "subject-stop" in resolved.values()
            else "FAIL"
            if "subject-conformance" in resolved.values()
            else "PASS_SCOPED_SMOKE_ONLY",
            "subjects": resolved,
            "subject_holds": self.data.get("subject_holds", {}),
            "charged_total": self.counts()[1],
            "remaining_aggregate": 42 - self.counts()[1],
            "independent_adjudication": "PENDING",
            "scope": "qualification_fail_fast_for_binding",
        }
        if any(r["kind"] == "qualification-complete" for r in rows):
            if read_json(path) != body:
                raise ValueError("qualification summary changed")
            return
        self.ledger.commit_artifact("qualification-complete", {}, path, body)

    @supervised
    def finish(self, code: int) -> None:
        self.check()
        if self.pending is not None or len(self.completed) != 4 or code != 0:
            self.stop("incomplete or failed final smoke")
        if self.counts()[0] - self.carried_counts()[0] != 10:
            self.stop("final smoke did not use exactly the expected ten phases")
        files = {
            str(p): digest(p)
            for root in (Path(self.spec["output_root"]), self.own)
            for p in sorted(root.rglob("*"))
            if p.is_file()
        }
        files.update({str(p): digest(p) for p in (self.state / "reservations").glob("*.json")})
        self.ledger.commit_artifact(
            "complete",
            {"subject": self.subject},
            self.own / "FINAL-MANIFEST.json",
            {"status": "PASS_SCOPED_SMOKE_ONLY", "files_sha256": files, "independent_adjudication": "PENDING"},
        )
        self.resolve_qualification()
