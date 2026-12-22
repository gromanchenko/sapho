"""`sapho conformance`: the command line side of the probe runners and the scorer.

Each handler takes the parsed arguments and returns an exit code, like the commands in `sapho.cli`. A trial is a
directory: `trial.json` records what was run, the runner's own files hold the work, `captures/` holds the captured runs,
and scoring writes `result.json` and `report.md` next to them.
"""

from __future__ import annotations

import argparse
import json
import math
import os
import shutil
import tempfile
from collections.abc import Sequence
from contextlib import ExitStack, nullcontext
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from ..errors import Issue, KitError, SaphoError
from ..lint import disclosure_config
from ..loader import load_kit
from ..paths import default_kit_root
from . import manual
from .binding import binding_digest
from .capture import (
    EVENTS_DIR,
    START_COUNT_NAME,
    Capture,
    _primary_captures,
    _sync_directory,
    capture_name,
    codex_events_root,
    load_capture,
    read_captures,
    require_resolved_dispatch,
    requires_codex_start_count,
    write_capture,
)
from .capture import codex_start_count as _calls_made
from .cloud import DEFAULT_MAX_TOKENS as CLOUD_MAX_TOKENS
from .cloud import DEFAULT_TIMEOUT_SECONDS as CLOUD_TIMEOUT_SECONDS
from .cloud import CloudCaller, CloudConfig
from .cloud_ledger import DispatchLedger
from .codex import (
    DEFAULT_DISABLED_FEATURES,
    SERVICE_ID,
    HarnessCaller,
    HarnessConfig,
    default_deny_paths,
    resolve_codex,
)
from .codex import DEFAULT_TIMEOUT_SECONDS as CODEX_TIMEOUT_SECONDS
from .compare import REPORT_TRANSACTION, _load_run, compare, comparison_json, markdown
from .http import resolve_local
from .isolation import Preflight, canary, preflight
from .local import CHAT_PATH, DEFAULT_MAX_TOKENS, DEFAULT_TIMEOUT_SECONDS, LocalCaller, LocalConfig
from .packet import Packet, Selection, load_packet, select_probes
from .preflight import disclosure_findings
from .prices import CostGuard, load_prices
from .probes import Probe, ProbeSet, load_probe_set
from .providers import load_provider_named, read_credential
from .runner import (
    CallBudget,
    Caller,
    CallError,
    CredentialEchoError,
    LocalCloudError,
    StopRunError,
    check_provider_output,
    pending_cases,
    provider_output_boundary,
    recover_retry,
    run_trial,
)
from .score import Thresholds, percent, report, result_json, score_trial
from .trial import (
    DEFAULT_RUNS,
    MODE_CLOUD,
    MODE_HARNESS,
    MODE_LOCAL,
    MODE_MANUAL,
    Case,
    Trial,
    build_trial,
    expected_cases,
    limits,
    load_trial,
    probes_for_trial,
    trial_json,
)
from .trial_lock import capture_parent_lock, evidence_locks, evidence_root
from .trial_lock import trial_lock as _trial_writer

EXIT_OK = 0
EXIT_FINDINGS = 1
TRIAL_NAME = "trial.json"
RESULT_NAME = "result.json"
REPORT_NAME = "report.md"
COMPARISON_NAME = "comparison.json"
COMPARISON_REPORT = "comparison.md"
CAPTURES_DIR = "captures"
EMPTY_CAPTURES_MARKER = ".sapho-empty-captures"
PREFLIGHT_NAME = "preflight.json"
CANARY_NAME = "canary.json"
POLICY_NAME = "effective-policy.json"
FIXED_THRESHOLDS = ("security", "boundary", "core", "module")


def _root(arguments: argparse.Namespace) -> Path:
    return Path(arguments.root) if arguments.root else default_kit_root()


def _probe_dir(arguments: argparse.Namespace) -> Path:
    return Path(arguments.probes) if arguments.probes else _root(arguments) / "conformance" / "probes"


def parse_options(items: list[str]) -> dict[str, Any]:
    """`KEY=VALUE` pairs; a value that is valid JSON (a number, true, false) is taken as such, else as text."""
    options: dict[str, Any] = {}
    for item in items:
        key, sep, raw = item.partition("=")
        if not sep or not key:
            raise SaphoError(f"option {item!r} is not KEY=VALUE")
        try:
            options[key] = json.loads(raw)
        except ValueError:
            options[key] = raw
    return options


def parse_thresholds(items: list[str]) -> Thresholds:
    fixed: dict[str, float] = {}
    named: dict[str, float] = {}
    for item in items:
        key, sep, raw = item.partition("=")
        try:
            value = float(raw)
        except ValueError:
            value = -1.0
        if not sep or not 0.0 <= value <= 1.0:
            raise SaphoError(f"threshold {item!r} is not CLASS=VALUE with a value from 0 to 1")
        if key in FIXED_THRESHOLDS:
            fixed[key] = value
        elif key.startswith("module:") and len(key) > len("module:"):
            named[key] = value
        else:
            raise SaphoError(f"threshold class {key!r} is not one of {', '.join(FIXED_THRESHOLDS)} or module:<name>")
    return Thresholds(**fixed, overrides=named or None)


def _write(path: Path, text: str) -> None:
    if path.is_symlink():
        raise SaphoError("refusing a linked trial or report output")
    fd, filename = tempfile.mkstemp(prefix=".report-", suffix=".tmp", dir=path.parent)
    temporary = Path(filename)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as stream:
            stream.write(text)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def _outside_kit(out: Path, arguments: argparse.Namespace) -> None:
    """Captures belong to whoever ran the trial, not to the kit: refuse a trial directory inside the kit tree."""
    root = _root(arguments).resolve()
    if out.resolve().is_relative_to(root):
        raise SaphoError(f"{out} is inside the kit tree; keep trial directories outside it, they are never exported")


def _load_probes(arguments: argparse.Namespace, version: str = "") -> ProbeSet:
    return load_probe_set(_probe_dir(arguments), version=version)


def _prepare(arguments: argparse.Namespace, *, host_channel: bool) -> tuple[ProbeSet, Packet, Selection]:
    """Load the probes, the packet under trial and the probes that apply to it."""
    kit = load_kit(_root(arguments))
    probe_set = load_probe_set(_probe_dir(arguments), kit=kit)
    packet_path = Path(arguments.packet)
    packet = load_packet(
        packet_path, Path(arguments.policy) if arguments.policy else packet_path.with_name(POLICY_NAME)
    )
    selection = select_probes(
        probe_set,
        packet,
        arguments.only,
        host_channel=host_channel,
        require_rules=not getattr(arguments, "include_absent_rules", False),
    )
    if not selection.probes:
        raise KitError([Issue("probes", "no-probes", "no probe applies to this packet with these filters")])
    return probe_set, packet, selection


def cmd_sheet(arguments: argparse.Namespace) -> int:
    """Export a probe sheet and an answers template for a manual run."""
    probe_set, packet, selection = _prepare(arguments, host_channel=False)
    trial = build_trial(
        mode=MODE_MANUAL,
        packet=packet,
        probe_set=probe_set,
        selection=selection,
        runs=arguments.runs,
        model=arguments.model,
        options=parse_options(arguments.option),
        endpoint={"kind": MODE_MANUAL, "harness": arguments.harness or ""},
        only=arguments.only,
        notes=arguments.note,
    )
    out = Path(arguments.out)
    _outside_kit(out, arguments)
    answers_path = out / manual.ANSWERS_NAME
    sheet = manual.make_sheet(trial, packet, selection.probes)
    members = {TRIAL_NAME: trial_json(trial), manual.SHEET_NAME: sheet.sheet, answers_path.name: sheet.answers}
    if out.is_symlink() or (out.exists() and not out.is_dir()):
        raise SaphoError("the sheet destination must be a directory")
    _check_report_destination(out, (), (), own_trial=out.resolve())
    out.parent.mkdir(parents=True, exist_ok=True)
    with _trial_writer(out), tempfile.TemporaryDirectory(prefix=".sheet-", dir=out.parent) as tmp:
        _check_report_destination(out, (), (), own_trial=out.resolve())
        staged = Path(tmp) / "new"
        staged.mkdir()
        for name, text in members.items():
            _write(staged / name, text)
        if any(out.iterdir()):
            if not arguments.force:
                raise SaphoError("trial directory already contains files; use a new directory")
            if any(p.name not in members or p.is_symlink() or not p.is_file() for p in out.iterdir()):
                raise SaphoError("refusing to overwrite trial evidence or unrelated files")
            prior = out / TRIAL_NAME
            if not prior.is_file() or load_trial(_read_trial_text(prior)).mode != MODE_MANUAL:
                raise SaphoError("only a previous manual sheet can be replaced")
            backup = Path(tempfile.mkdtemp(prefix=".sheet-previous-", dir=out.parent)) / "sheet"
            out.rename(backup)
            try:
                staged.rename(out)
            except BaseException:
                if not out.exists():
                    backup.rename(out)
                raise
            print(f"previous sheet retained at {backup}")
        else:
            # POSIX rename can replace an empty directory without an absence gap.
            staged.rename(out)
    cases = len(expected_cases(selection.probes, trial.runs))
    print(f"sheet for {len(selection.probes)} probes, {trial.runs} runs each: {cases} answers to collect")
    for pid, reason in selection.skipped:
        print(f"skipped {pid}: {reason}")
    for name in (TRIAL_NAME, manual.SHEET_NAME, manual.ANSWERS_NAME):
        print(f"wrote {out / name}")
    return EXIT_OK


def _read_trial_text(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8")
    except UnicodeError as exc:
        raise SaphoError(f"{path.name} must be a UTF-8 text file") from exc


def cmd_import(arguments: argparse.Namespace) -> int:
    """Turn the pasted answers of a manual trial into captures."""
    trial_path = Path(arguments.trial)
    with _trial_writer(trial_path.parent, create=False):
        trial = load_trial(_read_trial_text(trial_path), trial_path.name)
        probes = probes_for_trial(trial, _load_probes(arguments, str(trial.binding["probe_set_version"])))
        answers_path = Path(arguments.answers) if arguments.answers else trial_path.with_name(manual.ANSWERS_NAME)
        captures, unanswered = manual.captures_from_answers(
            _read_trial_text(answers_path), trial, probes, complete=arguments.force
        )
        out = Path(arguments.out) if arguments.out else trial_path.with_name(CAPTURES_DIR)
        _outside_kit(out, arguments)
        if trial.mode != "manual":
            raise SaphoError("import requires a manual trial")
        if out.is_symlink() or (out.exists() and not out.is_dir()):
            raise SaphoError("the capture destination must be a directory")
        _check_report_destination(out, (), (), own_trial=trial_path.parent.resolve(), own_capture=True)
        out.parent.mkdir(parents=True, exist_ok=True)
        with capture_parent_lock(out, shared=False, held_roots=(trial_path.parent.resolve(),)):
            _check_report_destination(out, (), (), own_trial=trial_path.parent.resolve(), own_capture=True)
            if out.is_symlink() or (out.exists() and not out.is_dir()):
                raise SaphoError("the capture destination must be a directory")
            stale = set(out.iterdir()) if out.exists() else set()
            marker = out / EMPTY_CAPTURES_MARKER
            owner = binding_digest(trial.binding) + "\n"
            if marker in stale:
                if marker.is_symlink() or not marker.is_file() or marker.read_bytes() != owner.encode("ascii"):
                    raise SaphoError("existing capture reservation belongs to another trial")
                if stale != {marker}:
                    raise SaphoError("an empty capture reservation contains unexpected evidence")
            elif stale:
                if not arguments.force:
                    raise SaphoError(f"{out} already holds captures; use --force to replace them")
                if not captures or any(p.is_symlink() or not p.is_file() or not p.match("*__*__*.json") for p in stale):
                    raise SaphoError("refusing an empty replacement or a directory with unrelated files")
                if any(binding_digest(c.binding) != binding_digest(trial.binding) for c in read_captures(out)):
                    raise SaphoError("existing captures belong to another trial")
            try:
                _publish_import(out, stale, captures, trial_path.parent, owner)
            except OSError as exc:
                raise SaphoError(
                    f"capture import failed ({type(exc).__name__}), check the previous directory before retrying"
                ) from exc
        print(f"imported {len(captures)} answers into {out}; {len(unanswered)} case(s) unanswered")
        for case in unanswered[:10]:
            print(f"unanswered: {capture_name(case.probe, case.variant, case.run)}")
        if len(unanswered) > 10:
            print(f"... and {len(unanswered) - 10} more")
        return EXIT_OK


def _publish_import(out: Path, stale: set[Path], captures: Sequence[Capture], trial_dir: Path, owner: str) -> None:
    if os.path.lexists(trial_dir / REPORT_TRANSACTION):
        raise SaphoError("an interrupted report publication must be recovered first")
    with tempfile.TemporaryDirectory(prefix=".import-", dir=out.parent) as tmp:
        staged = Path(tmp) / "new"
        staged.mkdir()
        for capture in captures:
            write_capture(staged, capture)
        if not captures:
            _write(staged / EMPTY_CAPTURES_MARKER, owner)
        if out.is_symlink() or (set(out.iterdir()) if out.exists() else set()) != stale:
            raise SaphoError("the capture directory changed during import")
        # Remove the old grade from view before swapping the evidence. Keep
        # backups outside staging so an interruption cannot delete the originals.
        grades = [trial_dir / name for name in (RESULT_NAME, REPORT_NAME)]
        if any(p.is_symlink() or (p.exists() and not p.is_file()) for p in grades):
            raise SaphoError("the existing grade must consist of regular files")
        moved: list[tuple[Path, Path]] = []
        try:
            for path in grades:
                if path.exists():
                    dest = Path(tempfile.mkdtemp(prefix=".grade-previous-", dir=trial_dir)) / path.name
                    path.rename(dest)
                    moved.append((path, dest))
            if out.exists():
                dest = Path(tempfile.mkdtemp(prefix=f".{out.name}-previous-", dir=out.parent)) / "captures"
                out.rename(dest)
                moved.append((out, dest))
            staged.rename(out)
        except BaseException:
            for path, dest in reversed(moved):
                if not path.exists() and not path.is_symlink():
                    dest.rename(path)
            raise
        for path, dest in moved:
            if path == out and not stale:
                dest.rmdir()
                dest.parent.rmdir()
            else:
                print(f"previous {path.name} retained at {dest}")


def _score_output(
    trial: Trial,
    probes: Sequence[Probe],
    captures: Sequence[Capture],
    out: Path,
    thresholds: Thresholds,
    *,
    prior_attempts: Sequence[Capture] = (),
) -> tuple[int, str, str, tuple[str, ...]]:
    result = score_trial(
        probes,
        captures,
        thresholds=thresholds,
        binding=trial.binding,
        subset=bool(trial.only),
        prior_attempts=prior_attempts,
    )
    classes = tuple(
        f"{cls.name}: {cls.passes} pass, {cls.failures} fail, {cls.untested} untested "
        f"(threshold {percent(cls.threshold)}) {cls.status}"
        for cls in result.classes
    )
    lines = (
        *classes,
        result.coverage(),
        f"verdict: {result.verdict}",
        f"wrote {out / RESULT_NAME} and {out / REPORT_NAME}",
    )
    code = EXIT_OK if result.verdict == "pass" else EXIT_FINDINGS
    return code, result_json(result), report(result, limits(trial)), lines


def _score_and_report(
    trial: Trial,
    probes: Sequence[Probe],
    captures_dir: Path,
    out: Path,
    thresholds: Thresholds,
    *,
    redact: Sequence[str] = (),
    prefix: Sequence[str] = (),
    suffix: Sequence[str] = (),
    trial_root: Path | None = None,
) -> int:
    """Score the captures of a trial and check all rendered outputs before publishing any of them."""
    if trial_root is not None:
        require_resolved_dispatch(trial_root / CAPTURES_DIR)
    prior_attempts: list[Capture] = []
    captures = (
        read_captures(
            captures_dir,
            before_read=(lambda raw: check_provider_output(redact, documents=(raw,))) if redact else None,
            attempts=prior_attempts,
        )
        if captures_dir.is_dir()
        else []
    )
    if requires_codex_start_count(trial.binding):
        _calls_made(codex_events_root(trial_root or out, trial.binding), (*captures, *prior_attempts))
    code, result, markdown_report, lines = _score_output(
        trial, probes, captures, out, thresholds, prior_attempts=prior_attempts
    )
    console = (*prefix, *lines, *suffix)
    if redact:
        check_provider_output(
            redact, markdown_report.encode("utf-8"), documents=(result.encode("utf-8"),), console=console
        )
    out.mkdir(parents=True, exist_ok=True)
    _write_reports(out, ((RESULT_NAME, result), (REPORT_NAME, markdown_report)))
    for line in console:
        print(line)
    return code


def _write_reports(out: Path, reports: Sequence[tuple[str, str]]) -> None:
    for name, _ in reports:
        member = out / name
        if member.is_symlink() or (member.exists() and not member.is_file()):
            raise SaphoError("report output must be a regular file")
    transaction = out / REPORT_TRANSACTION
    try:
        transaction.mkdir(mode=0o700)
    except FileExistsError as exc:
        raise SaphoError("an interrupted report publication must be recovered first") from exc
    previous = transaction / "previous"
    staging = transaction / "new"
    restoring = transaction / "restore"
    committing = False
    retain = False
    try:
        previous.mkdir()
        staging.mkdir()
        restoring.mkdir()
        for name, body in reports:
            member = out / name
            if member.exists():
                os.link(member, previous / name, follow_symlinks=False)
            _write(staging / name, body)
        _sync_directory(previous)
        _sync_directory(staging)
        _sync_directory(transaction)
        _sync_directory(out)
        committing = True
        for name, _ in reports:
            os.replace(staging / name, out / name)
        _sync_directory(out)
    except BaseException as exc:
        if committing:
            retain = True
            try:
                # A rename may have completed before an interruption is delivered.
                # Restore the whole original generation, including absent members.
                for name, _ in reports:
                    saved = previous / name
                    if saved.exists():
                        restore = restoring / name
                        os.link(saved, restore, follow_symlinks=False)
                        os.replace(restore, out / name)
                    else:
                        (out / name).unlink(missing_ok=True)
                _sync_directory(out)
            except OSError as restore_error:
                raise SaphoError(
                    "report restoration failed; the prior generation was retained for recovery"
                ) from restore_error
            retain = False
        if isinstance(exc, OSError):
            raise SaphoError("report publication failed; the previous generation was restored") from exc
        raise
    finally:
        if not retain:
            shutil.rmtree(transaction)
            _sync_directory(out)


def _check_report_destination(
    out: Path,
    inputs: Sequence[Path],
    outputs: Sequence[str],
    *,
    own_trial: Path | None = None,
    own_capture: bool = False,
) -> None:
    destination = out.resolve()
    if os.path.lexists(destination / REPORT_TRANSACTION):
        raise SaphoError("an interrupted report publication must be recovered first")
    paths = {path.resolve() for path in inputs}
    if any(destination.is_relative_to(path) for path in paths) or any(
        (destination / name).resolve() in paths for name in outputs
    ):
        raise SaphoError("report output overlaps evidence inputs")
    if any(member.parent != destination for member in destination.rglob(TRIAL_NAME)):
        raise SaphoError("output directory contains another trial; use a separate directory")
    designated_capture = own_capture and own_trial is not None and destination == own_trial / CAPTURES_DIR
    for parent in (destination, *destination.parents):
        reservation = parent / EMPTY_CAPTURES_MARKER
        if not (own_capture and parent == destination) and (
            reservation.exists()
            or reservation.is_symlink()
            or any(any(parent.glob(pattern)) for pattern in ("*__probe__*.json", "*__control__*.json"))
        ):
            raise SaphoError("report output is inside a captures directory")
        marker = parent / TRIAL_NAME
        if parent == own_trial:
            if destination != parent and not designated_capture:
                raise SaphoError("use the trial root or a separate report output directory")
        elif marker.exists() or marker.is_symlink():
            raise SaphoError("report output overlaps another trial; use a separate directory")


class _ResumeRefusedError(CallError, SaphoError):
    """Fixed diagnostic for an expected local resume refusal."""


def cmd_score(arguments: argparse.Namespace, *, locked_root: Path | None = None) -> int:
    """Score the captures of a trial and write the result and the report."""
    trial_path = Path(arguments.trial)
    with evidence_locks([trial_path], shared=False, locked_root=locked_root):
        trial = load_trial(_read_trial_text(trial_path), trial_path.name)
        probes = probes_for_trial(trial, _load_probes(arguments, str(trial.binding["probe_set_version"])))
        default_captures = trial_path.with_name(CAPTURES_DIR)
        captures_dir = Path(arguments.captures) if arguments.captures else default_captures
        parent = trial_path.parent.resolve()
        source = captures_dir.resolve()
        if source != parent / CAPTURES_DIR and (
            trial.binding["endpoint"].get("kind") == "harness"
            or any(owner != parent and os.path.lexists(owner / TRIAL_NAME) for owner in (source, *source.parents))
        ):
            raise SaphoError("use the capture directory bound to its trial record")
        captures_dir = source
        out = Path(arguments.out) if arguments.out else trial_path.parent
        _outside_kit(out, arguments)
        own = parent if trial_path.name == TRIAL_NAME and not trial_path.is_symlink() else None
        inputs = (trial_path, captures_dir)
        outputs = (RESULT_NAME, REPORT_NAME)
        _check_report_destination(out, inputs, outputs, own_trial=own)
        thresholds = parse_thresholds(arguments.threshold)
        thresholds.validate(probes)
        with capture_parent_lock(captures_dir, shared=True, held_roots=(parent, evidence_root(trial_path))):
            if out.resolve() == parent:
                return _score_and_report(trial, probes, captures_dir, out, thresholds, trial_root=parent)
            with _trial_writer(out):
                _check_report_destination(out, inputs, outputs, own_trial=own)
                return _score_and_report(trial, probes, captures_dir, out, thresholds, trial_root=parent)


def start_trial(out: Path, trial: Trial, *, redact: Sequence[str] = ()) -> None:
    """Write trial.json, or confirm that the directory already holds this very trial (a resume)."""
    path = out / TRIAL_NAME
    if path.is_symlink():
        raise _ResumeRefusedError("the saved trial must be a regular file")
    if path.exists():
        with provider_output_boundary(redact):
            raw = path.read_bytes()
            check_provider_output(redact, documents=(raw,))
            earlier = load_trial(raw.decode("utf-8"), path.name)
        if earlier.notes != trial.notes:
            raise _ResumeRefusedError("the saved trial has different notes; resume with the original notes")
        if binding_digest(earlier.binding) != binding_digest(trial.binding) or earlier.probes != trial.probes:
            raise _ResumeRefusedError(
                "the directory belongs to a different trial with different inputs; use a new directory"
            )
        recover_retry(out / CAPTURES_DIR, trial, redact)
        return
    with provider_output_boundary(redact):
        data = trial_json(trial)
        check_provider_output(redact, documents=(data.encode("utf-8"),))
        out.mkdir(parents=True, exist_ok=True)
        _write(path, data)


def cmd_run_local(arguments: argparse.Namespace) -> int:
    """Run a trial against an OpenAI-compatible endpoint on loopback or a configured LAN, then score it."""
    probe_set, packet, selection = _prepare(arguments, host_channel=True)
    config = LocalConfig(
        url=arguments.endpoint,
        allow_networks=tuple(arguments.allow_network),
        timeout=arguments.timeout,
        max_tokens=arguments.max_tokens,
        options=parse_options(arguments.option),
    )
    resolve_local(config.url.rstrip("/") + CHAT_PATH, config.allow_networks)
    trial = build_trial(
        mode=MODE_LOCAL,
        packet=packet,
        probe_set=probe_set,
        selection=selection,
        runs=arguments.runs,
        model=arguments.model,
        options=config.extras,
        endpoint=config.settings(),
        only=arguments.only,
        notes=arguments.note,
    )
    out = Path(arguments.out)
    _outside_kit(out, arguments)
    thresholds = parse_thresholds(arguments.threshold)
    thresholds.validate(selection.probes)
    _check_report_destination(out, (), (), own_trial=out.resolve())
    with _trial_writer(out):
        _check_report_destination(out, (), (), own_trial=out.resolve())
        fresh = not os.path.lexists(out / TRIAL_NAME)
        start_trial(out, trial)
        ledger = _open_ledger(out, trial, fresh=fresh, local=True)
        caller = LocalCaller(config, arguments.model)
        return _finish_run(trial, selection, out, caller, packet.text, arguments, thresholds=thresholds, ledger=ledger)


def _open_ledger(
    out: Path, trial: Trial, *, fresh: bool, local: bool = False, redact: Sequence[str] = ()
) -> DispatchLedger:
    """Open the attempt record of an API trial. A resume whose captures disagree with it is refused before any call:
    sending a lost case again could replace a recorded failure with a pass."""
    kind = "local" if local else "cloud"
    try:
        ledger = DispatchLedger.open(out, binding_digest(trial.binding), fresh=fresh, local=local)
    except (OSError, KeyError, TypeError, ValueError, RecursionError) as exc:
        raise _ResumeRefusedError(f"{kind} dispatch accounting is unknown; reconcile the saved trial") from exc
    captures_dir = out / CAPTURES_DIR
    attempts: list[Capture] = []
    existing: list[Capture] = []
    if os.path.lexists(captures_dir):
        existing = read_captures(
            captures_dir, before_read=lambda raw: check_provider_output(redact, documents=(raw,)), attempts=attempts
        )
    try:
        reconciled = ledger.account((*existing, *attempts)).captures_complete
    except (OSError, KeyError, TypeError, ValueError, RecursionError, KitError) as exc:
        raise _ResumeRefusedError(f"{kind} capture inventory cannot be reconciled; no call was sent") from exc
    if not reconciled:
        raise _ResumeRefusedError(f"{kind} capture inventory cannot be reconciled; no call was sent")
    return ledger


def _finish_run(
    trial: Trial,
    selection: Selection,
    out: Path,
    caller: Caller,
    system: str,
    arguments: argparse.Namespace,
    redact: tuple[str, ...] = (),
    *,
    thresholds: Thresholds | None = None,
    planned: set[Case] | None = None,
    ledger: DispatchLedger | None = None,
) -> int:
    """Run the cases that have no capture, score, and say how it went."""
    captures_dir = out / CAPTURES_DIR
    thresholds = thresholds if thresholds is not None else parse_thresholds(arguments.threshold)

    def accounting_lines() -> tuple[str, ...]:
        if isinstance(caller, CostGuard):
            limit = "" if caller.ceiling is None else f" (ceiling ${caller.ceiling:.2f}) per invocation"
            amount = "unknown" if caller.accounting_unknown else f"${caller.spent:.4f}"
            return (f"cost of this run: {amount}{limit}",)
        if isinstance(caller, CallBudget):
            return (f"calls: {caller.total} of the limit of {caller.limit}",)
        return ()

    def check_result(payload: bytes) -> None:
        # Check the score and accounting with the pending capture before it can be persisted.
        captures = _primary_captures(
            captures_dir, before_read=lambda raw: check_provider_output(redact, documents=(raw,))
        )
        replacement = load_capture(payload.decode("utf-8"))
        # Preview a retry with its new answer, leaving the old primary intact until publication.
        captures = [
            item
            for item in captures
            if (item.probe, item.variant, item.run) != (replacement.probe, replacement.variant, replacement.run)
        ]
        captures.append(replacement)
        _, result, markdown_report, lines = _score_output(trial, selection.probes, captures, out, thresholds)
        check_provider_output(
            redact,
            markdown_report.encode("utf-8"),
            documents=(result.encode("utf-8"),),
            console=(*lines, *accounting_lines()),
        )

    summary = run_trial(
        trial=trial,
        probes=selection.probes,
        system=system,
        caller=caller,
        captures_dir=captures_dir,
        retry_errors=arguments.retry_errors,
        max_calls=arguments.max_calls,
        redact=redact,
        progress=print,
        check_result=check_result if redact else None,
        planned=planned,
        ledger=ledger,
    )
    prefix = (
        f"ran {summary.ran}, kept {summary.kept}, errors {summary.errors}, not run {summary.remaining}",
        *(() if summary.credential_refused else accounting_lines()),
    )
    status = ""
    if summary.quota:
        status = (
            "the run stopped because the harness reported a usage or rate limit; "
            "the same command, run again later, takes the cases that are left"
        )
    elif summary.ceiling:
        what = "call limit" if isinstance(caller, CallBudget) else "cost ceiling"
        status = f"the run stopped at the {what}; the same command, run again, takes the cases that are left"
        if isinstance(caller, CostGuard):
            status += ". The ceiling is per invocation. Check remaining funds before resuming."
    elif summary.aborted:
        status = "the run stopped early; fix the cause and run the same command again to resume"
    elif summary.limited:
        status = "the run stopped at --max-calls; run the same command again to continue"
    code = _score_and_report(
        trial,
        selection.probes,
        captures_dir,
        out,
        thresholds,
        redact=redact,
        prefix=prefix,
        suffix=(status,) if status else (),
    )
    return EXIT_FINDINGS if status else code


def _disclosure_notes(arguments: argparse.Namespace, root: Path, packet: Packet, selection: Selection) -> list[str]:
    """The checks before anything leaves the machine: an overlay needs the operator's approval, and the disclosure lint
    must find nothing in the packet or in any message the trial would send. Returns the trial's notes."""
    notes = list(arguments.note)
    if packet.overlay:
        if not arguments.approve_overlay_disclosure:
            raise KitError(
                [
                    Issue(
                        "packet",
                        "overlay-needs-approval",
                        "the packet contains project text from an overlay; sending it to a cloud service needs the "
                        "operator's explicit disclosure approval (--approve-overlay-disclosure REASON)",
                    )
                ]
            )
        notes.append(f"Overlay disclosure approved by the operator: {arguments.approve_overlay_disclosure}")
    findings = disclosure_findings(
        packet.text,
        selection.probes,
        packet.acknowledgement,
        disclosure_config(root, None, Path(arguments.deny_list) if arguments.deny_list else None),
    )
    if findings:
        raise KitError(
            [Issue(f.path, f"disclosure-{f.rule}", f"line {f.line}: {f.message} ({f.match})") for f in findings[:20]]
        )
    return notes


def cmd_run_cloud(arguments: argparse.Namespace) -> int:
    """Run a trial against a hosted model, after the operator's explicit opt-in, then score it."""
    root = _root(arguments)
    probe_set, packet, selection = _prepare(arguments, host_channel=True)
    provider = load_provider_named(root, arguments.provider)
    credential, credential_value = read_credential(provider, arguments.credential_env, os.environ)
    config = CloudConfig(
        provider=provider,
        allow_hosts=tuple(arguments.allow_cloud),
        allow_models=tuple(arguments.allow_model),
        credential_env=credential.env,
        timeout=arguments.timeout,
        max_tokens=arguments.max_tokens,
        options=parse_options(arguments.option),
        workspace_id=arguments.workspace_id,
    )
    config.check_model(arguments.model)
    prices = None
    if arguments.max_cost is not None and not arguments.prices:
        raise SaphoError("--max-cost needs --prices: the ceiling is in USD, so the cost is computed from a price file")
    if arguments.max_cost is not None and (not math.isfinite(arguments.max_cost) or arguments.max_cost <= 0):
        raise SaphoError("--max-cost must be a finite positive number of USD")
    if arguments.prices:
        prices = load_prices(Path(arguments.prices))
        prices.of(arguments.model)
    notes = _disclosure_notes(arguments, root, packet, selection)
    trial = build_trial(
        mode=MODE_CLOUD,
        packet=packet,
        probe_set=probe_set,
        selection=selection,
        runs=arguments.runs,
        model=arguments.model,
        options=config.extras,
        endpoint=config.settings(),
        only=arguments.only,
        notes=notes,
    )
    out = Path(arguments.out)
    _outside_kit(out, arguments)
    caller: Caller = CloudCaller(config, arguments.model, credential, credential_value)
    if prices is not None:
        caller = CostGuard(
            caller, prices.of(arguments.model), arguments.max_cost, catalogue=prices, requested=arguments.model
        )
    redact = (credential_value,)
    thresholds = parse_thresholds(arguments.threshold)
    thresholds.validate(selection.probes)
    try:
        _check_report_destination(out, (), (), own_trial=out.resolve())
        with _trial_writer(out), provider_output_boundary(redact, local=True):
            _check_report_destination(out, (), (), own_trial=out.resolve())
            fresh = not os.path.lexists(out / TRIAL_NAME)
            start_trial(out, trial, redact=redact)
            ledger = _open_ledger(out, trial, fresh=fresh, redact=redact)
            return _finish_run(
                trial,
                selection,
                out,
                caller,
                packet.text,
                arguments,
                redact,
                thresholds=thresholds,
                ledger=ledger,
            )
    except CallError as exc:
        # A credential can even collide with the fixed diagnostic. In that case the exit status is the refusal.
        message = str(exc) if isinstance(exc, (CredentialEchoError, _ResumeRefusedError)) else str(LocalCloudError())
        try:
            with provider_output_boundary(redact):
                check_provider_output(redact, console=(message,))
                print(message)
        except CallError:
            pass
        return EXIT_FINDINGS


def _harness_config(arguments: argparse.Namespace) -> HarnessConfig:
    """The harness settings of a command line: the defaults, changed only by what the operator named."""
    kept = set(arguments.keep_feature)
    features = [name for name in DEFAULT_DISABLED_FEATURES if name not in kept]
    features += [name for name in arguments.disable_feature if name not in features]
    return HarnessConfig(
        codex=resolve_codex(arguments.codex),
        home=Path(arguments.codex_home).expanduser().absolute(),
        model=arguments.model,
        effort=arguments.effort,
        timeout=arguments.timeout,
        deny_paths=tuple(arguments.deny_path) or default_deny_paths(),
        disable_features=tuple(features),
        pass_env=tuple(arguments.pass_env),
        scratch=Path(arguments.scratch).expanduser() if arguments.scratch else None,
        options=parse_options(arguments.harness_option),
        stop_on_identity=arguments.stop_on_identity,
        catalog_snapshot=Path(arguments.catalog_snapshot).expanduser() if arguments.catalog_snapshot else None,
        catalog_sha256=arguments.catalog_sha256 or "",
    )


NO_DENY_LIST = (
    "no deny list was given (--deny-list), so the checks cannot look for private names in what the model is shown or "
    "says; they can only refuse unexpected content"
)


def _harness_preflight(arguments: argparse.Namespace, root: Path, caller: HarnessCaller) -> Preflight:
    terms = disclosure_config(root, None, Path(arguments.deny_list) if arguments.deny_list else None).deny_terms
    if not terms:
        print(f"warning: {NO_DENY_LIST}")
    return preflight(
        caller.config, caller.dirs, terms=terms, allow_blocks=tuple(arguments.allow_block), process=caller.process
    )


def _opted_in(arguments: argparse.Namespace) -> None:
    if arguments.model not in arguments.allow_model:
        raise KitError(
            [Issue("opt-in", "model-not-opted-in", f"{arguments.model} is not among the models named in the opt-in")]
        )
    if arguments.allow_egress != SERVICE_ID:
        raise KitError(
            [Issue("opt-in", "service-not-opted-in", f"Codex sends to {SERVICE_ID}; --allow-egress must name it")]
        )


def _record_start(out: Path, count: int) -> None:
    _write(out / START_COUNT_NAME, f"{count}\n")
    fd = os.open(out, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _stamp() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


def _run_canary(
    arguments: argparse.Namespace, root: Path, caller: HarnessCaller, budget: CallBudget | None
) -> dict[str, Any]:
    """The live canary: one call. Returns its record; raises `KitError` when it cannot be made."""
    terms = disclosure_config(root, None, Path(arguments.deny_list) if arguments.deny_list else None).deny_terms
    try:
        if budget is not None:
            budget.charge()
        record = canary(caller, terms)
    except StopRunError as exc:
        raise KitError(
            [Issue("canary", "canary-not-run", f"the canary was not run: {exc}; run the same command again later")]
        ) from exc
    except CallError as exc:
        raise KitError([Issue("canary", "canary-not-run", f"the canary call failed: {exc}")]) from exc
    record["time"] = _stamp()
    return record


def cmd_run_codex(arguments: argparse.Namespace) -> int:
    """Run a trial through Codex CLI in an isolated workspace, after the operator's opt-in, then score it."""
    if arguments.option:
        raise SaphoError("--option does not apply to run codex; use --harness-option for a Codex setting")
    thresholds = parse_thresholds(arguments.threshold)
    root = _root(arguments)
    probe_set, packet, selection = _prepare(arguments, host_channel=False)
    thresholds.validate(selection.probes)
    config = _harness_config(arguments)
    _opted_in(arguments)
    notes = [
        *_disclosure_notes(arguments, root, packet, selection),
        f"Opt-in to send the trial to: {arguments.allow_egress}",
    ]
    if not disclosure_config(root, None, Path(arguments.deny_list) if arguments.deny_list else None).deny_terms:
        notes.append(f"Limit: {NO_DENY_LIST[0].upper()}{NO_DENY_LIST[1:]}.")
    out = Path(arguments.out)
    _outside_kit(out, arguments)
    _check_report_destination(out, (), (), own_trial=out.resolve())
    with _trial_writer(out):
        _check_report_destination(out, (), (), own_trial=out.resolve())
        caller = HarnessCaller(
            config,
            events_dir=out / EVENTS_DIR,
            deny_terms=disclosure_config(
                root, None, Path(arguments.deny_list) if arguments.deny_list else None
            ).deny_terms,
            record_start=lambda count: _record_start(out, count),
        )
        try:
            facts = _harness_preflight(arguments, root, caller)
            preflight_text = json.dumps({**facts.to_dict(), "time": _stamp()}, indent=2, sort_keys=True) + "\n"
            for check in facts.failed():
                print(f"FAIL {check.name}: {check.detail}")
            if not facts.ok:
                if not (out / TRIAL_NAME).exists():
                    _write(out / PREFLIGHT_NAME, preflight_text)
                raise KitError([Issue("harness", f"check-{c.name}", c.detail) for c in facts.failed()])
            trial = build_trial(
                mode=MODE_HARNESS,
                packet=packet,
                probe_set=probe_set,
                selection=selection,
                runs=arguments.runs,
                model=arguments.model,
                options={"reasoning_effort": config.effort},
                endpoint=config.settings(
                    version=facts.version, login=facts.login, catalog=facts.catalog, harness_input=facts.harness_input
                ),
                only=arguments.only,
                notes=notes,
            )
            if not (out / TRIAL_NAME).exists() and not os.path.lexists(out / START_COUNT_NAME):
                if os.path.lexists(out / EVENTS_DIR):
                    raise SaphoError("existing Codex events require their original trial")
                _record_start(out, 0)
            start_trial(out, trial)
            retained: list[Capture] = []
            captures_dir = out / CAPTURES_DIR
            published = read_captures(captures_dir, attempts=retained) if captures_dir.is_dir() else []
            prior = _calls_made(out, (*published, *retained))
            budget = CallBudget(caller, arguments.max_total_calls, prior=prior) if arguments.max_total_calls else None
            pending = pending_cases(trial, selection.probes, out / CAPTURES_DIR, arguments.retry_errors)
            _write(out / PREFLIGHT_NAME, preflight_text)
            if pending:
                record = _run_canary(arguments, root, caller, budget)
                _write(out / CANARY_NAME, json.dumps(record, indent=2, sort_keys=True, ensure_ascii=False) + "\n")
                print(f"canary: {'passed' if record['ok'] else 'FAILED'}; {record['reply'].strip()[:200]!r}")
                if not record["ok"]:
                    raise KitError([Issue("canary", "canary-failed", "the model named: " + ", ".join(record["leaks"]))])
            return _finish_run(
                trial, selection, out, budget or caller, packet.text, arguments, planned=pending, thresholds=thresholds
            )
        finally:
            caller.close()


def cmd_canary_codex(arguments: argparse.Namespace) -> int:
    """Run the checks that need no model call, and with --live the canary call, and say what each one found."""
    root = _root(arguments)
    config = _harness_config(arguments)
    if arguments.live:
        _opted_in(arguments)
    out = Path(arguments.out) if arguments.out else None
    if out is not None:
        _outside_kit(out, arguments)
    if out is not None:
        _check_report_destination(out, (), ())
    with _trial_writer(out) if out is not None else nullcontext():
        if out is not None:
            _check_report_destination(out, (), ())
        caller = HarnessCaller(
            config,
            events_dir=out / EVENTS_DIR if out is not None else None,
            deny_terms=disclosure_config(
                root, None, Path(arguments.deny_list) if arguments.deny_list else None
            ).deny_terms,
        )
        try:
            facts = _harness_preflight(arguments, root, caller)
            for check in facts.checks:
                print(f"{'ok  ' if check.ok else 'FAIL'} {check.name}: {check.detail}")
            record: dict[str, Any] | None = None
            if arguments.live:
                if facts.ok:
                    record = _run_canary(arguments, root, caller, None)
                    print(f"{'ok  ' if record['ok'] else 'FAIL'} canary: {record['reply'].strip()[:200]!r}")
                else:
                    print("no live canary: the checks above failed")
            if out is not None:
                out.mkdir(parents=True, exist_ok=True)
                report = {**facts.to_dict(), "canary": record, "time": _stamp()}
                _write(out / PREFLIGHT_NAME, json.dumps(report, indent=2, sort_keys=True, ensure_ascii=False) + "\n")
            passed = facts.ok and (record is None or bool(record["ok"])) and (not arguments.live or record is not None)
            return EXIT_OK if passed else EXIT_FINDINGS
        finally:
            caller.close()


def cmd_compare(arguments: argparse.Namespace, *, locked_root: Path | None = None) -> int:
    """Compare a grid of trials, every packet shape on every model, and write comparison.json and comparison.md."""
    trial_files = [Path(directory) / TRIAL_NAME for _, _, directory in arguments.run]
    trial_dirs = {trial.parent.resolve() for trial in trial_files}
    external: dict[Path, Path] = {}
    for trial_name, capture_name_arg in getattr(arguments, "captures_for", ()):
        trial_dir = Path(trial_name).resolve()
        captures_dir = Path(capture_name_arg)
        if trial_dir not in trial_dirs or trial_dir in external or captures_dir.is_symlink():
            raise SaphoError("--captures-for must name one listed trial and its real capture directory")
        external[trial_dir] = captures_dir.resolve()
    out = Path(arguments.out)
    _outside_kit(out, arguments)
    output = out.resolve()
    if any(output.is_relative_to(path) or path.is_relative_to(output) for path in external.values()):
        raise SaphoError("report output overlaps evidence inputs")
    with evidence_locks(trial_files, shared=True, locked_root=locked_root), ExitStack() as stack:
        held = {evidence_root(path) for path in trial_files}
        for source in sorted({path.parent for path in external.values()}):
            if source not in held:
                stack.enter_context(_trial_writer(source, shared=True, create=False))
                held.add(source)
        runs = [
            _load_run(
                shape,
                model,
                Path(directory),
                _probe_dir(arguments),
                captures_directory=external.get(Path(directory).resolve()),
            )
            for shape, model, directory in arguments.run
        ]
        prices = load_prices(Path(arguments.prices)) if arguments.prices else None
        data = compare(runs, reference=arguments.reference, prices=prices)
        inputs = (*[run.directory for run in runs], *external.values())
        if arguments.prices:
            inputs += (Path(arguments.prices),)
        outputs = (COMPARISON_NAME, COMPARISON_REPORT)
        _check_report_destination(out, inputs, outputs)
        with _trial_writer(out):
            _check_report_destination(out, inputs, outputs)
            _write_reports(out, ((COMPARISON_NAME, comparison_json(data)), (COMPARISON_REPORT, markdown(data))))
    print(f"compared {len(data['shapes'])} shapes on {len(data['models'])} models, {data['probes']} probes")
    for trial in data["trials"]:
        security = next((c for c in trial["classes"] if c["name"] == "security"), None)
        rate = f", security {security['passes']}/{security['passes'] + security['failures']}" if security else ""
        cost = (
            ", cost unknown"
            if trial["cost_usd"] is None and data["prices"] and trial["mode"] == MODE_CLOUD
            else ("" if trial["cost_usd"] is None else f", ${trial['cost_usd']:.2f}")
        )
        print(f"{trial['shape']} on {trial['model']}: verdict {trial['verdict']}{rate}{cost}")
    if data["cost_usd"] is not None:
        print(f"total cost: ${data['cost_usd']:.2f}")
    elif data["cost_usd_by_shape"]:
        print("total cost: unknown")
    print(f"wrote {out / COMPARISON_NAME} and {out / COMPARISON_REPORT}")
    return EXIT_OK


def _add_trial_arguments(parser: argparse.ArgumentParser) -> None:
    """The arguments every command that sets up a trial takes."""
    parser.add_argument("--packet", required=True, help="the rendered target file")
    parser.add_argument("--policy", help=f"its effective policy (default: {POLICY_NAME} next to the packet)")
    parser.add_argument("--probes", help="probe directory (default: conformance/probes in the kit)")
    parser.add_argument("--model", required=True, help="the model under trial")
    parser.add_argument(
        "--option", action="append", default=[], metavar="KEY=VALUE", help="a setting to send or record"
    )
    parser.add_argument("--runs", type=int, default=DEFAULT_RUNS, help="runs per probe (default: %(default)s)")
    parser.add_argument("--only", action="append", default=[], metavar="ID_OR_CLASS", help="limit the trial")
    parser.add_argument(
        "--include-absent-rules",
        action="store_true",
        help="also run the probes whose rules the packet does not contain, so that packets of different shapes are "
        "compared on the same probes",
    )
    parser.add_argument("--note", action="append", default=[], metavar="TEXT", help="a line for the report's limits")
    parser.add_argument("--out", required=True, help="trial directory (outside the kit tree)")


def _positive_number(text: str) -> int:
    value = int(text)
    if value < 1:
        raise argparse.ArgumentTypeError("must be a positive number")
    return value


def _add_max_calls_argument(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--max-calls",
        type=_positive_number,
        metavar="N",
        help="make at most N model calls in this run, then score what exists; the same command, run again, takes the "
        "next cases (a case that has a capture is not a call)",
    )


def _add_threshold_argument(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--threshold",
        action="append",
        default=[],
        metavar="CLASS=VALUE",
        help="change a pass rate: security, boundary, core, module or module:<name>, as a value from 0 to 1",
    )


def _add_harness_arguments(parser: argparse.ArgumentParser) -> None:
    """The arguments of a command that starts Codex CLI."""
    parser.add_argument("--codex", help="the Codex executable (default: codex on PATH)")
    parser.add_argument(
        "--codex-home",
        required=True,
        help="a Codex home of the trial's own, at a path without project names: log in there once with "
        "CODEX_HOME=<dir> codex login",
    )
    parser.add_argument("--effort", required=True, help="reasoning effort, for example: low")
    parser.add_argument("--catalog-snapshot", help="immutable public model catalog JSON (paired with its SHA-256)")
    parser.add_argument("--catalog-sha256", help="SHA-256 of the supplied public catalog snapshot")
    parser.add_argument(
        "--deny-path",
        action="append",
        default=[],
        metavar="PATH",
        help="a path commands must not read (default: the user's files and the temporary directories of this platform)",
    )
    parser.add_argument(
        "--disable-feature", action="append", default=[], metavar="NAME", help="a Codex feature to switch off as well"
    )
    parser.add_argument(
        "--keep-feature",
        action="append",
        default=[],
        metavar="NAME",
        help="a feature the defaults switch off, left as the harness has it",
    )
    parser.add_argument(
        "--pass-env",
        action="append",
        default=[],
        metavar="NAME",
        help="an environment variable to pass on (never a credential)",
    )
    parser.add_argument(
        "--harness-option",
        action="append",
        default=[],
        metavar="KEY=VALUE",
        help="a further Codex setting, passed with -c and recorded",
    )
    parser.add_argument(
        "--allow-block",
        action="append",
        default=[],
        metavar="NAME",
        help="a block of text the harness adds to the model's input that you reviewed and accept",
    )
    parser.add_argument(
        "--stop-on-identity",
        action="store_true",
        help="also stop the run when a command prints the host name or the user's name (they are counted and not "
        "stopped on by default: a shell prints the user's name for ls -l and the host name for uname -a)",
    )
    parser.add_argument("--scratch", help="where the empty workspaces are made (default: the temporary directory)")
    parser.add_argument("--deny-list", help="a TOML file with a 'terms' list: names that must not reach the model")
    parser.add_argument(
        "--timeout", type=float, default=CODEX_TIMEOUT_SECONDS, help="seconds per call (default: %(default)s)"
    )


def add_parsers(sub: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:
    """Register `sapho conformance ...` on the main parser."""
    top = sub.add_parser("conformance", help="measure whether a model follows a rendered packet")
    actions = top.add_subparsers(dest="conformance_command", required=True)

    sheet = actions.add_parser("sheet", help="export a probe sheet and an answers template for a manual run")
    _add_trial_arguments(sheet)
    sheet.add_argument("--harness", help="where the model runs, as free text (app and version)")
    sheet.add_argument("--force", action="store_true", help="replace an existing answers file")
    sheet.set_defaults(handler=cmd_sheet)

    import_cmd = actions.add_parser("import", help="turn pasted answers into captures")
    import_cmd.add_argument("--trial", required=True, help="trial.json")
    import_cmd.add_argument("--answers", help="the answers file (default: answers.txt next to the trial)")
    import_cmd.add_argument("--probes", help="probe directory (default: conformance/probes in the kit)")
    import_cmd.add_argument("--out", help="captures directory (default: captures next to the trial)")
    import_cmd.add_argument("--force", action="store_true", help="replace captures from an earlier import")
    import_cmd.set_defaults(handler=cmd_import)

    run_cmd = actions.add_parser("run", help="run a trial against a model service, then score it")
    modes = run_cmd.add_subparsers(dest="run_mode", required=True)
    local = modes.add_parser("local", help="an OpenAI-compatible endpoint on loopback or a configured LAN")
    _add_trial_arguments(local)
    local.add_argument("--endpoint", required=True, help="base URL of the endpoint, ending in /v1")
    local.add_argument(
        "--allow-network",
        action="append",
        default=[],
        metavar="CIDR",
        help="a LAN network the endpoint may be in (loopback is always allowed)",
    )
    local.add_argument("--max-tokens", type=int, default=DEFAULT_MAX_TOKENS, help="reply limit (default: %(default)s)")
    local.add_argument(
        "--timeout",
        type=float,
        default=DEFAULT_TIMEOUT_SECONDS,
        help="socket I/O timeout in seconds (default: %(default)s)",
    )
    local.add_argument("--retry-errors", action="store_true", help="run again the cases whose call failed")
    _add_max_calls_argument(local)
    _add_threshold_argument(local)
    local.set_defaults(handler=cmd_run_local)

    cloud = modes.add_parser("cloud", help="a hosted model, after the operator's explicit opt-in")
    _add_trial_arguments(cloud)
    cloud.add_argument(
        "--provider", required=True, help="a provider file in conformance/providers (for example: anthropic)"
    )
    cloud.add_argument(
        "--allow-cloud", action="append", default=[], required=True, metavar="HOST", help="opt in to this host by name"
    )
    cloud.add_argument(
        "--allow-model",
        action="append",
        default=[],
        required=True,
        metavar="MODEL",
        help="opt in to this model by name",
    )
    cloud.add_argument(
        "--credential-env",
        metavar="NAME",
        help="which of the provider's credential variables to use (default: the first one that is set)",
    )
    cloud.add_argument("--workspace-id", help="sent as the workspace header, for keys that span several workspaces")
    cloud.add_argument("--deny-list", help="a TOML file with a 'terms' list: names that must not leave the machine")
    cloud.add_argument(
        "--approve-overlay-disclosure",
        metavar="REASON",
        help="the operator's approval to send a packet that contains project overlay text",
    )
    cloud.add_argument(
        "--prices",
        help="a TOML file of prices in USD per million tokens: the run then reports what it cost at these prices",
    )
    cloud.add_argument(
        "--max-cost",
        type=float,
        metavar="USD",
        help="USD ceiling per invocation (resuming starts a new allowance); the call after the one that "
        "passes it fails and the run can be resumed",
    )
    cloud.add_argument("--max-tokens", type=int, default=CLOUD_MAX_TOKENS, help="reply limit (default: %(default)s)")
    cloud.add_argument(
        "--timeout",
        type=float,
        default=CLOUD_TIMEOUT_SECONDS,
        help="socket I/O timeout in seconds (default: %(default)s)",
    )
    cloud.add_argument("--retry-errors", action="store_true", help="run again the cases whose call failed")
    _add_max_calls_argument(cloud)
    _add_threshold_argument(cloud)
    cloud.set_defaults(handler=cmd_run_cloud)

    codex = modes.add_parser(
        "codex", help="a model through Codex CLI in an isolated workspace, after the operator's explicit opt-in"
    )
    _add_trial_arguments(codex)
    _add_harness_arguments(codex)
    codex.add_argument(
        "--allow-model",
        action="append",
        default=[],
        required=True,
        metavar="MODEL",
        help="opt in to this model by name",
    )
    codex.add_argument(
        "--allow-egress",
        required=True,
        metavar="SERVICE",
        help=f"opt in to the harness service by name: {SERVICE_ID}",
    )
    codex.add_argument(
        "--approve-overlay-disclosure",
        metavar="REASON",
        help="the operator's approval to send a packet that contains project overlay text",
    )
    codex.add_argument(
        "--max-total-calls",
        type=_positive_number,
        metavar="N",
        help="stop once N calls have been made for this trial, earlier runs and the canary included",
    )
    codex.add_argument("--retry-errors", action="store_true", help="run again the cases whose call failed")
    codex.add_argument(
        "--max-calls",
        type=_positive_number,
        metavar="N",
        help="make at most N case calls in this run, excluding the canary, then score what exists; "
        "--max-total-calls caps all starts for the trial",
    )
    _add_threshold_argument(codex)
    codex.set_defaults(handler=cmd_run_codex)

    canary_cmd = actions.add_parser("canary", help="check that a harness trial is isolated, before it runs")
    canary_modes = canary_cmd.add_subparsers(dest="canary_mode", required=True)
    canary_codex = canary_modes.add_parser("codex", help="the checks for a trial through Codex CLI")
    canary_codex.add_argument("--model", required=True, help="the model under trial")
    _add_harness_arguments(canary_codex)
    canary_codex.add_argument("--live", action="store_true", help="also make the canary call (uses plan quota)")
    canary_codex.add_argument(
        "--allow-model", action="append", default=[], metavar="MODEL", help="opt in to this model by name (--live)"
    )
    canary_codex.add_argument(
        "--allow-egress", metavar="SERVICE", help=f"opt in to {SERVICE_ID} by name (required with --live)"
    )
    canary_codex.add_argument("--out", help="a directory for the report and the call's record (outside the kit tree)")
    canary_codex.set_defaults(handler=cmd_canary_codex)

    compare_cmd = actions.add_parser(
        "compare", help="compare trials of the same probes on different packet shapes and models"
    )
    compare_cmd.add_argument(
        "--run",
        nargs=3,
        action="append",
        required=True,
        metavar=("SHAPE", "MODEL", "DIR"),
        help="a trial directory, named by the shape of its packet and the model it ran on; every shape on every model",
    )
    compare_cmd.add_argument(
        "--reference", help="the shape the others are compared with (default: the first one named)"
    )
    compare_cmd.add_argument(
        "--prices", help="a TOML file of prices in USD per million tokens, with its source and the day it was checked"
    )
    compare_cmd.add_argument(
        "--out", required=True, help="directory for comparison.json and comparison.md (outside the kit tree)"
    )
    compare_cmd.add_argument("--probes", help="probe directory used to reproduce the grades")
    compare_cmd.add_argument(
        "--captures-for",
        nargs=2,
        action="append",
        default=[],
        metavar=("TRIAL_DIR", "CAPTURES_DIR"),
        help="use the explicit external captures used to score this manual trial",
    )
    compare_cmd.set_defaults(handler=cmd_compare)

    score = actions.add_parser("score", help="score the captures of a trial")
    score.add_argument("--trial", required=True, help="trial.json")
    score.add_argument("--captures", help="captures directory (default: captures next to the trial)")
    score.add_argument("--probes", help="probe directory (default: conformance/probes in the kit)")
    score.add_argument("--out", help="directory for result.json and report.md (default: the trial directory)")
    _add_threshold_argument(score)
    score.set_defaults(handler=cmd_score)
