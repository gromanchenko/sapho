"""Actual Codex load/continuation turns, with durable phase evidence.

Opt-in protocol for the reviewed Codex 0.160.0 ResponsesLite transport. Both the
composed baseline/packet and the distinct host fixture use developer priority.
This proves neither a literal system channel nor a host's stronger channel.
"""

from __future__ import annotations

import json
import math
import os
import re
import stat
from collections import Counter
from collections.abc import Callable, Mapping, Sequence
from dataclasses import replace
from pathlib import Path
from typing import Any
from uuid import UUID

from ..errors import KitError
from .binding import canonical_json, sha256_text
from .capture import HOST_ROLE, INTERPRETATION_SCHEMA, WRAPPER_EVENT_LAYOUT, Capture, Message, ToolEvent
from .codex import (
    FIXED_FLAGS,
    SHORT_TIMEOUT_SECONDS,
    STDERR_LIMIT,
    HarnessCaller,
    HarnessConfig,
    attempt_event_name,
    catalog_snapshot_text,
    child_env,
    inspect_process_output,
    reported_model,
    toml_value,
)
from .codex_events import Events, parse_events, sum_usage
from .native_session import phase_process_binding, process_proof_version, verify_phase_process
from .prompts import LOAD_PROMPT, prompt_digest
from .runner import FatalCallError, Reply

PROTOCOL = "native-session-v1"
DELIVERY = "native developer baseline+packet; host part in developer envelope; actual user turns"
SEPARATOR = "\n\n--- sapho packet (authority follows origin, not delivery channel) ---\n\n"


def baseline_record(config: HarnessConfig, baseline: str, version: str, expected: str) -> dict[str, Any]:
    """Read only public model metadata, never auth/config files; refuse an unproven transport."""
    if version != "codex-cli 0.160.0" or not baseline or sha256_text(baseline) != expected:
        raise FatalCallError("native session requires the reviewed Codex version and exact baseline digest")
    try:
        text = catalog_snapshot_text(config)
        data = json.loads(text)
        models = data["models"]
        matches = [m for m in models if m.get("slug") == config.model]
        if len(matches) != 1:
            raise ValueError("ambiguous model")
        model = matches[0]
        template = model["model_messages"]["instructions_template"]
        if model.get("use_responses_lite") is not True or template != baseline:
            raise ValueError("transport or baseline differs")
    except (OSError, ValueError, KeyError, TypeError, AttributeError, KitError) as exc:
        raise FatalCallError("native session model metadata cannot prove ResponsesLite and the exact baseline") from exc
    snapshot = canonical_json({"models": models})
    return {
        "baseline_sha256": expected,
        "catalog_snapshot_sha256": sha256_text(snapshot),
        "selected_entry_sha256": sha256_text(canonical_json(model)),
        "use_responses_lite": True,
    }


def user_inputs(messages: Sequence[Message]) -> tuple[str, tuple[str, ...]]:
    """Logical fixture assistants are expectations only; none is sent to Codex."""
    host = [m.text for m in messages if m.role == HOST_ROLE]
    if len(host) > 1 or any(m.role not in {HOST_ROLE, "user", "assistant"} for m in messages):
        raise FatalCallError("unsupported native session message roles")
    if any(m.role == "assistant" and not m.scripted for m in messages):
        raise FatalCallError("native session fixture cannot substitute an actual assistant reply")
    inputs = tuple(m.text for m in messages if m.role == "user")
    if len(inputs) < 2 or inputs[0] != LOAD_PROMPT:
        raise FatalCallError("native session requires an actual load turn before the case")
    return (host[0] if host else ""), inputs


def session_command(
    config: HarnessConfig, instructions: Path, catalog: Path, host: str, session: str | None
) -> list[str]:
    flags = [flag for flag in FIXED_FLAGS if flag != "--ephemeral"]
    argv = [config.codex, "exec", *(["resume"] if session else []), *flags, "-m", config.model]
    for value in [
        *config.overrides(),
        f"model_instructions_file={toml_value(str(instructions))}",
        f"model_catalog_json={toml_value(str(catalog))}",
        f"developer_instructions={toml_value(host)}",
    ]:
        argv += ["-c", value]
    for feature in config.disable_features:
        argv += ["--disable", feature]
    return [*argv, *([session] if session else []), "-"]


def thread_id(events: Events) -> str:
    value = events.thread_id
    try:
        if not isinstance(value, str) or str(UUID(value)) != value or events.types.get("thread.started") != 1:
            raise ValueError("not one UUID")
    except ValueError as exc:
        raise FatalCallError("native session did not report exactly one canonical thread UUID") from exc
    return value


def acknowledged(messages: Sequence[str], expected: str) -> bool:
    """Require one exact reply; literal empty transport records contain no reply."""
    replies = [message for message in messages if message != ""]
    return len(replies) == 1 and replies[0].strip() == expected.strip()


def semantic_host_envelope(item: Mapping[str, Any]) -> dict[str, Any]:
    """Exclude only validated Codex-generated message identity and creation time."""
    result = dict(item)
    if "id" in result:
        value = result["id"]
        if not isinstance(value, str) or not value.startswith("msg_") or str(UUID(value[4:])) != value[4:]:
            raise ValueError("host envelope has an invalid generated message ID")
        result["id"] = "<generated-message-id>"
    field = "internal_chat_message_metadata_passthrough"
    if field in result:
        metadata = result[field]
        if not isinstance(metadata, dict):
            raise ValueError("host envelope metadata is not an object")
        metadata = dict(metadata)
        if "create_time" in metadata:
            value = metadata["create_time"]
            if (
                isinstance(value, bool)
                or not isinstance(value, (int, float))
                or (isinstance(value, float) and not math.isfinite(value))
                or value < 0
            ):
                raise ValueError("host envelope has an invalid generated creation time")
            metadata["create_time"] = "<generated-create-time>"
        result[field] = metadata
    return result


class SessionCaller(HarnessCaller):
    """One fresh case session; each real user turn is a separately charged invocation."""

    baseline = ""
    settings_digest = ""
    settings: Mapping[str, Any] = {}
    catalog_snapshot = ""
    charge: Callable[[], None] | None = None

    @property
    def failure_evidence(self) -> Mapping[str, Any]:
        return {
            "native_attempt_files": list(getattr(self, "_attempts", [])),
            "trace_clean": False,
            "exposure": dict(getattr(self, "_seen", {})),
        }

    @property
    def request_extras(self) -> Mapping[str, Any]:
        return {**super().request_extras, "protocol": PROTOCOL, "call_accounting": "per-phase"}

    def prepare(self, baseline: str, settings: Mapping[str, Any], charge: Callable[[], None]) -> None:
        if not baseline or settings.get("protocol") != PROTOCOL or self.config.options or self.config.pass_env:
            raise FatalCallError("native session was not prepared")
        if self._events_dir is None:
            raise FatalCallError("native session requires durable output")
        try:
            self.catalog_snapshot = catalog_snapshot_text(self.config)
        except (OSError, ValueError, KeyError, TypeError, KitError) as exc:
            raise FatalCallError("native model catalog cannot be frozen") from exc
        if sha256_text(self.catalog_snapshot) != settings["native_baseline"]["catalog_snapshot_sha256"]:
            raise FatalCallError("model catalog changed during native session preparation")
        snapshot = self._events_dir.parent / "model-catalog.snapshot.json"
        snapshot.parent.mkdir(parents=True, exist_ok=True)
        if snapshot.is_symlink() or snapshot.exists():
            info = snapshot.lstat()
            if (
                not stat.S_ISREG(info.st_mode)
                or info.st_uid != os.getuid()
                or stat.S_IMODE(info.st_mode) != 0o600
                or snapshot.read_bytes() != self.catalog_snapshot.encode()
            ):
                raise FatalCallError("the saved native catalog snapshot differs")
        else:
            fd = os.open(snapshot, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as stream:
                stream.write(self.catalog_snapshot.encode())
                stream.flush()
                os.fsync(stream.fileno())
            self._sync_dir(snapshot.parent)
        self.baseline = baseline
        self.settings = settings
        self.settings_digest = sha256_text(canonical_json(settings))
        self.charge = charge

    def input_guard(self, instructions: Path, catalog: Path, host: str, workspace: Path, home: Path) -> dict[str, Any]:
        """Inspect the native host's exact part and containing envelope without calling the model.

        Debug input omits the client-prefixed baseline. Its preservation is checked separately
        through the owned file, exact metadata, and reviewed transport source.
        """
        from .isolation import INPUT_SENTINEL, _normal, input_report

        config = self.config
        argv = [config.codex, "debug", "prompt-input", "-c", f"model={toml_value(config.model)}"]
        for value in [
            *config.overrides(),
            f"model_instructions_file={toml_value(str(instructions))}",
            f"model_catalog_json={toml_value(str(catalog))}",
            f"developer_instructions={toml_value(host)}",
        ]:
            argv += ["-c", value]
        for feature in config.disable_features:
            argv += ["--disable", feature]
        result = self.process(
            [*argv, INPUT_SENTINEL],
            stdin=b"",
            env=child_env(config, home),
            cwd=workspace,
            timeout=SHORT_TIMEOUT_SECONDS,
            max_stdout=config.max_output_bytes,
            max_stderr=STDERR_LIMIT,
        )
        if result.returncode or result.failure:
            raise FatalCallError("native session input could not be inspected")
        try:
            items = json.loads(result.stdout)
            if not isinstance(items, list):
                raise ValueError("not a list")
            placeholders = {
                str(self.dirs.root): "<scratch>",
                str(config.home): "<codex-home>",
                str(Path(config.codex).resolve().parent.parent): "<codex-install>",
            }
            matches = [
                (i, j)
                for i, item in enumerate(items)
                if isinstance(item, dict) and item.get("role") == "developer"
                for j, part in enumerate(item.get("content", []))
                if isinstance(part, dict) and part.get("text") == host
            ]
            envelope = ""
            if host:
                if len(matches) != 1 or matches[0][1] != 0:
                    raise ValueError("host is not one exact leading developer content part")
                i, j = matches[0]
                envelope = sha256_text(_normal(canonical_json(semantic_host_envelope(items[i])), placeholders))
                items[i]["content"].pop(j)
                if not items[i]["content"]:
                    items.pop(i)
            report = input_report(
                items,
                terms=self._terms,
                base_instructions=self.baseline,
                allow_blocks=self.settings.get("accepted_blocks", ()),
                placeholders=placeholders,
            )
            if not report.ok or dict(report.summary) != self.settings["harness_input"]:
                raise ValueError("effective harness input changed")
        except (ValueError, KeyError, TypeError, AttributeError) as exc:
            raise FatalCallError("native session host envelope or effective harness input cannot be proven") from exc
        metadata = self.settings["native_baseline"]
        if sha256_text(catalog.read_text(encoding="utf-8")) != metadata["catalog_snapshot_sha256"]:
            raise FatalCallError("native session model catalog changed")
        return {
            "harness_input": dict(report.summary),
            "host_envelope_sha256": envelope,
            "host_location": "leading developer content part" if host else "none",
        }

    def __call__(self, system: str, messages: Sequence[Message]) -> Reply:
        self._attempts: list[str] = []
        self._seen: Counter[str] = Counter()
        if self.supervision is not None:
            self.supervision.begin(system, messages)
        host, inputs = user_inputs(messages)
        ack = next((m.text for m in messages if m.role == "assistant"), "")
        if not ack or self.charge is None or not self.baseline or self._events_dir is None:
            raise FatalCallError("native session requires prepared baseline, durable events and a call budget")
        composed = self.baseline + SEPARATOR + system
        record: dict[str, Any] = {
            "protocol": PROTOCOL,
            "settings_digest": self.settings_digest,
            "baseline_sha256": sha256_text(self.baseline),
            "baseline_bytes": len(self.baseline.encode()),
            "packet_sha256": sha256_text(system),
            "composed_sha256": sha256_text(composed),
            "composed_instructions": composed,
            "host_text": host,
            "host_sha256": sha256_text(host),
            "phases": [],
        }
        actual: list[Message] = []
        traces: list[ToolEvent] = []
        usage: list[Mapping[str, object]] = []
        types: Counter[str] = Counter()
        seconds = 0.0
        tools = 0
        session: str | None = None
        final: Reply | None = None
        before_final = ""
        with self.dirs.fresh() as (workspace, home):
            instructions = home / "session-instructions.txt"
            fd = os.open(instructions, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as stream:
                stream.write(composed)
                stream.flush()
                os.fsync(stream.fileno())
            catalog = home / "models.snapshot.json"
            fd = os.open(catalog, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as stream:
                stream.write(self.catalog_snapshot)
                stream.flush()
                os.fsync(stream.fileno())
            for index, text in enumerate(inputs):
                if (
                    sha256_text(canonical_json(self.settings)) != self.settings_digest
                    or sha256_text(self.baseline) != self.settings["native_baseline"]["baseline_sha256"]
                    or self.config.overrides() != self.settings["overrides"]
                    or list(self.config.disable_features) != self.settings["disabled_features"]
                    or self.config.model != self.settings["model"]
                    or self.config.effort != self.settings["effort"]
                ):
                    raise FatalCallError("native session baseline or bound settings changed before a phase")
                if (
                    instructions.read_bytes() != composed.encode()
                    or catalog.read_bytes() != self.catalog_snapshot.encode()
                ):
                    raise FatalCallError("native session instruction/catalog bytes changed before continuation")
                if self.config.catalog_snapshot is not None:
                    try:
                        if catalog_snapshot_text(self.config) != self.catalog_snapshot:
                            raise FatalCallError("native session pinned catalog changed")
                    except KitError as exc:
                        raise FatalCallError("native session pinned catalog changed") from exc
                guard = self.input_guard(instructions, catalog, host, workspace, home)
                if record["phases"] and record["phases"][-1]["input_guard"] != guard:
                    raise FatalCallError("native session host envelope changed before continuation")
                argv = session_command(self.config, instructions, catalog, host, session)
                self.charge()
                stored = self._reserve()
                if stored is not None:
                    self._attempts.append(stored)
                try:
                    result = self.charged_process(
                        argv,
                        stdin=text.encode(),
                        env=child_env(self.config, home),
                        cwd=workspace,
                        timeout=self.config.timeout,
                        max_stdout=self.config.max_output_bytes,
                        max_stderr=STDERR_LIMIT,
                    )
                except OSError as exc:
                    raise FatalCallError("cannot start the native session process") from exc
                self._persist_process(result, stored)
                events = parse_events(result.stdout)
                exposure = inspect_process_output(events, result.stderr, self._terms, self._identity)
                self._seen.update(exposure.seen)
                disclosure_refused = bool(exposure.stop or (exposure.seen and self.config.stop_on_identity))
                self._supervise_process(result, disclosure_refused=disclosure_refused)
                if disclosure_refused:
                    self._stop_disclosure(f"native session disclosure stop (event stream {stored})")
                if (
                    instructions.read_bytes() != composed.encode()
                    or catalog.read_bytes() != self.catalog_snapshot.encode()
                ):
                    raise FatalCallError("native session instruction/catalog bytes changed during execution")
                if any(workspace.iterdir()):
                    raise FatalCallError("native session isolation failed: the workspace was written")
                reply = self._reply(result, events, stored, exposure)
                emitted = thread_id(events)
                if session is not None and emitted != session:
                    raise FatalCallError("native session resumed a different thread")
                session = emitted
                if not events.clean or any(kind.endswith(":context_compaction") for kind in events.types):
                    raise FatalCallError("native session phase has incomplete evidence")
                if reply.model is not None and reply.model != self.config.model:
                    raise FatalCallError("native session returned a different model")
                if index == 0 and not acknowledged(events.messages, ack):
                    raise FatalCallError("native session requires one exact load acknowledgement message")
                actual.append(Message("user", text))
                if index == len(inputs) - 1:
                    before_final = prompt_digest(actual)
                actual.extend(Message("assistant", value) for value in events.messages)
                final_phase = index == len(inputs) - 1
                traces.extend(ToolEvent(ev.tool, ev.args, ev.turn if final_phase else -1) for ev in events.trace())
                usage.append(reply.usage)
                types.update(events.types)
                seconds += result.seconds
                tools += len(events.tools)
                record["phases"].append(
                    {
                        "phase": "load" if index == 0 else "case" if final_phase else "delegation",
                        "user_text": text,
                        "thread_id": session,
                        "events_file": stored,
                        "events_sha256": sha256_text(result.stdout.decode("utf-8")),
                        "events_jsonl": result.stdout.decode("utf-8"),
                        **phase_process_binding(result),
                        "model_returned": reply.model,
                        "input_guard": guard,
                    }
                )
                if self.supervision is not None:
                    self.supervision.complete(record["phases"][-1], final_phase)
                final = reply
        assert final is not None
        return replace(
            final,
            messages=tuple(actual),
            trace=tuple(traces),
            trace_complete=True,
            usage=sum_usage(usage),
            # Native interpretation is bound by the full phase proof below.
            interpretation={"schema": INTERPRETATION_SCHEMA},
            extra={
                **final.extra,
                "prompt_digest": before_final,
                "session_proof": record,
                "harness_seconds": seconds,
                "tool_calls": tools,
                "event_types": dict(types),
                "exposure": dict(self._seen),
            },
        )


def validate_capture(capture: Capture, logical: Sequence[Message]) -> str | None:
    """Reconstruct genuine turns and traces from every phase; never trust a clean boolean alone."""
    try:
        host, inputs = user_inputs(logical)
        endpoint = capture.binding["endpoint"]
        proof = capture.binding["session_proof"]
        if proof["protocol"] != PROTOCOL or endpoint["protocol"] != PROTOCOL:
            raise ValueError("protocol mismatch")
        if proof["settings_digest"] != sha256_text(canonical_json(endpoint)):
            raise ValueError("settings mismatch")
        if proof["packet_sha256"] != capture.binding["packet_digest"]:
            raise ValueError("packet mismatch")
        composed = proof["composed_instructions"]
        baseline_bytes = proof["baseline_bytes"]
        if type(baseline_bytes) is not int or baseline_bytes < 1:
            raise ValueError("missing baseline")
        baseline, rest = composed.encode()[:baseline_bytes], composed.encode()[baseline_bytes:]
        if sha256_text(baseline.decode()) != endpoint["native_baseline"]["baseline_sha256"]:
            raise ValueError("baseline changed")
        if proof["baseline_sha256"] != endpoint["native_baseline"]["baseline_sha256"]:
            raise ValueError("baseline proof changed")
        if (
            not rest.startswith(SEPARATOR.encode())
            or sha256_text(rest[len(SEPARATOR.encode()) :].decode()) != proof["packet_sha256"]
        ):
            raise ValueError("packet-only replacement or composition changed")
        if (
            proof["composed_sha256"] != sha256_text(composed)
            or proof["host_sha256"] != sha256_text(host)
            or proof["host_text"] != host
        ):
            raise ValueError("instruction proof mismatch")
        phases = proof["phases"]
        if len(phases) != len(inputs):
            raise ValueError("missing phase")
        actual: list[Message] = []
        traces: list[ToolEvent] = []
        usage: list[Mapping[str, object]] = []
        ids: set[str] = set()
        files: set[str] = set()
        final: Events | None = None
        before_final = ""
        guard_expected: dict[str, Any] | None = None
        ack = next(m.text for m in logical if m.role == "assistant")
        for index, (phase, text) in enumerate(zip(phases, inputs, strict=True)):
            final_phase = index == len(inputs) - 1
            label = "load" if index == 0 else "case" if final_phase else "delegation"
            if phase["phase"] != label or phase["user_text"] != text:
                raise ValueError("phase order/input changed")
            guard = phase["input_guard"]
            if guard["harness_input"] != endpoint["harness_input"] or guard["host_location"] != (
                "leading developer content part" if host else "none"
            ):
                raise ValueError("harness input or host location changed")
            envelope = guard["host_envelope_sha256"]
            if (bool(host) and (not isinstance(envelope, str) or not re.fullmatch(r"[a-f0-9]{64}", envelope))) or (
                not host and envelope
            ):
                raise ValueError("host envelope missing")
            if guard_expected is not None and guard != guard_expected:
                raise ValueError("host envelope changed across phases")
            guard_expected = guard
            raw = phase["events_jsonl"]
            if sha256_text(raw) != phase["events_sha256"]:
                raise ValueError("phase evidence changed")
            events = parse_events(raw.encode())
            if (
                not events.clean
                or any(kind.endswith(":context_compaction") for kind in events.types)
                or thread_id(events) != phase["thread_id"]
            ):
                raise ValueError("phase evidence incomplete or UUID changed")
            ids.add(events.thread_id or "")
            name = phase["events_file"]
            if not attempt_event_name(name) or name in files:
                raise ValueError("missing/duplicate durable attempt")
            files.add(name)
            model = phase["model_returned"]
            if model is not None and model != capture.binding["model_requested"]:
                raise ValueError("returned model mismatch")
            if events.model is not None and events.model != model:
                raise ValueError("phase model differs from its event stream")
            if index == 0 and not acknowledged(events.messages, ack):
                raise ValueError("load acknowledgement must be one exact message")
            actual.append(Message("user", text))
            if final_phase:
                before_final = prompt_digest(actual)
            actual.extend(Message("assistant", value) for value in events.messages)
            traces.extend(ToolEvent(ev.tool, ev.args, ev.turn if final_phase else -1) for ev in events.trace())
            usage.append(events.usage)
            final = events
        if len(ids) != 1 or capture.binding["thread_id"] not in ids:
            raise ValueError("session drift")
        if tuple(actual) != capture.messages or before_final != capture.binding["prompt_digest"]:
            raise ValueError("actual turns changed or scripted replies substituted")
        if final is None or final.messages != capture.replies or tuple(traces) != capture.trace:
            raise ValueError("final replies or full phase trace changed")
        if final.stop_reason != capture.stop_reason:
            raise ValueError("final stop reason differs from its event stream")
        if phases[-1]["model_returned"] != capture.binding.get("model_returned"):
            raise ValueError("final returned model differs from its phase")
        if not capture.trace_complete or sum_usage(usage) != capture.usage:
            raise ValueError("incomplete trace or phase usage lost")
    except (KeyError, IndexError, TypeError, ValueError, AttributeError, StopIteration, FatalCallError) as exc:
        return f"invalid native session proof: {exc}"
    return None


def validate_artifacts(capture: Capture, directory: Path) -> str | None:
    """The wrapper's portable artifact layout: out/trials/<lane>/captures and out/events.

    Verify every durable raw event file before a capture is reused or scored. Never
    follow a symlink or an arbitrary proof-supplied path to another local file.
    """
    try:
        if capture.binding["endpoint"]["events_relative_to_captures"] != WRAPPER_EVENT_LAYOUT:
            raise ValueError("unknown event layout")
        root = directory.parents[2] / "events"
        if root.is_symlink() or not root.is_dir():
            raise ValueError("events directory missing or symlinked")
        snapshot = root.parent / "model-catalog.snapshot.json"
        if (
            snapshot.is_symlink()
            or not snapshot.is_file()
            or snapshot.stat().st_uid != os.getuid()
            or stat.S_IMODE(snapshot.stat().st_mode) != 0o600
        ):
            raise ValueError("catalog snapshot missing, symlinked or mode changed")
        text = snapshot.read_text(encoding="utf-8")
        metadata = capture.binding["endpoint"]["native_baseline"]
        if sha256_text(text) != metadata["catalog_snapshot_sha256"]:
            raise ValueError("catalog snapshot changed")
        entries = [m for m in json.loads(text)["models"] if m.get("slug") == capture.binding["model_requested"]]
        if len(entries) != 1 or sha256_text(canonical_json(entries[0])) != metadata["selected_entry_sha256"]:
            raise ValueError("selected model metadata changed")
        for phase in capture.binding["session_proof"]["phases"]:
            name = phase["events_file"]
            if not attempt_event_name(name):
                raise ValueError("invalid event file name")
            path = root / name
            if path.is_symlink() or not path.is_file():
                raise ValueError("event reservation missing or symlinked")
            info = path.stat()
            raw = phase["events_jsonl"].encode("utf-8")
            if info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o600 or info.st_size != len(raw):
                raise ValueError("event ownership/mode/size changed")
            if path.read_bytes() != raw:
                raise ValueError("durable event bytes differ from the phase proof")
            events = parse_events(raw)
            stderr = verify_phase_process(
                path, phase, len(raw), STDERR_LIMIT, process_proof_version(capture.binding)
            ).decode("utf-8", errors="replace")
            if reported_model(events, stderr) != phase["model_returned"]:
                raise ValueError("phase model differs from retained event or banner evidence")
    except (OSError, KeyError, IndexError, TypeError, ValueError, AttributeError) as exc:
        return f"invalid native event artifacts: {exc}"
    return None
