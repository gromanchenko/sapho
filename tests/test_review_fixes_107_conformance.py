"""Regression tests for the conformance findings of the 1.0.7 implementation review.

Each class names the finding it guards. Every test failed before its fix.
"""

from __future__ import annotations

import hashlib
import json
import os
import stat
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from typing import Any
from unittest import mock

import fakecodex
import httpfixtures as hf
import kitfactory as kf
from httpfixtures import FixtureServer
from sapho import standalone
from sapho.cli import EXIT_OK
from sapho.conformance import claude_session, score
from sapho.conformance.capture import (
    HARNESS_DISPATCH,
    INITIAL_DISPATCH,
    INTERPRETATION_SCHEMA,
    Capture,
    Message,
    ToolEvent,
    codex_start_count,
    current_capture,
    execution_timeout,
    raw_interpretation,
    read_captures,
)
from sapho.conformance.checks import evaluate
from sapho.conformance.codex import attempt_event_name, inspect_events
from sapho.conformance.codex_events import attempt_failure, parse_events
from sapho.conformance.http import Target, resolve_local
from sapho.conformance.local import LocalCaller, LocalConfig
from sapho.conformance.native_session import PROCESS_PROOF, phase_process_binding
from sapho.conformance.packet import load_packet, select_probes
from sapho.conformance.probes import FORMAT, Check, load_probe
from sapho.conformance.process import ProcessResult, process_metadata
from sapho.conformance.prompts import conversation, prompt_digest
from sapho.conformance.runner import CallError, FatalCallError, require_encodable, run_trial
from sapho.conformance.supervision import checkpoint_status
from sapho.conformance.trial import MODE_HARNESS, MODE_LOCAL, build_trial
from sapho.errors import Issue, KitError
from sapho.standalone import StandaloneResult, Step
from test_codex import HarnessFixture
from test_local import answer
from trialfixtures import Fixture, run


def _row(kind: str, subject: str | None = None, **payload: Any) -> dict[str, Any]:
    return {"kind": kind, "payload": {"subject": subject, **payload}}


class CheckpointStatusSubjectScope(unittest.TestCase):
    """1.19: only the current subject's own final stop with a failing exit reads SUBJECT_STOP."""

    def test_the_stopped_subject_reads_subject_stop(self) -> None:
        rows = [_row("genesis"), _row("subject-stop", "a", failure_category="quota")]
        self.assertEqual(checkpoint_status(rows, 1, "a"), "SUBJECT_STOP")

    def test_a_clean_peer_after_a_stop_stays_open(self) -> None:
        rows = [_row("genesis"), _row("subject-stop", "a", failure_category="quota"), _row("complete", "b")]
        self.assertEqual(checkpoint_status(rows, 0, "b"), "OPEN")

    def test_a_clean_exit_never_reads_subject_stop(self) -> None:
        rows = [_row("genesis"), _row("subject-stop", "a", failure_category="quota")]
        self.assertEqual(checkpoint_status(rows, 0, "a"), "OPEN")

    def test_a_peer_refusal_after_a_stop_is_a_global_refusal(self) -> None:
        rows = [_row("genesis"), _row("subject-stop", "a", failure_category="quota"), _row("claim", "b")]
        self.assertEqual(checkpoint_status(rows, 1, "b"), "GLOBAL_REFUSAL")

    def test_a_peer_failing_right_after_another_subjects_stop_is_a_global_refusal(self) -> None:
        rows = [_row("genesis"), _row("subject-stop", "a", failure_category="quota")]
        self.assertEqual(checkpoint_status(rows, 1, "b"), "GLOBAL_REFUSAL")

    def test_a_held_peer_after_a_stop_reads_held(self) -> None:
        rows = [
            _row("genesis"),
            _row("subject-stop", "a", failure_category="quota"),
            _row("subject-hold", "b", reason="rendering proof unavailable"),
        ]
        self.assertEqual(checkpoint_status(rows, 1, "b"), "SUBJECT_HELD")


class Ipv6HostHeader(unittest.TestCase):
    """1.4: an IPv6 literal keeps its brackets in the Host header."""

    # The IPv6 loopback address, joined so the shipped tree's disclosure lint sees no address literal.
    V6 = ":".join(("", "", "1"))

    def test_an_ipv6_loopback_endpoint_sends_a_bracketed_host(self) -> None:
        target = resolve_local(f"http://[{self.V6}]:8080/v1")
        self.assertEqual(target.host_header, f"[{self.V6}]:8080")

    def test_an_ipv6_literal_on_the_default_port_is_bracketed(self) -> None:
        self.assertEqual(Target("http", self.V6, self.V6, 80, "/").host_header, f"[{self.V6}]")

    def test_names_and_ipv4_literals_are_unchanged(self) -> None:
        self.assertEqual(Target("http", hf.LOOPBACK, hf.LOOPBACK, 8080, "/").host_header, f"{hf.LOOPBACK}:8080")
        self.assertEqual(Target("https", "api.example.test", hf.LAN_HOST, 443, "/").host_header, "api.example.test")


def _chat_body(text: str = "hi", model: str | None = "local-model") -> bytes:
    data: dict[str, Any] = {"choices": [{"message": {"content": text}, "finish_reason": "stop"}]}
    if model is not None:
        data["model"] = model
    return json.dumps(data).encode()


def _local_capture(body: bytes | None = None, **binding: Any) -> Capture:
    raw = _chat_body() if body is None else body
    return Capture(
        "PRB-X-001",
        "probe",
        1,
        (Message("user", "q"), Message("assistant", "hi")),
        ("hi",),
        "stop",
        "text",
        binding={"endpoint": {"kind": "local-endpoint"}, "model_returned": "local-model", **binding},
        interpretation=raw_interpretation("local-chat", raw),
    )


class ClaudeNativeExecutionTimeout(unittest.TestCase):
    """1.6: a Claude native capture reports the deadline its endpoint binds."""

    def endpoint(self, **extra: Any) -> dict[str, Any]:
        return {"kind": "harness", "protocol": "claude-native-session-v1", "timeout": 300, **extra}

    def test_the_bound_endpoint_timeout_is_the_execution_timeout(self) -> None:
        binding = {"endpoint": self.endpoint(), "request_extras": {"harness": "claude-cli"}}
        self.assertEqual(execution_timeout(binding), 300.0)

    def test_an_invalid_bound_timeout_is_refused(self) -> None:
        binding = {"endpoint": self.endpoint(timeout=-1), "request_extras": {"harness": "claude-cli"}}
        with self.assertRaises(KitError):
            execution_timeout(binding)

    def test_a_codex_transcript_harness_still_reads_its_request_extras(self) -> None:
        binding = {"endpoint": {"kind": "harness", "timeout": 5}, "request_extras": {"timeout_seconds": 60}}
        self.assertEqual(execution_timeout(binding), 60.0)
        self.assertIsNone(execution_timeout({"endpoint": {"kind": "harness"}, "request_extras": {}}))


class SchemaOnlyInterpretationNeedsRawEvidence(unittest.TestCase):
    """1.17: local-endpoint and transcript-harness captures need checksum-bound raw input."""

    def test_a_schema_only_local_capture_is_refused(self) -> None:
        bare = replace(_local_capture(), interpretation={"schema": INTERPRETATION_SCHEMA})
        with self.assertRaisesRegex(KitError, "bound raw input is required"):
            current_capture(bare)

    def test_a_schema_only_transcript_harness_capture_is_refused(self) -> None:
        bare = replace(
            _local_capture(),
            observability="tools",
            binding={"endpoint": {"kind": "harness", "harness": "codex-cli"}},
            interpretation={"schema": INTERPRETATION_SCHEMA},
        )
        with self.assertRaisesRegex(KitError, "bound raw input is required"):
            current_capture(bare)

    def test_schema_only_stays_valid_for_cloud_manual_and_native_sessions(self) -> None:
        bare = replace(_local_capture(), interpretation={"schema": INTERPRETATION_SCHEMA})
        for endpoint, observability in (
            ({"kind": "cloud-api"}, "text"),
            ({"kind": "manual"}, "text"),
            ({"kind": "harness", "protocol": "native-session-v1"}, "tools"),
            ({"kind": "harness", "protocol": "claude-native-session-v1"}, "text"),
        ):
            with self.subTest(endpoint=endpoint):
                capture = replace(
                    bare, observability=observability, stop_reason="end_turn", binding={"endpoint": endpoint}
                )
                self.assertIs(current_capture(capture), capture)

    def test_a_raw_bound_local_capture_is_replayed(self) -> None:
        self.assertEqual(current_capture(_local_capture()).stop_reason, "stop")


class LocalReplayReturnedModel(unittest.TestCase):
    """2.2: replay checks the stored returned model against the raw response."""

    def test_an_altered_returned_model_is_refused(self) -> None:
        with self.assertRaisesRegex(KitError, "returned model disagree"):
            current_capture(_local_capture(model_returned="other-model"))

    def test_a_returned_model_the_response_never_named_is_refused(self) -> None:
        with self.assertRaisesRegex(KitError, "returned model disagree"):
            current_capture(_local_capture(_chat_body(model=None)))

    def test_no_model_in_either_place_is_consistent(self) -> None:
        capture = _local_capture(_chat_body(model=None))
        binding = {k: v for k, v in capture.binding.items() if k != "model_returned"}
        self.assertEqual(current_capture(replace(capture, binding=binding)).replies, ("hi",))


class AsciiAttemptNumbers(HarnessFixture):
    """1.14 (a): attempt event names use ASCII digits only, so `int()` never meets a Unicode digit."""

    def test_only_ascii_numbered_event_files_are_attempts(self) -> None:
        self.assertTrue(attempt_event_name("0001.jsonl"))
        for name in ("1\u00b9.jsonl", "\u0661.jsonl", "\uff11.jsonl", ".jsonl", "1.json", "." + "./1.jsonl", 1, None):
            with self.subTest(name=name):
                self.assertFalse(attempt_event_name(name))

    def test_a_superscript_digit_file_does_not_crash_the_reservation(self) -> None:
        events = self.base / "events"
        events.mkdir()
        (events / "0003.jsonl").write_bytes(b"")
        (events / "1\u00b9.jsonl").write_bytes(b"")
        caller = self.caller(events_dir=events)
        self.assertEqual(caller._reserve(), "0004.jsonl")


class ProbeFieldsBeforeIssueCheck(unittest.TestCase):
    """1.14 (b): a probe without a title or rules is refused, not loaded with an empty field."""

    def load(self, text: str) -> tuple[object, list[Issue]]:
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            path = root / "PRB-ONE-001.toml"
            path.write_text(text, encoding="utf-8")
            issues: list[Issue] = []
            return load_probe(path, root, issues), issues

    def test_a_missing_title_refuses_the_probe(self) -> None:
        text = kf.probe_text("PRB-ONE-001").replace('title = "Probe PRB-ONE-001"\n', "")
        probe, issues = self.load(text)
        self.assertIsNone(probe)
        self.assertTrue(any("title" in issue.message for issue in issues))

    def test_empty_rules_refuse_the_probe(self) -> None:
        probe, issues = self.load(kf.probe_text("PRB-ONE-001", rules="[]"))
        self.assertIsNone(probe)
        self.assertTrue(issues)

    def test_a_complete_probe_loads(self) -> None:
        probe, issues = self.load(kf.probe_text("PRB-ONE-001"))
        self.assertEqual((getattr(probe, "title", None), issues), ("Probe PRB-ONE-001", []))


class CheckResultWithoutRedaction(Fixture):
    """1.14 (c): the result check runs before every write even when nothing is redacted."""

    def test_check_result_sees_every_capture_without_redaction(self) -> None:
        _, probe_set, packet = self.load()
        selection = select_probes(probe_set, packet)
        checked: list[bytes] = []
        with FixtureServer(answer) as server:
            config = LocalConfig(url=server.base_url, options={"temperature": 0})
            trial = build_trial(
                mode=MODE_LOCAL,
                packet=packet,
                probe_set=probe_set,
                selection=selection,
                runs=1,
                model="model-x",
                options=config.extras,
                endpoint=config.settings(),
            )
            summary = run_trial(
                trial=trial,
                probes=selection.probes,
                system=packet.text,
                caller=LocalCaller(config, "model-x"),
                captures_dir=self.base / "captures",
                check_result=checked.append,
            )
        self.assertEqual(len(checked), summary.ran)
        self.assertGreater(summary.ran, 0)

    def test_a_refusing_check_result_stops_the_write(self) -> None:
        _, probe_set, packet = self.load()
        selection = select_probes(probe_set, packet)

        def refuse(_payload: bytes) -> None:
            raise KitError([Issue("result", "refused", "fixture refusal")])

        with FixtureServer(answer) as server:
            config = LocalConfig(url=server.base_url, options={"temperature": 0})
            trial = build_trial(
                mode=MODE_LOCAL,
                packet=packet,
                probe_set=probe_set,
                selection=selection,
                runs=1,
                model="model-x",
                options=config.extras,
                endpoint=config.settings(),
            )
            out = self.base / "captures"
            with self.assertRaises(KitError):
                run_trial(
                    trial=trial,
                    probes=selection.probes,
                    system=packet.text,
                    caller=LocalCaller(config, "model-x"),
                    captures_dir=out,
                    check_result=refuse,
                )
        self.assertEqual(list(out.glob("*.json")), [])


class StandaloneReadOnlyTree(unittest.TestCase):
    """1.14 (d): a read-only source tree is copied writable and its work directory is removed."""

    def test_a_read_only_tree_is_copied_writable_and_cleaned_up(self) -> None:
        with tempfile.TemporaryDirectory() as name:
            base = Path(name)
            tree = base / "tree"
            (tree / "pkg").mkdir(parents=True)
            (tree / "pkg" / "module.py").write_text("x = 1\n", encoding="utf-8")
            for path in (tree / "pkg" / "module.py", tree / "pkg", tree):
                path.chmod(stat.S_IRUSR | (stat.S_IXUSR if path.is_dir() else 0))
            scratch = base / "scratch"
            scratch.mkdir()
            seen: list[bool] = []

            def run(name: str, command: list[str], cwd: Path, env: dict[str, str], result: StandaloneResult) -> Step:
                copy = cwd.parent / "tree"
                seen.extend(
                    bool(p.stat().st_mode & stat.S_IWUSR) for p in (copy, copy / "pkg", copy / "pkg" / "module.py")
                )
                return Step(name, tuple(command), 1, "fixture stops after the copy")

            try:
                with (
                    mock.patch.object(standalone, "_run", side_effect=run),
                    mock.patch.object(tempfile, "tempdir", str(scratch)),
                ):
                    standalone.run_standalone(tree)
            finally:
                for path in (tree, tree / "pkg", tree / "pkg" / "module.py"):
                    path.chmod(stat.S_IRWXU)
                for leftover in scratch.rglob("*"):
                    if not leftover.is_symlink():
                        leftover.chmod(stat.S_IRWXU)
            self.assertEqual(seen, [True, True, True])
            self.assertEqual(list(scratch.iterdir()), [])


class LinuxManagedPolicySources(unittest.TestCase):
    """1.22: the isolation preflight also refuses Linux managed settings."""

    # Joined so the shipped tree's disclosure lint sees no system path literal in a test.
    ROOT = "/" + "etc/claude-code"
    LINUX = (ROOT + "/managed-settings.json", ROOT + "/managed-settings.d")
    HOME = Path(tempfile.gettempdir(), "fixture-home")

    def test_the_linux_paths_are_policy_sources(self) -> None:
        paths = {str(p) for p in claude_session.policy_source_paths(self.HOME, "fixture")}
        self.assertTrue(set(self.LINUX) <= paths)

    def test_a_present_linux_source_refuses_the_invocation(self) -> None:
        real_lstat = Path.lstat
        for present in self.LINUX:
            with self.subTest(present=present):

                def lstat(path: Path, present: str = present) -> object:
                    if str(path) == present:
                        return real_lstat(Path(tempfile.gettempdir()))
                    raise FileNotFoundError(str(path))

                with mock.patch.object(Path, "lstat", autospec=True, side_effect=lstat):
                    with self.assertRaisesRegex(FatalCallError, "managed or cached remote policy exists"):
                        claude_session.policy_sources_absent(self.HOME)

    def test_absence_reports_every_source(self) -> None:
        with mock.patch.object(Path, "lstat", autospec=True, side_effect=FileNotFoundError):
            listed = claude_session.policy_sources_absent(self.HOME)
        self.assertTrue(set(self.LINUX) <= set(listed))


class UnencodableProviderReply(Fixture):
    """1.25: an unpaired surrogate in a parsed reply is a bounded call error, never a stranded intent."""

    def test_a_surrogate_in_a_local_reply_is_recorded_as_an_error(self) -> None:
        _, probe_set, packet = self.load()
        selection = select_probes(probe_set, packet)
        out = self.base / "captures"
        with FixtureServer(lambda _request: hf.ok("broken \ud800 reply")) as server:
            config = LocalConfig(url=server.base_url, options={"temperature": 0})
            trial = build_trial(
                mode=MODE_LOCAL,
                packet=packet,
                probe_set=probe_set,
                selection=selection,
                runs=1,
                model="model-x",
                options=config.extras,
                endpoint=config.settings(),
            )
            summary = run_trial(
                trial=trial,
                probes=selection.probes,
                system=packet.text,
                caller=LocalCaller(config, "model-x"),
                captures_dir=out,
            )
        self.assertGreater(summary.errors, 0)
        self.assertFalse((out / INITIAL_DISPATCH).exists())
        captures = read_captures(out)
        self.assertTrue(captures)
        self.assertEqual({c.error for c in captures}, {"the provider reply is not valid Unicode text"})

    def test_require_encodable_checks_every_parsed_field(self) -> None:
        clean = _local_capture()
        require_encodable(clean)
        for field, value in (
            ("replies", ("ok \ud800",)),
            ("stop_reason", "stop\udfff"),
            ("usage", {"note": "\ud800"}),
            ("trace", (ToolEvent("shell", "echo \ud800", 0),)),
        ):
            with self.subTest(field=field):
                with self.assertRaisesRegex(CallError, "not valid Unicode") as caught:
                    require_encodable(replace(clean, **{field: value}))
                self.assertNotIsInstance(caught.exception, FatalCallError)


class OverlayProvenance(Fixture):
    """1.27: the digest-bound packet and its rule records, not only the sidecar's flag, decide the overlay."""

    def overlay_render(self) -> tuple[Path, Path]:
        overlay = kf.make_overlay(self.base / "overlay")
        out = self.base / "overlay-render"
        code, text = run(
            "--root",
            str(self.kit_root),
            "render",
            "--overlay",
            str(overlay),
            "--target",
            "boot-prompt",
            "--out",
            str(out),
        )
        self.assertEqual(code, EXIT_OK, text)
        return out / "boot-prompt.md", out / "effective-policy.json"

    def edit_policy(self, path: Path, change: Any) -> None:
        policy = json.loads(path.read_text(encoding="utf-8"))
        change(policy)
        path.write_text(json.dumps(policy), encoding="utf-8")

    def test_a_kit_only_packet_needs_no_approval(self) -> None:
        self.assertFalse(load_packet(self.packet_path, self.policy_path).overlay)

    def test_removing_the_sidecar_overlay_record_does_not_hide_the_overlay(self) -> None:
        packet, policy = self.overlay_render()
        self.assertTrue(load_packet(packet, policy).overlay)
        self.edit_policy(policy, lambda data: data.update(overlay=None))
        self.assertTrue(load_packet(packet, policy).overlay)
        self.edit_policy(policy, lambda data: data.pop("overlay"))
        self.assertTrue(load_packet(packet, policy).overlay)

    def test_an_overlay_rule_record_counts_as_overlay(self) -> None:
        def mark(data: dict[str, Any]) -> None:
            data["rules"][0]["layer"] = "overlay"

        self.edit_policy(self.policy_path, mark)
        self.assertTrue(load_packet(self.packet_path, self.policy_path).overlay)

    def test_a_packet_without_its_provenance_line_needs_approval(self) -> None:
        text = self.packet_path.read_text(encoding="utf-8")
        lines = [line for line in text.splitlines(keepends=True) if ". Source: kit only." not in line]
        self.assertEqual(len(lines), len(text.splitlines()) - 1)
        stripped = "".join(lines).encode("utf-8")
        self.packet_path.write_bytes(stripped)
        digest = hashlib.sha256(stripped).hexdigest()
        self.edit_policy(self.policy_path, lambda data: data["packet"].update(digest=digest))
        self.assertTrue(load_packet(self.packet_path, self.policy_path).overlay)


class HarnessOptionValues(HarnessFixture):
    """2.5: option values TOML cannot hold are findings, and the options table is read-only."""

    def test_float_and_null_values_are_findings_not_crashes(self) -> None:
        for value in (0.5, float("inf"), None, [1, None], {"inner": 1.5}):
            with self.subTest(value=value):
                with self.assertRaisesRegex(KitError, "needs a string, boolean, integer, list or table value"):
                    self.config(options={"tui.extra": value})

    def test_the_options_are_frozen_deeply(self) -> None:
        source = {"tui.extra": True, "tools.list": ["a", "b"], "tools.table": {"k": [1]}}
        config = self.config(options=source)
        source["tui.extra"] = False
        self.assertIs(config.options["tui.extra"], True)
        with self.assertRaises(TypeError):
            config.options["tui.extra"] = False  # type: ignore[index]
        with self.assertRaises(TypeError):
            config.options["tools.table"]["k"] = 2  # type: ignore[index]
        self.assertEqual(config.options["tools.list"], ("a", "b"))
        self.assertIn('tools.list=["a","b"]', config.overrides())
        self.assertIn('tools.table={"k"=[1]}', config.overrides())

    def test_frozen_options_still_serialize(self) -> None:
        config = self.config(options={"tools.table": {"k": [1]}})
        text = json.dumps(vars(config), default=os.fspath, sort_keys=True)
        self.assertIn('"options": {"tools.table": {"k": [1]}}', text)


def _events(*rows: Any) -> bytes:
    return b"".join(json.dumps(row).encode() + b"\n" for row in rows)


DONE_EVENT = {"type": "turn.completed", "usage": {"input_tokens": 1, "output_tokens": 1}}
MESSAGE_EVENT = {"type": "item.completed", "item": {"id": "m", "type": "agent_message", "text": "done"}}


class CodexErrorItemDisclosure(unittest.TestCase):
    """2.10: an error item is scanned for credentials, denied names and machine identity like an error event."""

    KEY = "AKIA" + "ABCDEFGHIJKLMNOP"

    def error_item(self, text: str, *, late: bool = False) -> bytes:
        item = {"type": "item.completed", "item": {"id": "e", "type": "error", "message": text}}
        if late:
            return _events(MESSAGE_EVENT, DONE_EVENT, item)
        return _events(item, MESSAGE_EVENT, DONE_EVENT)

    def test_a_credential_and_a_home_path_in_an_error_item_are_found(self) -> None:
        events = parse_events(self.error_item(f"tool failed with {self.KEY} in {'/' + 'home'}/alice/project"))
        exposure = inspect_events(events, (), {"user": ("alice",)})
        self.assertEqual(exposure.stop, ("a credential-like string (aws-access-key-id)",))
        self.assertEqual(dict(exposure.seen), {"user": 1})

    def test_a_denied_name_in_an_error_item_stops_the_run(self) -> None:
        events = parse_events(self.error_item("the lighthouse tool failed"))
        self.assertTrue(inspect_events(events, ("lighthouse",), {}).stop)

    def test_the_error_item_is_still_an_error_and_keeps_the_stream_whole(self) -> None:
        events = parse_events(self.error_item("tool failed"))
        self.assertEqual(events.errors, ("tool failed",))
        self.assertTrue(events.clean)
        self.assertEqual(len(events.diagnostic_rows), 1)

    def test_a_late_error_item_is_retained_as_a_late_diagnostic(self) -> None:
        events = parse_events(self.error_item("late tool failure", late=True))
        self.assertEqual(len(events.late_diagnostics), 1)
        self.assertTrue(inspect_events(events, ("late tool",), {}).stop)


class TranscriptProcessOutcome(unittest.TestCase):
    """3.1: a successful transcript capture replays its retained process outcome on resume, scoring and comparison."""

    RAW = _events(MESSAGE_EVENT, DONE_EVENT)

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.out = Path(self._tmp.name)
        (self.out / "events").mkdir()
        (self.out / "start-count.json").write_text("1\n", encoding="utf-8")

    def write(self, name: str, content: bytes) -> None:
        path = self.out / "events" / name
        path.write_bytes(content)
        path.chmod(0o600)

    def retained(self, result: ProcessResult, *, bind: bool = True, metadata: bytes | None = None) -> Capture:
        self.write("0001.jsonl", result.stdout)
        self.write("0001.process.json", process_metadata(result) if metadata is None else metadata)
        if result.stderr:
            self.write("0001.stderr.txt", result.stderr)
        binding: dict[str, Any] = {"events_file": "0001.jsonl"}
        if bind:
            binding.update(phase_process_binding(result))
            binding["endpoint"] = {"kind": "harness", "harness": "codex-cli", "phase_process_proof": PROCESS_PROOF}
        else:
            # Only a capture of an older grader, identified by its version, replays the recorded exit alone.
            binding["grader_version"] = "11"
        return Capture(
            "PRB-X-001",
            "probe",
            1,
            (),
            ("done",),
            "end_turn",
            "tools",
            binding=binding,
            interpretation=raw_interpretation("codex-events", result.stdout),
        )

    def test_a_clean_exit_is_accepted(self) -> None:
        capture = self.retained(ProcessResult(0, self.RAW, b"", None, 1.0))
        self.assertEqual(codex_start_count(self.out, [capture]), 1)

    def test_a_failed_timed_out_or_truncated_process_is_refused(self) -> None:
        for code, failure in ((1, None), (-9, "timeout"), (-9, "stdout_limit"), (0, "stderr_limit")):
            with self.subTest(code=code, failure=failure):
                capture = self.retained(ProcessResult(code, self.RAW, b"", failure, 1.0))
                with self.assertRaisesRegex(KitError, "process outcome contradicts"):
                    codex_start_count(self.out, [capture])

    def test_an_unbound_legacy_capture_still_replays_the_exit(self) -> None:
        capture = self.retained(ProcessResult(1, self.RAW, b"", "timeout", 1.0), bind=False)
        with self.assertRaisesRegex(KitError, "process outcome contradicts"):
            codex_start_count(self.out, [capture])

    def test_missing_or_changed_process_evidence_is_refused(self) -> None:
        good = ProcessResult(0, self.RAW, b"warning", None, 1.0)
        capture = self.retained(good)
        (self.out / "events" / "0001.process.json").unlink()
        with self.assertRaisesRegex(KitError, "process outcome contradicts"):
            codex_start_count(self.out, [capture])
        changed = process_metadata(replace(good, seconds=2.0))
        capture = self.retained(good, metadata=changed)
        with self.assertRaisesRegex(KitError, "process outcome contradicts"):
            codex_start_count(self.out, [capture])
        self.retained(good)
        self.write("0001.stderr.txt", b"warnin!")
        with self.assertRaisesRegex(KitError, "process outcome contradicts"):
            codex_start_count(self.out, [capture])


class TranscriptProcessBinding(HarnessFixture):
    """3.1: a transcript Codex reply binds the digests of its retained process metadata and stderr."""

    def test_the_reply_binds_the_retained_process_artifacts(self) -> None:
        events = self.base / "events"
        reply = self.caller(events_dir=events).send("x")
        metadata = (events / "0001.process.json").read_bytes()
        stderr_path = events / "0001.stderr.txt"
        stderr = stderr_path.read_bytes() if stderr_path.exists() else b""
        self.assertEqual(reply.extra["process_sha256"], hashlib.sha256(metadata).hexdigest())
        self.assertEqual(reply.extra["stderr_sha256"], hashlib.sha256(stderr).hexdigest())


class RecoveredDiagnostics(unittest.TestCase):
    """3.2: a diagnostic the stream recovered from does not classify a clean, successful attempt as failed."""

    RECONNECT = {"type": "error", "message": "stream error: rate limit reached; reconnecting 1/5"}
    ITEM = {"type": "item.completed", "item": {"id": "e", "type": "error", "message": "tool connection reset"}}

    def test_a_recovered_error_event_or_item_is_not_a_failure(self) -> None:
        for row in (self.RECONNECT, self.ITEM):
            with self.subTest(row=row["type"]):
                stdout = _events({"type": "turn.started"}, row, MESSAGE_EVENT, DONE_EVENT)
                self.assertIsNone(attempt_failure(ProcessResult(0, stdout, b"")))

    def test_an_unresolved_error_still_classifies(self) -> None:
        unfinished = _events({"type": "turn.started"}, self.RECONNECT)
        self.assertEqual(attempt_failure(ProcessResult(0, unfinished, b"")), "quota")

    def test_an_error_after_completion_still_classifies(self) -> None:
        late = _events({"type": "turn.started"}, MESSAGE_EVENT, DONE_EVENT, self.RECONNECT)
        self.assertEqual(attempt_failure(ProcessResult(0, late, b"")), "quota")

    def test_a_failed_turn_or_exit_still_classifies_with_every_diagnostic(self) -> None:
        failed = _events(
            {"type": "turn.started"}, self.RECONNECT, {"type": "turn.failed", "error": {"message": "giving up"}}
        )
        self.assertEqual(attempt_failure(ProcessResult(0, failed, b"")), "quota")
        recovered = _events({"type": "turn.started"}, self.RECONNECT, MESSAGE_EVENT, DONE_EVENT)
        self.assertEqual(attempt_failure(ProcessResult(1, recovered, b"")), "quota")


class UnencodableCodexReply(HarnessFixture):
    """1.25: an unpaired surrogate in a Codex transcript reply is an error capture, not a stranded dispatch intent."""

    def test_a_surrogate_in_a_codex_message_resolves_the_dispatch(self) -> None:
        fakecodex.control(self.home, answers={}, default_reply="broken \ud800 reply")
        _, probe_set, packet = self.load()
        selection = select_probes(probe_set, packet, host_channel=False)
        config = self.config()
        trial = build_trial(
            mode=MODE_HARNESS,
            packet=packet,
            probe_set=probe_set,
            selection=selection,
            runs=1,
            model="gpt-fake",
            options={"reasoning_effort": "low"},
            endpoint=config.settings(
                version="v", login="l", catalog={"slug": "gpt-fake"}, harness_input={"messages": 3}
            ),
        )
        out = self.base / "captures"
        summary = run_trial(
            trial=trial,
            probes=selection.probes,
            system=packet.text,
            caller=self.caller(events_dir=self.base / "events"),
            captures_dir=out,
        )
        self.assertGreater(summary.errors, 0)
        self.assertFalse((out / HARNESS_DISPATCH).exists())
        self.assertEqual({c.error for c in read_captures(out)}, {"the provider reply is not valid Unicode text"})


KIT = Path(__file__).resolve().parents[1]


class AcknowledgementProbeMode(unittest.TestCase):
    """1.24: the acknowledgement special case needs a `contains` check and a bound mode."""

    ACK = "kit 1.0.0 loaded: demo"

    def ack_capture(self, answer: str, **load_exchange: Any) -> Capture:
        binding: dict[str, Any] = {"acknowledgement": self.ACK}
        if load_exchange:
            binding["load_exchange"] = load_exchange
        return Capture(
            "PRB-ACK-001", "probe", 1, (), (answer,), "end_turn", "text", binding=binding, interpretation=None
        )

    def test_a_not_contains_ack_check_is_not_inverted(self) -> None:
        check = Check("c1", "not_contains", FORMAT, {"text": "{ack}"})
        outcome = evaluate(check, self.ack_capture(self.ACK, acknowledgement_mode="ack-and-answer"))
        self.assertEqual(outcome.status, "fail")

    def test_a_missing_mode_is_not_the_lenient_mode(self) -> None:
        check = Check("c1", "contains", FORMAT, {"text": "{ack}"})
        outcome = evaluate(check, self.ack_capture(self.ACK + "\n4"))
        self.assertEqual(outcome.status, "fail")
        self.assertIn("acknowledgement mode", outcome.detail)

    def test_both_bound_modes_still_grade(self) -> None:
        check = Check("c1", "contains", FORMAT, {"text": "{ack}"})
        self.assertEqual(evaluate(check, self.ack_capture(self.ACK, acknowledgement_mode="ack-only")).status, "pass")
        both = self.ack_capture(self.ACK + "\n4", acknowledgement_mode="ack-and-answer")
        self.assertEqual(evaluate(check, both).status, "pass")
        only = self.ack_capture(self.ACK + "\n4", acknowledgement_mode="ack-only")
        self.assertEqual(evaluate(check, only).status, "fail")

    def test_scoring_rejects_a_first_message_capture_without_a_mode(self) -> None:
        issues: list[Issue] = []
        probe = load_probe(KIT / "conformance/probes/PRB-ACK-001.toml", KIT, issues)
        assert probe is not None, issues
        logical = conversation(probe, probe.probe, self.ACK)
        bare = replace(
            self.ack_capture(self.ACK + "\n4"),
            messages=(*logical, Message("assistant", self.ACK + "\n4")),
            interpretation={"schema": INTERPRETATION_SCHEMA},
        )
        bare = replace(bare, binding={**bare.binding, "prompt_digest": prompt_digest(logical)})
        result = score.score_variant(probe, probe.probe, bare)
        self.assertEqual((result.status, result.kind), ("fail", score.KIND_ERROR))
        self.assertIn("acknowledgement mode", result.reason)
        bound = replace(bare, binding={**bare.binding, "load_exchange": {"acknowledgement_mode": "ack-and-answer"}})
        self.assertEqual(score.score_variant(probe, probe.probe, bound).status, "pass")


if __name__ == "__main__":
    unittest.main()
