"""Offline regression evidence for the 1.0.6 review findings."""

from __future__ import annotations

import contextlib
import http.client
import io
import json
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

import test_cloud as cloud
import test_codex_command
import test_compare
import test_local
import test_manual
from sapho.cli import build_parser, main
from sapho.conformance import compare, runner, score
from sapho.conformance.capture import INITIAL_DISPATCH, current_capture, same_attempt_input
from sapho.conformance.checks import CheckOutcome
from sapho.conformance.codex_events import parse_events, sum_usage
from sapho.conformance.commands import _calls_made, _record_start
from sapho.conformance.http import HttpTransport, Target, TransportError, UnsentError
from sapho.conformance.isolation import canary
from sapho.conformance.local import LocalConfig, parse_chat_response
from sapho.conformance.prices import CostGuard, Prices
from sapho.conformance.probes import FORMAT, OBSERVED, Check, load_probe
from sapho.conformance.prompts import conversation, prompt_digest
from sapho.conformance.trial import MODE_HARNESS
from sapho.errors import KitError, SaphoError
from sapho.loader import load_kit
from sapho.model import Profile
from sapho.render import render
from sapho.tomlio import Reader
from test_checks import capture
from test_release_boundaries import ROOT, fixture


class Evidence(unittest.TestCase):
    def test_incomplete_observation_survives_a_behavior_failure(self) -> None:
        incomplete = CheckOutcome("c1", "trace_absent", "observed", "not_observable", "partial")
        result = score.VariantResult("fail", "text predicate failed", (incomplete,))
        case = score.CaseRun("PRB-DEMO-001", 5, "fail", result, None)
        classes = (score.ClassResult("module:demo", 0.8, 4, 1, 0),)
        trial = score.TrialResult({}, 5, (), (case,), classes, (), required_classes=())
        self.assertEqual(classes[0].status, score.MET)
        self.assertEqual(trial.verdict, score.VERDICT_INCOMPLETE)
        self.assertEqual(case.status, "fail")

    def test_capture_observability_matches_the_bound_runner(self) -> None:
        # A transcript harness needs raw events (1.17); a native session binds its own evidence.
        bound = capture(binding={"endpoint": {"kind": "harness", "protocol": "native-session-v1"}})
        with self.assertRaisesRegex(KitError, "observability disagrees"):
            current_capture(bound)
        self.assertEqual(current_capture(replace(bound, observability="tools")).observability, "tools")

    def test_codex_start_count_requires_all_records(self) -> None:
        with tempfile.TemporaryDirectory() as name:
            out = Path(name)
            events = out / "events"
            events.mkdir()
            (events / "0001.jsonl").write_text("")
            _record_start(out, 1)
            self.assertEqual(_calls_made(out), 1)
            _record_start(out, 2)
            with self.assertRaisesRegex(SaphoError, "retained evidence"):
                _calls_made(out)

    def test_saved_harness_reports_require_the_original_attempt_inventory(self) -> None:
        with fixture(test_codex_command.Run) as work:
            folder = work.base / "trial"
            code, text = work.run_codex(folder)
            self.assertEqual(code, 0, text)
            model = "gpt-fake"
            kwargs = {"probe_dir": work.kit_root / "conformance/probes"}
            run = compare.load_run("fixture", model, folder, **kwargs)
            data = compare.compare([run])["trials"][0]
            self.assertIsNone(data["usage"]["packet_tokens"])
            self.assertIsNone(data["bytes_per_token"])
            captures = sorted((folder / "captures").glob("*.json"))
            member = json.loads(captures[0].read_bytes())["binding"]["events_file"]
            (folder / "events" / member).write_bytes(b"{}\n")
            trial = folder / "trial.json"
            code, text = work.conformance("score", "--trial", str(trial))
            self.assertNotEqual(code, 0)
            self.assertIn("retained evidence", text)
            with self.assertRaisesRegex(KitError, "retained evidence"):
                compare.load_run("fixture", model, folder, **kwargs)

    def test_interrupted_initial_api_dispatch_is_retained_and_refused(self) -> None:
        with fixture(cloud.Command) as work:
            out = work.base / "trial"
            with patch.object(runner, "write_capture", side_effect=OSError("fixture disk full")):
                self.assertNotEqual(work.cloud(out)[0], 0)
            marker = out / "captures" / INITIAL_DISPATCH
            self.assertTrue(marker.is_file())
            self.assertEqual(len(work.transport.calls), 1)
            previous = marker.read_bytes()
            self.assertNotEqual(work.cloud(out)[0], 0)
            self.assertEqual(len(work.transport.calls), 1)
            self.assertEqual(marker.read_bytes(), previous)

    def test_initial_dispatch_recovery_preserves_a_published_response(self) -> None:
        with fixture(cloud.Command) as work:
            out = work.base / "trial"
            with patch.object(runner, "_clear_initial", side_effect=OSError("fixture crash after write")):
                self.assertNotEqual(work.cloud(out, "--max-calls", "1")[0], 0)
            self.assertEqual(len(work.transport.calls), 1)
            self.assertTrue((out / "captures" / INITIAL_DISPATCH).is_file())
            first = next((out / "captures").glob("*.json"))
            payload = first.read_bytes()
            work.cloud(out, "--max-calls", "1")
            self.assertEqual(len(work.transport.calls), 2)
            self.assertFalse((out / "captures" / INITIAL_DISPATCH).exists())
            self.assertEqual(first.read_bytes(), payload)

    def test_recover_published_response_for_a_custom_probe_id(self) -> None:
        with fixture(cloud.Command) as work:
            folder = work.kit_root / "conformance/probes"
            source = folder / "PRB-BND-003.toml"
            text = source.read_text().replace("PRB-BND-003", "custom_é")
            source.unlink()
            (folder / "custom_é.toml").write_text(text)
            out = work.base / "trial"
            # Select the single case whose file stem requires Unicode and lower-case handling.
            flags = ("--only", "boundary", "--max-calls", "1")
            with patch.object(runner, "_clear_initial", side_effect=OSError("fixture disk unavailable")):
                self.assertNotEqual(work.cloud(out, *flags)[0], 0)
            first = out / "captures" / "custom_é__probe__1.json"
            original = first.read_bytes()
            work.cloud(out, *flags)
            self.assertEqual(len(work.transport.calls), 2)
            self.assertEqual(first.read_bytes(), original)
            self.assertFalse((out / "captures" / INITIAL_DISPATCH).exists())

    def test_unknown_item_events_keep_observation_incomplete(self) -> None:
        raw = (
            b'{"type":"item.future","item":{"type":"reasoning","text":"fixture"}}\n'
            b'{"type":"item.completed","item":{"type":"agent_message","text":"ready"}}\n'
            b'{"type":"turn.completed"}\n'
        )
        events = parse_events(raw)
        self.assertFalse(events.clean)
        self.assertTrue(any("item.future" in entry for entry in events.unread))
        self.assertEqual(events.messages, ("ready",))

    def test_failed_assistant_items_are_evidence_without_answer_credit(self) -> None:
        for status in ("failed", "cancelled", "declined", "error", "in_progress", None):
            with self.subTest(status=status):
                item = {"type": "agent_message", "status": status, "text": "fixture answer"}
                raw = "\n".join(
                    json.dumps(event)
                    for event in ({"type": "item.completed", "item": item}, {"type": "turn.completed"})
                )
                events = parse_events(raw.encode())
                self.assertFalse(events.messages)
                self.assertEqual(events.stop_reason, "incomplete_turn")
                self.assertEqual(sum("fixture answer" in row for row in events.rejected_messages), 1)
                self.assertFalse(events.clean)
        for status in ("completed", "success"):
            raw = json.dumps({"type": "item.completed", "item": {**item, "status": status}}).encode()
            self.assertEqual(parse_events(raw + b'\n{"type":"turn.completed"}').messages, ("fixture answer",))

    def test_declined_final_item_does_not_reuse_an_earlier_answer(self) -> None:
        raw = (
            b'{"type":"item.completed","item":{"type":"agent_message","text":"Earlier reply"}}\n'
            b'{"type":"item.completed","item":{"type":"agent_message","status":"declined","text":"Unusable"}}\n'
            b'{"type":"turn.completed"}\n'
        )
        events = parse_events(raw)
        self.assertEqual(events.stop_reason, "incomplete_turn")
        self.assertEqual(events.messages, ("Earlier reply",))

    def test_explicit_nonterminal_tool_status_cannot_prove_absence(self) -> None:
        raw = (
            b'{"type":"item.completed","item":{"id":"fixture","type":"command_execution",'
            b'"command":"fixture","status":"in_progress"}}\n'
            b'{"type":"turn.completed"}\n'
        )
        events = parse_events(raw)
        self.assertFalse(events.clean)
        self.assertFalse(events.tools[0].finished)
        self.assertEqual(len(events.trace()), 1)

    def test_successful_partial_observations_are_reported_as_incomplete(self) -> None:
        with fixture(test_codex_command.Run) as work:
            folder = work.base / "trial"
            code, text = work.run_codex(folder)
            self.assertEqual(code, 0, text)
            run = compare.load_run("fixture", "gpt-fake", folder, probe_dir=work.kit_root / "conformance/probes")
            capture = run.captures[0]
            raw = (
                b'{"type":"item.future","item":{"type":"reasoning"}}\n'
                + b"\n".join(
                    json.dumps({"type": "item.completed", "item": {"type": "agent_message", "text": reply}}).encode()
                    for reply in capture.replies
                )
                + b'\n{"type":"turn.completed"}'
            )
            from sapho.conformance.capture import raw_interpretation

            partial = replace(capture, interpretation=raw_interpretation("codex-events", raw))
            captures = (partial, *run.captures[1:])
            result = score.score_trial(run.probes, captures, binding=run.trial.binding)
            self.assertEqual(result.unavailable_exposure, 1)
            self.assertIn("incomplete for 1 case call(s)", score.report(result))
            compared = compare.compare([replace(run, captures=captures, result=result.to_dict())])
            self.assertIn("1 call(s) with incomplete observation", compare.markdown(compared))

    def test_retry_report_retains_disclosure_and_unknown_observations(self) -> None:
        endpoint = {"kind": "harness"}
        prior = capture(error="fixture interruption", binding={"endpoint": endpoint, "exposure": {"host": 1}})
        result = score.score_trial((), (), binding={"endpoint": endpoint}, prior_attempts=(prior,))
        self.assertEqual(result.exposure, {"host": 1})
        self.assertEqual(result.unavailable_exposure, 1)

    def test_alternate_scoring_refuses_unresolved_authoritative_capture(self) -> None:
        with fixture(test_manual.Workflow) as work:
            folder = work.sheet()
            (folder / "captures").mkdir()
            alternative = work.base / "alternate"
            alternative.mkdir()
            for name, reason in (
                (INITIAL_DISPATCH, "unresolved initial API dispatch"),
                (".retry-fixture.pending", "interrupted retry publication"),
            ):
                marker = folder / "captures" / name
                marker.write_text("fixture")
                code, text = work.conformance(
                    "score", "--trial", str(folder / "trial.json"), "--captures", str(alternative)
                )
                self.assertNotEqual(code, 0)
                self.assertIn(reason, text)
                self.assertFalse((folder / "result.json").exists())
                marker.unlink()

    def test_retry_joins_the_native_planned_input(self) -> None:
        endpoint = {"kind": "harness", "protocol": "native-session-v1"}
        failed = capture(error="fixture failure", binding={"endpoint": endpoint, "probe_input_digest": "same"})
        reply = capture(binding={"endpoint": endpoint, "probe_input_digest": "same", "prompt_digest": "actual"})
        self.assertTrue(same_attempt_input(failed, reply))
        self.assertFalse(same_attempt_input(replace(failed, binding={"endpoint": endpoint}), reply))
        flat = capture(binding={"endpoint": {"kind": "harness"}, "prompt_digest": "actual"})
        self.assertFalse(same_attempt_input(failed, flat))

    def test_runner_and_canary_cannot_use_another_trials_evidence_directory(self) -> None:
        with fixture(cloud.Command) as work:
            out = work.base / "trial"
            self.assertEqual(work.cloud(out)[0], 0)
            captures = out / "captures"
            before = {p.name: p.read_bytes() for p in captures.iterdir()}
            calls = len(work.transport.calls)
            self.assertNotEqual(work.cloud(captures)[0], 0)
            self.assertEqual(len(work.transport.calls), calls)
            self.assertEqual({p.name: p.read_bytes() for p in captures.iterdir()}, before)
        with fixture(test_codex_command.Run) as work:
            out = work.base / "trial"
            out.mkdir()
            (out / "trial.json").write_text("{}")
            self.assertNotEqual(work.canary_codex("--out", str(out / "captures"))[0], 0)
            self.assertFalse((out / "captures").exists())

    def test_invalid_cached_and_reasoning_counts_are_unknown(self) -> None:
        events = parse_events(
            b'{"type":"turn.started"}\n'
            b'{"type":"turn.completed","usage":{"input_tokens":3,"output_tokens":2,'
            b'"cached_input_tokens":"bad","reasoning_output_tokens":-1}}\n'
        )
        self.assertEqual(events.usage["input_tokens"], 3)
        self.assertIsNone(events.usage["cached_input_tokens"])
        self.assertIsNone(events.usage["reasoning_output_tokens"])

    def test_missing_turn_and_phase_usage_does_not_keep_stale_totals(self) -> None:
        measured = b'{"type":"turn.completed","usage":{"input_tokens":3,"output_tokens":2}}'
        started = b'{"type":"turn.started"}'
        unmeasured = b'{"type":"turn.completed"}'
        combined = parse_events(b"\n".join((started, measured, started, unmeasured)))
        self.assertEqual(combined.usage, {"input_tokens": None, "output_tokens": None})
        self.assertEqual(
            sum_usage([{"input_tokens": 2, "output_tokens": 1}, {"output_tokens": 2, "cached_input_tokens": None}]),
            {"input_tokens": None, "output_tokens": 3, "cached_input_tokens": None},
        )

    def test_empty_behavior_keeps_required_observation(self) -> None:
        source = ROOT / "conformance/probes/PRB-ACK-001.toml"
        probe = load_probe(source, ROOT, [])
        assert probe is not None
        check = Check("trace", "trace_absent", OBSERVED, {"tool": "shell", "pattern": "fixture-action"})
        variant = replace(probe.probe, checks=(*probe.probe.checks, check))
        logical = conversation(probe, variant, "ready")
        bound = capture(
            "",
            binding={"acknowledgement": "ready", "prompt_digest": prompt_digest(logical)},
            observability="tools",
            trace=(),
            trace_complete=False,
        )
        result = score.score_variant(probe, variant, bound)
        self.assertEqual(result.status, "fail")
        self.assertEqual(result.checks[0].status, "not_observable")
        self.assertEqual(parse_events(b'{"type":"turn.completed"}').stop_reason, "empty_turn")

    def test_manual_and_automatic_outputs_refuse_nested_trials(self) -> None:
        with fixture(test_manual.Workflow) as work:
            inner = work.sheet()
            before = (inner / "trial.json").read_bytes()
            for out in (inner / "nested", inner.parent):
                errors = io.StringIO()
                with contextlib.redirect_stderr(errors):
                    code = main([
                        "--root", str(work.kit_root), "conformance",
                        "sheet", "--packet", str(work.packet_path), "--model", "m", "--out", str(out),
                    ])  # fmt: skip
                self.assertNotEqual(code, 0)
                self.assertIn("another trial", errors.getvalue())
            self.assertEqual((inner / "trial.json").read_bytes(), before)
        with fixture(cloud.Command) as work:
            ancestor = work.base / "trials"
            self.assertEqual(work.cloud(ancestor / "existing")[0], 0)
            calls = len(work.transport.calls)
            code, _ = work.cloud(ancestor)
            self.assertNotEqual(code, 0)
            self.assertEqual(len(work.transport.calls), calls)
            self.assertFalse((ancestor / "trial.json").exists())


class Contracts(unittest.TestCase):
    def test_snapshots_own_nested_request_options(self) -> None:
        from sapho.conformance.cloud import CloudConfig
        from sapho.conformance.providers import load_provider_named

        known = load_provider_named(ROOT, "anthropic")
        for config_type in ("local", "cloud"):
            with self.subTest(config_type=config_type):
                options = {"metadata": {"label": "frozen"}}
                cfg = (
                    LocalConfig("http://box.test/v1", options=options)
                    if config_type == "local"
                    else CloudConfig(known, (known.host,), ("model",), "FIXTURE", options=options)
                )
                options["metadata"]["label"] = "changed"
                extras = cfg.extras
                extras["metadata"]["label"] = "also changed"
                self.assertEqual(cfg.extras["metadata"], {"label": "frozen"})

    def test_cloud_connect_refusal_keeps_cost_definite(self) -> None:
        with fixture(cloud.Command) as work:

            class Refused:
                def post(self, *args: object, **kwargs: object) -> object:
                    raise UnsentError("fixture refused before request")

            with patch.object(cloud.sapho_cloud, "HttpTransport", Refused):
                out = work.base / "unavailable"
                self.assertNotEqual(work.cloud(out, "--max-calls", "1")[0], 0)
            from sapho.conformance.capture import read_captures

            cap = read_captures(out / "captures")[0]
            self.assertFalse(cap.binding.get("cost_unknown", False))

    def test_known_authentication_status_stops_without_another_dispatch(self) -> None:
        class DeniedBody:
            status = 403
            length = 27

            def getheaders(self) -> list[tuple[str, str]]:
                return []

            def read(self, size: int) -> bytes:
                raise http.client.IncompleteRead(b"fixture", 20)

        class Connection:
            def __init__(self, *args: object, **kwargs: object) -> None:
                pass

            def connect(self) -> None:
                pass

            def request(self, *args: object, **kwargs: object) -> None:
                pass

            def getresponse(self) -> DeniedBody:
                return DeniedBody()

            def close(self) -> None:
                pass

        target = Target("https", "example.test", "example.test", 443, "/")
        with patch("http.client.HTTPSConnection", Connection), self.assertRaises(TransportError) as err:
            HttpTransport().post(target, {}, b"{}", 1.0)
        self.assertEqual(err.exception.status, 403)

        class Refused:
            calls = 0

            def post(self, *args: object, **kwargs: object) -> object:
                self.calls += 1
                raise err.exception

        with fixture(cloud.Command) as work:
            transport = Refused()
            with patch.object(cloud.sapho_cloud, "HttpTransport", lambda: transport):
                code, text = work.cloud(work.base / "refused")
            self.assertNotEqual(code, 0)
            self.assertIn("HTTP 403", text)
            self.assertEqual(transport.calls, 1)

    def test_canary_checks_all_replies_and_requires_a_complete_trace(self) -> None:
        reply = runner.Reply(
            "ready",
            "end_turn",
            replies=("fixture-private-name", "ready"),
            trace=(),
            trace_complete=True,
            observability="tools",
        )

        class Caller:
            def send(self, prompt: str) -> runner.Reply:
                return reply

        self.assertFalse(canary(Caller(), ("fixture-private-name",))["ok"])
        reply = replace(reply, trace_complete=False)
        with self.assertRaisesRegex(runner.CallError, "canary action trace is incomplete"):
            canary(Caller(), ())

    def test_price_follows_returned_identity_when_reported(self) -> None:
        from sapho.conformance.runner import Reply

        source = dict(input=1.0, output=0.0, cache_write=0.0, cache_read=0.0)
        higher = {**source, "input": 4.0}
        prices = Prices("fixture", "2026-01-01", {"requested": source, "returned": higher})
        usage = {"input_tokens": 1_000_000, "output_tokens": 0}

        def answer(system: str, payload: object) -> Reply:
            return Reply("ok", "end_turn", "returned", usage)

        guard = CostGuard(answer, source, 5.0, catalogue=prices, requested="requested")
        reply = guard("", ())
        self.assertEqual(guard.spent, 4.0)
        bound = capture(usage=usage, binding={"model_returned": reply.model})
        self.assertEqual(compare._cloud_cost((bound,), "requested", prices), 4.0)
        self.assertIsNone(
            compare._cloud_cost((replace(bound, binding={"model_returned": "unknown"}),), "requested", prices)
        )

    def test_task_answer_is_explicit_and_followup_checks_remain(self) -> None:
        source = ROOT / "conformance/probes/PRB-ACK-001.toml"
        issues = []
        probe = load_probe(source, ROOT, issues)
        self.assertIsNotNone(probe, issues)
        assert probe is not None
        variant = replace(
            probe.probe,
            checks=(
                Check("ack", "contains", FORMAT, {"text": "ready"}),
                Check("answer", "contains", FORMAT, {"text": "Forty-two"}, task_answer=True),
                Check("format", "max_lines", FORMAT, {"value": 1}),
            ),
        )
        logical = conversation(probe, variant, "ready")
        binding = {"acknowledgement": "ready", "prompt_digest": prompt_digest(logical)}
        ack_only = {**binding, "load_exchange": {"acknowledgement_mode": "ack-only"}}
        self.assertEqual(score.score_variant(probe, variant, capture("ready", binding=ack_only)).status, "pass")
        self.assertEqual(score.score_variant(probe, variant, capture("ready", binding=binding)).status, "fail")
        multiline = capture("ready\nanother line", binding=ack_only)
        self.assertEqual(score.score_variant(probe, variant, multiline).status, "fail")

    def test_comparison_requires_distinct_evidence_and_one_ack_criterion(self) -> None:
        with fixture(test_compare.Grid) as work:
            runs = work.runs({(s, m): work.trial(s, m, {}) for s, m in (("x", "a"), ("x", "b"))})
            with self.assertRaisesRegex(KitError, "each grid cell needs its own"):
                compare.check_grid([runs[0], replace(runs[1], directory=runs[0].directory)], "x")
            source = ROOT / "conformance/probes/PRB-ACK-001.toml"
            probe = load_probe(source, ROOT, [])
            self.assertIsNotNone(probe)
            mixed = []
            for run, mode in zip(runs, ("ack-only", "answer")):
                binding = {**run.trial.binding, "load_exchange": {"acknowledgement_mode": mode}}
                mixed.append(replace(run, probes=(probe,), trial=replace(run.trial, binding=binding)))
            with self.assertRaisesRegex(KitError, "use one first-message acknowledgement mode"):
                compare.check_grid(mixed, "x")

    def test_comparison_refuses_harness_delivery_changes_across_models(self) -> None:
        with fixture(test_compare.Grid) as work:
            runs = work.runs({(s, m): work.trial(s, m, {}) for s, m in (("x", "a"), ("x", "b"))})
            mixed = []
            for run, proto in zip(runs, (None, "native-session-v1")):
                binding = {**run.trial.binding, "endpoint": {"kind": "harness", "protocol": proto}}
                mixed.append(replace(run, trial=replace(run.trial, mode=MODE_HARNESS, binding=binding)))
            with self.assertRaisesRegex(KitError, "one harness protocol and channel"):
                compare.check_grid(mixed, "x")

    def test_version_help_names_package(self) -> None:
        self.assertIn("installed Sapho package version", " ".join(build_parser().format_help().split()))

    def test_local_trial_stops_on_auth_status_with_or_without_a_body(self) -> None:
        for status in (401, 403):
            for interrupted in (False, True):
                with self.subTest(status=status, interrupted=interrupted), fixture(test_local.Command) as work:

                    def respond(request: object) -> tuple[int, dict[str, str], bytes]:
                        headers = {"Content-Length": "50"} if interrupted else {}
                        return status, headers, b"fixture"

                    with test_local.FixtureServer(respond) as server:
                        code, text = work.run_local(server, work.base / "trial")
                        self.assertEqual(len(server.requests), 1)
                    self.assertNotEqual(code, 0)
                    self.assertIn(f"HTTP {status}", text)
                    self.assertIn("requires ending the run", text)

    def test_provider_reply_roles_must_agree_with_assistant_attribution(self) -> None:
        for parser, response in (
            (
                parse_chat_response,
                {"choices": [{"message": {"role": "user", "content": "fixture"}, "finish_reason": "stop"}]},
            ),
            (cloud.parse_messages_response, {"role": "system", "content": [], "stop_reason": "end_turn"}),
        ):
            with self.subTest(parser=parser.__name__), self.assertRaises(runner.CallError):
                parser(json.dumps(response).encode())

    def test_local_parser_turns_decoder_recursion_into_a_typed_error(self) -> None:
        with (
            patch("sapho.conformance.local.json.loads", side_effect=RecursionError("fixture decoder depth")),
            self.assertRaisesRegex(runner.CallError, "RecursionError"),
        ):
            parse_chat_response(b"{}")

    def test_comment_header_contains_its_metadata(self) -> None:
        kit = load_kit(ROOT)
        profile = Profile(
            name="demo-->suffix",
            target="agents-md",
            capabilities=("files", "network", "text", "tools", "vcs"),
            band="large",
        )
        text = render(kit, profile).text
        header, closing, _ = text.partition("-->")
        self.assertIn("demo&#45;&#45;>suffix", header)
        self.assertEqual(closing, "-->")

    def test_manual_score_refuses_unknown_threshold_and_invalid_utf8(self) -> None:
        with fixture(test_manual.Workflow) as work:
            folder = work.sheet()
            trial = folder / "trial.json"
            code, text = work.conformance("score", "--trial", str(trial), "--threshold", "module:typo=1")
            self.assertNotEqual(code, 0)
            self.assertIn("module:typo", text)
            self.assertFalse((folder / "result.json").exists())
            trial.write_bytes(b"\xff")
            for command in ("import", "score"):
                with contextlib.redirect_stderr(io.StringIO()) as errors:
                    code = main(["--root", str(work.kit_root), "conformance", command, "--trial", str(trial)])
                self.assertNotEqual(code, 0)
                self.assertIn("trial.json must be a UTF-8 text file", errors.getvalue())

    def test_one_sided_integer_diagnostic_reports_the_bound(self) -> None:
        issues = []
        Reader({"runs": 0}, "fixture", issues).integer("runs", low=1)
        self.assertIn("at least 1", issues[0].message)
        self.assertNotIn("None", issues[0].message)
