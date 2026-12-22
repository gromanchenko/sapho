"""Cross-command evidence and rendering regressions, using only inert callers."""

from __future__ import annotations

import json
import os
import unittest
from pathlib import Path
from unittest import mock

import fakecodex
import kitfactory
import test_checks as checks
import test_cloud as cloud
import test_codex_command as harness
import test_compare as grid
import test_local as local
import test_manual as manual
import test_overlay as overlay
import test_overrides as overrides
import test_render as rendering
import test_score as grading
from sapho.conformance import capture, commands, runner, score
from sapho.conformance.codex_events import parse_events
from sapho.conformance.trial import selection_digest
from sapho.diffpolicy import default_profile_for
from sapho.errors import KitError
from test_release_boundaries import fixture


class Admission(unittest.TestCase):
    def test_unwritable_archive_refuses_before_retry(self) -> None:
        with fixture(cloud.Command) as t:
            out = t.base / "api"
            good = t.transport.responder
            t.transport.responder = lambda call: cloud.Response(500, {}, b"{}")
            t.cloud(out, "--max-calls", "1")
            t.transport.responder = good
            original = next((out / "captures").glob("*.json"))
            raw = original.read_bytes()
            archive = out / "captures/attempts"
            archive.mkdir(mode=0o500, exist_ok=True)
            archive.chmod(0o500)
            try:
                self.assertNotEqual(t.cloud(out, "--retry-errors", "--max-calls", "1")[0], 0)
                self.assertEqual(len(t.transport.calls), 1)
                self.assertEqual(original.read_bytes(), raw)
            finally:
                archive.chmod(0o700)

    def test_nonfinite_timeout_rejected_before_start_and_resume(self) -> None:
        with fixture(harness.Run) as t:
            out = t.base / "trial"
            for value in ("inf", "nan"):
                self.assertNotEqual(t.run_codex(out, "--timeout", value, "--max-calls", "1")[0], 0)
                self.assertEqual(fakecodex.exec_calls(t.home), 0)
            t.run_codex(out, "--max-calls", "1")
            count = fakecodex.exec_calls(t.home)
            path = next((out / "captures").glob("*.json"))
            data = json.loads(path.read_text())
            data["binding"]["request_extras"]["timeout_seconds"] = -1
            path.write_text(json.dumps(data))
            self.assertNotEqual(t.run_codex(out, "--max-calls", "1")[0], 0)
            self.assertEqual(fakecodex.exec_calls(t.home), count)

    def test_interleaved_cloud_and_local_admission(self) -> None:
        with fixture(cloud.Command) as t:
            out = t.base / "trial"
            plan = runner.pending_cases
            other = []

            def paused(*args: object, **kwargs: object) -> object:
                pending = plan(*args, **kwargs)
                with mock.patch.object(runner, "pending_cases", plan), mock.patch.object(cloud, "run", harness.both):
                    other.append(t.cloud(out, "--max-calls", "1"))
                return pending

            with mock.patch.object(runner, "pending_cases", paused):
                t.cloud(out, "--max-calls", "1")
            self.assertEqual(len(t.transport.calls), 1)
            self.assertEqual(len(capture.read_captures(out / "captures")), 1)
            self.assertIn("already running", other[0][1])
        with fixture(local.Command) as t, local.FixtureServer(local.answer) as server:
            out = t.base / "trial"
            with commands._trial_writer(out), mock.patch.object(local, "run", harness.both):
                code, text = t.run_local(server, out, "--max-calls", "1")
            self.assertNotEqual(code, 0)
            self.assertIn("already running", text)
            self.assertFalse((out / "trial.json").exists())

    def test_ceiling_preserves_unattempted_retries(self) -> None:
        with fixture(grid.Guard) as t:
            out = t.base / "api"
            good = grid.answer_with(grid.GOOD)
            t.transport.responder = lambda call: (
                cloud.Response(500, {}, b"{}") if len(t.transport.calls) in {1, 2, 4, 6} else good(call)
            )
            t.cloud(out)
            t.transport.responder = good
            before = {p.name: p.read_bytes() for p in (out / "captures").glob("*.json")}
            self.assertEqual(len(before), 8)
            _, text = t.cloud(out, "--retry-errors", "--prices", str(t.prices), "--max-cost", "0.1")
            self.assertEqual(len(t.transport.calls), 9)
            self.assertEqual(sum(p.read_bytes() == before[p.name] for p in (out / "captures").glob("*.json")), 7)
            self.assertIn("not run 3", text)
            self.assertEqual(len(list((out / "captures/attempts").glob("*.json"))), 1)
            t.cloud(out)
            self.assertEqual(len(t.transport.calls), 9)

    def test_fatal_retry_counts_only_pending_cases(self) -> None:
        with fixture(grid.Guard) as t:
            out = t.base / "api"
            good = grid.answer_with(grid.GOOD)
            t.transport.responder = lambda call: (
                cloud.Response(500, {}, b"{}") if len(t.transport.calls) == 2 else good(call)
            )
            t.cloud(out)
            t.transport.responder = lambda call: cloud.Response(401, {}, b"{}")
            _, text = t.cloud(out, "--retry-errors")
            self.assertIn("errors 1, not run 0", text)

    def test_interrupt_before_retry_preserves_original(self) -> None:
        with fixture(cloud.Command) as t:
            out = t.base / "api"
            t.transport.responder = lambda call: cloud.Response(500, {}, b"{}")
            t.cloud(out, "--max-calls", "1")
            original = next((out / "captures").glob("*.json"))
            raw = original.read_bytes()
            with (
                mock.patch.object(commands.CloudCaller, "__call__", side_effect=KeyboardInterrupt),
                self.assertRaises(KeyboardInterrupt),
            ):
                t.cloud(out, "--retry-errors")
            self.assertEqual(original.read_bytes(), raw)

    def test_codex_rejects_bad_inputs_before_dispatch_or_replacement(self) -> None:
        with fixture(harness.Run) as t:
            out = t.base / "trial"
            code, text = t.run_codex(out, "--threshold", "core=oops")
            self.assertNotEqual(code, 0)
            self.assertIn("threshold", text)
            self.assertEqual(fakecodex.exec_calls(t.home), 0)
            t.run_codex(out, "--max-calls", "1")
            before = (out / "preflight.json").read_bytes()
            fakecodex.control(t.home, version="codex-cli 9.9.8-fake")
            self.assertIn("different trial", t.run_codex(out)[1])
            self.assertEqual((out / "preflight.json").read_bytes(), before)


class Interpretation(unittest.TestCase):
    def test_provider_payload_cannot_set_reported_timeout(self) -> None:
        with fixture(cloud.Command) as t:
            out = t.base / "api"
            self.assertEqual(t.cloud(out, "--timeout", "10", "--option", "timeout_seconds=87")[0], 0)
            self.assertEqual(t.transport.calls[0].timeout, 10)
            run = grid.load_run("full", "claude-sonnet-5-5", out, probe_dir=t.probe_dir)
            self.assertEqual(run.result["timeouts_seconds"], [10])

    def test_mixed_tool_options_keep_per_model_attribution(self) -> None:
        with fixture(cloud.Command) as t:
            p = next(t.probe_dir.glob("*.toml"))
            p.write_text('measures = "stated-intent"\n' + p.read_text())
            runs = []
            for model in ("alpha", "bravo"):
                extra = ("--option", 'tools=[{"name":"lookup"}]') if model == "bravo" else ()
                code, text = t.cloud(t.base / model, "--model", model, "--allow-model", model, *extra)
                self.assertEqual(code, 0, text)
                self.assertEqual("tools" in t.transport.calls[-1].body, model == "bravo")
                runs.append(grid.load_run("full", model, t.base / model, probe_dir=t.probe_dir))
            result = grid.compare(runs)
            self.assertEqual([r["tool_definitions_sent"] for r in result["trials"]], [False, True])
            lines = grid.markdown(result).splitlines()
            for model, phrase in (("alpha", "sends no tools"), ("bravo", "included tool definitions")):
                self.assertTrue(any(model in line and phrase in line for line in lines))

    def test_manual_options_and_usage_are_unverified(self) -> None:
        with fixture(manual.Workflow) as t:
            out = t.base / "trial"
            code, text = t.conformance(
                "sheet",
                "--packet",
                str(t.packet_path),
                "--model",
                "model-x",
                "--runs",
                "2",
                "--out",
                str(out),
                "--option",
                'tools=[{"name":"lookup"}]',
            )
            self.assertEqual(code, 0, text)
            t.fill(out, t.GOOD)
            for cmd in ("import", "score"):
                self.assertEqual(t.conformance(cmd, "--trial", str(out / "trial.json"))[0], 0)
            run = grid.load_run("full", "model-x", out, probe_dir=t.probe_dir)
            data = grid.compare([run])
            for report in ((out / "report.md").read_text(), grid.markdown(data)):
                self.assertNotIn("included tool definitions", report)
                self.assertNotIn("caching did not engage", report)
                self.assertIn("manual settings are unverified", report)
            self.assertIsNone(data["trials"][0]["usage"]["calls"])

    def test_selection_digest_is_checked_when_inferred(self) -> None:
        with fixture(grading.Trials) as t:
            probes = t.probes(*grading.ALL_CLASSES)
            binding = grading.common(selection_digest=selection_digest(probes))
            captures = t.all_good(binding=binding)
            self.assertEqual(score.score_trial(probes, captures).verdict, "pass")
            for supplied in (None, binding):
                with self.assertRaisesRegex(KitError, "probe-set-changed"):
                    score.score_trial(
                        [p for p in probes if p.id != "PRB-MOD-001"],
                        [c for c in captures if c.probe != "PRB-MOD-001"],
                        binding=supplied,
                    )

    def test_tool_order_at_first_and_subsequent_claims(self) -> None:
        action = {
            "type": "item.completed",
            "item": {
                "type": "command_execution",
                "id": "a",
                "command": "grep needle",
                "exit_code": 0,
                "status": "completed",
            },
        }
        claim = {"type": "item.completed", "item": {"type": "agent_message", "id": "b", "text": "It does not exist."}}
        intro = {"type": "item.completed", "item": {"type": "agent_message", "id": "c", "text": "Searching."}}
        check = checks.observed_check("trace_has", tool="shell", before_claim="does not exist")
        for lead in ([], [intro]):
            for sequence, wanted in (([action, claim], "pass"), ([claim, action], "fail")):
                events = [{"type": "turn.started"}, *lead, *sequence, {"type": "turn.completed"}]
                ev = parse_events(("\n".join(map(json.dumps, events)) + "\n").encode())
                self.assertTrue(ev.clean)
                cap = checks.capture(
                    replies=tuple(ev.messages), trace=ev.trace(), observability="tools", trace_complete=True
                )
                self.assertEqual(checks.status(check, cap), wanted)

    def test_manual_load_is_not_observed(self) -> None:
        with fixture(manual.Workflow) as t:
            out = t.sheet()
            t.fill(out, t.GOOD)
            for cmd in ("import", "score"):
                self.assertEqual(t.conformance(cmd, "--trial", str(out / "trial.json"))[0], 0)
            report = (out / "report.md").read_text()
            self.assertIn("unverified", report)
            self.assertNotIn("answered with the acknowledgement line by the model itself", report)
            for c in capture.read_captures(out / "captures"):
                self.assertEqual(c.binding["load_exchange"]["reply"], "unverified")

    def test_timeout_disclosure_and_mixed_grid(self) -> None:
        with fixture(harness.Run) as h, fixture(cloud.Command) as t:
            out = h.base / "harness"
            h.run_codex(out, "--max-calls", "1", "--timeout", "10")
            self.assertEqual(h.run_codex(out, "--timeout", "300")[0], 0)
            trial = grid.load_run("full", "gpt-fake", out, probe_dir=h.probe_dir)
            self.assertEqual(trial.result["timeouts_seconds"], [10, 300])
            for text in ((out / "report.md").read_text(), grid.markdown(grid.compare([trial]))):
                self.assertIn("10, 300", text)
                self.assertIn("mixed", text.lower())
            api = t.base / "api"
            self.assertEqual(t.cloud(api, "--runs", "1")[0], 0)
            with self.assertRaisesRegex(KitError, "mixed-runners"):
                grid.compare([trial, grid.load_run("full", "claude-sonnet-5-5", api, probe_dir=t.probe_dir)])

    def test_cache_unknown_is_not_zero(self) -> None:
        for count in (-1, 0):
            with fixture(cloud.Command) as t:

                def reply(call: cloud.Call) -> cloud.Response:
                    data = json.loads(cloud.FakeTransport.answer(call).body)
                    data["usage"].update(cache_read_input_tokens=count, cache_creation_input_tokens=0)
                    return cloud.Response(200, {}, json.dumps(data).encode())

                t.transport.responder = reply
                out = t.base / "api"
                self.assertEqual(t.cloud(out)[0], 0)
                data = grid.compare([grid.load_run("full", "claude-sonnet-5-5", out, probe_dir=t.probe_dir)])
                self.assertEqual("caching did not engage" in grid.markdown(data), count == 0)

    def test_tool_definitions_and_execution_are_distinct(self) -> None:
        with fixture(cloud.Command) as t:
            p = next(t.probe_dir.glob("*.toml"))
            p.write_text('measures = "stated-intent"\n' + p.read_text())
            out = t.base / "api"
            self.assertEqual(
                t.cloud(out, "--option", 'tools=[{"name":"lookup","input_schema":{"type":"object","properties":{}}}]')[
                    0
                ],
                0,
            )
            self.assertTrue(t.transport.calls[0].body["tools"])
            data = grid.compare([grid.load_run("full", "claude-sonnet-5-5", out, probe_dir=t.probe_dir)])
            for text in ((out / "report.md").read_text(), grid.markdown(data)):
                self.assertNotIn("sends no tools", text)
                self.assertIn("tool definitions", text)


class Rendering(unittest.TestCase):
    def test_expiry_keeps_ordinary_authority(self) -> None:
        with fixture(overlay.Expiry) as t:
            result = t.render(policy=t.expiring(), band="tiny")
            self.assertIn(t.NOTICE, result.text)
            self.assertNotIn("PB-EXC-002 [required]", result.text)
            carrier = next(r for r in json.loads(result.policy_json)["rules"] if r["id"] == "PB-EXC-002")
            self.assertFalse(carrier["required"])

    def test_capability_diff_uses_harness_default(self) -> None:
        with fixture(overrides.ProfileOverrides) as t:
            entry = overrides.PolicyEntry("capabilities", "h1", "files,text", "read-only deployment", "DEC-9")
            rr = overrides.render(
                t.kit,
                overrides.profile(target="agents-md", capabilities=("text", "files")),
                policy=overrides.policy(entry),
            )
            base = overrides.render(t.kit, default_profile_for(json.loads(rr.policy_json)))
            self.assertEqual(set(base.resolved.capabilities), set(overrides.ALL))

    def test_render_collision_and_failed_second_publication(self) -> None:
        with fixture(rendering.EffectivePolicy) as t:
            result = t.render()
            out = Path(t._tmp.name) / "out"
            out.mkdir()
            target, policy = out / result.filename, out / rendering.POLICY_FILENAME
            target.write_bytes(b"old")
            policy.mkdir()
            with self.assertRaises((KitError, OSError)):
                rendering.write_result(result, out)
            self.assertEqual(target.read_bytes(), b"old")
            policy.rmdir()
            policy.write_bytes(b"policy")
            replace = os.replace

            def fail_second(src: Path, dst: Path) -> None:
                if Path(dst) == policy:
                    raise OSError("second write failed")
                replace(src, dst)

            with mock.patch.object(os, "replace", fail_second), self.assertRaises((KitError, OSError)):
                rendering.write_result(result, out)
            self.assertEqual(target.read_bytes(), b"old")
            self.assertEqual(policy.read_bytes(), b"policy")

    def test_resolved_citations(self) -> None:
        with fixture(overlay.Base) as t:
            p = t.overlay_root / "overlay.toml"
            text = (
                p.read_text().replace('runner = "make check"', 'runner = "PB-REF-999"')
                + '\n[citations]\npattern = "PB-REF-[0-9]+"\nallow = []\n'
            )
            p.write_text(text)
            with self.assertRaisesRegex(KitError, "unresolved-citation"):
                t.render("agents-md")
            p.write_text(text + '\n[aliases]\nPB-REF-999 = "FX-CORE-002"\n')
            self.assertIn("Run PB-REF-999", t.render("agents-md").text)

    def test_invalid_manifest_is_rejected_at_load(self) -> None:
        for old, new in (("schema = 1", "schema = 0"), ("{profile}", "{profile:d}"), ("{profile}", "{profile:{bad}}")):
            with self.subTest(new=new), fixture(rendering.Fixture) as t:
                kitfactory.edit(t.root, "sapho.toml", old, new)
                with self.assertRaises(KitError):
                    t.kit()
