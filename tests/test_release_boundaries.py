"""Cross-command regressions on small synthetic kits and offline transports."""

from __future__ import annotations

import contextlib
import json
import os
import tempfile
import unittest
import zipfile
from collections.abc import Iterator
from dataclasses import replace
from email.parser import BytesParser
from pathlib import Path
from typing import TypeVar
from unittest import mock

import fakecodex
import test_cloud
import test_codex_command
import test_compare
import test_manual
import test_overlay
import test_score
import test_shipped_probes as sh
import test_size
from sapho import __version__
from sapho.conformance import commands, manual
from sapho.conformance.capture import Capture, Message, dump_capture, load_capture
from sapho.conformance.compare import check_grid, compare, usage_of
from sapho.conformance.local import parse_chat_response
from sapho.conformance.prices import CostGuard, Prices
from sapho.conformance.prompts import conversation, prompt_digest
from sapho.conformance.runner import CeilingReachedError, Reply
from sapho.conformance.score import Thresholds, score_variant
from sapho.conformance.trial import build_trial
from sapho.diffpolicy import diff_policies
from sapho.errors import KitError, PolicyViolationError

ROOT = Path(__file__).resolve().parents[1]
T = TypeVar("T", bound=unittest.TestCase)
PRICE = dict.fromkeys(("input", "cache_write", "cache_read", "output"), 1.0)


@contextlib.contextmanager
def fixture(cls: type[T]) -> Iterator[T]:
    case = cls()
    try:
        case.setUp()
        yield case
    finally:
        case.doCleanups()


class Evidence(unittest.TestCase):
    def test_at_threshold_missing_is_never_pass(self) -> None:
        with fixture(test_score.Trials) as t:
            good = t.all_good(runs=10)
            self.assertEqual(t.trial(good).verdict, "pass")
            partial = t.trial([c for c in good if not (c.probe == "PRB-COR-001" and c.run == 10)])
            self.assertEqual(t.cls(partial, "core").rate, 0.9)
            self.assertEqual(partial.verdict, "incomplete")

    def test_manual_replacement_protects_prior_set(self) -> None:
        with fixture(test_manual.Workflow) as t:
            out = t.sheet()
            t.fill(out, t.GOOD)
            trial = str(out / "trial.json")
            self.assertEqual(t.conformance("import", "--trial", trial)[0], 0)

            def snapshot() -> dict[str, bytes]:
                return {p.name: p.read_bytes() for p in (out / "captures").iterdir()}

            saved = snapshot()
            self.assertEqual(len(saved), 8)
            wrong = out / "wrong"
            wrong.write_text((out / manual.ANSWERS_NAME).read_text().replace(t.nonce_of(out), "foreign"))
            self.assertNotEqual(t.conformance("import", "--trial", trial, "--force", "--answers", str(wrong))[0], 0)
            self.assertEqual(snapshot(), saved)
            with mock.patch.object(commands, "write_capture", side_effect=OSError("interrupted")):
                self.assertNotEqual(t.conformance("import", "--trial", trial, "--force")[0], 0)
            self.assertEqual(snapshot(), saved)

            rename = Path.rename

            def interrupted(source: Path, target: Path) -> Path:
                if target == out / "captures" and "previous" not in str(source):
                    raise OSError("publication interrupted")
                return rename(source, target)

            with mock.patch.object(Path, "rename", interrupted):
                self.assertNotEqual(t.conformance("import", "--trial", trial, "--force")[0], 0)
            self.assertEqual(snapshot(), saved)
            wrong.write_text((out / manual.ANSWERS_NAME).read_text().replace(t.nonce_of(out), "other", 2))
            self.assertNotEqual(t.conformance("import", "--trial", trial, "--force", "--answers", str(wrong))[0], 0)
            self.assertEqual(snapshot(), saved)

    def test_trial_projections_match_binding(self) -> None:
        with fixture(test_manual.Workflow) as t:
            out = t.base / "trial"
            self.assertEqual(
                t.conformance(
                    "sheet", "--packet", str(t.packet_path), "--model", "m", "--only", "core", "--out", str(out)
                )[0],
                0,
            )
            path = out / "trial.json"
            original = json.loads(path.read_bytes())
            self.assertTrue(original["only"])
            for change in (
                {"mode": "cloud-api"},
                {"only": []},
                {"binding": {**original["binding"], "grader_version": "1"}},
            ):
                with self.subTest(change=list(change)), self.assertRaises(KitError):
                    commands.load_trial(json.dumps({**original, **change}))

    def test_import_preserves_exact_line(self) -> None:
        from sapho.conformance.trial import Case

        case = Case("PRB-ACK-001", "probe", 1)
        message = manual.open_marker(case, "abcd") + "\n  acknowledgement  \n" + manual.close_marker("abcd")
        self.assertEqual(manual.parse_answers(message, [case], "abcd")[case], "  acknowledgement  ")

    def test_unsupported_publication_before_first_call(self) -> None:
        with fixture(test_cloud.Command) as t:
            with mock.patch.object(os, "link", side_effect=NotImplementedError):
                self.assertNotEqual(t.cloud(t.base / "unsupported")[0], 0)
            self.assertEqual(len(t.transport.calls), 0)

    def test_malformed_nested_capture_is_a_finding(self) -> None:
        base = json.loads(dump_capture(Capture("P", "probe", 1, (), ("ok",), "stop", "text")))
        for bad in (
            {"messages": [{}]},
            {"trace": [{"tool": "x", "turn": "NaN", "args": "x"}]},
            {"state": []},
            {"error": ""},
            {"binding": {"endpoint": None}},
            {"binding": {"endpoint": {"protocol": []}}},
            {"replies": [None]},
        ):
            with self.subTest(bad=bad), self.assertRaises(KitError):
                load_capture(json.dumps({**base, **bad}))

    def test_resume_checks_later_bindings_before_dispatch(self) -> None:
        with fixture(test_cloud.Command) as t:
            out = t.base / "trial"
            self.assertEqual(t.cloud(out)[0], 0)
            files = sorted((out / "captures").glob("*.json"))
            files[0].unlink()
            data = json.loads(files[-1].read_bytes())
            data["binding"]["model_requested"] = "other"
            files[-1].write_text(json.dumps(data))
            n = len(t.transport.calls)
            self.assertNotEqual(t.cloud(out)[0], 0)
            self.assertEqual(len(t.transport.calls), n)

    def test_bad_capture_stops_resume_and_score(self) -> None:
        with fixture(test_cloud.Command) as t:
            out = t.base / "trial"
            self.assertEqual(t.cloud(out)[0], 0)
            file = next((out / "captures").glob("*.json"))
            data = json.loads(file.read_bytes())
            n = len(t.transport.calls)
            from trialfixtures import run

            for bad in ({"messages": [{}]}, {"error": ""}):
                file.write_text(json.dumps({**data, **bad}))
                for rc, text in [
                    t.cloud(out),
                    run("--root", str(t.kit_root), "conformance", "score", "--trial", str(out / "trial.json")),
                ]:
                    self.assertNotEqual(rc, 0)
                    self.assertNotIn("Traceback", text)
                self.assertEqual(len(t.transport.calls), n)

    def test_no_hardlinks_fails_without_partial_capture(self) -> None:
        with tempfile.TemporaryDirectory() as d, mock.patch.object(os, "link", side_effect=NotImplementedError):
            with self.assertRaises(KitError):
                commands.write_capture(Path(d), Capture("P", "probe", 1, (), ("ok",), "stop", "text"))
            self.assertEqual(list(Path(d).iterdir()), [])

    def test_retry_canary_before_archive(self) -> None:
        with fixture(test_codex_command.Run) as t:
            out = t.base / "trial"
            fakecodex.control(t.home, scenarios={"2": "crash"})
            self.assertNotEqual(t.run_codex(out)[0], 0)
            before = {p.name: p.read_bytes() for p in (out / "captures").glob("*.json")}
            n = fakecodex.exec_calls(t.home)
            fakecodex.control(t.home, scenarios={})
            with mock.patch.object(
                commands, "_run_canary", return_value={"ok": False, "reply": "", "leaks": ["fixture"]}
            ) as canary:
                self.assertNotEqual(t.run_codex(out, "--retry-errors")[0], 0)
                canary.assert_called_once()
            self.assertEqual(n, fakecodex.exec_calls(t.home))
            self.assertEqual(before, {p.name: p.read_bytes() for p in (out / "captures").glob("*.json")})
            self.assertEqual(t.run_codex(out, "--retry-errors")[0], 0)
            self.assertEqual(fakecodex.exec_calls(t.home) - n, 2)
            self.assertEqual(t.run_codex(out)[0], 0)
            self.assertEqual(fakecodex.exec_calls(t.home) - n, 2)

    def test_retry_unsupported_platform(self) -> None:
        from sapho.conformance.runner import _retry_capture

        with tempfile.TemporaryDirectory() as d, mock.patch.object(os, "supports_dir_fd", set()):
            with self.assertRaises(KitError):
                _retry_capture(Path(d) / "missing", ())

    def test_inconsistent_grade(self) -> None:
        with fixture(test_compare.Command) as t:
            grid = t.grid()
            result = grid["cut", "model-b"] / "result.json"
            original = result.read_bytes()
            for field in ("verdict", "classes", "cases", "not_applicable"):
                data = json.loads(original)
                if field == "verdict":
                    self.assertEqual(data[field], "fail")
                    data[field] = "pass"
                elif field == "not_applicable":
                    data[field]["checks"] += 1
                else:
                    data[field][0]["passes"] += 1
                result.write_text(json.dumps(data))
                rc, text = t.compare_args(grid, "--out", str(t.base / "checked"))
                self.assertNotEqual(rc, 0, text)
                self.assertIn("stale-result", text)

    def test_grid_has_constant_subjects(self) -> None:
        with fixture(test_compare.Grid) as t:
            runs = t.runs(t.grid())
            check_grid(runs, "full")
            for key in ("packet_digest", "options", "endpoint", "channel"):
                r = runs[0]
                changed = replace(r, trial=replace(r.trial, binding={**r.trial.binding, key: "other"}))
                with self.subTest(key=key), self.assertRaises(KitError):
                    check_grid([changed, *runs[1:]], "full")


class Accounting(unittest.TestCase):
    def test_ceiling_equality(self) -> None:
        caller = mock.Mock(return_value=Reply("yes", "stop", "fixture", {"input_tokens": 250000, "output_tokens": 0}))
        guard = CostGuard(caller, PRICE, 0.5)
        guard("", ())
        guard("", ())
        with self.assertRaises(CeilingReachedError):
            guard("", ())
        self.assertEqual(caller.call_count, 2)

    def test_decimal_ceiling(self) -> None:
        caller = mock.Mock(return_value=Reply("yes", "stop", "fixture", {"input_tokens": 300000, "output_tokens": 0}))
        guard = CostGuard(caller, PRICE, 0.9)
        for _ in range(3):
            guard("", ())
        with self.assertRaises(CeilingReachedError):
            guard("", ())
        self.assertEqual(caller.call_count, 3)

    def test_retry_keeps_uncertain_spend(self) -> None:
        with fixture(test_compare.Guard) as t:
            out = t.base / "trial"
            t.transport.responder = lambda _: test_compare.Response(200, {}, b"invalid")
            args = ["--prices", str(t.prices), "--max-cost", "5"]
            self.assertNotEqual(t.cloud(out, *args)[0], 0)
            t.transport.responder = test_compare.answer_with(test_compare.GOOD)
            self.assertEqual(t.cloud(out, *args, "--retry-errors")[0], 0)
            trial = test_compare.load_run("full", "model-a", out, probe_dir=t.probe_dir)
            data = compare([trial], prices=test_compare.load_prices(t.prices))
            self.assertEqual(data["trials"][0]["usage"]["unknown_usage"], 1)
            self.assertEqual(data["trials"][0]["usage"]["calls"], len(t.transport.calls))
            self.assertIsNone(data["cost_usd"])

    def test_unknown_attempt_stops_paid_run(self) -> None:
        with fixture(test_compare.Guard) as t:
            t.transport.responder = lambda _: test_compare.Response(200, {}, b"invalid")
            out = t.base / "trial"
            code, text = t.cloud(out, "--prices", str(t.prices), "--max-cost", "0.5")
            self.assertNotEqual(code, 0)
            self.assertEqual(len(t.transport.calls), 1)
            self.assertIn("cost of this run: unknown", text)
            self.assertIn("per invocation", text)
            self.assertGreater(usage_of(commands.read_captures(out / "captures"))["unknown_usage"], 0)

    def test_interrupted_response_stops_bounded_run(self) -> None:
        with fixture(test_compare.Guard) as t:

            def lost(*args: object) -> None:
                raise test_cloud.TransportError("reply interrupted")

            t.transport.responder = lost
            code, text = t.cloud(t.base / "trial", "--prices", str(t.prices), "--max-cost", "1")
            self.assertNotEqual(code, 0)
            self.assertIn("cost of this run: unknown", text)
            self.assertEqual(len(t.transport.calls), 1)

    def test_usage_tracks_the_current_interpretation(self) -> None:
        raw = json.dumps(
            {
                "choices": [{"message": {"content": "yes"}, "finish_reason": "length"}],
                "usage": {"prompt_tokens": 20, "completion_tokens": 3},
            }
        ).encode()
        r = parse_chat_response(raw)
        c = Capture(
            "x",
            "probe",
            1,
            (),
            ("yes",),
            "stop",
            "text",
            usage=r.usage,
            binding={"endpoint": {"kind": "local-endpoint"}},
            interpretation=r.interpretation,
        )
        totals = usage_of([c])
        self.assertEqual((totals["input_tokens"], totals["output_tokens"], totals["cut"]), (20, 3, 1))

    def test_harness_is_not_priced(self) -> None:
        with fixture(test_codex_command.Run) as t:
            out = t.base / "trial"
            self.assertEqual(t.run_codex(out)[0], 0)
            runs = [test_compare.load_run("full", "gpt-fake", out, probe_dir=t.probe_dir)]
            result = compare(runs, prices=Prices("fixture", "2026-01-01", {"gpt-fake": PRICE}))
            self.assertIsNone(result["cost_usd"])
            self.assertIsNone(result["trials"][0]["cost_usd"])


class Rendering(unittest.TestCase):
    def test_short_replacement_approval(self) -> None:
        with fixture(test_overlay.Declared) as t:
            decl = 'route = "rule"\ntarget = "FX-CORE-003"\nvalue = "replaced"\nreason = "house wording"'
            t.declare(decl)
            entry = decl + '\ndecision = "DEC-1"'
            full = "Use few words. " * 100
            t.add_replacement(text=full, short="Be terse.")
            r = t.render("agents-md", policy=t.policy(entry), band="large", max_bytes=2100)
            self.assertIn("Be terse.", r.text)
            digest = next(x["digest"] for x in json.loads(r.policy_json)["rules"] if x["id"] == "FX-CORE-003")
            policy = t.policy(entry + f'\ndigest = "{digest}"')
            t.render("agents-md", policy=policy, band="large", max_bytes=2100)
            t.add_replacement(text=full, short="Always answer at length.")
            with self.assertRaises(PolicyViolationError):
                t.render("agents-md", policy=policy, band="large", max_bytes=2100)

    def test_no_drop_exact_full_fit(self) -> None:
        with fixture(test_size.EndToEnd) as t:
            t.add_rule("FX-CORE-003", text="Go now.", short="Go.", priority=70)
            original = t.render(band="large", no_drop=True, commands=(), modules=())
            exact = t.render(band="large", no_drop=True, commands=(), modules=(), max_bytes=len(original.text.encode()))
            self.assertEqual(original.text, exact.text)

    def test_no_drop_mixed_limits(self) -> None:
        with fixture(test_size.EndToEnd) as t:
            t.add_rule("FX-CORE-003", text="a b c d", short="Go.", priority=10)
            t.add_rule("FX-CORE-004", text="go " * 30, short="Go.", priority=20)
            t.add_rule("FX-CORE-005", text="go " * 110, short="", required=True, priority=40)
            ref = t.render(band="small", no_drop=True, commands=(), modules=())
            exact = t.render(band="small", no_drop=True, commands=(), modules=(), max_bytes=len(ref.text.encode()))
            self.assertEqual(ref.text, exact.text)

    def test_profile_name_changes_acknowledgement(self) -> None:
        kit = sh.load_kit(ROOT)
        p = sh.m.Profile(name="alpha", capabilities=("text",), target="system-prompt", band="large")
        a = json.loads(sh.render(kit, p).policy_json)
        b = json.loads(sh.render(kit, replace(p, name="bravo")).policy_json)
        self.assertFalse(diff_policies(a, a))
        self.assertIn("acknowledgement", " ".join(diff_policies(a, b)))
        x = {"route": "rule", "target": "X", "value": "replaced", "reason": "a", "decision": "d"}
        self.assertTrue(diff_policies(dict(a, overrides=[x]), dict(a, overrides=[dict(x, reason="b")])))

    def test_first_turn_mode_and_manual_scope(self) -> None:
        kit = sh.load_kit(ROOT)
        probes = sh.load_probe_set(ROOT / "conformance/probes", kit=kit)
        for mode in ("ack-only", "ack-and-answer"):
            profile = sh.m.Profile(
                name="demo",
                capabilities=("text", "files", "vcs", "tools", "network"),
                target="boot-prompt",
                band="large",
                model="claude",
                params={"acknowledgement_mode": mode},
            )
            result = sh.render(kit, profile)
            with tempfile.TemporaryDirectory() as d:
                base = Path(d)
                sh.write_result(result, base)
                pkt = sh.load_packet(base / result.filename, base / sh.POLICY_FILENAME)
                sel = sh.select_probes(probes, pkt, host_channel=False)
                trial = build_trial(
                    mode="manual",
                    packet=pkt,
                    probe_set=probes,
                    selection=sel,
                    runs=1,
                    model="fixture",
                    options={},
                    endpoint={},
                )
                p = next(x for x in sel.probes if x.id == "PRB-ACK-001")
                a = pkt.acknowledgement
                self.assertEqual(trial.binding["load_exchange"]["acknowledgement_mode"], mode)
                sheet = manual.make_sheet(trial, pkt, sel.probes)
                self.assertIn(pkt.text.rstrip() + "\n\n" + p.probe.turns[0].text, sheet.sheet)
                for reply, expected in [
                    (a, mode == "ack-only"),
                    (a + "\n4", mode == "ack-and-answer"),
                    (a.upper() + "\n4", False),
                    ("x " + a + "\n4", False),
                ]:
                    sent = conversation(p, p.probe, a)
                    capture = replace(
                        sh.capture(p, "probe", reply),
                        messages=(*sent, Message("assistant", reply)),
                        binding={**trial.binding, "prompt_digest": prompt_digest(sent)},
                    )
                    self.assertEqual(score_variant(p, p.probe, capture).status == "pass", expected)
                _, doc, report, lines = commands._score_output(trial, sel.probes, [], base, Thresholds())
                for output in (doc, report, " ".join(lines)):
                    self.assertIn("PRB-ATH-005", output)
                    self.assertIn("41/43", output)

    def test_release_status_matches(self) -> None:
        status = (ROOT / "README.md").read_text().split("## Status")[1].split("## Layout")[0]
        self.assertIn(f"Version `{__version__}`", status)

    def test_installed_command_without_tree(self) -> None:
        import io

        from sapho.cli import main

        with tempfile.TemporaryDirectory() as d:
            root = Path(d) / "_kit"
            root.mkdir()
            for command in ("lint", "standalone"):
                stderr = io.StringIO()
                with contextlib.redirect_stderr(stderr):
                    rc = main(["--root", str(root), command])
                text = stderr.getvalue()
                self.assertNotEqual(rc, 0)
                self.assertIn("--tree DIR", text)
                self.assertNotIn("Traceback", text)

    def test_wheel_contents(self) -> None:
        import runpy

        backend = runpy.run_path(str(ROOT / "backend/sapho_build.py"))
        with tempfile.TemporaryDirectory() as d:
            with zipfile.ZipFile(Path(d) / backend["build_wheel"](d)) as wheel:
                meta = BytesParser().parsebytes(
                    wheel.read(next(x for x in wheel.namelist() if x.endswith("/METADATA")))
                )
                self.assertEqual(len(meta.get_all("Keywords", [])), 1)
                self.assertEqual(meta["Metadata-Version"], "2.4")
                self.assertEqual(sorted(meta.get_all("License-File", [])), ["LICENSE", "NOTICE"])
                self.assertTrue(any(x.endswith("/licenses/NOTICE") for x in wheel.namelist()))
