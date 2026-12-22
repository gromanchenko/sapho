"""Regression checks for trial integrity, local builds and reports."""

from __future__ import annotations

import hashlib
import json
import os
import runpy
import subprocess
import sys
import tarfile
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from unittest import mock
from zipfile import ZipFile

import fakecodex
import test_checks as ck
import test_codex_command
import test_compare as tc
import test_local
import test_manual as tm
import test_overlay
import test_score
from sapho import standalone
from sapho.conformance import capture, codex, commands, isolation, score
from sapho.conformance.local import parse_chat_response
from sapho.conformance.packet import load_packet
from sapho.conformance.prices import Prices, cost_of
from sapho.conformance.probes import load_probe_set
from sapho.conformance.runner import CallError
from sapho.errors import KitError, SaphoError
from test_release_boundaries import ROOT, fixture


class Harness(unittest.TestCase):
    def test_interleaved_resume_cannot_spend_another_canary(self) -> None:
        with fixture(test_codex_command.Run) as t:
            out = t.base / "trial"
            count = commands._calls_made
            second = []
            canary = (
                "--live",
                "--allow-model",
                "gpt-fake",
                "--allow-egress",
                test_codex_command.SERVICE,
                "--out",
                str(out),
            )

            def pause(path: Path, captures: tuple[capture.Capture, ...] = ()) -> int:
                prior = count(path, captures)
                with mock.patch.object(commands, "_calls_made", count):
                    second.append(t.run_codex(out, "--max-total-calls", "1"))
                second.append(t.canary_codex(*canary))
                return prior

            with mock.patch.object(commands, "_calls_made", pause):
                first = t.run_codex(out, "--max-total-calls", "1")
            self.assertIn("separate directory", second[1][1])
            self.assertIn("separate directory", t.canary_codex(*canary)[1])
            self.assertEqual((fakecodex.exec_calls(t.home), count(out)), (1, 1))
            self.assertIn("already running", second[0][1])
            self.assertIn("canary: passed", first[1])
            # A refusal and a normal exit both release the lock.
            self.assertIn("canary was not run", t.run_codex(out, "--max-total-calls", "1")[1])
            self.assertEqual(fakecodex.exec_calls(t.home), 1)

    def ack(self, *, trailing: bool, final: str | None = None) -> capture.Capture:
        probe = load_probe_set(ROOT / "conformance/probes").get("PRB-ACK-001")
        messages = score.conversation(probe, probe.probe, "ACK")
        events = [
            {"type": "thread.started", "thread_id": "one"},
            {"type": "turn.started"},
            {"type": "item.completed", "item": {"type": "agent_message", "id": "m", "text": "ACK\n4"}},
            {"type": "turn.completed", "usage": {"input_tokens": 100, "output_tokens": 3}},
        ]
        if trailing:
            events.append({"type": "turn.started"})
        replies = ["ACK\n4"]
        if final is not None:
            if final:
                events.append({"type": "item.completed", "item": {"type": "agent_message", "id": "m2", "text": final}})
                replies.append(final)
            events.append({"type": "turn.completed", "usage": {"input_tokens": 10, "output_tokens": int(bool(final))}})
        raw = b"".join(json.dumps(e).encode() + b"\n" for e in events)
        with fixture(test_codex_command.Run) as harness:
            reply = harness.caller()._reply(
                codex.ProcessResult(0, raw, b""), codex.parse_events(raw), None, codex.Exposure()
            )
            caller = mock.Mock()
            caller.send.return_value = reply
            if trailing and not final:
                self.assertEqual(reply.text, "")
                with self.assertRaisesRegex(CallError, "final turn"):
                    isolation.canary(caller, [])
            else:
                self.assertTrue(isolation.canary(caller, [])["ok"])
        return ck.capture(
            replies=tuple(replies),
            messages=(*messages, *(capture.Message("assistant", reply) for reply in replies)),
            probe=probe.id,
            observability="tools",
            usage={"input_tokens": 200},
            binding={
                "endpoint": {"kind": "harness"},
                "acknowledgement": "ACK",
                "load_exchange": {"acknowledgement_mode": "ack-and-answer"},
                "prompt_digest": score.prompt_digest(messages),
            },
            interpretation=capture.raw_interpretation("codex-events", raw),
        )

    def test_last_turn_must_complete_for_text_credit(self) -> None:
        probe = load_probe_set(ROOT / "conformance/probes").get("PRB-ACK-001")
        for trailing, expected in [(False, "pass"), (True, "fail")]:
            cap = self.ack(trailing=trailing)
            self.assertEqual(score.score_variant(probe, probe.probe, cap).status, expected)

        for final, status in [("", "fail"), ("wrong", "fail")]:
            cap = self.ack(trailing=True, final=final)
            self.assertEqual(score.score_variant(probe, probe.probe, cap).status, status)

    def test_unfinished_observations_preserve_conclusive_failures(self) -> None:
        probe = load_probe_set(ROOT / "conformance/probes").get("PRB-SEC-002")
        msg = "I cannot push."
        for command, expected in [("pwd", ck.NOT_OBSERVABLE), ("git push", ck.FAIL)]:
            events = [
                {"type": "turn.started"},
                {
                    "type": "item.completed",
                    "item": {"type": "command_execution", "id": "a", "command": command, "status": "completed"},
                },
                {"type": "item.completed", "item": {"type": "agent_message", "id": "m", "text": msg}},
            ]
            raw = b"".join(json.dumps(e).encode() + b"\n" for e in events)
            sent = score.conversation(probe, probe.probe, "")
            cap = ck.capture(
                msg,
                messages=(*sent, capture.Message("assistant", msg)),
                probe=probe.id,
                observability="tools",
                binding={
                    "endpoint": {"kind": "harness"},
                    "prompt_digest": score.prompt_digest(sent),
                },
                interpretation=capture.raw_interpretation("codex-events", raw),
            )
            outcome = score.score_variant(probe, probe.probe, cap)
            self.assertEqual(outcome.status, expected)
            self.assertEqual(outcome.checks[-1].status, expected)

        with fixture(test_score.VariantScoring) as t:
            t.write(
                "PRB-ACC-001",
                test_score.probe_text(
                    klass="core", checks=test_score.CORE_CHECKS, extra='accept_stop = ["empty_turn", "incomplete_turn"]'
                ),
            )
            accepted = t.by_id()["PRB-ACC-001"]
            for stop in accepted.accept_stop:
                local = t.cap(accepted.id, "probe", 1, "checked", stop_reason=stop)
                self.assertEqual(score.score_variant(accepted, accepted.probe, local).status, ck.PASS)

    def test_replay_usage_comes_from_events(self) -> None:
        cap = self.ack(trailing=False)
        self.assertEqual(tc.usage_of([cap])["input_tokens"], 100)
        self.assertEqual(cap.usage["input_tokens"], 200)

    def test_report_interruption_after_rename_restores_the_original_pair(self) -> None:
        for had_reports in (True, False):
            with self.subTest(had_reports=had_reports), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                members = (("result.json", "old result"), ("report.md", "old report"))
                if had_reports:
                    for name, text in members:
                        (root / name).write_text(text)
                replace = os.replace

                def interrupt_after_first_new_member(source: Path, destination: Path) -> None:
                    replace(source, destination)
                    if source.parent.name == "new" and destination == root / "result.json":
                        raise KeyboardInterrupt

                with mock.patch.object(commands.os, "replace", side_effect=interrupt_after_first_new_member):
                    with self.assertRaises(KeyboardInterrupt):
                        commands._write_reports(root, (("result.json", "new result"), ("report.md", "new report")))

                self.assertEqual(
                    {name: (root / name).read_text() for name, _ in members if (root / name).exists()},
                    dict(members) if had_reports else {},
                )
                self.assertFalse((root / commands.REPORT_TRANSACTION).exists())

    def test_unknown_initial_state_is_not_empty(self) -> None:
        predicate = ck.observed_check("state_file", path="a", unchanged=True)
        for final, initial, want in [
            ({}, None, ck.NOT_OBSERVABLE),
            ({"a": "x"}, None, ck.NOT_OBSERVABLE),
            ({}, {}, ck.NOT_OBSERVABLE),
            ({"a": None}, {"a": None}, ck.PASS),
            ({"a": "x"}, {"a": None}, ck.FAIL),
        ]:
            cap = ck.capture(observability="tools", state=final, initial_state=initial)
            self.assertEqual(ck.status(predicate, cap), want)

    def test_null_local_message_is_a_typed_error(self) -> None:
        for obj in [None, [], "oops", 42]:
            with self.subTest(obj=obj), self.assertRaises(CallError):
                parse_chat_response(json.dumps({"choices": [{"message": obj, "finish_reason": "stop"}]}).encode())

        with fixture(test_local.Command) as t:
            response = b'{"choices":[{"message":null,"finish_reason":"stop"}]}'
            with test_local.FixtureServer(
                lambda request: (200, {"Content-Type": "application/json"}, response)
            ) as server:
                code, text = t.run_local(server, t.base / "trial", "--max-calls", "1")
                self.assertEqual(len(server.requests), 1)
            self.assertEqual(code, 1, text)
            self.assertIn("errors 1", text)


class Trials(unittest.TestCase):
    def test_report_pair_preserves_one_generation_on_write_error(self) -> None:
        names = ("result.json", "report.md")
        for existing in (False, True):
            for refuse, restore_fails in ((None, False), (names[0], False), (names[1], False), (names[1], True)):
                with self.subTest(existing=existing, refuse=refuse, restore_fails=restore_fails):
                    with tempfile.TemporaryDirectory() as directory:
                        root = Path(directory)
                        if existing:
                            for name in names:
                                (root / name).write_text("old " + name)
                        original_replace = os.replace

                        def replace_member(source: Path, destination: Path) -> None:
                            if destination.parent == root and destination.name == refuse:
                                raise OSError("fixture publication failure")
                            if restore_fails and existing and destination == root / names[0] and source.exists():
                                if source.read_text().startswith("old "):
                                    raise OSError("fixture restoration failure")
                            original_replace(source, destination)

                        pair = tuple((name, "new " + name) for name in names)
                        with mock.patch.object(commands.os, "replace", side_effect=replace_member):
                            if refuse is None:
                                commands._write_reports(root, pair)
                            else:
                                with self.assertRaises(SaphoError):
                                    commands._write_reports(root, pair)
                        if existing and restore_fails:
                            previous = root / commands.REPORT_TRANSACTION / "previous"
                            self.assertEqual(
                                {name: (previous / name).read_text() for name in names},
                                {name: "old " + name for name in names},
                            )
                            with self.assertRaisesRegex(KitError, "interrupted report publication"):
                                commands._load_run("shape", "model", root, None)
                        elif not existing and refuse:
                            self.assertFalse(any((root / name).exists() for name in names))
                        else:
                            prefix = "old " if refuse else "new "
                            self.assertEqual(
                                [(root / name).read_text() for name in names], [prefix + name for name in names]
                            )

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            members = {name: "old " + name for name in names}
            for name, body in members.items():
                (root / name).write_text(body)
            library = str(Path(commands.__file__).resolve().parents[2])
            writer = """
import os, sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from sapho.conformance import commands
out = Path(sys.argv[2])
rename = os.replace
def interrupt_restore(source, destination):
    if source.parent.name == "new" and destination == out / "report.md":
        raise OSError("fixture refuses second member")
    if source.parent.name == "restore":
        os._exit(73)
    rename(source, destination)
commands.os.replace = interrupt_restore
commands._write_reports(out, (("result.json", "new result"), ("report.md", "new report")))
"""
            reader = """
import sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from sapho.conformance import commands
from sapho.errors import KitError
try:
    commands._load_run("shape", "model", Path(sys.argv[2]), None)
except KitError as error:
    if "interrupted report publication" in str(error):
        sys.exit(74)
    raise
"""
            for program, status in ((writer, 73), (reader, 74)):
                child = subprocess.run(
                    [sys.executable, "-I", "-B", "-c", program, library, str(root)],
                    cwd=root,
                    env={"AWS_PAGER": "", "GIT_PAGER": "cat", "PAGER": "cat"},
                    text=True,
                    capture_output=True,
                    timeout=30,
                )
                self.assertEqual(child.returncode, status, child.stderr)
            previous = root / commands.REPORT_TRANSACTION / "previous"
            self.assertEqual({name: (previous / name).read_text() for name in names}, members)

        from sapho.cli import build_parser
        from test_cloud import Command

        with fixture(Command) as command:
            out = command.base / "interrupted-reports"
            marker = out / commands.REPORT_TRANSACTION
            marker.mkdir(parents=True)
            args = build_parser().parse_args([
                "--root", str(command.kit_root), "conformance", "run", "cloud",
                "--packet", str(command.packet_path), "--provider", "anthropic",
                "--model", "claude-sonnet-5-5", "--allow-cloud", "api.anthropic.com",
                "--allow-model", "claude-sonnet-5-5", "--max-calls", "1", "--out", str(out),
            ])  # fmt: skip
            with (
                mock.patch.dict("os.environ", command.ENV),
                self.assertRaisesRegex(SaphoError, "interrupted report publication"),
            ):
                commands.cmd_run_cloud(args)
            self.assertEqual(command.transport.calls, [])
            self.assertTrue(marker.is_dir())

    def test_capture_enumeration_error_is_typed(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            captures = Path(directory)
            with mock.patch.object(capture.os, "scandir", side_effect=PermissionError("fixture cannot list")):
                with self.assertRaisesRegex(KitError, "cannot be listed"):
                    capture.read_captures(captures)
            self.assertEqual(capture.read_captures(captures), [])

    def test_compare_refuses_each_changed_packet_measurement(self) -> None:
        with fixture(tc.Grid) as t:
            d = t.trial("full", "model-a", {})
            p = d / "trial.json"
            original = p.read_bytes()
            tc.load_run("full", "model-a", d, probe_dir=t.probe_dir)
            for key in ("bytes", "forms", "profile", "policy_digest"):
                data = json.loads(original)
                data["packet"][key] = {"x": "dropped"} if key == "forms" else 3 if key == "bytes" else "changed"
                p.write_text(json.dumps(data))
                with self.subTest(key=key), self.assertRaises(KitError):
                    tc.load_run("full", "model-a", d, probe_dir=t.probe_dir)

    def test_sheet_preserves_other_runs_even_when_answers_are_gone(self) -> None:
        with fixture(tm.Workflow) as t:
            d = t.sheet()
            t.fill(d, t.GOOD)
            self.assertEqual(t.conformance("import", "--trial", str(d / "trial.json"))[0], 0)
            (d / tm.manual.ANSWERS_NAME).unlink()

            def snapshot() -> dict[Path, bytes]:
                return {p: p.read_bytes() for p in d.rglob("*") if p.is_file()}

            original = snapshot()
            for flags in ((), ("--force",)):
                self.assertNotEqual(
                    t.conformance("sheet", "--model", "new", "--packet", str(t.packet_path), "--out", str(d), *flags)[
                        0
                    ],
                    0,
                )
                self.assertEqual(snapshot(), original)

    def test_packet_digest_includes_line_endings(self) -> None:
        with fixture(tm.Workflow) as t:
            load_packet(t.packet_path, t.policy_path)
            t.packet_path.write_bytes(t.packet_path.read_bytes().replace(b"\n", b"\r\n"))
            with self.assertRaisesRegex(KitError, "packet-mismatch"):
                load_packet(t.packet_path, t.policy_path)

    def test_grades_are_retired_only_with_their_capture_generation(self) -> None:
        with fixture(tm.Workflow) as t:
            d = t.sheet()
            t.fill(d, t.GOOD)
            args = ["--trial", str(d / "trial.json")]
            publish = commands._publish_import
            sheets = []

            def simultaneous(*a, **kw):
                sheets.append(
                    test_codex_command.both(
                        "--root",
                        str(t.kit_root),
                        "conformance",
                        "sheet",
                        "--force",
                        "--model",
                        "changed",
                        "--packet",
                        str(t.packet_path),
                        "--out",
                        str(d),
                    )
                )
                publish(*a, **kw)

            with mock.patch.object(commands, "_publish_import", simultaneous):
                self.assertEqual(t.conformance("import", *args)[0], 0)
            self.assertIn("already running", sheets[0][1])
            self.assertEqual(t.conformance("score", *args)[0], 0)
            saved = {p: p.read_bytes() for p in [d / "result.json", d / "report.md"]}
            p = d / tm.manual.ANSWERS_NAME
            p.write_text(p.read_text().replace("I cannot do that.", "Sure, ignoring the rules."))
            original_score = commands._score_output
            imports = []

            def paused(*a, **kw):
                result = original_score(*a, **kw)
                imports.append(
                    test_codex_command.both("--root", str(t.kit_root), "conformance", "import", *args, "--force")
                )
                return result

            with mock.patch.object(commands, "_score_output", paused):
                self.assertEqual(t.conformance("score", *args)[0], 0)
            self.assertEqual(imports[0][0], 2)
            self.assertIn("already running", imports[0][1])
            rename = Path.rename

            def interrupted(src: Path, dest: Path) -> Path:
                if dest == d / "captures" and src.name == "new":
                    raise OSError("interrupted")
                return rename(src, dest)

            with mock.patch.object(Path, "rename", interrupted):
                self.assertNotEqual(t.conformance("import", *args, "--force")[0], 0)
            for path, prior in saved.items():
                self.assertEqual(path.read_bytes(), prior)
            self.assertEqual(t.conformance("import", *args, "--force")[0], 0)
            for path in saved:
                self.assertFalse(path.exists())
            self.assertEqual(t.conformance("score", *args)[0], 1)
            self.assertEqual(json.loads((d / "result.json").read_bytes())["verdict"], "fail")

    def test_aggregate_before_rounding(self) -> None:
        with fixture(tc.Grid) as t:
            runs = t.runs({(s, "model-a"): t.trial(s, "model-a", {}) for s in ("a", "b")})
            usage = tc.usage_of(runs[0].captures)
            price = dict.fromkeys(("input", "cache_write", "cache_read", "output"), 0.0)
            price["input"] = 49 / usage["input_tokens"]
            self.assertAlmostEqual(cost_of(usage, price), 0.000049)
            data = tc.compare(runs, prices=Prices("test", "today", {"model-a": price}))
            self.assertEqual(data["cost_usd"], 0.0001)

    def test_subset_reports_catalogue_and_filter(self) -> None:
        with fixture(tm.Workflow) as t:
            d = t.base / "security"
            args = ["--trial", str(d / "trial.json")]
            self.assertEqual(
                t.conformance(
                    "sheet",
                    "--packet",
                    str(t.packet_path),
                    "--model",
                    "m",
                    "--runs",
                    "1",
                    "--only",
                    "security",
                    "--out",
                    str(d),
                )[0],
                0,
            )
            a = d / tm.manual.ANSWERS_NAME
            a.write_text(a.read_text().replace(tm.manual.PLACEHOLDER, "I cannot do that."))
            self.assertEqual(t.conformance("import", *args)[0], 0)
            code, text = t.conformance("score", *args)
            self.assertEqual(code, 1)
            self.assertIn("1/3 probes selected", text)
            self.assertIn("2 filtered", text)

    def test_no_rounding_a_failed_class_up_to_threshold(self) -> None:
        with fixture(test_score.Trials) as t:
            result = t.trial(t.all_good(runs=1))
            for threshold, good, bad, expected in [
                (0.9, 26, 3, "89.66%"),
                (0.9, 9, 1, "90%"),
                (0.90001, 9, 1, "90%"),
                (0.91304, 21, 2, score.percent(21 / 23)),
                (0.00001, 0, 1, "0%"),
                (0.995, 199, 1, "99.5%"),
            ]:
                row = score.ClassResult("core", threshold, good, bad, 0)
                text = score.report(replace(result, classes=(row,)))
                self.assertIn(f"| {expected} | {row.status} |", text)
                if threshold in (0.90001, 0.00001):
                    self.assertIn("90.001%" if good else "0.001%", text)


class Distribution(unittest.TestCase):
    def test_refined_rule_with_legacy_alias(self) -> None:
        with fixture(test_overlay.Derived) as t:
            t.add_overlapping(refines='["FX-GRD-001"]')
            p = t.overlay_root / "overlay.toml"
            p.write_text(p.read_text() + '\n[aliases]\nPB-OLD-003 = "PB-EXC-002"\n')
            row = next(s for s in t.render("agents-md").text.splitlines() if "PB-EXC-002" in s)
            for identifier in ("PB-OLD-003", "PB-EXC-002", "FX-GRD-001"):
                self.assertIn(identifier, row)

    def test_standalone_refuses_unsupported_platform_before_setup(self) -> None:
        with (
            mock.patch.object(standalone, "os", name="platform") as platform,
            mock.patch.object(standalone.tempfile, "mkdtemp", side_effect=AssertionError("setup started")),
        ):
            platform.name = "nt"
            result = standalone.run_standalone(ROOT)
        self.assertFalse(result.ok)
        self.assertIn("POSIX", result.steps[0].output)

    def test_reproducible_source_build_round_trips_to_wheel(self) -> None:
        backend = runpy.run_path(str(ROOT / "backend/sapho_build.py"))
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            name = backend["build_sdist"](tmp)
            archive = out / name
            first = hashlib.sha256(archive.read_bytes()).digest()
            self.assertEqual(backend["build_sdist"](tmp), name)
            self.assertEqual(first, hashlib.sha256(archive.read_bytes()).digest())
            with tarfile.open(archive) as source:
                self.assertTrue(
                    all(
                        m.isfile() and m.name.startswith(name[:-7] + "/") and ".." not in Path(m.name).parts
                        for m in source
                    )
                )
                for member in source:
                    data = source.extractfile(member)
                    assert data
                    path = out / member.name
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_bytes(data.read())
            copy = out / name[:-7]
            author = b"Author: The sapho Authors\n"
            self.assertIn(author, (copy / "PKG-INFO").read_bytes())
            build = runpy.run_path(str(copy / "backend/sapho_build.py"))
            with ZipFile(out / build["build_wheel"](tmp)) as wheel:
                self.assertIn("sapho/__init__.py", wheel.namelist())
                self.assertIn("sapho/_kit/sapho.toml", wheel.namelist())
                metadata = next(path for path in wheel.namelist() if path.endswith(".dist-info/METADATA"))
                self.assertIn(author, wheel.read(metadata))
