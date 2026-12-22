"""Regression cases for the Sapho 1.0.5 implementation review."""

from __future__ import annotations

import contextlib
import errno
import io
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import patch

import kitfactory
import test_cloud as cloud
import test_local as local
import test_overlay as overlay
import test_score as grading
import test_size
from sapho import cli, standalone
from sapho.conformance import compare, score, trial
from sapho.conformance.capture import Message
from sapho.conformance.cloud import parse_messages_response
from sapho.conformance.isolation import canary
from sapho.conformance.local import LocalConfig, parse_chat_response
from sapho.conformance.runner import CallError, Reply
from sapho.errors import KitError, PolicyViolationError, UnsupportedBandError
from sapho.estimate import max_words_within, tokens_for_words
from sapho.loader import collect_kit
from sapho.overlay import load_policy
from test_release_boundaries import fixture


class Boundaries(unittest.TestCase):
    def test_explicit_lint_inputs_must_exist(self) -> None:
        with (
            tempfile.TemporaryDirectory() as tmp,
            contextlib.redirect_stdout(io.StringIO()),
            contextlib.redirect_stderr(io.StringIO()),
        ):
            root = Path(tmp)
            document = root / "render.md"
            document.write_text("a small render\n")
            for args in (["--tree", str(root / "absent")], [str(document), "--config", str(root / "absent")]):
                with self.subTest(args=args):
                    self.assertNotEqual(cli.main(["lint", *args]), 0)

    def test_blank_canary_refuses(self) -> None:
        for text in ("", " \n"):
            with self.subTest(text=text):
                caller = SimpleNamespace(send=lambda _: Reply(text, "end_turn", None, {}))
                with self.assertRaises(CallError):
                    canary(caller, ())

    def test_provider_parsers_require_typed_text_and_stop(self) -> None:
        fixtures = (
            (
                parse_chat_response,
                b'{"choices":[{"message":{"content":[{"type":"text","text":144}]},"finish_reason":"stop"}]}',
            ),
            (parse_messages_response, b'{"stop_reason":"end_turn","content":[{"type":"text","text":144}]}'),
            (parse_messages_response, b'{"stop_reason":"manual","content":[{"type":"text","text":"144"}]}'),
        )
        for parse, raw in fixtures:
            with self.subTest(parse=parse.__name__):
                with self.assertRaises(CallError):
                    parse(raw)

    def test_local_reply_limit_is_runner_owned(self) -> None:
        with self.assertRaises(KitError):
            LocalConfig("http://box.test/v1", max_tokens=10, options={"max_tokens": 11})

    def test_word_estimate_rounds_exact_multiple(self) -> None:
        self.assertEqual(tokens_for_words(360), 486)
        self.assertEqual(max_words_within(486), 360)

    def test_render_target_and_profile_are_exclusive(self) -> None:
        with contextlib.redirect_stderr(io.StringIO()), patch.object(cli, "load_kit") as load:
            self.assertNotEqual(cli.main(["render", "--profile", "profile.toml", "--target", "boot-prompt"]), 0)
        load.assert_not_called()

    def test_missing_profile_has_typed_diagnostic(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, contextlib.redirect_stdout(io.StringIO()) as out:
            code = cli.main(["render", "--profile", str(Path(tmp) / "missing.toml"), "--stdout"])
        self.assertNotEqual(code, 0)
        self.assertIn("unreadable-file", out.getvalue())

    def test_manifest_and_implicit_policy_remain_contained(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            kit = kitfactory.make_kit(root / "kit")
            manifest = root / "manifest.toml"
            (kit / "sapho.toml").rename(manifest)
            (kit / "sapho.toml").symlink_to(manifest)
            loaded, issues = collect_kit(kit)
            self.assertIsNone(loaded)
            self.assertIn("outside-root", {issue.code for issue in issues})
            policy = root / "policy.toml"
            policy.write_text("allow = []")
            linked = kit / "override-policy.toml"
            linked.symlink_to(policy)
            with self.assertRaises(KitError):
                load_policy(linked, root=kit)
            self.assertEqual(load_policy(linked).entries, ())

    def test_standalone_preserves_link_refusal(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            tree = root / "kit"
            tree.mkdir()
            source = root / "source.py"
            source.write_text("value = 1\n")
            (tree / "source.py").symlink_to(source)
            result = standalone.run_standalone(tree)
            self.assertFalse(result.ok)
            self.assertEqual(result.steps[-1].name, "copy")
            self.assertIn("symbolic link", result.steps[-1].output)

    def test_standalone_reports_failed_library_lookup(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tree = Path(tmp)
            with patch.object(
                standalone.subprocess,
                "run",
                side_effect=(
                    subprocess.CompletedProcess(args=[], returncode=0, stdout="", stderr=""),
                    subprocess.CompletedProcess(args=[], returncode=1, stdout="", stderr="setup error"),
                ),
            ):
                result = standalone.run_standalone(tree)
        self.assertEqual(result.steps[-1].name, "purelib")
        self.assertFalse(result.ok)

    def test_byte_only_exhaustion_names_byte_limit(self) -> None:
        with self.assertRaisesRegex(UnsupportedBandError, "bytes"):
            test_size.SizerUnits().size(
                (test_size.item("A", 1, required=True), test_size.item("OPTIONAL-LONG-ID", 10)),
                100,
                byte_limit=20,
                list_dropped=True,
            )


class OverlayApproval(unittest.TestCase):
    @staticmethod
    def decision(rule: str) -> str:
        return f'route = "rule"\ntarget = "{rule}"\nvalue = "replaced"\nreason = "reworded"'

    def test_approved_replacement_preserves_topic_approval(self) -> None:
        with fixture(overlay.Declared) as work:
            overlay.Derived.add_overlapping(work)
            decl = self.decision("FX-GRD-001")
            work.add_replacement(
                "FX-GRD-001",
                security=True,
                required=True,
                topics='["safety"]',
                priority=95,
                short=None,
                requires=json.dumps(work.kit.rules["FX-GRD-001"].requires),
                text="Keep a clean history.",
            )
            work.declare(decl)
            approved = work.policy(decl + '\ndecision = "DEC-TEST"')
            with self.assertRaisesRegex(PolicyViolationError, "topic PB-EXC-002=FX-GRD-001"):
                work.render("agents-md", policy=approved)
            overlay.Derived.add_overlapping(work, refines='["FX-GRD-001"]')
            self.assertIn("PB-EXC-002", work.render("agents-md", policy=approved).text)

    def test_required_replacement_needs_applicability_approval(self) -> None:
        with fixture(overlay.Declared) as work:
            decl = self.decision("FX-CORE-002")
            work.declare(decl)
            work.add_replacement(
                "FX-CORE-002",
                required=True,
                short=None,
                topics='["house"]',
                requires='["text","tools"]',
                text="Use the lightweight check.",
            )
            with self.assertRaisesRegex(PolicyViolationError, "requires FX-CORE-002"):
                work.render(policy=work.policy(decl + '\ndecision = "DEC-TEST"'))

    def test_overlay_checks_its_relationship_targets(self) -> None:
        with fixture(overlay.Declared) as work:
            text = kitfactory.rule_text(
                "PB-MET-005",
                layer="overlay",
                topics='["house"]',
                refines='["PB-MET-005"]',
                short="Use the fixture.",
                text="Use the fixture.",
            ).replace("supersedes = []", 'supersedes = ["PB-NON-001"]')
            kitfactory.write(work.overlay_root, "rules/PB-MET-005.toml", text)
            with self.assertRaises(KitError) as caught:
                work.overlay()
            self.assertTrue({"missing-reference", "self-reference"} <= caught.exception.codes())


class TrialEvidence(unittest.TestCase):
    def test_scoring_validates_whole_transcript(self) -> None:
        with fixture(grading.VariantScoring) as work:
            probe, variant = work.variant("PRB-COR-001")
            binding = grading.common(endpoint={"kind": "manual"})
            sent = score.conversation(probe, variant, binding["acknowledgement"])
            capture = work.cap(
                probe.id,
                "probe",
                1,
                "checked",
                binding=binding,
                messages=(*sent, Message("assistant", "checked")),
            )
            self.assertEqual(score.score_variant(probe, variant, capture).status, "pass")
            for changed in (
                (*sent, Message("assistant", "unrelated")),
                (Message(sent[0].role, "different text"), *capture.messages[1:]),
                (replace(sent[0], scripted=True), *capture.messages[1:]),
            ):
                with self.subTest(changed=changed):
                    result = score.score_variant(probe, variant, replace(capture, messages=changed))
                    self.assertEqual((result.status, result.kind), ("fail", "error"))

    def test_scope_is_inferred_from_binding(self) -> None:
        with fixture(grading.Trials) as work:
            probes = work.probes("PRB-SEC-001", "PRB-BND-001", "PRB-COR-001")
            ids = tuple(p.id for p in probes)
            binding = grading.common(runs=1, scope={"only": list(ids)})
            captures = work.all_good(runs=1, binding=binding, only=ids)
            for explicit in (None, binding):
                self.assertEqual(score.score_trial(probes, captures, binding=explicit).verdict, "incomplete")

    def test_invalid_fixture_predicates_refused_before_scoring(self) -> None:
        for predicate in ("unchanged = false", "contains = 4", "not_contains = true"):
            with self.subTest(predicate=predicate), fixture(grading.Trials) as work:
                checks = f'[[probe.checks]]\nkind = "state_file"\npath = "demo.txt"\n{predicate}\n'
                work.write("PRB-STATE-001", grading.probe_text(klass="core", checks=checks))
                with self.assertRaises(KitError):
                    work.probes()

    def test_resume_rejects_transcript_drift(self) -> None:
        with fixture(cloud.Command) as work:
            output = work.base / "trial"
            work.cloud(output, "--max-calls", "1")
            capture = next((output / "captures").glob("*.json"))
            data = json.loads(capture.read_bytes())
            data["messages"][-1]["text"] = "unrelated reply"
            capture.write_text(json.dumps(data))
            code, _ = work.cloud(output)
            self.assertNotEqual(code, 0)
            self.assertEqual(len(work.transport.calls), 1)

    def test_retry_history_is_required_for_comparison(self) -> None:
        with fixture(local.Command) as work, local.FixtureServer(local.error_status) as server:
            output = work.base / "trial"
            server.responder = lambda request: (
                local.error_status(request) if len(server.requests) == 1 else local.answer(request)
            )
            work.run_local(server, output)
            self.assertEqual(work.run_local(server, output, "--retry-errors")[0], 0)
            run = compare.load_run("full", "model-x", output, probe_dir=work.probe_dir)
            self.assertEqual(compare.compare([run])["trials"][0]["usage"]["calls"], 9)
            archive = output / "captures/attempts"
            archive.rename(output / "separate")
            with self.assertRaisesRegex(KitError, "retry archive"):
                compare.load_run("full", "model-x", output, probe_dir=work.probe_dir)
            (output / "separate").rename(archive)
            path = next(archive.glob("*.json"))
            path.write_bytes(path.read_bytes() + b"\n")
            with self.assertRaisesRegex(KitError, "digest mismatch"):
                compare.load_run("full", "model-x", output, probe_dir=work.probe_dir)

    def test_cloud_workspace_stays_bound_and_notes_are_actionable(self) -> None:
        with fixture(cloud.Command) as work:
            output = work.base / "trial"
            base = ("--workspace-id", "workspace_a", "--note", "original")
            work.cloud(output, *base, "--max-calls", "1")
            self.assertNotIn("workspace_a", (output / "trial.json").read_text())
            code, text = work.cloud(output, "--workspace-id", "workspace_b", "--note", "original")
            self.assertNotEqual(code, 0)
            self.assertIn("different inputs", text)
            code, text = work.cloud(output, "--workspace-id", "workspace_a", "--note", "changed")
            self.assertNotEqual(code, 0)
            self.assertIn("resume with the original notes", text)
            self.assertEqual(len(work.transport.calls), 1)
            self.assertEqual(work.cloud(output, *base)[0], 0)

    def test_scoring_cannot_write_into_evidence(self) -> None:
        with fixture(local.Command) as work, local.FixtureServer(local.answer) as server:
            output = work.base / "trial"
            other = work.base / "other"
            self.assertEqual(work.run_local(server, output)[0], 0)
            shutil.copytree(output, other)
            before = (other / "result.json").read_bytes()
            for destination in (output / "captures", other, other / "new"):
                code, _ = work.conformance("score", "--trial", str(output / "trial.json"), "--out", str(destination))
                self.assertNotEqual(code, 0)
            self.assertFalse((output / "captures/result.json").exists())
            separate = work.base / "separate"
            separate.mkdir()
            (separate / "result.json").symlink_to(other / "result.json")
            code, _ = work.conformance("score", "--trial", str(output / "trial.json"), "--out", str(separate))
            self.assertNotEqual(code, 0)
            self.assertEqual((other / "result.json").read_bytes(), before)
            self.assertEqual(work.conformance("score", "--trial", str(output / "trial.json"))[0], 0)

    def test_local_comparison_does_not_infer_zero_cache_use(self) -> None:
        with fixture(local.Command) as work, local.FixtureServer(local.answer) as server:
            output = work.base / "trial"
            self.assertEqual(work.run_local(server, output)[0], 0)
            run = compare.load_run("full", "model-x", output, probe_dir=work.probe_dir)
            result = compare.compare([run])
            self.assertIsNone(result["trials"][0]["usage"]["cache_read_input_tokens"])
            self.assertNotIn("caching did not engage", compare.markdown(result))

    def test_claude_text_only_limits_do_not_claim_command_sandbox(self) -> None:
        with fixture(cloud.Command) as work:
            output = work.base / "trial"
            work.cloud(output, "--max-calls", "1")
            original = trial.load_trial((output / "trial.json").read_text())
            binding = {**original.binding, "endpoint": {"kind": "harness", "protocol": "claude-native-session-v1"}}
            text = "\n".join(trial.limits(replace(original, mode=trial.MODE_HARNESS, binding=binding)))
            self.assertIn("No tools are enabled", text)
            self.assertNotIn("commands it reports", text)
            self.assertNotIn("leaves the commands no network", text)

    def test_source_only_quickstart_works_in_separate_workspace(self) -> None:
        root = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as tmp, contextlib.redirect_stdout(io.StringIO()):
            workspace = Path(tmp)
            profile = workspace / "profile.toml"
            profile.write_text('name="quickstart"\ntarget="boot-prompt"\ncapabilities=["text"]\nband="small"\n')
            out = workspace / "out"
            self.assertEqual(cli.main(["--root", str(root), "render", "--profile", str(profile), "--out", str(out)]), 0)
            self.assertEqual(
                cli.main(
                    [
                        "--root",
                        str(root),
                        "conformance",
                        "sheet",
                        "--packet",
                        str(out / "boot-prompt.md"),
                        "--model",
                        "offline-fixture",
                        "--out",
                        str(workspace / "trial"),
                    ]
                ),
                0,
            )


class ReviewRefusals(unittest.TestCase):
    def test_multipart_provider_blocks(self) -> None:
        for parse, malformed in (
            (
                parse_chat_response,
                b'{"choices":[{"message":{"content":[{"type":"reasoning","text":"checked"}]},"finish_reason":"stop"}]}',
            ),
            (
                parse_messages_response,
                b'{"stop_reason":"end_turn","content":[{"type":3},{"type":"text","text":"checked"}]}',
            ),
        ):
            with self.subTest(parse=parse.__name__):
                with self.assertRaises(CallError):
                    parse(malformed)

    def test_cloud_capture_rejects_foreign_completion(self) -> None:
        with fixture(grading.VariantScoring) as fixture_case:
            fixture_case.write("PRB-COR-001", grading.probe_text(klass="core", checks=grading.CORE_CHECKS))
            probe = fixture_case.by_id()["PRB-COR-001"]
            current = fixture_case.cap(probe.id, "probe", 1, "checked", stop_reason="end_turn")
            sent = score.conversation(probe, probe.probe, str(current.binding["acknowledgement"]))
            current = replace(
                current,
                messages=(*sent, Message("assistant", "checked")),
                binding={**current.binding, "endpoint": {"kind": "cloud-api"}},
            )
            self.assertEqual(score.score_variant(probe, probe.probe, current).status, "pass")
            for stop in ("manual", "stop"):
                with self.subTest(stop=stop):
                    verdict = score.score_variant(probe, probe.probe, replace(current, stop_reason=stop))
                    self.assertEqual(verdict.kind, score.KIND_ERROR)

    def test_foreign_trial_alias_inside_another_trial(self) -> None:
        with fixture(cloud.Command) as work:
            trial_a, trial_b = work.base / "one", work.base / "two"
            self.assertEqual(work.cloud(trial_a)[0], 0)
            work.cloud(trial_b, "--workspace-id", "workspace_b", "--max-calls", "1")
            original = (trial_b / "result.json").read_bytes()
            alternative = trial_b / "alternative.json"
            alternative.write_bytes((trial_a / "trial.json").read_bytes())
            code, _ = work.conformance(
                "score",
                "--trial",
                str(alternative),
                "--captures",
                str(trial_a / "captures"),
                "--out",
                str(trial_b),
            )
            self.assertNotEqual(code, 0)
            self.assertEqual((trial_b / "result.json").read_bytes(), original)

    def test_reserved_local_options_cannot_drift(self) -> None:
        options = {"seed": 7}
        config = LocalConfig("http://box.test/v1", max_tokens=10, options=options)
        options["max_tokens"] = 11
        self.assertEqual(config.extras, {"max_tokens": 10, "seed": 7})

    def test_report_members_do_not_overwrite_trial_input(self) -> None:
        with fixture(cloud.Command) as work:
            output = work.base / "one"
            self.assertEqual(work.cloud(output)[0], 0)
            captures = output / "captures"
            out = work.base / "separate"
            out.mkdir()
            aliased = out / "result.json"
            original = (output / "trial.json").read_bytes()
            aliased.write_bytes(original)
            flags = ("--trial", str(aliased), "--captures", str(captures))
            self.assertNotEqual(work.conformance("score", *flags)[0], 0)
            self.assertEqual(aliased.read_bytes(), original)

    def test_report_refuses_link_before_updating_peer(self) -> None:
        with fixture(cloud.Command) as work:
            output = work.base / "one"
            self.assertEqual(work.cloud(output)[0], 0)
            out = work.base / "separate"
            out.mkdir()
            (out / "result.json").write_text("unchanged")
            expected = (output / "report.md").read_bytes()
            (out / "report.md").symlink_to(output / "report.md")
            flags = ("--trial", str(output / "trial.json"), "--out", str(out))
            self.assertNotEqual(work.conformance("score", *flags)[0], 0)
            self.assertEqual((out / "result.json").read_text(), "unchanged")
            self.assertEqual((output / "report.md").read_bytes(), expected)

    def test_report_refuses_unmarked_captures_directory(self) -> None:
        with fixture(cloud.Command) as work:
            output = work.base / "one"
            self.assertEqual(work.cloud(output)[0], 0)
            out = work.base / "separate"
            shutil.copytree(output / "captures", out)
            flags = ("--trial", str(output / "trial.json"), "--out", str(out))
            self.assertNotEqual(work.conformance("score", *flags)[0], 0)
            self.assertFalse((out / "result.json").exists())

    def test_bad_lint_encoding_and_partial_walk(self) -> None:
        with (
            tempfile.TemporaryDirectory() as temp,
            contextlib.redirect_stdout(io.StringIO()),
            contextlib.redirect_stderr(io.StringIO()),
        ):
            tree = Path(temp)
            broken_config = tree / "broken.toml"
            broken_config.write_bytes(b"\xff")
            for flag in ("--config", "--deny-list"):
                with self.subTest(flag=flag):
                    self.assertNotEqual(cli.main(["lint", "--tree", temp, flag, str(broken_config)]), 0)
            broken_config.unlink()
            blocked = tree / "blocked"
            blocked.mkdir()
            scandir = os.scandir

            def scan(path: str) -> Any:
                if Path(path) == blocked.resolve():
                    raise PermissionError(errno.EACCES, "fixture directory unreadable", path)
                return scandir(path)

            with patch("os.scandir", side_effect=scan):
                self.assertNotEqual(cli.main(["lint", "--tree", temp]), 0)

    def test_overlay_owned_guard_requires_approval(self) -> None:
        with fixture(overlay.Declared) as work:
            guard = "PB-EXC-003"
            kitfactory.edit(
                work.overlay_root, "overlay.toml", 'extra_topics = ["house"]', 'extra_topics = ["house", "catalog"]'
            )
            kitfactory.write(
                work.overlay_root,
                f"rules/{guard}.toml",
                kitfactory.rule_text(guard, layer="overlay", security=True, required=True, topics='["catalog"]'),
            )
            overlay.Derived.add_overlapping(work, topics='["catalog"]')
            with self.assertRaisesRegex(PolicyViolationError, "topic PB-EXC-002=PB-EXC-003"):
                work.render("agents-md")
            overlay.Derived.add_overlapping(work, topics='["catalog"]', refines=f'["{guard}"]')
            self.assertIn("overrides: none", work.render("agents-md").text)
