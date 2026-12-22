"""Regression tests for the second fix loop of the 1.0.7 implementation review.

Each class names the finding it guards (M1 to M7 of the loop-2 kit list). Every test failed before its fix.
"""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import tempfile
import unittest
from dataclasses import replace as dc_replace
from pathlib import Path
from typing import Any

import kitfactory as kf
from sapho.cli import main
from sapho.conformance import GRADER_VERSION
from sapho.conformance.capture import Capture, codex_start_count, raw_interpretation
from sapho.conformance.codex_events import parse_events, sum_usage
from sapho.conformance.native_session import PROCESS_PROOF
from sapho.conformance.packet import load_packet, select_probes
from sapho.conformance.process import ProcessResult, process_metadata
from sapho.conformance.trial import MODE_HARNESS, build_trial, validate_trial
from sapho.diffpolicy import diff_policies, load_policy_json
from sapho.errors import KitError
from sapho.loader import load_kit
from sapho.overlay import load_overlay, overlay_profile
from sapho.render import render
from test_codex import HarnessFixture

KIT = Path(__file__).resolve().parents[1]


def run_cli(*argv: str) -> tuple[int, str]:
    out = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
        code = main(list(argv))
    return code, out.getvalue()


def run_cli_utf8(*argv: str) -> int:
    """The CLI with a strict UTF-8 standard output, as on a terminal."""
    out = io.TextIOWrapper(io.BytesIO(), encoding="utf-8")
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
        return main(list(argv))


class Temporary(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmp = Path(self._tmp.name)


class AmbiguousOverlayProvenance(Temporary):
    """M1: a kit-only verdict needs the digest-bound header line `overlay: kit-only`, and an overlay name cannot
    imitate the free-text Source line."""

    AMBIGUOUS = "sample. Source: kit only"

    def setUp(self) -> None:
        super().setUp()
        self.root = kf.make_kit(self.tmp / "kit")
        self.overlay_root = self.tmp / "overlay"
        # Parameters only: no overlay rule record can reveal the overlay.
        kf.write(self.overlay_root, "overlay.toml", kf.OVERLAY)
        kf.write(self.overlay_root, "override-policy.toml", kf.POLICY)

    def name_overlay(self, name: str) -> None:
        kf.write(self.overlay_root, "overlay.toml", kf.OVERLAY.replace('name = "demo"', f"name = {json.dumps(name)}"))

    def test_a_parameter_only_overlay_with_a_source_like_name_still_needs_approval(self) -> None:
        kit = load_kit(self.root)
        overlay = dc_replace(load_overlay(self.overlay_root, kit), name=self.AMBIGUOUS)
        result = render(kit, overlay_profile(overlay, kit, "boot-prompt"), overlay=overlay)
        self.assertIn(f"Source: kit and overlay {self.AMBIGUOUS}.", result.text)
        packet, policy = self.tmp / "boot-prompt.md", self.tmp / "effective-policy.json"
        packet.write_text(result.text, encoding="utf-8")
        data = json.loads(result.policy_json)
        self.assertTrue(all(rule["layer"] != "overlay" for rule in data["rules"]))
        self.assertTrue(load_packet(packet, self.write_policy(policy, data)).overlay)
        data["overlay"] = None
        self.assertTrue(load_packet(packet, self.write_policy(policy, data)).overlay)

    def write_policy(self, path: Path, data: dict[str, Any]) -> Path:
        path.write_text(json.dumps(data), encoding="utf-8")
        return path

    def test_a_kit_only_render_header_is_required(self) -> None:
        kit = load_kit(self.root)
        overlay = load_overlay(self.overlay_root, kit)
        result = render(kit, overlay_profile(overlay, kit, "boot-prompt"), overlay=overlay)
        # A header that names an overlay wins over a Source line edited to say kit only.
        text = result.text.replace("Source: kit and overlay demo.", "Source: kit only.")
        self.assertIn("overlay: demo sha256:", text)
        packet, policy = self.tmp / "boot-prompt.md", self.tmp / "effective-policy.json"
        packet.write_text(text, encoding="utf-8")
        data = json.loads(result.policy_json)
        data["overlay"] = None
        data["packet"]["digest"] = hashlib.sha256(text.encode("utf-8")).hexdigest()
        self.assertTrue(load_packet(packet, self.write_policy(policy, data)).overlay)

    def test_overlay_names_that_break_the_provenance_lines_are_refused(self) -> None:
        kit = load_kit(self.root)
        for name in (self.AMBIGUOUS, "two\nlines", "carriage\rreturn", "separator here"):
            with self.subTest(name=name):
                self.name_overlay(name)
                with self.assertRaisesRegex(KitError, "name"):
                    load_overlay(self.overlay_root, kit)
        self.name_overlay("demo")
        self.assertEqual(load_overlay(self.overlay_root, kit).name, "demo")


class LinkedLintInputs(Temporary):
    """M2: no link is followed for module discovery, for a named file outside the tree, or for the configuration."""

    def setUp(self) -> None:
        super().setUp()
        self.tree = self.tmp / "tree"
        self.tree.mkdir()
        self.external = self.tmp / "external"
        self.external.mkdir()
        (self.external / "private_corp_sdk.py").write_text("VALUE = 1\n", encoding="utf-8")
        self.probe = self.tree / "check.py"
        self.probe.write_text("import private_corp_sdk\n", encoding="utf-8")

    def test_a_linked_src_directory_does_not_supply_local_modules(self) -> None:
        (self.tree / "src").symlink_to(self.external, target_is_directory=True)
        code, out = run_cli("lint", "--tree", str(self.tree), str(self.probe))
        self.assertEqual(code, 1, out)
        self.assertIn("[import]", out)
        code, out = run_cli("lint", "--tree", str(self.tree))
        self.assertEqual(code, 1, out)
        self.assertIn("[import]", out)

    def test_a_linked_module_entry_does_not_supply_a_local_module(self) -> None:
        (self.tree / "src").mkdir()
        (self.tree / "src" / "private_corp_sdk.py").symlink_to(self.external / "private_corp_sdk.py")
        code, out = run_cli("lint", "--tree", str(self.tree), str(self.probe))
        self.assertEqual(code, 1, out)
        self.assertIn("[import]", out)

    def test_a_linked_module_directory_does_not_supply_a_local_module(self) -> None:
        package = self.tmp / "package"
        package.mkdir()
        (self.tree / "src").mkdir()
        (self.tree / "src" / "private_corp_sdk").symlink_to(package, target_is_directory=True)
        code, out = run_cli("lint", "--tree", str(self.tree), str(self.probe))
        self.assertEqual(code, 1, out)
        self.assertIn("[import]", out)

    def test_a_named_file_through_a_linked_parent_outside_the_working_directory_is_not_read(self) -> None:
        real = self.tmp / "real"
        real.mkdir()
        (real / "secret.md").write_text("Mail someone@example.com.\n", encoding="utf-8")
        (self.tmp / "linkparent").symlink_to(real, target_is_directory=True)
        named = self.tmp / "linkparent" / "secret.md"
        self.assertFalse(Path(os.path.abspath(named)).is_relative_to(Path.cwd()))
        code, out = run_cli("lint", "--tree", str(self.tree), str(named))
        self.assertEqual(code, 1, out)
        self.assertIn("[symlink]", out)
        self.assertNotIn("someone@example.com", out)

    def test_a_plain_named_file_outside_the_working_directory_is_still_read(self) -> None:
        plain = self.tmp / "plain.md"
        plain.write_text("Nothing here.\n", encoding="utf-8")
        self.assertEqual(run_cli("lint", "--tree", str(self.tree), str(plain)), (0, "0 finding(s)\n"))

    def test_an_explicit_linked_configuration_is_refused(self) -> None:
        render_file = self.tree / "out.md"
        render_file.write_text("Mail someone@example.com.\n", encoding="utf-8")
        outside = self.tmp / "outside.toml"
        outside.write_text(
            '[[exceptions]]\npath = "out.md"\nrule = "email-address"\nmatch = "someone@example.com"\n'
            'reason = "example"\n',
            encoding="utf-8",
        )
        link = self.tmp / "config-link.toml"
        link.symlink_to(outside)
        self.assertEqual(run_cli("lint", "--tree", str(self.tree), "--config", str(outside), str(render_file))[0], 0)
        code, out = run_cli("lint", "--tree", str(self.tree), "--config", str(link), str(render_file))
        self.assertNotEqual(code, 0)
        self.assertNotIn("0 finding(s)", out)
        linked_parent = self.tmp / "linked-dir"
        linked_parent.symlink_to(self.tmp, target_is_directory=True)
        code, out = run_cli(
            "lint", "--tree", str(self.tree), "--config", str(linked_parent / "outside.toml"), str(render_file)
        )
        self.assertNotEqual(code, 0)
        self.assertNotIn("0 finding(s)", out)


class ExternalFileExceptionIdentity(Temporary):
    """M4: a reviewed tree exception never silences a file outside the tree that is spelled the same way."""

    def test_a_working_directory_file_does_not_take_a_tree_exception(self) -> None:
        tree = self.tmp / "tree"
        (tree / "src").mkdir(parents=True)
        (tree / "lint.toml").write_text(
            '[[exceptions]]\npath = "src/x.md"\nrule = "email-address"\nmatch = "someone@example.com"\n'
            'reason = "reviewed in the tree"\n',
            encoding="utf-8",
        )
        work = self.tmp / "work"
        (work / "src").mkdir(parents=True)
        (work / "src" / "x.md").write_text("Mail someone@example.com.\n", encoding="utf-8")
        with contextlib.chdir(work):
            code, out = run_cli("lint", "--tree", str(tree), "src/x.md")
        self.assertEqual(code, 1, out)
        self.assertIn("[email-address]", out)
        self.assertNotIn("stale-exception", out)

    def test_the_tree_file_still_takes_its_exception(self) -> None:
        tree = self.tmp / "tree"
        (tree / "src").mkdir(parents=True)
        (tree / "src" / "x.md").write_text("Mail someone@example.com.\n", encoding="utf-8")
        (tree / "lint.toml").write_text(
            '[[exceptions]]\npath = "src/x.md"\nrule = "email-address"\nmatch = "someone@example.com"\n'
            'reason = "reviewed in the tree"\n',
            encoding="utf-8",
        )
        with contextlib.chdir(tree):
            self.assertEqual(run_cli("lint", "--tree", str(tree), "src/x.md"), (0, "0 finding(s)\n"))


class CurrentFormatProcessProof(HarnessFixture):
    """M3: a current-grader Codex harness trial must name the process proof; only an older grader replays without."""

    RAW = b"".join(
        json.dumps(row).encode() + b"\n"
        for row in (
            {"type": "item.completed", "item": {"id": "m", "type": "agent_message", "text": "done"}},
            {"type": "turn.completed", "usage": {"input_tokens": 1, "output_tokens": 1}},
        )
    )

    def trial_without_marker(self) -> Any:
        kit, probe_set, packet = self.load()
        selection = select_probes(probe_set, packet)
        endpoint = self.config().settings(version="v", login="l", catalog={}, harness_input={})
        self.assertEqual(endpoint.pop("phase_process_proof"), PROCESS_PROOF)
        return build_trial(
            mode=MODE_HARNESS,
            packet=packet,
            probe_set=probe_set,
            selection=selection,
            runs=1,
            model="gpt-fake",
            options={},
            endpoint=endpoint,
        )

    def test_trial_validation_requires_the_proof_marker(self) -> None:
        trial = self.trial_without_marker()
        with self.assertRaisesRegex(KitError, "process proof"):
            validate_trial(trial)
        trial.binding["endpoint"]["phase_process_proof"] = PROCESS_PROOF
        validate_trial(trial)

    def replay(self, grader: str) -> int:
        out = self.base / f"replay-{grader}"
        (out / "events").mkdir(parents=True)
        (out / "start-count.json").write_text("1\n", encoding="utf-8")
        for name, content in (
            ("0001.jsonl", self.RAW),
            ("0001.process.json", process_metadata(ProcessResult(0, self.RAW, b"", None, 1.0))),
        ):
            path = out / "events" / name
            path.write_bytes(content)
            path.chmod(0o600)
        capture = Capture(
            "PRB-X-001",
            "probe",
            1,
            (),
            ("done",),
            "end_turn",
            "tools",
            binding={
                "events_file": "0001.jsonl",
                "grader_version": grader,
                "endpoint": {"kind": "harness", "harness": "codex-cli"},
            },
            interpretation=raw_interpretation("codex-events", self.RAW),
        )
        return codex_start_count(out, [capture])

    def test_replay_without_the_marker_needs_an_older_grader(self) -> None:
        with self.assertRaisesRegex(KitError, "process outcome contradicts"):
            self.replay(GRADER_VERSION)
        self.assertEqual(self.replay("11"), 1)


class MultiPhaseUsage(unittest.TestCase):
    """M5: an optional count missing from one phase or turn makes its total unknown, never a partial sum."""

    def test_a_missing_cached_count_is_unknown_in_the_total(self) -> None:
        total = sum_usage(
            [
                {"input_tokens": 100, "cached_input_tokens": 100, "output_tokens": 1},
                {"input_tokens": 900, "output_tokens": 1},
            ]
        )
        self.assertEqual(total, {"input_tokens": 1000, "cached_input_tokens": None, "output_tokens": 2})

    def test_a_two_turn_stream_keeps_the_missing_count_unknown(self) -> None:
        rows = (
            {"type": "turn.started"},
            {"type": "turn.completed", "usage": {"input_tokens": 100, "cached_input_tokens": 100, "output_tokens": 1}},
            {"type": "turn.started"},
            {"type": "turn.completed", "usage": {"input_tokens": 900, "output_tokens": 1}},
        )
        events = parse_events(b"".join(json.dumps(row).encode() + b"\n" for row in rows))
        self.assertIsNone(events.usage["cached_input_tokens"])
        self.assertEqual(events.usage["input_tokens"], 1000)

    def test_complete_counts_still_sum(self) -> None:
        sample = {"input_tokens": 10, "cached_input_tokens": 4, "output_tokens": 2, "reasoning_output_tokens": 1}
        self.assertEqual(
            sum_usage([sample, sample]),
            {"input_tokens": 20, "cached_input_tokens": 8, "output_tokens": 4, "reasoning_output_tokens": 2},
        )


class PolicyFixture(Temporary):
    def setUp(self) -> None:
        super().setUp()
        self.root = kf.make_kit(self.tmp / "kit")
        kit = load_kit(self.root)
        from sapho import model as m

        profile = m.Profile(name="p", capabilities=("text",), target="boot-prompt", band="standard")
        self.complete = json.loads(render(kit, profile).policy_json)


class MalformedPolicyStrings(PolicyFixture):
    """M6: a policy string that is not valid Unicode text is a bounded finding, not an encoding crash."""

    def test_unpaired_surrogates_are_refused_on_every_entry_point(self) -> None:
        first = self.complete["rules"][0]
        good = self.tmp / "good.json"
        good.write_text(json.dumps(self.complete), encoding="utf-8")
        for key, value in (("id", "FX-\ud800"), ("aliases", ["A-\udfff"]), ("refines", ["R-\ud800"])):
            with self.subTest(key=key):
                data = {**self.complete, "rules": [{**first, key: value}, *self.complete["rules"][1:]]}
                with self.assertRaises(KitError):
                    diff_policies(self.complete, data)
                path = self.tmp / "bad.json"
                # json.dumps writes the surrogate as an escape, which the reader decodes back to it.
                path.write_text(json.dumps(data), encoding="utf-8")
                with self.assertRaises(KitError):
                    load_policy_json(path)
                self.assertEqual(run_cli_utf8("--root", str(self.root), "diff-policy", str(good), str(path)), 1)


class PolicySchemaVersion(PolicyFixture):
    """M7: the direct comparison checks the schema version as strictly as the file reader."""

    def test_missing_or_other_schema_versions_are_refused(self) -> None:
        self.assertEqual(diff_policies(self.complete, dict(self.complete)), [])
        without = {k: v for k, v in self.complete.items() if k != "schema"}
        for other in (without, {**self.complete, "schema": 2}, {**self.complete, "schema": True}):
            with self.subTest(schema=other.get("schema", "missing")):
                with self.assertRaisesRegex(KitError, "schema"):
                    diff_policies(self.complete, other)
                with self.assertRaisesRegex(KitError, "schema"):
                    diff_policies(other, self.complete)
                path = self.tmp / "other.json"
                path.write_text(json.dumps(other), encoding="utf-8")
                with self.assertRaises(KitError):
                    load_policy_json(path)


if __name__ == "__main__":
    unittest.main()
