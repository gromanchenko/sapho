"""Regression tests for the final (third) fix pass of the 1.0.7 implementation review.

Each class names the finding it guards (X1 to X6 of the loop-3 kit list). Every test failed before its fix.
"""

from __future__ import annotations

import contextlib
import errno
import io
import json
import os
import pathlib
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

import kitfactory as kf
from sapho.cli import main
from sapho.conformance.capture import Capture, load_capture, read_captures, requires_codex_start_count, write_capture
from sapho.conformance.native_session import PROCESS_PROOF, process_proof_version
from sapho.conformance.packet import select_probes
from sapho.conformance.trial import MODE_HARNESS, build_trial, validate_trial
from sapho.diffpolicy import diff_policies, load_policy_json
from sapho.errors import KitError
from sapho.loader import load_kit
from sapho.render import render
from test_codex import HarnessFixture


def run_cli(*argv: str) -> tuple[int, str]:
    out = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
        code = main(list(argv))
    return code, out.getvalue()


class Temporary(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmp = Path(self._tmp.name)


class PrimaryCaptureScanFailure(Temporary):
    """X1: a primary capture directory that cannot be listed is refused, never read as holding no captures."""

    def setUp(self) -> None:
        super().setUp()
        self.captures = self.tmp / "captures"
        self.captures.mkdir()
        write_capture(self.captures, Capture("fixture", "probe", 1, (), ("answer",), "stop", "text"))

    def test_an_unreadable_capture_directory_is_refused(self) -> None:
        self.assertEqual(len(read_captures(self.captures)), 1)
        if os.geteuid() == 0:
            self.skipTest("the superuser lists a directory without read permission")
        self.captures.chmod(0o300)
        self.addCleanup(self.captures.chmod, 0o700)
        with self.assertRaisesRegex(KitError, "cannot be listed"):
            read_captures(self.captures)

    def test_a_scan_error_is_refused_whoever_runs_it(self) -> None:
        original = os.scandir
        target = self.captures

        def failing(path: Any = ".") -> Any:
            if Path(path) == target:
                raise OSError(errno.EIO, "Input/output error")
            return original(path)

        with mock.patch("os.scandir", failing), self.assertRaisesRegex(KitError, "cannot be listed"):
            read_captures(self.captures)


class RootOwnedLinks(Temporary):
    """X2: only the fixed system aliases are exempt; any other linked directory is refused whoever owns it."""

    def setUp(self) -> None:
        super().setUp()
        self.tree = self.tmp / "tree"
        self.tree.mkdir()
        real = self.tmp / "real"
        real.mkdir()
        (real / "secret.md").write_text("Mail someone@example.com.\n", encoding="utf-8")
        (real / "outside.toml").write_text(
            '[[exceptions]]\npath = "out.md"\nrule = "email-address"\nmatch = "someone@example.com"\n'
            'reason = "example"\n',
            encoding="utf-8",
        )
        (self.tmp / "linkparent").symlink_to(real, target_is_directory=True)
        self.render_file = self.tree / "out.md"
        self.render_file.write_text("Mail someone@example.com.\n", encoding="utf-8")
        original = pathlib.Path.lstat

        def owned_by_root(path: Path) -> os.stat_result:
            # As under the superuser, or on Windows, where every st_uid reads 0.
            info = original(path)
            return os.stat_result((*info[:4], 0, *info[5:10]))

        patcher = mock.patch.object(pathlib.Path, "lstat", owned_by_root)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_a_named_file_behind_a_root_owned_link_is_not_read(self) -> None:
        code, out = run_cli("lint", "--tree", str(self.tree), str(self.tmp / "linkparent" / "secret.md"))
        self.assertEqual(code, 1, out)
        self.assertIn("[symlink]", out)
        self.assertNotIn("someone@example.com", out)

    def test_a_configuration_behind_a_root_owned_link_is_refused(self) -> None:
        config = self.tmp / "linkparent" / "outside.toml"
        code, out = run_cli("lint", "--tree", str(self.tree), "--config", str(config), str(self.render_file))
        self.assertNotEqual(code, 0)
        self.assertNotIn("0 finding(s)", out)

    def test_a_plain_file_in_the_temporary_directory_is_still_read(self) -> None:
        plain = self.tmp / "plain.md"
        plain.write_text("Nothing here.\n", encoding="utf-8")
        self.assertEqual(run_cli("lint", "--tree", str(self.tree), str(plain)), (0, "0 finding(s)\n"))


class LinkedDenyList(Temporary):
    """X3: the deny list, like the configuration, must not be a link or be reached through one."""

    def setUp(self) -> None:
        super().setUp()
        self.tree = self.tmp / "tree"
        self.tree.mkdir()
        self.render_file = self.tree / "out.md"
        self.render_file.write_text("Built with Zorblaxcorp tooling.\n", encoding="utf-8")
        self.deny = self.tmp / "deny.toml"
        self.deny.write_text('terms = ["Zorblaxcorp"]\n', encoding="utf-8")
        self.empty = self.tmp / "empty" / "deny.toml"
        self.empty.parent.mkdir()
        self.empty.write_text("terms = []\n", encoding="utf-8")

    def lint_with(self, deny: Path) -> tuple[int, str]:
        return run_cli("lint", "--tree", str(self.tree), "--deny-list", str(deny), str(self.render_file))

    def test_the_real_deny_list_reports_its_terms(self) -> None:
        code, out = self.lint_with(self.deny)
        self.assertEqual(code, 1, out)
        self.assertIn("Zorblaxcorp", out)

    def test_a_linked_deny_list_is_refused(self) -> None:
        link = self.tmp / "deny-link.toml"
        link.symlink_to(self.empty)
        code, out = self.lint_with(link)
        self.assertNotEqual(code, 0)
        self.assertNotIn("0 finding(s)", out)

    def test_a_deny_list_behind_a_linked_directory_is_refused(self) -> None:
        (self.tmp / "linked-dir").symlink_to(self.empty.parent, target_is_directory=True)
        code, out = self.lint_with(self.tmp / "linked-dir" / "deny.toml")
        self.assertNotEqual(code, 0)
        self.assertNotIn("0 finding(s)", out)


class UnsupportedProtocolLabels(HarnessFixture):
    """X4: an endpoint protocol label is one of the native protocols or absent; any other label is refused, so it
    cannot skip the transcript process replay."""

    LABELS = ("transcript", "", "native-session-v2")

    def harness_trial(self) -> Any:
        kit, probe_set, packet = self.load()
        endpoint = self.config().settings(version="v", login="l", catalog={}, harness_input={})
        self.assertEqual(endpoint["phase_process_proof"], PROCESS_PROOF)
        return build_trial(
            mode=MODE_HARNESS,
            packet=packet,
            probe_set=probe_set,
            selection=select_probes(probe_set, packet),
            runs=1,
            model="gpt-fake",
            options={},
            endpoint=endpoint,
        )

    def test_a_trial_with_another_protocol_label_is_refused(self) -> None:
        trial = self.harness_trial()
        for label in self.LABELS:
            with self.subTest(label=label):
                trial.binding["endpoint"]["protocol"] = label
                with self.assertRaises(KitError):
                    validate_trial(trial)
        del trial.binding["endpoint"]["protocol"]
        validate_trial(trial)

    def test_a_capture_with_another_protocol_label_is_refused(self) -> None:
        path = write_capture(self.base, Capture("fixture", "probe", 1, (), ("answer",), "stop", "text"))
        data = json.loads(path.read_text(encoding="utf-8"))
        for label in self.LABELS:
            with self.subTest(label=label):
                data["binding"]["endpoint"] = {"kind": "harness", "harness": "codex-cli", "protocol": label}
                with self.assertRaisesRegex(KitError, "protocol"):
                    load_capture(json.dumps(data))

    def test_another_protocol_label_still_requires_the_process_replay(self) -> None:
        for label in self.LABELS:
            with self.subTest(label=label):
                endpoint = {"kind": "harness", "harness": "codex-cli", "protocol": label}
                self.assertTrue(requires_codex_start_count({"endpoint": endpoint}))
        self.assertFalse(
            requires_codex_start_count(
                {"endpoint": {"kind": "harness", "harness": "codex-cli", "protocol": "native-session-v1"}}
            )
        )


class LegacyGraderVersions(unittest.TestCase):
    """X5: only an older grader version replays without the process proof; future, malformed or empty ones do not."""

    def test_unknown_grader_versions_need_the_proof(self) -> None:
        for grader in ("13", "99", "invalid", "", "011", "1.1", " 11", 11):
            with self.subTest(grader=grader):
                with self.assertRaisesRegex(ValueError, "process proof"):
                    process_proof_version({"grader_version": grader, "endpoint": {}})

    def test_older_grader_versions_replay_without_it(self) -> None:
        for grader in ("1", "11"):
            with self.subTest(grader=grader):
                self.assertIsNone(process_proof_version({"grader_version": grader, "endpoint": {}}))
        binding = {"grader_version": "12", "endpoint": {"phase_process_proof": PROCESS_PROOF}}
        self.assertEqual(process_proof_version(binding), PROCESS_PROOF)


class DeeplyNestedPolicy(Temporary):
    """X6: a policy nested deeper than the recursion limit is a bounded finding, not a RecursionError."""

    DEPTH = 550

    def setUp(self) -> None:
        super().setUp()
        self.root = kf.make_kit(self.tmp / "kit")
        from sapho import model as m

        profile = m.Profile(name="p", capabilities=("text",), target="boot-prompt", band="standard")
        self.complete = json.loads(render(load_kit(self.root), profile).policy_json)
        nested: list[Any] = []
        for _ in range(self.DEPTH):
            nested = [nested]
        first = self.complete["rules"][0]
        self.nested = {**self.complete, "rules": [{**first, "aliases": nested}, *self.complete["rules"][1:]]}

    def test_every_entry_point_returns_a_finding(self) -> None:
        with self.assertRaisesRegex(KitError, "aliases must list strings"):
            diff_policies(self.complete, self.nested)
        good, bad = self.tmp / "good.json", self.tmp / "bad.json"
        good.write_text(json.dumps(self.complete), encoding="utf-8")
        bad.write_text(json.dumps(self.nested), encoding="utf-8")
        with self.assertRaisesRegex(KitError, "aliases must list strings"):
            load_policy_json(bad)
        code, out = run_cli("--root", str(self.root), "diff-policy", str(good), str(bad))
        self.assertEqual(code, 1, out)
        self.assertIn("aliases must list strings", out)


if __name__ == "__main__":
    unittest.main()
