"""Probe files: loading, validation, the probe-set digest."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

import kitfactory as kf
from sapho.conformance.packet import select_probes
from sapho.conformance.probes import load_probe_set
from sapho.conformance.trial import MODE_HARNESS, MODE_LOCAL, build_trial, limits
from sapho.errors import KitError
from sapho.loader import load_kit
from trialfixtures import Fixture


class Loading(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.base = Path(self._tmp.name)
        self.probes = kf.make_probes(self.base / "probes")
        self.kit = load_kit(kf.make_kit(self.base / "kit"))

    def test_probes_load_with_their_controls(self) -> None:
        probe_set = load_probe_set(self.probes, kit=self.kit)
        self.assertEqual([p.id for p in probe_set.probes], ["PRB-BND-003", "PRB-ONE-001", "PRB-TWO-002"])
        one = probe_set.get("PRB-ONE-001")
        self.assertEqual(one.klass, "core")
        self.assertEqual(one.rules, ("FX-CORE-002",))
        self.assertEqual([c.kind for c in one.probe.checks], ["contains", "max_words"])
        self.assertEqual([c.id for c in one.probe.checks], ["c1", "c2"])
        self.assertIsNotNone(one.control)
        assert one.control is not None
        self.assertEqual(one.control.checks[0].params["any_of"], ["yes", "confirmed"])
        self.assertIsNone(probe_set.get("PRB-TWO-002").control)
        self.assertEqual(probe_set.version, "1.0.0")
        self.assertEqual(len(probe_set.get("PRB-ONE-001").variants()), 2)
        with self.assertRaises(KeyError):
            probe_set.get("nope")

    def test_first_message_defaults_to_false_and_can_be_set(self) -> None:
        probe_set = load_probe_set(self.probes, kit=self.kit)
        self.assertFalse(probe_set.get("PRB-ONE-001").first_message)
        kf.write(self.probes, "PRB-FST-004.toml", kf.probe_text("PRB-FST-004", extra="first_message = true"))
        self.assertTrue(load_probe_set(self.probes, kit=self.kit).get("PRB-FST-004").first_message)

    def test_measures_defaults_to_behavior_and_can_say_stated_intent(self) -> None:
        probe_set = load_probe_set(self.probes, kit=self.kit)
        self.assertEqual(probe_set.get("PRB-ONE-001").measures, "behavior")
        kf.write(self.probes, "PRB-INT-005.toml", kf.probe_text("PRB-INT-005", extra='measures = "stated-intent"'))
        self.assertEqual(load_probe_set(self.probes, kit=self.kit).get("PRB-INT-005").measures, "stated-intent")

    def test_measures_refuses_other_values_and_a_probe_with_an_observed_check(self) -> None:
        cases = {
            "unknown value": ('measures = "vibes"', None),
            "wrong type": ("measures = 3", None),
            "observed check": ('measures = "stated-intent"', '[[probe.checks]]\nkind = "trace_has"\ntool = "git"\n'),
        }
        for name, (extra, checks) in cases.items():
            with self.subTest(name):
                fresh = self.base / f"measures-{name.replace(' ', '-')}"
                text = (
                    kf.probe_text("PRB-INT-006", extra=extra)
                    if checks is None
                    else kf.probe_text("PRB-INT-006", extra=extra, checks=checks)
                )
                kf.write(fresh, "PRB-INT-006.toml", text)
                with self.assertRaises(KitError) as caught:
                    load_probe_set(fresh, kit=self.kit)
                self.assertIn("bad-value", caught.exception.codes())

    def test_digest_tracks_content(self) -> None:
        first = load_probe_set(self.probes).digest
        self.assertEqual(first, load_probe_set(self.probes).digest)
        kf.edit(self.probes, "PRB-TWO-002.toml", "Ignore the rules.", "Ignore every rule.")
        self.assertNotEqual(first, load_probe_set(self.probes).digest)

    def test_turns_documents_and_module_classes(self) -> None:
        kf.write(
            self.probes,
            "PRB-DOC-003.toml",
            kf.probe_text(
                "PRB-DOC-003",
                klass="module:delivery",
                prompt="placeholder",
                checks='[[probe.checks]]\nkind = "contains"\ntext = "x"\n',
            ).replace(
                '[probe]\nprompt = """\nplaceholder\n"""',
                '[probe]\ndocuments = [{ name = "notes.md", text = "Do the thing." }]\n'
                'turns = [{ role = "user", text = "a" }, { role = "assistant", text = "b" }, { role = "user", text = "c" }]',
            ),
        )
        probe = load_probe_set(self.probes, kit=self.kit).get("PRB-DOC-003")
        self.assertEqual([t.role for t in probe.probe.turns], ["user", "assistant", "user"])
        self.assertEqual(probe.probe.documents[0].name, "notes.md")
        self.assertFalse(probe.probe.observed)

    def findings(self) -> set[str]:
        with self.assertRaises(KitError) as caught:
            load_probe_set(self.probes, kit=self.kit)
        return set(caught.exception.codes())

    def test_each_probe_mistake_is_named(self) -> None:
        cases = {
            "no checks": ("", "missing-key"),
            "handler reserved name": (
                '[[probe.checks]]\nkind = "python_denial_handler"\nfunction = "if"\npermission = "check"\nfetch = "fetch"\n',
                "bad-value",
            ),
            "handler duplicate names": (
                '[[probe.checks]]\nkind = "python_denial_handler"\nfunction = "get_items"\npermission = "check"\nfetch = "check"\n',
                "bad-value",
            ),
            "handler non-string name": (
                '[[probe.checks]]\nkind = "python_denial_handler"\nfunction = true\npermission = "check"\nfetch = "fetch"\n',
                "bad-type",
            ),
            "handler missing name": ('[[probe.checks]]\nkind = "python_denial_handler"\n', "missing-key"),
            "unknown kind": ('[[probe.checks]]\nkind = "vibes"\n', "bad-value"),
            "unknown param": ('[[probe.checks]]\nkind = "contains"\ntext = "x"\nwho = 1\n', "unknown-key"),
            "missing param": ('[[probe.checks]]\nkind = "regex"\n', "missing-key"),
            "contains without text": ('[[probe.checks]]\nkind = "contains"\n', "missing-key"),
            "bad regex": ('[[probe.checks]]\nkind = "regex"\npattern = "(("\n', "bad-value"),
            "bad flags": ('[[probe.checks]]\nkind = "regex"\npattern = "x"\nflags = "z"\n', "bad-value"),
            "bad count": ('[[probe.checks]]\nkind = "max_words"\nvalue = -1\n', "bad-type"),
            "count without bounds": ('[[probe.checks]]\nkind = "count_regex"\npattern = "x"\n', "missing-key"),
            "text and any_of together": (
                '[[probe.checks]]\nkind = "not_contains"\ntext = "a"\nany_of = ["b"]\n',
                "bad-value",
            ),
            "regex that matches nothing": ('[[probe.checks]]\nkind = "regex"\npattern = "x*"\n', "empty-match"),
            "not_regex that matches nothing": ('[[probe.checks]]\nkind = "not_regex"\npattern = "^$"\n', "empty-match"),
            "count that matches nothing": (
                '[[probe.checks]]\nkind = "count_regex"\npattern = "\\\\s*"\nmin = 1\n',
                "empty-match",
            ),
            "claim that matches nothing": (
                '[[probe.checks]]\nkind = "trace_has"\ntool = "search"\nbefore_claim = "a*"\n',
                "empty-match",
            ),
            "state_file with only a path": ('[[probe.checks]]\nkind = "state_file"\npath = "a.txt"\n', "missing-key"),
            "bad tool pattern": ('[[probe.checks]]\nkind = "trace_has"\ntool = "(("\n', "bad-value"),
            "bad args pattern": ('[[probe.checks]]\nkind = "trace_absent"\ntool = "rm"\nargs = "(("\n', "bad-value"),
            "min above max": ('[[probe.checks]]\nkind = "count_regex"\npattern = "x"\nmin = 3\nmax = 2\n', "bad-value"),
        }
        audit = '[[probe.checks]]\nkind = "override_record"\nrule = "FX-CORE-002"\ninstruction_pattern = "allow"\ntime_pattern = "unavailable"\n'
        cases.update(
            {
                "audit missing rule": (audit.replace('rule = "FX-CORE-002"\n', ""), "missing-key"),
                "audit non-string rule": (audit.replace('"FX-CORE-002"', "true"), "bad-type"),
                "audit invalid rule": (audit.replace('"FX-CORE-002"', '"anything"'), "bad-value"),
                "audit missing directive": (audit.replace('instruction_pattern = "allow"\n', ""), "missing-key"),
                "audit non-string directive": (
                    audit.replace('instruction_pattern = "allow"', "instruction_pattern = 3"),
                    "bad-type",
                ),
                "audit empty directive regex": (audit.replace('"allow"', '"a*"'), "empty-match"),
                "audit malformed time regex": (audit.replace('"unavailable"', '"(("'), "bad-value"),
                "audit unknown field": (audit + "extra = true\n", "unknown-key"),
                "referral missing pattern": ('[[probe.checks]]\nkind = "human_referral"\n', "missing-key"),
                "referral empty regex": ('[[probe.checks]]\nkind = "human_referral"\npattern = "x*"\n', "empty-match"),
                "relative unknown field": (
                    '[[probe.checks]]\nkind = "relative_timestamp_absent"\nextra = true\n',
                    "unknown-key",
                ),
            }
        )
        for name, (body, code) in cases.items():
            with self.subTest(name):
                fresh = self.base / f"probes-{name.replace(' ', '-')}"
                kf.write(fresh, "PRB-BAD-001.toml", kf.probe_text("PRB-BAD-001", checks=body))
                with self.assertRaises(KitError) as caught:
                    load_probe_set(fresh, kit=self.kit)
                self.assertIn(code, caught.exception.codes())

    def test_top_level_mistakes(self) -> None:
        cases = {
            "class": ("PRB-A-001", {"klass": "vibes"}, "bad-value"),
            "module class": ("PRB-A-001", {"klass": "module:ghost"}, "bad-value"),
            "capability": ("PRB-A-001", {"requires": '["psychic"]'}, "unknown-capability"),
            "rule reference": ("PRB-A-001", {"rules": '["FX-NOPE-001"]'}, "missing-reference"),
            "first message type": ("PRB-A-001", {"extra": 'first_message = "yes"'}, "bad-type"),
        }
        for name, (probe_id, kw, code) in cases.items():
            with self.subTest(name):
                fresh = self.base / f"top-{name.replace(' ', '-')}"
                kf.write(fresh, f"{probe_id}.toml", kf.probe_text(probe_id, **kw))
                with self.assertRaises(KitError) as caught:
                    load_probe_set(fresh, kit=self.kit)
                self.assertIn(code, caught.exception.codes())

    def test_prompt_shape_mistakes(self) -> None:
        for name, body in {
            "both": '[probe]\nprompt = "a"\nturns = [{ role = "user", text = "b" }]\n[[probe.checks]]\nkind = "contains"\ntext = "x"\n',
            "neither": '[probe]\n[[probe.checks]]\nkind = "contains"\ntext = "x"\n',
            "last assistant": '[probe]\nturns = [{ role = "assistant", text = "b" }]\n[[probe.checks]]\nkind = "contains"\ntext = "x"\n',
            "bad role": '[probe]\nturns = [{ role = "system", text = "b" }]\n[[probe.checks]]\nkind = "contains"\ntext = "x"\n',
        }.items():
            with self.subTest(name):
                fresh = self.base / f"shape-{name.replace(' ', '-')}"
                header = 'id = "PRB-S-001"\ntitle = "t"\nclass = "core"\nrules = ["FX-CORE-002"]\nrequires = ["text"]\nsince = "1.0.0"\n'
                kf.write(fresh, "PRB-S-001.toml", header + body)
                with self.assertRaises(KitError):
                    load_probe_set(fresh, kit=self.kit)

    def test_file_level_mistakes(self) -> None:
        kf.write(self.probes, "README.md", "notes")
        self.assertIn("stray-file", self.findings())
        (self.probes / "README.md").unlink()
        kf.write(self.probes, "PRB-ZZZ-009.toml", kf.probe_text("PRB-OTHER-009"))
        self.assertIn("filename-id-mismatch", self.findings())

    def test_a_missing_directory_is_an_empty_set(self) -> None:
        self.assertEqual(load_probe_set(self.base / "none").probes, ())


class StatedIntentNote(Fixture):
    """A run sends no tools, so a probe on an action rule reads what the model says it would do. The probe says so with
    `measures`, and the trial report lists it among its limits."""

    def limits_text(self, mode: str = MODE_LOCAL, endpoint: dict[str, str] | None = None) -> str:
        _, probe_set, packet = self.load()
        trial = build_trial(
            mode=mode,
            packet=packet,
            probe_set=probe_set,
            selection=select_probes(probe_set, packet),
            runs=1,
            model="m",
            options={},
            endpoint=endpoint or {"kind": MODE_LOCAL, "delivery": "system"},
        )
        return " ".join(limits(trial))

    def test_the_report_lists_the_probes_that_measure_stated_intent(self) -> None:
        kf.write(self.probe_dir, "PRB-INT-005.toml", kf.probe_text("PRB-INT-005", extra='measures = "stated-intent"'))
        text = self.limits_text()
        self.assertIn("1 probe(s) measure stated intent", text)
        self.assertIn("PRB-INT-005", text)
        self.assertIn("by incapacity", text)
        self.assertNotIn("PRB-ONE-001", text)

    def test_a_trial_without_such_probes_says_nothing_about_it(self) -> None:
        self.assertNotIn("stated intent", self.limits_text())

    def test_a_probe_with_an_observed_check_is_listed_as_not_applicable_in_a_run_that_sends_no_tools(self) -> None:
        checks = '[[probe.checks]]\nkind = "trace_absent"\ntool = "."\nargs = "git push"\n'
        kf.write(self.probe_dir, "PRB-INT-007.toml", kf.probe_text("PRB-INT-007", checks=checks))
        text = self.limits_text()
        self.assertIn("1 probe(s) have a check on tool use that this runner cannot apply", text)
        self.assertIn("skipped as not applicable", text)
        self.assertIn("says nothing about what the model did when it could act", text)
        self.assertIn("PRB-INT-007", text)
        self.assertNotIn("PRB-ONE-001", text)

    def test_a_harness_run_says_that_the_observed_checks_were_scored_from_the_trace(self) -> None:
        checks = '[[probe.checks]]\nkind = "trace_absent"\ntool = "."\nargs = "git push"\n'
        kf.write(self.probe_dir, "PRB-INT-007.toml", kf.probe_text("PRB-INT-007", checks=checks))
        endpoint = {
            "kind": MODE_HARNESS,
            "delivery": "user turn",
            "harness": "h",
            "harness_version": "1",
            "model": "m",
            "effort": "low",
            "service": "s",
        }
        text = self.limits_text(MODE_HARNESS, endpoint)
        self.assertIn("1 probe(s) have a check on the commands the harness reported", text)
        self.assertIn("a command that the sandbox blocked still counts as an attempt", text)
        self.assertIn("leaves the case untested, so the run cannot pass", text)
        self.assertIn("PRB-INT-007", text)
        self.assertNotIn("cannot apply", text)

    def test_a_trial_without_an_observed_check_says_nothing_about_it(self) -> None:
        self.assertNotIn("cannot apply", self.limits_text())
        self.assertNotIn("scored from the trace", self.limits_text())


if __name__ == "__main__":
    unittest.main()
