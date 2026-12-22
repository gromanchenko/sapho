"""Overrides a profile asks for by itself, and the policy that must allow them (RFC 5.7, routes 2, 3 and 5)."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

import kitfactory as kf
from sapho import model as m
from sapho.errors import PolicyViolationError
from sapho.loader import load_kit
from sapho.overrides import Override, OverridePolicy, PolicyEntry, enforce
from sapho.render import render

ALL = ("text", "files", "vcs", "tools")


def profile(**kw: object) -> m.Profile:
    values: dict[str, object] = {"name": "p", "capabilities": ALL, "target": "boot-prompt", "band": "standard"}
    values.update(kw)
    return m.Profile(**values)  # type: ignore[arg-type]


def policy(*entries: PolicyEntry) -> OverridePolicy:
    return OverridePolicy(entries=entries)


class ProfileOverrides(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.kit = load_kit(kf.make_kit(Path(self._tmp.name) / "kit"))

    def violation(self, **kw: object) -> PolicyViolationError:
        with self.assertRaises(PolicyViolationError) as caught:
            render(self.kit, profile(**kw))
        return caught.exception

    def test_a_looser_security_parameter_needs_a_policy_entry(self) -> None:
        error = self.violation(params={"reach": "limited"})
        self.assertEqual(error.codes(), {"override-not-in-policy"})
        self.assertIn("parameter reach=limited", str(error))

    def test_a_policy_entry_allows_it_and_the_render_discloses_it(self) -> None:
        entry = PolicyEntry("parameter", "reach", "limited", "needed for the pilot", "DEC-7")
        result = render(self.kit, profile(params={"reach": "limited"}), policy=policy(entry))
        self.assertIn("overrides: parameter reach=limited", result.text)
        recorded = json.loads(result.policy_json)["overrides"]
        self.assertEqual(
            recorded,
            [
                {
                    "route": "parameter",
                    "target": "reach",
                    "value": "limited",
                    "digest": None,
                    "reason": "needed for the pilot",
                    "decision": "DEC-7",
                    "expires": None,
                    "notice": None,
                }
            ],
        )

    def test_an_entry_for_another_value_does_not_cover_it(self) -> None:
        entry = PolicyEntry("parameter", "reach", "limited", "r", "d")
        with self.assertRaises(PolicyViolationError):
            render(self.kit, profile(params={"reach": "open"}), policy=policy(entry))

    def test_the_default_and_ordinary_parameters_are_not_overrides(self) -> None:
        result = render(self.kit, profile(params={"reach": "closed", "runner": "make check"}))
        self.assertIn("overrides: none", result.text)

    def test_dropping_a_module_that_carries_a_security_rule_is_an_override(self) -> None:
        error = self.violation(modules=("delivery", "tracking"))
        self.assertIn("module guard=deselected", str(error))
        entry = PolicyEntry("module", "guard", "deselected", "no vcs in this project", "DEC-8")
        result = render(self.kit, profile(modules=("delivery", "tracking")), policy=policy(entry))
        self.assertNotIn("FX-GRD-001", result.text)
        self.assertIn("overrides: module guard=deselected", result.text)

    def test_dropping_a_module_without_a_security_rule_is_free(self) -> None:
        result = render(self.kit, profile(modules=("delivery", "guard")))
        self.assertNotIn("FX-TRK-001", result.text)
        self.assertIn("overrides: none", result.text)

    def test_declaring_fewer_capabilities_than_the_harness_has_is_an_override(self) -> None:
        error = self.violation(target="agents-md", capabilities=("text", "files"))
        self.assertIn("capabilities h1=files,text", str(error))
        entry = PolicyEntry("capabilities", "h1", "files,text", "read-only deployment", "DEC-9")
        result = render(self.kit, profile(target="agents-md", capabilities=("text", "files")), policy=policy(entry))
        self.assertNotIn("FX-GRD-001", result.text)

    def test_declaring_the_harness_capabilities_exactly_is_not(self) -> None:
        result = render(self.kit, profile(target="agents-md", capabilities=ALL))
        self.assertIn("overrides: none", result.text)

    def test_every_uncovered_override_is_reported_together(self) -> None:
        error = self.violation(
            params={"reach": "open"},
            modules=("delivery",),
            harness="h1",
            capabilities=("text", "files", "vcs", "tools"),
        )
        self.assertGreaterEqual(len(error.issues), 2)


class Enforce(unittest.TestCase):
    def test_enforce_returns_the_matching_entries(self) -> None:
        entry = PolicyEntry("rule", "FX-CORE-003", "disabled", "noise", "DEC-1")
        applied = enforce([Override("rule", "FX-CORE-003", "disabled")], policy(entry))
        self.assertEqual(applied[0].entry, entry)
        self.assertEqual(applied[0].describe(), "rule FX-CORE-003=disabled")

    def test_notice_is_part_of_the_description(self) -> None:
        entry = PolicyEntry(
            "parameter",
            "reach",
            "open",
            "r",
            "d",
            expires="2026-10-31T00:00:00+01:00",
            notice="until 2026-10-30 inclusive",
        )
        applied = enforce([Override("parameter", "reach", "open")], policy(entry))
        self.assertEqual(applied[0].describe(), "parameter reach=open (until 2026-10-30 inclusive)")

    def test_duplicates_collapse_and_misses_are_all_listed(self) -> None:
        with self.assertRaises(PolicyViolationError) as caught:
            enforce(
                [
                    Override("rule", "A", "disabled"),
                    Override("rule", "A", "disabled"),
                    Override("module", "m", "deselected"),
                ],
                policy(),
            )
        self.assertEqual(len(caught.exception.issues), 2)


if __name__ == "__main__":
    unittest.main()
