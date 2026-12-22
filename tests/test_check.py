"""The expiry check: the date is always passed in, and the renderer never depends on it."""

from __future__ import annotations

import tempfile
import unittest
from datetime import UTC, datetime
from pathlib import Path

import kitfactory as kf
from sapho.check import check_expiry, parse_as_of
from sapho.errors import KitError
from sapho.loader import load_kit
from sapho.overlay import load_overlay, load_policy, overlay_profile
from sapho.overrides import OverridePolicy, PolicyEntry
from sapho.render import render


def entry(expires: str | None, value: str = "limited") -> PolicyEntry:
    return PolicyEntry(
        "parameter",
        "reach",
        value,
        "pilot",
        "DEC-1",
        expires,
        "until later" if expires else None,
        "PB-EXC-002" if expires else None,
    )


class Parsing(unittest.TestCase):
    def test_a_date_means_midnight_utc(self) -> None:
        self.assertEqual(parse_as_of("2026-10-30"), datetime(2026, 10, 30, tzinfo=UTC))

    def test_an_instant_keeps_its_offset(self) -> None:
        self.assertEqual(parse_as_of("2026-10-30T23:00:00Z"), datetime(2026, 10, 30, 23, tzinfo=UTC))
        self.assertEqual(parse_as_of("2026-10-31T00:00:00+01:00"), datetime(2026, 10, 30, 23, tzinfo=UTC))

    def test_nonsense_is_refused(self) -> None:
        with self.assertRaises(KitError):
            parse_as_of("next tuesday")


class Expiry(unittest.TestCase):
    EXPIRES = "2026-10-31T00:00:00+01:00"

    def check(self, as_of: str, window: int = 7):  # noqa: ANN201
        policy = OverridePolicy(entries=(entry(self.EXPIRES), entry(None, "open")))
        return check_expiry(policy, parse_as_of(as_of), window)

    def test_an_entry_without_expiry_is_never_flagged(self) -> None:
        report = self.check("2030-01-01")
        self.assertEqual(report.checked, 1)
        self.assertEqual(len(report.expired), 1)

    def test_an_expired_entry_fails(self) -> None:
        report = self.check("2026-10-31")
        self.assertEqual(len(report.expired), 1)
        self.assertIn("parameter reach=limited: expired at 2026-10-31T00:00:00+01:00", report.expired[0])

    def test_the_last_day_is_still_valid(self) -> None:
        self.assertEqual(self.check("2026-10-30").expired, ())

    def test_the_boundary_is_the_instant(self) -> None:
        self.assertEqual(self.check("2026-10-30T22:59:59Z").expired, ())
        self.assertEqual(len(self.check("2026-10-30T23:00:00Z").expired), 1)

    def test_a_warning_inside_the_window(self) -> None:
        report = self.check("2026-10-24")
        self.assertEqual(report.expired, ())
        self.assertEqual(len(report.warnings), 1)
        self.assertIn("within 7 days", report.warnings[0])

    def test_no_warning_outside_the_window_or_with_a_narrower_one(self) -> None:
        self.assertEqual(self.check("2026-10-01").warnings, ())
        self.assertEqual(self.check("2026-10-24", window=3).warnings, ())
        self.assertEqual(len(self.check("2026-10-01", window=40).warnings), 1)


class RenderDoesNotDependOnTheDate(unittest.TestCase):
    def test_the_same_inputs_render_the_same_bytes_whatever_day_the_check_runs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            kit = load_kit(kf.make_kit(Path(tmp) / "kit"))
            overlay_root = kf.make_overlay(Path(tmp) / "overlay")
            kf.edit(overlay_root, "overlay.toml", 'runner = "make check"', 'runner = "make check"\nreach = "limited"')
            kf.write(
                overlay_root,
                "rules/PB-EXC-002.toml",
                kf.rule_text(
                    "PB-EXC-002",
                    layer="overlay",
                    topics='["house"]',
                    priority=5,
                    short="x",
                    text="Exception until 2026-10-30 inclusive.",
                ),
            )
            kf.write(
                overlay_root,
                "override-policy.toml",
                kf.allow(
                    'route = "parameter"\ntarget = "reach"\nvalue = "limited"\nreason = "pilot"\ndecision = "DEC-9"\n'
                    'expires = "2026-10-31T00:00:00+01:00"\nnotice = "until 2026-10-30 inclusive"\ncarrier = "PB-EXC-002"'
                ),
            )
            overlay = load_overlay(overlay_root, kit)
            policy = load_policy(overlay_root / "override-policy.toml")
            profile = overlay_profile(overlay, kit, "boot-prompt")

            before = render(kit, profile, policy=policy, overlay=overlay)
            report_early = check_expiry(policy, parse_as_of("2026-10-01"))
            report_late = check_expiry(policy, parse_as_of("2027-01-01"))
            after = render(kit, profile, policy=policy, overlay=overlay)

            self.assertEqual(before.text, after.text)
            self.assertEqual(before.policy_json, after.policy_json)
            self.assertEqual(report_early.expired, ())
            self.assertEqual(len(report_late.expired), 1)


if __name__ == "__main__":
    unittest.main()
