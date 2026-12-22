"""Complete-packet sizing: unit tests on synthetic items, then end-to-end checks on the fixture kit."""

from __future__ import annotations

import json
import tempfile
import unittest
from collections.abc import Mapping
from pathlib import Path

import kitfactory as kf
from sapho import model as m
from sapho.errors import KitError, LosslessViolationError, NoDropViolationError, UnsupportedBandError
from sapho.estimate import count_words, estimate_tokens, max_words_within
from sapho.loader import load_kit
from sapho.render import render
from sapho.select import SECTION_RULES, Item
from sapho.size import FORM_DROPPED, FORM_FULL, FORM_SHORT, mandatory_ids, size_packet

ALL = ("text", "files", "vcs", "tools")


def words(count: int, stem: str = "lorem") -> str:
    return " ".join(f"{stem}{i}" for i in range(count))


def item(
    item_id: str,
    full: int,
    short: int = 0,
    *,
    priority: int = 50,
    security: bool = False,
    required: bool = False,
    depends_on: tuple[str, ...] = (),
    drop_first: bool = False,
) -> Item:
    text = words(full, item_id.lower().replace("-", ""))
    return Item(
        id=item_id,
        kind="rule",
        layer="core",
        section=SECTION_RULES,
        title=item_id,
        security=security,
        required=required,
        priority=priority,
        depends_on=depends_on,
        text=text,
        short=words(short, f"s{item_id.lower().replace('-', '')}") if short else "",
        source="x.toml",
        digest="0" * 64,
        drop_first=drop_first,
    )


def assembler(items: tuple[Item, ...], *, list_dropped: bool = False):  # noqa: ANN201
    def assemble(forms: Mapping[str, str]) -> str:
        parts = []
        for it in items:
            form = forms.get(it.id)
            if form == FORM_FULL:
                parts.append(it.text)
            elif form == FORM_SHORT:
                parts.append(it.short)
        if list_dropped:
            parts.append("dropped: " + ", ".join(sorted(i for i, f in forms.items() if f == FORM_DROPPED)))
        return "\n".join(parts)

    return assemble


def budget_for_words(count: int) -> int:
    """Smallest token budget that allows `count` words."""
    budget = 1
    while max_words_within(budget) < count:
        budget += 1
    return budget


class SizerUnits(unittest.TestCase):
    def size(self, items: tuple[Item, ...], word_budget: int, **kw: object):  # noqa: ANN201
        defaults: dict[str, object] = {
            "band": "b",
            "byte_limit": None,
            "lossless": False,
            "no_drop": False,
            "list_dropped": False,
        }
        defaults.update(kw)
        list_dropped = bool(defaults.pop("list_dropped"))
        return size_packet(
            items,
            assembler(items, list_dropped=list_dropped),
            budget_tokens=budget_for_words(word_budget),
            **defaults,  # type: ignore[arg-type]
        )

    def test_mandatory_items_and_their_dependencies_go_first(self) -> None:
        items = (item("A", 10, required=True, depends_on=("B",)), item("B", 5), item("C", 5, 2))
        self.assertEqual(mandatory_ids(items), {"A", "B"})

    def test_no_budget_means_everything_in_full(self) -> None:
        items = (item("A", 50), item("B", 50, 5))
        plan = size_packet(items, assembler(items), band=None, budget_tokens=None, byte_limit=None, lossless=False)
        self.assertEqual(plan.forms, {"A": FORM_FULL, "B": FORM_FULL})

    def test_everything_fits_when_there_is_room(self) -> None:
        items = (item("A", 20, security=True, required=True), item("B", 20, 3), item("C", 20, 3))
        plan = self.size(items, 100)
        self.assertEqual(set(plan.forms.values()), {FORM_FULL})

    def test_unsupported_when_mandatory_items_exceed_the_budget(self) -> None:
        items = (item("A", 60, required=True), item("B", 5, 2))
        with self.assertRaises(UnsupportedBandError) as caught:
            self.size(items, 50)
        self.assertGreater(caught.exception.required, caught.exception.budget)

    def test_full_then_short_then_dropped_by_priority(self) -> None:
        items = (
            item("M", 30, required=True),
            item("HI", 40, 4, priority=90),
            item("MID", 40, 4, priority=60),
            item("LO", 40, 4, priority=10),
        )
        plan = self.size(items, 30 + 40 + 4 + 4)
        self.assertEqual(plan.forms, {"M": FORM_FULL, "HI": FORM_FULL, "MID": FORM_SHORT, "LO": FORM_SHORT})
        tight = self.size(items, 30 + 40 + 4)
        self.assertEqual(tight.forms, {"M": FORM_FULL, "HI": FORM_FULL, "MID": FORM_SHORT, "LO": FORM_DROPPED})
        self.assertLessEqual(count_words(tight.text), 74)

    def test_a_small_low_priority_item_may_still_fit_after_a_large_one_is_dropped(self) -> None:
        items = (item("M", 10, required=True), item("BIG", 100, 50, priority=80), item("SMALL", 5, 2, priority=20))
        plan = self.size(items, 20)
        self.assertEqual(plan.forms["BIG"], FORM_DROPPED)
        self.assertEqual(plan.forms["SMALL"], FORM_FULL)

    def test_a_dependent_is_dropped_when_its_dependency_does_not_fit(self) -> None:
        items = (
            item("M", 10, required=True),
            item("DEP", 100, 40, priority=10),
            item("TOP", 3, 2, priority=95, depends_on=("DEP",)),
        )
        plan = self.size(items, 20)
        self.assertEqual(plan.forms["DEP"], FORM_DROPPED)
        self.assertEqual(plan.forms["TOP"], FORM_DROPPED)

    def test_a_dependency_is_considered_before_its_higher_priority_dependent(self) -> None:
        items = (
            item("M", 10, required=True),
            item("DEP", 4, 2, priority=5),
            item("TOP", 4, 2, priority=95, depends_on=("DEP",)),
        )
        plan = self.size(items, 30)
        self.assertEqual(plan.forms["DEP"], FORM_FULL)
        self.assertEqual(plan.forms["TOP"], FORM_FULL)

    def test_items_the_adapter_gives_up_first_come_last(self) -> None:
        items = (
            item("M", 10, required=True),
            item("PRIZE", 30, 3, priority=99, drop_first=True),
            item("PLAIN", 30, 3, priority=1),
        )
        plan = self.size(items, 45)
        self.assertEqual(plan.forms["PLAIN"], FORM_FULL)
        self.assertNotEqual(plan.forms["PRIZE"], FORM_FULL)

    def test_a_drop_first_item_that_others_need_is_not_given_up_first(self) -> None:
        items = (
            item("M", 10, required=True),
            item("BASE", 10, 2, priority=1, drop_first=True),
            item("USER", 10, 2, priority=90, depends_on=("BASE",)),
            item("OTHER", 10, 2, priority=50),
        )
        plan = self.size(items, 31)
        self.assertEqual(plan.forms["BASE"], FORM_FULL)
        self.assertEqual(plan.forms["USER"], FORM_FULL)
        self.assertNotEqual(plan.forms["OTHER"], FORM_FULL)

    def test_lossless_never_shortens_or_drops(self) -> None:
        items = (item("M", 10, required=True), item("A", 30, 3), item("B", 30, 3))
        with self.assertRaises(LosslessViolationError):
            self.size(items, 60, lossless=True)
        plan = self.size(items, 70, lossless=True)
        self.assertEqual(set(plan.forms.values()), {FORM_FULL})

    def test_no_drop_keeps_every_rule_and_gives_full_text_to_the_most_important(self) -> None:
        items = (
            item("S", 10, security=True, required=True),
            item("HI", 40, 4, priority=90),
            item("MID", 40, 4, priority=60),
            item("LO", 40, 4, priority=10),
        )
        everything = self.size(items, 10 + 40 * 3 + 5, no_drop=True)
        self.assertEqual(set(everything.forms.values()), {FORM_FULL})
        room_for_one = self.size(items, 10 + 40 + 4 + 4, no_drop=True)
        self.assertEqual(room_for_one.forms, {"S": FORM_FULL, "HI": FORM_FULL, "MID": FORM_SHORT, "LO": FORM_SHORT})
        room_for_none = self.size(items, 10 + 4 * 3, no_drop=True)
        self.assertEqual(room_for_none.forms, {"S": FORM_FULL, "HI": FORM_SHORT, "MID": FORM_SHORT, "LO": FORM_SHORT})
        self.assertNotIn(FORM_DROPPED, room_for_none.forms.values())

    def test_no_drop_keeps_security_and_required_rules_verbatim_and_shortens_only_optional_rules(self) -> None:
        items = (
            item("SEC", 20, security=True, required=True),
            item("REQ", 40, 4, required=True, priority=95),
            item("OPT", 40, 4, priority=50),
        )
        plan = self.size(items, 20 + 40 + 4, no_drop=True)
        self.assertEqual(plan.forms, {"SEC": FORM_FULL, "REQ": FORM_FULL, "OPT": FORM_SHORT})
        roomy = self.size(items, 20 + 40 + 40 + 5, no_drop=True)
        self.assertEqual(set(roomy.forms.values()), {FORM_FULL})

    def test_no_drop_is_unsupported_when_the_security_and_required_rules_alone_do_not_fit(self) -> None:
        items = (
            item("SEC", 20, security=True, required=True),
            item("REQ", 40, 4, required=True),
            item("OPT", 40, 4),
        )
        with self.assertRaises(UnsupportedBandError) as caught:
            self.size(items, 20 + 4 + 4, no_drop=True)  # REQ has a short form, but it is verbatim
        self.assertGreater(caught.exception.required, caught.exception.budget)

    def test_no_drop_keeps_what_a_required_rule_depends_on_verbatim(self) -> None:
        items = (
            item("REQ", 10, 3, required=True, depends_on=("DEP",)),
            item("DEP", 30, 3),
            item("OPT", 30, 3),
        )
        plan = self.size(items, 10 + 30 + 3 + 3, no_drop=True)
        self.assertEqual(plan.forms, {"REQ": FORM_FULL, "DEP": FORM_FULL, "OPT": FORM_SHORT})

    def test_no_drop_is_unsupported_not_lossy_when_even_the_short_forms_do_not_fit(self) -> None:
        items = (item("S", 30, security=True, required=True), item("A", 30, 20), item("B", 30, 20))
        with self.assertRaises(NoDropViolationError) as caught:
            self.size(items, 30 + 20 + 20 - 1, no_drop=True)
        self.assertIn("no rule was dropped", str(caught.exception))
        self.assertEqual(set(self.size(items, 30 + 40, no_drop=True).forms.values()), {FORM_FULL, FORM_SHORT})

    def test_no_drop_reports_the_band_unsupported_when_the_security_rules_alone_do_not_fit(self) -> None:
        items = (item("S", 60, security=True, required=True), item("A", 5, 2))
        with self.assertRaises(UnsupportedBandError) as caught:
            self.size(items, 50, no_drop=True)
        self.assertGreater(caught.exception.required, caught.exception.budget)

    def test_no_drop_says_which_rules_it_could_not_shorten_when_the_short_forms_do_not_fit(self) -> None:
        items = (item("S", 30, security=True, required=True), item("A", 30, 20), item("B", 30, 20))
        with self.assertRaises(NoDropViolationError) as caught:
            self.size(items, 30 + 20 + 20 - 1, no_drop=True)
        self.assertIn("every optional rule in its authored short form", str(caught.exception))

    def test_no_drop_keeps_an_item_without_a_short_form_in_full(self) -> None:
        items = (item("S", 10, security=True, required=True), item("NOSHORT", 30, required=True), item("A", 30, 3))
        plan = self.size(items, 10 + 30 + 3, no_drop=True)
        self.assertEqual(plan.forms, {"S": FORM_FULL, "NOSHORT": FORM_FULL, "A": FORM_SHORT})

    def test_no_drop_honours_the_byte_limit_as_well(self) -> None:
        items = (item("S", 10, security=True, required=True), item("A", 30, 3), item("B", 30, 3, priority=10))
        short_all = {"S": FORM_FULL, "A": FORM_SHORT, "B": FORM_SHORT}
        limit = len(assembler(items)({"S": FORM_FULL, "A": FORM_FULL, "B": FORM_SHORT}).encode())
        plan = self.size(items, 500, no_drop=True, byte_limit=limit)
        self.assertEqual(plan.forms, {"S": FORM_FULL, "A": FORM_FULL, "B": FORM_SHORT})
        too_small = len(assembler(items)(short_all).encode()) - 1
        with self.assertRaises(NoDropViolationError):
            self.size(items, 500, no_drop=True, byte_limit=too_small)

    def test_the_byte_limit_binds_as_well(self) -> None:
        items = (item("M", 10, required=True), item("A", 30, 3), item("B", 30, 3, priority=10))
        loose = self.size(items, 200)
        self.assertEqual(set(loose.forms.values()), {FORM_FULL})
        limit = len(assembler(items)({"M": FORM_FULL, "A": FORM_FULL, "B": FORM_SHORT}).encode())
        tight = self.size(items, 200, byte_limit=limit)
        self.assertEqual(tight.forms["B"], FORM_SHORT)
        self.assertLessEqual(tight.bytes, limit)
        with self.assertRaises(UnsupportedBandError) as caught:
            self.size(items, 200, byte_limit=20)
        self.assertEqual(caught.exception.unit, "bytes")

    def test_the_dropped_list_is_part_of_the_budget(self) -> None:
        items = (item("M", 10, required=True),) + tuple(item(f"OPT{i:02d}", 8, 2, priority=50 - i) for i in range(30))
        for word_budget in range(14, 80, 3):
            with self.subTest(budget=word_budget):
                try:
                    plan = self.size(items, word_budget, list_dropped=True)
                except UnsupportedBandError:
                    continue
                self.assertLessEqual(count_words(plan.text), max_words_within(budget_for_words(word_budget)))
                self.assertEqual(plan.tokens, estimate_tokens(plan.text))


def profile(**kw: object) -> m.Profile:
    values: dict[str, object] = {"name": "p", "capabilities": ("text",), "target": "boot-prompt", "band": "small"}
    values.update(kw)
    return m.Profile(**values)  # type: ignore[arg-type]


class EndToEnd(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = kf.make_kit(Path(self._tmp.name) / "kit")

    def add_rule(self, rule_id: str, **kw: object) -> None:
        kw.setdefault("short", "Short.")
        kf.write(self.root, f"rules/core/{rule_id}.toml", kf.rule_text(rule_id, **kw))  # type: ignore[arg-type]

    def render(self, **kw: object):  # noqa: ANN201
        return render(load_kit(self.root), profile(**kw))

    def test_the_packet_never_exceeds_the_budget_in_any_band(self) -> None:
        self.add_rule("FX-CORE-004", priority=80, text=words(120))
        self.add_rule("FX-CORE-005", priority=20, text=words(120))
        for caps in (("text",), ALL):
            for band in ("tiny", "small", "standard", "large"):
                with self.subTest(caps=caps, band=band):
                    try:
                        result = self.render(capabilities=caps, band=band)
                    except UnsupportedBandError:
                        continue
                    self.assertLessEqual(result.plan.tokens, result.resolved.budget_tokens or 0)
                    self.assertEqual(result.plan.tokens, estimate_tokens(result.text))

    def test_a_roomy_band_keeps_everything_in_full(self) -> None:
        result = self.render(band="large", capabilities=ALL)
        self.assertEqual(result.plan.ids("short") + result.plan.ids("dropped"), ())

    def test_header_lists_shortened_and_dropped_rules(self) -> None:
        self.add_rule("FX-CORE-004", priority=80, text=words(300), short="Tight.")
        result = self.render(band="small")
        self.assertIn("FX-CORE-004", result.plan.ids("short"))
        self.assertIn("shortened: FX-CORE-004", result.text)
        self.assertIn("Tight.", result.text)
        tiny = self.render(band="tiny")
        self.assertRegex(tiny.text, r"dropped: [^\n]*FX-")

    def test_a_band_is_unsupported_when_required_rules_alone_exceed_it(self) -> None:
        self.add_rule("FX-CORE-004", required=True, text=words(400))
        with self.assertRaises(UnsupportedBandError) as caught:
            self.render(band="small")
        self.assertEqual((caught.exception.band, caught.exception.budget), ("small", 400))
        self.assertEqual(self.render(band="large").resolved.band, "large")

    def test_lossless_end_to_end(self) -> None:
        self.add_rule("FX-CORE-004", priority=80, text=words(300), short="Tight.")
        with self.assertRaises(LosslessViolationError):
            self.render(band="small", lossless=True)
        result = self.render(band="large", lossless=True)
        self.assertIn("completeness: lossless", result.text)
        self.assertEqual(result.plan.ids("short") + result.plan.ids("dropped"), ())

    def test_no_drop_end_to_end_names_the_mode_and_lists_what_rendered_short(self) -> None:
        self.add_rule("FX-CORE-004", priority=80, text=words(300), short="Tight.")
        self.add_rule("FX-CORE-005", priority=20, text=words(300), short="Tighter.")
        result = self.render(band="small", no_drop=True)
        self.assertIn("completeness: no-drop", result.text)
        self.assertIn("dropped: none", result.text)
        self.assertEqual(result.plan.ids("dropped"), ())
        self.assertTrue(result.plan.ids("short"))
        policy = json.loads(result.policy_json)
        self.assertEqual(policy["profile"]["completeness"], "no-drop")
        short_in_policy = sorted(r["id"] for r in policy["rules"] if r["form"] == "short")
        self.assertEqual(short_in_policy, list(result.plan.ids("short")))
        every_rule = {r["id"] for r in policy["rules"]}
        self.assertTrue({"FX-CORE-004", "FX-CORE-005"} <= every_rule)
        self.assertLessEqual(result.plan.tokens, result.resolved.budget_tokens or 0)

    def test_no_drop_is_unsupported_when_the_short_forms_do_not_fit(self) -> None:
        self.add_rule("FX-CORE-004", priority=80, text=words(300), short="Tight.")
        self.add_rule("FX-CORE-005", priority=70, text=words(300), short="Tight.")
        with self.assertRaises(NoDropViolationError):
            self.render(band="tiny", no_drop=True)

    def test_a_required_rule_that_does_not_fit_makes_the_no_drop_band_unsupported(self) -> None:
        self.add_rule("FX-CORE-004", priority=80, text=words(300), short="Tight.", required=True)
        with self.assertRaises(UnsupportedBandError):
            self.render(band="tiny", no_drop=True)

    def test_lossless_and_no_drop_together_are_a_profile_error(self) -> None:
        with self.assertRaises(KitError) as caught:
            self.render(band="large", lossless=True, no_drop=True)
        self.assertIn("bad-value", caught.exception.codes())

    def test_the_harness_byte_limit_is_enforced(self) -> None:
        self.add_rule("FX-CORE-004", priority=80, text=words(120), short="Tight.")
        unlimited = self.render(target="agents-md", capabilities=ALL, band="large")
        self.assertGreater(len(unlimited.text.encode()), 1500)
        kf.edit(self.root, "adapters/harnesses/FX-HRN-H1.toml", "max_bytes = 32768", "max_bytes = 1800")
        limited = self.render(target="agents-md", capabilities=ALL, band="large")
        self.assertLessEqual(len(limited.text.encode()), 1800)
        self.assertTrue(limited.plan.ids("short") or limited.plan.ids("dropped"))

    def test_a_configured_limit_below_the_harness_limit_binds(self) -> None:
        self.add_rule("FX-CORE-004", priority=80, text=words(120), short="Tight.")
        unlimited = self.render(target="agents-md", capabilities=ALL, band="large")
        self.assertEqual(unlimited.resolved.byte_limit, 32768)
        limited = self.render(target="agents-md", capabilities=ALL, band="large", max_bytes=1800)
        self.assertEqual(limited.resolved.byte_limit, 1800)
        self.assertLessEqual(len(limited.text.encode()), 1800)
        self.assertEqual(json.loads(limited.policy_json)["profile"]["byte_limit"], 1800)

    def test_a_configured_limit_cannot_raise_the_harness_limit(self) -> None:
        with self.assertRaises(KitError) as caught:
            self.render(target="agents-md", capabilities=ALL, band="large", max_bytes=40000)
        self.assertIn("bad-value", caught.exception.codes())

    def test_a_configured_limit_needs_no_harness(self) -> None:
        result = self.render(band="large", max_bytes=50_000)
        self.assertEqual(result.resolved.byte_limit, 50_000)

    def test_byte_limit_is_unsupported_when_required_rules_exceed_it(self) -> None:
        kf.edit(self.root, "adapters/harnesses/FX-HRN-H1.toml", "max_bytes = 32768", "max_bytes = 200")
        with self.assertRaises(UnsupportedBandError) as caught:
            self.render(target="agents-md", capabilities=ALL, band="large")
        self.assertEqual(caught.exception.unit, "bytes")


if __name__ == "__main__":
    unittest.main()
