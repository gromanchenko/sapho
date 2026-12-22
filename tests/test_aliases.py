"""Aliases and the citation check: how a consumer keeps its own numbering, and refuses a citation that leads nowhere.

An alias gives a kit rule the ID a project already used for it, and a render names the rule by that ID. A project rule
that refines a kit rule shows what it refines. The citation check reads every text a render can show and refuses a
citation-shaped token that is no rule, no alias and not an allowed term (a digest name such as SHA-256, say).
"""

from __future__ import annotations

import json
import re

import kitfactory as kf
from sapho import model as m
from sapho.diffpolicy import diff_policies
from sapho.errors import KitError
from sapho.overlay import load_overlay
from test_overlay import Base

LEGACY_PATTERN = r"^PB-[A-Z]{3}-[0-9]{3}$|^FX-[A-Z]{2,4}-([0-9]{3}|[A-Z0-9]+)$|^[A-Z]{1,2}-[0-9]{3}$"
# Built from parts so that the disclosure lint does not read this very file as a leak.
UNKNOWN = "X" + "-999"
LONG = "EX-" + "10234"
CITATIONS = "\n[citations]\npattern = '(?<![\\w-])[A-Z]{1,4}-\\d{3}(?![\\w-])'\nallow = ['SHA-\\d{3}']\n"


def with_aliases(base: Base, **aliases: str) -> None:
    """Let the fixture overlay name legacy IDs, and declare `aliases` (written EX_101 for the ID EX-101)."""
    kf.edit(base.overlay_root, "overlay.toml", kf.OVERLAY.split("\n")[2], f"id_pattern = '{LEGACY_PATTERN}'")
    table = "\n[aliases]\n" + "".join(f'"{key.replace("_", "-")}" = "{value}"\n' for key, value in aliases.items())
    path = base.overlay_root / "overlay.toml"
    path.write_text(path.read_text(encoding="utf-8") + table, encoding="utf-8")


def policy_of(result: object) -> dict:
    return json.loads(result.policy_json)  # type: ignore[attr-defined]


class Aliases(Base):
    def test_a_kit_rule_is_named_by_its_alias_with_its_own_id_beside_it(self) -> None:
        with_aliases(self, EX_101="FX-CORE-002")
        result = self.render()
        self.assertIn("### EX-101 (FX-CORE-002)", result.text)
        self.assertNotIn("### FX-CORE-002\n", result.text)
        entries = {entry["id"]: entry for entry in policy_of(result)["rules"]}
        self.assertEqual(entries["FX-CORE-002"]["aliases"], ["EX-101"])
        self.assertNotIn("aliases", entries["FX-CORE-001"])

    def test_several_aliases_are_listed_in_a_fixed_order(self) -> None:
        with_aliases(self, EX_102="FX-CORE-002", EX_101="FX-CORE-002")
        self.assertIn("### EX-101, EX-102 (FX-CORE-002)", self.render().text)

    def test_a_project_rule_shows_the_kit_rule_it_refines(self) -> None:
        kf.edit(self.overlay_root, "rules/PB-HOU-001.toml", "refines = []", 'refines = ["FX-CORE-003"]')
        result = self.render()
        self.assertIn("### PB-HOU-001 (refines FX-CORE-003)", result.text)
        entries = {entry["id"]: entry for entry in policy_of(result)["rules"]}
        self.assertEqual(entries["PB-HOU-001"]["refines"], ["FX-CORE-003"])

    def test_an_alias_names_a_command_or_an_adapter_too(self) -> None:
        with_aliases(self, EX_103="FX-CMD-PING")
        text = self.render("agents-md").text
        self.assertRegex(text, r"### EX-103 \(FX-CMD-PING\) !ping")

    def test_a_render_without_aliases_has_no_alias_field(self) -> None:
        result = self.render()
        self.assertTrue(all("aliases" not in entry for entry in policy_of(result)["rules"]))

    def test_the_policy_diff_names_an_alias_that_changed(self) -> None:
        before = policy_of(self.render())
        with_aliases(self, EX_101="FX-CORE-002")
        after = policy_of(self.render())
        lines = diff_policies(before, after)
        self.assertIn("rule ~ FX-CORE-002: aliases none -> EX-101", lines)

    def test_each_alias_mistake_is_named(self) -> None:
        cases = {
            "id shape": ({"nonsense": "FX-CORE-002"}, "bad-id"),
            "collision with a kit rule": ({"FX-CORE-003": "FX-CORE-002"}, "alias-collision"),
            "collision with a project rule": ({"PB-HOU-001": "FX-CORE-002"}, "alias-collision"),
            "unknown target": ({"EX-101": "FX-NOPE-001"}, "missing-reference"),
        }
        for name, (aliases, code) in cases.items():
            with self.subTest(name):
                with_aliases(self, **{key.replace("-", "_"): value for key, value in aliases.items()})
                if name == "id shape":
                    kf.edit(self.overlay_root, "overlay.toml", '"nonsense"', '"not an id"')
                with self.assertRaises(KitError) as caught:
                    load_overlay(self.overlay_root, self.kit)
                self.assertIn(code, caught.exception.codes())
                kf.write(self.overlay_root, "overlay.toml", kf.OVERLAY)

    def test_an_alias_must_be_a_string_and_must_not_name_a_disabled_rule(self) -> None:
        with_aliases(self, EX_101="FX-CORE-003")
        path = self.overlay_root / "overlay.toml"
        path.write_text(
            path.read_text(encoding="utf-8")
            + '\n[[overrides]]\nroute = "rule"\ntarget = "FX-CORE-003"\nvalue = "disabled"\nreason = "not wanted"\n',
            encoding="utf-8",
        )
        with self.assertRaises(KitError) as caught:
            load_overlay(self.overlay_root, self.kit)
        self.assertIn("bad-value", caught.exception.codes())
        kf.write(self.overlay_root, "overlay.toml", kf.OVERLAY)
        with_aliases(self)
        path.write_text(path.read_text(encoding="utf-8") + '"EX-101" = 3\n', encoding="utf-8")
        with self.assertRaises(KitError) as caught:
            load_overlay(self.overlay_root, self.kit)
        self.assertIn("bad-type", caught.exception.codes())

    def test_the_alias_table_is_part_of_the_overlay_digest(self) -> None:
        first = self.overlay().digest
        with_aliases(self, EX_101="FX-CORE-002")
        self.assertNotEqual(first, self.overlay().digest)

    def test_aliases_reach_the_overlay_spec_in_a_fixed_order(self) -> None:
        with_aliases(self, EX_102="FX-CORE-002", EX_101="FX-CORE-003")
        self.assertEqual(list(self.overlay().aliases), ["EX-101", "EX-102"])


class Citations(Base):
    def enable(self, **aliases: str) -> None:
        with_aliases(self, **aliases)
        path = self.overlay_root / "overlay.toml"
        path.write_text(path.read_text(encoding="utf-8") + CITATIONS, encoding="utf-8")

    def cite(self, rel: str, old: str, new: str) -> None:
        kf.edit(self.overlay_root if rel.startswith("rules/PB") else self.kit_root, rel, old, new)

    def findings(self) -> list[str]:
        with self.assertRaises(KitError) as caught:
            load_overlay(self.overlay_root, load_kit_again(self))
        return [str(issue) for issue in caught.exception.issues if issue.code == "unresolved-citation"]

    def test_a_citation_that_names_a_rule_an_alias_or_an_allowed_term_resolves(self) -> None:
        self.enable(EX_101="FX-CORE-002")
        self.cite(
            "rules/PB-HOU-001.toml",
            "Follow the house style of this project in every file you touch.",
            "Follow the house style (EX-101, FX-CORE-002, PB-HOU-001) and hash with SHA-256.",
        )
        self.assertEqual(self.overlay().name, "demo")

    def test_a_citation_that_leads_nowhere_is_refused_in_a_project_rule(self) -> None:
        self.enable()
        self.cite(
            "rules/PB-HOU-001.toml",
            "Follow the house style of this project in every file you touch.",
            "Follow the house style (EX-101) in every file you touch.",
        )
        found = self.findings()
        self.assertEqual(len(found), 1, found)
        self.assertIn("PB-HOU-001.toml", found[0])
        self.assertIn("EX-101", found[0])

    def test_a_citation_in_a_kit_text_is_checked_too(self) -> None:
        self.enable()
        self.cite(
            "rules/core/FX-CORE-003.toml",
            "Answer in as few words as the question allows.",
            "Answer in as few words as the question allows (" + UNKNOWN + ").",
        )
        found = self.findings()
        self.assertEqual(len(found), 1, found)
        self.assertIn("FX-CORE-003.toml", found[0])
        self.assertIn(UNKNOWN, found[0])

    def test_a_token_longer_than_the_pattern_is_not_a_citation(self) -> None:
        self.enable()
        self.cite(
            "rules/PB-HOU-001.toml",
            "Follow the house style of this project in every file you touch.",
            f"Follow the house style; see {LONG} and ISO-8601 and the id FX-CORE-002-X.",
        )
        self.assertEqual(self.overlay().name, "demo")

    def test_each_mistake_in_the_citation_table_is_named(self) -> None:
        cases = {
            "no pattern": ("pattern = '(?<![\\w-])[A-Z]{1,4}-\\d{3}(?![\\w-])'\n", "", "missing-key"),
            "bad pattern": ("[A-Z]{1,4}-\\d{3}(?![\\w-])", "[A-Z{1,4}-", "bad-value"),
            "bad allow": ("['SHA-\\d{3}']", "['SHA-(']", "bad-value"),
            "unknown key": ("allow = ", "colour = 1\nallow = ", "unknown-key"),
        }
        for name, (old, new, code) in cases.items():
            with self.subTest(name):
                self.enable()
                kf.edit(self.overlay_root, "overlay.toml", old, new)
                with self.assertRaises(KitError) as caught:
                    load_overlay(self.overlay_root, self.kit)
                self.assertIn(code, caught.exception.codes())
                kf.write(self.overlay_root, "overlay.toml", kf.OVERLAY)

    def test_without_the_table_nothing_is_checked(self) -> None:
        self.cite(
            "rules/PB-HOU-001.toml",
            "Follow the house style of this project in every file you touch.",
            "Follow the house style (EX-101) in every file you touch.",
        )
        self.assertEqual(self.overlay().name, "demo")

    def test_the_pattern_finds_what_it_says(self) -> None:
        pattern = re.compile("(?<![\\w-])[A-Z]{1,4}-\\d{3}(?![\\w-])")
        self.assertEqual(
            pattern.findall(f"see (EX-101), EX-102 and SHA-256; not {LONG} or FX-CORE-002"),
            ["EX-101", "EX-102", "SHA-256"],
        )


def load_kit_again(base: Base) -> m.Kit:
    """The kit after a test edited one of its files."""
    from sapho.loader import load_kit

    return load_kit(base.kit_root)
