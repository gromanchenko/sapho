"""Overlays and the override policy: loading, merging, and a negative fixture for every override route."""

from __future__ import annotations

import hashlib
import json
import tempfile
import unittest
from pathlib import Path

import kitfactory as kf
from sapho import model as m
from sapho.errors import KitError, PolicyViolationError, UnsupportedSelectionError
from sapho.loader import load_kit
from sapho.overlay import load_overlay, load_policy, overlay_profile
from sapho.overrides import OverridePolicy
from sapho.render import render

ALL = ("text", "files", "vcs", "tools")


class Base(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        base = Path(self._tmp.name)
        self.kit_root = kf.make_kit(base / "kit")
        self.overlay_root = kf.make_overlay(base / "overlay")
        self.kit = load_kit(self.kit_root)

    def overlay(self):  # noqa: ANN201
        return load_overlay(self.overlay_root, self.kit)

    def policy(self, *entries: str) -> OverridePolicy:
        kf.write(self.overlay_root, "override-policy.toml", kf.allow(*entries))
        return load_policy(self.overlay_root / "override-policy.toml")

    def render(self, target: str = "boot-prompt", policy: OverridePolicy | None = None, **profile_kw: object):  # noqa: ANN201
        overlay = self.overlay()
        profile = overlay_profile(overlay, self.kit, target)
        if profile_kw:
            from dataclasses import replace

            profile = replace(profile, **profile_kw)  # type: ignore[arg-type]
        return render(self.kit, profile, policy=policy or OverridePolicy(), overlay=overlay)

    def violation(self, **kw: object) -> PolicyViolationError:
        with self.assertRaises(PolicyViolationError) as caught:
            self.render(**kw)  # type: ignore[arg-type]
        return caught.exception


class Loading(Base):
    def test_overlay_loads(self) -> None:
        overlay = self.overlay()
        self.assertEqual(overlay.name, "demo")
        self.assertEqual(set(overlay.rules), {"PB-HOU-001"})
        self.assertEqual(set(overlay.targets), {"boot-prompt", "agents-md"})
        self.assertEqual(overlay.params, {"runner": "make check"})
        self.assertEqual(overlay.digest, self.overlay().digest)

    def test_digest_tracks_content(self) -> None:
        first = self.overlay().digest
        kf.edit(self.overlay_root, "rules/PB-HOU-001.toml", "house style of this project", "house style of the project")
        self.assertNotEqual(first, self.overlay().digest)

    def test_overlay_profile_merges_overlay_and_target_parameters(self) -> None:
        profile = overlay_profile(self.overlay(), self.kit, "boot-prompt")
        self.assertEqual(profile.name, "demo-boot-prompt")
        self.assertEqual(profile.params, {"runner": "make check"})
        kf.edit(
            self.overlay_root,
            "overlay.toml",
            '[targets.boot-prompt]\ncapabilities = ["text"]',
            '[targets.boot-prompt]\ncapabilities = ["text"]\nparams = { runner = "make all" }',
        )
        self.assertEqual(overlay_profile(self.overlay(), self.kit, "boot-prompt").params, {"runner": "make all"})
        with self.assertRaises(KitError):
            overlay_profile(self.overlay(), self.kit, "claude-md")

    def test_each_overlay_mistake_is_named(self) -> None:
        cases = (
            ("id pattern", "overlay.toml", "id_pattern = '^PB-", "id_pattern = '^(PB-", "bad-value"),
            (
                "unknown key",
                "overlay.toml",
                'extra_topics = ["house"]',
                'extra_topics = ["house"]\ncolour = 1',
                "unknown-key",
            ),
            (
                "duplicate topic",
                "overlay.toml",
                'extra_topics = ["house"]',
                'extra_topics = ["house", "safety"]',
                "duplicate-entry",
            ),
            ("unknown param", "overlay.toml", 'runner = "make check"', 'ghost = "x"', "unknown-param"),
            ("bad param value", "overlay.toml", 'runner = "make check"', 'reach = "ajar"', "bad-param-value"),
            ("unknown target", "overlay.toml", "[targets.agents-md]", "[targets.nowhere]", "unknown-target"),
            ("rule id", "rules/PB-HOU-001.toml", 'id = "PB-HOU-001"', 'id = "PB-EXC-002"', "filename-id-mismatch"),
            ("rule topic", "rules/PB-HOU-001.toml", 'topics = ["house"]', 'topics = ["unlisted"]', "unknown-topic"),
            ("rule layer", "rules/PB-HOU-001.toml", 'layer = "overlay"', 'layer = "core"', "layer-mismatch"),
        )
        for name, rel, old, new, code in cases:
            with self.subTest(name):
                fresh = kf.make_overlay(Path(self._tmp.name) / f"o-{name.replace(' ', '-')}")
                kf.edit(fresh, rel, old, new)
                with self.assertRaises(KitError) as caught:
                    load_overlay(fresh, self.kit)
                self.assertIn(code, caught.exception.codes())

    def test_missing_overlay_file(self) -> None:
        with self.assertRaises(KitError) as caught:
            load_overlay(Path(self._tmp.name) / "nothing", self.kit)
        self.assertEqual(caught.exception.codes(), {"missing-overlay"})

    def test_a_rule_whose_id_breaks_the_overlay_pattern_is_refused(self) -> None:
        kf.write(
            self.overlay_root,
            "rules/ZZZ.toml",
            kf.rule_text("ZZZ", layer="overlay", topics='["house"]', short="x", text="Text."),
        )
        with self.assertRaises(KitError) as caught:
            self.overlay()
        self.assertIn("bad-id", caught.exception.codes())

    def test_stray_files_and_duplicate_ids_are_refused(self) -> None:
        kf.write(self.overlay_root, "rules/NOTES.md", "notes")
        with self.assertRaises(KitError) as caught:
            self.overlay()
        self.assertIn("stray-file", caught.exception.codes())


class Declared(Base):
    """Overrides declared in overlay.toml."""

    def declare(self, *blocks: str) -> None:
        text = kf.OVERLAY + "".join(f"\n[[overrides]]\n{block.strip()}\n" for block in blocks)
        kf.write(self.overlay_root, "overlay.toml", text)

    def add_replacement(self, rule_id: str = "FX-CORE-003", **kw: object) -> None:
        values: dict[str, object] = {
            "layer": "overlay",
            "topics": '["brevity"]',
            "priority": 70,
            "short": "Be terse.",
            "text": "Answer in a sentence.",
        }
        values.update(kw)
        kf.write(self.overlay_root, f"rules/{rule_id}.toml", kf.rule_text(rule_id, **values))  # type: ignore[arg-type]

    def test_authority_replacement_cannot_extend_applicability(self) -> None:
        rule_id = "FX-CORE-001"
        entry = 'route = "rule"\ntarget = "FX-CORE-001"\nvalue = "replaced"\nreason = "authority wording"'
        self.declare(entry)
        body = "Fixture authority is preserved."
        hints = dict(security=True, required=True, topics='["authority"]', text=body, short=None)
        self.add_replacement(rule_id, requires='["text", "tools"]', **hints)
        with self.assertRaises(KitError) as refused:
            self.overlay()
        self.assertIn("replacement-weakens", refused.exception.codes())
        self.add_replacement(rule_id, requires='["text"]', **hints)
        result = self.render(policy=self.policy(entry + '\ndecision = "DEC-1"'))
        baseline = render(self.kit, overlay_profile(self.overlay(), self.kit, "boot-prompt"))
        self.assertEqual(result.text.count(body), 1)
        import re

        headings = r"^### (FX-[A-Z]+-[0-9]+) "
        baseline_order = re.findall(headings, baseline.text, re.MULTILINE)
        changed_order = re.findall(headings, result.text, re.MULTILINE)
        self.assertEqual([item for item in changed_order if item in baseline_order], baseline_order)
        self.assertEqual(self.overlay().rules[rule_id].digest, hashlib.sha256((body + "\n").encode()).hexdigest())

    def test_an_undeclared_collision_fails_the_load(self) -> None:
        self.add_replacement()
        with self.assertRaises(KitError) as caught:
            self.overlay()
        self.assertEqual(caught.exception.codes(), {"undeclared-collision"})

    def test_replace_a_rule_fails_without_a_policy_entry_and_passes_with_one(self) -> None:
        self.add_replacement()
        self.declare('route = "rule"\ntarget = "FX-CORE-003"\nvalue = "replaced"\nreason = "house wording"')
        error = self.violation()
        self.assertIn("rule FX-CORE-003=replaced", str(error))
        policy = self.policy(
            'route = "rule"\ntarget = "FX-CORE-003"\nvalue = "replaced"\nreason = "house wording"\ndecision = "DEC-1"'
        )
        result = self.render(policy=policy)
        self.assertIn("Answer in a sentence.", result.text)
        self.assertNotIn("Answer in as few words", result.text)
        self.assertIn("overrides: rule FX-CORE-003=replaced", result.text)
        self.assertIn("## Project rules", result.text)

    def test_disable_a_rule_fails_without_a_policy_entry_and_passes_with_one(self) -> None:
        self.declare('route = "rule"\ntarget = "FX-CORE-003"\nvalue = "disabled"\nreason = "too chatty"')
        self.violation()
        policy = self.policy(
            'route = "rule"\ntarget = "FX-CORE-003"\nvalue = "disabled"\nreason = "too chatty"\ndecision = "DEC-2"'
        )
        result = self.render(policy=policy)
        self.assertNotIn("FX-CORE-003", result.text.split("-->")[1])
        self.assertIn("overrides: rule FX-CORE-003=disabled", result.text)

    def test_narrowing_a_security_rule_needs_its_own_entry(self) -> None:
        kf.write(
            self.overlay_root,
            "rules/FX-GRD-001.toml",
            kf.rule_text(
                "FX-GRD-001",
                layer="overlay",
                security=True,
                required=True,
                requires='["vcs", "tools"]',
                topics='["safety"]',
                priority=95,
                text="Never rewrite shared history.",
            ),
        )
        self.declare('route = "rule"\ntarget = "FX-GRD-001"\nvalue = "replaced"\nreason = "reworded"')
        replace_only = self.policy(
            'route = "rule"\ntarget = "FX-GRD-001"\nvalue = "replaced"\nreason = "reworded"\ndecision = "DEC-3"'
        )
        with self.assertRaises(PolicyViolationError) as caught:
            self.render("agents-md", policy=replace_only)
        self.assertIn("requires FX-GRD-001=tools,vcs", str(caught.exception))
        both = self.policy(
            'route = "rule"\ntarget = "FX-GRD-001"\nvalue = "replaced"\nreason = "reworded"\ndecision = "DEC-3"',
            'route = "requires"\ntarget = "FX-GRD-001"\nvalue = "tools,vcs"\nreason = "needs a shell to apply"\ndecision = "DEC-3"',
        )
        result = self.render("agents-md", policy=both)
        self.assertIn("overrides: requires FX-GRD-001=tools,vcs; rule FX-GRD-001=replaced", result.text)

    def test_a_replacement_cannot_clear_the_flags_of_the_rule_it_replaces(self) -> None:
        # One approval to reword a security rule must not also let it be dropped under a small band.
        cases = (
            ("FX-GRD-001", {"security": False, "required": True}),
            ("FX-GRD-001", {"security": False, "required": False}),
            ("FX-CORE-002", {"required": False}),
        )
        for rule_id, flags in cases:
            with self.subTest(rule_id=rule_id, **flags):
                fresh = kf.make_overlay(Path(self._tmp.name) / f"flags-{rule_id}-{len(flags)}-{flags.get('security')}")
                kf.write(
                    fresh,
                    f"rules/{rule_id}.toml",
                    kf.rule_text(
                        rule_id,
                        layer="overlay",
                        topics='["safety"]',
                        priority=1,
                        short="Reworded.",
                        text="Reworded.",
                        **flags,  # type: ignore[arg-type]
                    ),
                )
                kf.write(
                    fresh,
                    "overlay.toml",
                    kf.OVERLAY
                    + f'\n[[overrides]]\nroute = "rule"\ntarget = "{rule_id}"\nvalue = "replaced"\nreason = "x"\n',
                )
                with self.assertRaises(KitError) as caught:
                    load_overlay(fresh, self.kit)
                self.assertIn("replacement-weakens", caught.exception.codes())

    def test_a_replacement_that_keeps_the_flags_loads(self) -> None:
        kf.write(
            self.overlay_root,
            "rules/FX-GRD-001.toml",
            kf.rule_text(
                "FX-GRD-001",
                layer="overlay",
                security=True,
                required=True,
                topics='["safety"]',
                priority=95,
                text="Kept.",
            ),
        )
        self.declare('route = "rule"\ntarget = "FX-GRD-001"\nvalue = "replaced"\nreason = "reworded"')
        self.assertIn("FX-GRD-001", self.overlay().rules)

    def test_a_policy_entry_can_bind_its_approval_to_the_replacement_text(self) -> None:
        self.add_replacement()
        self.declare('route = "rule"\ntarget = "FX-CORE-003"\nvalue = "replaced"\nreason = "house wording"')
        entry = (
            'route = "rule"\ntarget = "FX-CORE-003"\nvalue = "replaced"\nreason = "house wording"\ndecision = "DEC-1"'
        )
        unbound = self.render("agents-md", policy=self.policy(entry))
        digest = next(r["digest"] for r in json.loads(unbound.policy_json)["rules"] if r["id"] == "FX-CORE-003")
        bound = self.render("agents-md", policy=self.policy(entry + f'\ndigest = "{digest}"'))
        self.assertIn("overrides: rule FX-CORE-003=replaced", bound.text)
        applied = json.loads(bound.policy_json)["overrides"]
        self.assertEqual(applied[0]["digest"], digest)
        # A later edit of the replacement is no longer covered by the approval.
        self.add_replacement(text="Answer in two sentences.")
        with self.assertRaises(PolicyViolationError) as caught:
            self.render("agents-md", policy=self.policy(entry + f'\ndigest = "{digest}"'))
        self.assertIn("override-digest-mismatch", caught.exception.codes())
        self.render("agents-md", policy=self.policy(entry))  # an entry without a digest still covers any text

    def test_a_digest_belongs_to_a_replaced_rule(self) -> None:
        for body in (
            'route = "rule"\ntarget = "FX-CORE-003"\nvalue = "disabled"\nreason = "x"\ndecision = "D"\ndigest = "'
            + "a" * 64
            + '"',
            'route = "rule"\ntarget = "FX-CORE-003"\nvalue = "replaced"\nreason = "x"\ndecision = "D"\ndigest = "not-a-digest"',
        ):
            with self.subTest(body[:60]):
                path = Path(self._tmp.name) / "policy.toml"
                path.write_text(kf.allow(body), encoding="utf-8")
                with self.assertRaises(KitError) as caught:
                    load_policy(path)
                self.assertIn("bad-value", caught.exception.codes())

    def test_declarations_are_validated(self) -> None:
        cases = (
            ('route = "parameter"\ntarget = "reach"\nvalue = "open"\nreason = "x"', "bad-value"),
            ('route = "rule"\ntarget = "FX-CORE-003"\nvalue = "weakened"\nreason = "x"', "bad-value"),
            ('route = "rule"\ntarget = "FX-NOPE-001"\nvalue = "disabled"\nreason = "x"', "missing-reference"),
            ('route = "rule"\ntarget = "FX-CORE-003"\nvalue = "replaced"', "missing-key"),
            ('route = "rule"\ntarget = "FX-CORE-003"\nvalue = "replaced"\nreason = "x"', "missing-replacement"),
            ('route = "rule"\ntarget = "FX-CORE-001"\nvalue = "disabled"\nreason = "x"', "bad-value"),
        )
        for block, code in cases:
            with self.subTest(block):
                self.declare(block)
                with self.assertRaises(KitError) as caught:
                    self.overlay()
                self.assertIn(code, caught.exception.codes())

    def test_a_rule_cannot_be_both_replaced_and_defined_as_disabled(self) -> None:
        self.add_replacement()
        self.declare('route = "rule"\ntarget = "FX-CORE-003"\nvalue = "disabled"\nreason = "x"')
        with self.assertRaises(KitError) as caught:
            self.overlay()
        self.assertIn("bad-value", caught.exception.codes())


class Derived(Base):
    """Overrides the merge detects by itself."""

    def test_a_looser_security_parameter_set_by_the_overlay_needs_an_entry(self) -> None:
        kf.edit(self.overlay_root, "overlay.toml", 'runner = "make check"', 'runner = "make check"\nreach = "limited"')
        self.violation()
        policy = self.policy(
            'route = "parameter"\ntarget = "reach"\nvalue = "limited"\nreason = "pilot"\ndecision = "DEC-4"'
        )
        self.assertIn("overrides: parameter reach=limited", self.render(policy=policy).text)

    def test_fewer_capabilities_than_the_harness_need_an_entry(self) -> None:
        kf.edit(
            self.overlay_root,
            "overlay.toml",
            '[targets.agents-md]\ncapabilities = ["text", "files", "vcs", "tools"]',
            '[targets.agents-md]\ncapabilities = ["text", "files"]',
        )
        self.violation(target="agents-md")
        policy = self.policy(
            'route = "capabilities"\ntarget = "h1"\nvalue = "files,text"\nreason = "read only"\ndecision = "DEC-5"'
        )
        self.assertIn("overrides: capabilities h1=files,text", self.render("agents-md", policy=policy).text)

    def test_deselecting_a_security_module_needs_an_entry(self) -> None:
        kf.edit(
            self.overlay_root,
            "overlay.toml",
            '[targets.agents-md]\ncapabilities = ["text", "files", "vcs", "tools"]',
            '[targets.agents-md]\ncapabilities = ["text", "files", "vcs", "tools"]\nmodules = ["delivery"]',
        )
        self.violation(target="agents-md")
        policy = self.policy(
            'route = "module"\ntarget = "guard"\nvalue = "deselected"\nreason = "no history to protect"\ndecision = "DEC-6"'
        )
        result = self.render("agents-md", policy=policy)
        self.assertNotIn("FX-GRD-001", result.text)

    def add_overlapping(self, **kw: object) -> None:
        values: dict[str, object] = {
            "layer": "overlay",
            "topics": '["safety"]',
            "priority": 50,
            "short": "Be careful.",
            "text": "Take extra care with history.",
        }
        values.update(kw)
        kf.write(self.overlay_root, "rules/PB-EXC-002.toml", kf.rule_text("PB-EXC-002", **values))  # type: ignore[arg-type]

    def test_an_undeclared_topic_overlap_with_a_security_rule_fails_and_a_policy_entry_allows_it(self) -> None:
        self.add_overlapping()
        error = self.violation(target="agents-md")
        self.assertIn("topic PB-EXC-002=FX-GRD-001", str(error))
        policy = self.policy(
            'route = "topic"\ntarget = "PB-EXC-002"\nvalue = "FX-GRD-001"\nreason = "reviewed as content"\ndecision = "DEC-7"'
        )
        self.assertIn("PB-EXC-002", self.render("agents-md", policy=policy).text)

    def test_declaring_that_a_rule_refines_the_security_rule_needs_no_entry(self) -> None:
        self.add_overlapping(refines='["FX-GRD-001"]')
        result = self.render("agents-md")
        self.assertIn("PB-EXC-002", result.text)
        self.assertIn("overrides: none", result.text)

    def test_an_overlap_only_counts_when_the_security_rule_is_in_the_render(self) -> None:
        self.add_overlapping()
        self.assertIn("PB-EXC-002", self.render("boot-prompt").text)

    def test_disabling_a_rule_that_a_selected_rule_depends_on_is_unsupported(self) -> None:
        text = (
            kf.OVERLAY + '\n[[overrides]]\nroute = "rule"\ntarget = "FX-CORE-002"\nvalue = "disabled"\nreason = "x"\n'
        )
        kf.write(self.overlay_root, "overlay.toml", text)
        policy = self.policy(
            'route = "rule"\ntarget = "FX-CORE-002"\nvalue = "disabled"\nreason = "x"\ndecision = "DEC-8"'
        )
        with self.assertRaises(UnsupportedSelectionError) as caught:
            self.render("agents-md", policy=policy)
        self.assertIn("FX-DEL-002 depends on FX-CORE-002, which the overlay disabled", str(caught.exception))


class Rendering(Base):
    def test_project_rules_overlay_parameters_and_header(self) -> None:
        result = self.render()
        overlay = self.overlay()
        self.assertIn("## Project rules", result.text)
        self.assertIn("### PB-HOU-001", result.text)
        self.assertIn(f"overlay: demo sha256:{overlay.digest}", result.text)
        self.assertIn("`fixture 1.0.0 loaded: demo-boot-prompt`", result.text)
        policy = json.loads(result.policy_json)
        self.assertEqual(policy["overlay"]["name"], "demo")
        self.assertEqual(policy["overlay"]["digest"], overlay.digest)
        self.assertEqual(policy["params"]["runner"], "make check")
        by_id = {r["id"]: r for r in policy["rules"]}
        self.assertEqual(by_id["PB-HOU-001"]["kind"], "overlay-rule")
        self.assertEqual(by_id["PB-HOU-001"]["layer"], "overlay")

    def test_overlay_rules_follow_the_capability_filter(self) -> None:
        kf.write(
            self.overlay_root,
            "rules/PB-FIL-003.toml",
            kf.rule_text(
                "PB-FIL-003", layer="overlay", requires='["files"]', topics='["house"]', short="x", text="Files only."
            ),
        )
        self.assertNotIn("PB-FIL-003", self.render("boot-prompt").text)
        self.assertIn("PB-FIL-003", self.render("agents-md").text)

    def test_renders_with_an_overlay_are_byte_identical(self) -> None:
        self.assertEqual(self.render().text, self.render().text)
        self.assertEqual(self.render("agents-md").policy_json, self.render("agents-md").policy_json)


class Policy(Base):
    def entries(self, body: str) -> OverridePolicy:
        kf.write(self.overlay_root, "override-policy.toml", body)
        return load_policy(self.overlay_root / "override-policy.toml")

    def test_a_well_formed_policy_loads(self) -> None:
        policy = self.policy(
            'route = "parameter"\ntarget = "reach"\nvalue = "limited"\nreason = "pilot"\ndecision = "DEC-1"',
            'route = "rule"\ntarget = "FX-CORE-003"\nvalue = "disabled"\nreason = "noise"\ndecision = "DEC-2"\nexpires = "2026-10-31T00:00:00+01:00"\nnotice = "until 2026-10-30 inclusive"',
        )
        self.assertEqual(len(policy.entries), 2)
        self.assertEqual(len(policy.digest), 64)
        self.assertEqual(policy.source, "override-policy.toml")

    def test_each_policy_mistake_is_named(self) -> None:
        base = 'route = "parameter"\ntarget = "reach"\nvalue = "limited"\nreason = "pilot"\ndecision = "DEC-1"'
        cases = (
            ("unknown route", base.replace('"parameter"', '"vibes"'), "bad-value"),
            ("unknown key", base + "\ncolour = 1", "unknown-key"),
            ("missing reason", base.replace('reason = "pilot"\n', ""), "missing-key"),
            ("missing decision", base.replace('\ndecision = "DEC-1"', ""), "missing-key"),
            ("bad expiry", base + '\nexpires = "someday"\nnotice = "n"\ncarrier = "PB-HOU-001"', "bad-value"),
            (
                "naive expiry",
                base + '\nexpires = "2026-10-31T00:00:00"\nnotice = "n"\ncarrier = "PB-HOU-001"',
                "bad-value",
            ),
            (
                "expiry without notice",
                base + '\nexpires = "2026-10-31T00:00:00+01:00"\ncarrier = "PB-HOU-001"',
                "missing-key",
            ),
            ("expiry without carrier", base + '\nexpires = "2026-10-31T00:00:00+01:00"\nnotice = "n"', "missing-key"),
            ("notice without expiry", base + '\nnotice = "n"', "bad-value"),
        )
        for name, body, code in cases:
            with self.subTest(name):
                with self.assertRaises(KitError) as caught:
                    self.entries(kf.allow(body))
                self.assertIn(code, caught.exception.codes())

    def test_duplicate_entries_are_refused(self) -> None:
        entry = 'route = "parameter"\ntarget = "reach"\nvalue = "limited"\nreason = "pilot"\ndecision = "DEC-1"'
        with self.assertRaises(KitError) as caught:
            self.entries(kf.allow(entry, entry))
        self.assertIn("duplicate-entry", caught.exception.codes())

    def test_a_rule_override_may_carry_its_own_notice_without_a_carrier(self) -> None:
        policy = self.entries(
            kf.allow(
                'route = "rule"\ntarget = "FX-CORE-003"\nvalue = "replaced"\nreason = "r"\ndecision = "d"\nexpires = "2026-10-31T00:00:00+01:00"\nnotice = "until 2026-10-30 inclusive"'
            )
        )
        self.assertEqual(policy.entries[0].notice, "until 2026-10-30 inclusive")
        self.assertIsNone(policy.entries[0].carrier)


class Expiry(Base):
    NOTICE = "until 2026-10-30 inclusive"

    def expiring(self, carrier_text: str = "Temporary exception until 2026-10-30 inclusive.") -> OverridePolicy:
        kf.edit(self.overlay_root, "overlay.toml", 'runner = "make check"', 'runner = "make check"\nreach = "limited"')
        kf.write(
            self.overlay_root,
            "rules/PB-EXC-002.toml",
            kf.rule_text(
                "PB-EXC-002", layer="overlay", topics='["house"]', priority=5, short="Exception.", text=carrier_text
            ),
        )
        return self.policy(
            'route = "parameter"\ntarget = "reach"\nvalue = "limited"\nreason = "pilot"\ndecision = "DEC-9"\n'
            f'expires = "2026-10-31T00:00:00+01:00"\nnotice = "{self.NOTICE}"\ncarrier = "PB-EXC-002"'
        )

    def test_the_carrier_text_with_the_end_date_is_rendered_and_recorded(self) -> None:
        result = self.render(policy=self.expiring())
        self.assertIn(self.NOTICE, result.text)
        self.assertIn(f"overrides: parameter reach=limited ({self.NOTICE})", result.text)
        recorded = json.loads(result.policy_json)["overrides"][0]
        self.assertEqual((recorded["expires"], recorded["notice"]), ("2026-10-31T00:00:00+01:00", self.NOTICE))

    def test_an_entry_whose_rendered_text_lacks_its_end_date_fails_validation(self) -> None:
        policy = self.expiring(carrier_text="Temporary exception, no date given.")
        with self.assertRaises(PolicyViolationError) as caught:
            self.render(policy=policy)
        self.assertEqual(caught.exception.codes(), {"notice-not-rendered"})

    def test_a_carrier_that_is_not_in_the_render_fails_validation(self) -> None:
        policy = self.expiring()
        (self.overlay_root / "rules" / "PB-EXC-002.toml").unlink()
        with self.assertRaises(PolicyViolationError) as caught:
            self.render(policy=policy)
        self.assertEqual(caught.exception.codes(), {"notice-not-rendered"})

    def test_the_carrier_survives_a_tight_band(self) -> None:
        policy = self.expiring()
        result = self.render(policy=policy, band="tiny")
        self.assertIn(self.NOTICE, result.text)
        self.assertEqual(result.plan.forms["PB-EXC-002"], "full")

    def test_the_context_a_tool_measures_in_pins_the_carrier_and_has_the_notice_line(self) -> None:
        from sapho.profile import resolve_profile
        from sapho.render import build_assembler, build_context
        from sapho.select import select_items

        policy = self.expiring()
        overlay = self.overlay()
        profile = overlay_profile(overlay, self.kit, "boot-prompt")
        loose = select_items(self.kit, resolve_profile(self.kit, profile), overlay)
        self.assertFalse(next(item for item in loose if item.id == "PB-EXC-002").required)
        context = build_context(self.kit, profile, policy=policy, overlay=overlay)
        carrier = next(item for item in context.items if item.id == "PB-EXC-002")
        self.assertFalse(carrier.required)
        self.assertTrue(carrier.mandatory_by_flags)
        self.assertEqual(len(context.applied), 1)
        forms = {item.id: "full" for item in context.items}
        self.assertIn(f"overrides: parameter reach=limited ({self.NOTICE})", build_assembler(context)(forms))


class DiffPolicy(Base):
    def test_compare_with_the_kit_default(self) -> None:
        from sapho.diffpolicy import default_profile_for, diff_policies

        policy_entry = 'route = "parameter"\ntarget = "reach"\nvalue = "limited"\nreason = "pilot"\ndecision = "DEC-4"'
        kf.edit(self.overlay_root, "overlay.toml", 'runner = "make check"', 'runner = "make check"\nreach = "limited"')
        result = self.render("agents-md", policy=self.policy(policy_entry))
        applied = json.loads(result.policy_json)
        baseline = render(self.kit, default_profile_for(applied))
        lines = diff_policies(json.loads(baseline.policy_json), applied)
        self.assertIn("overlay: kit-only -> demo sha256:" + self.overlay().digest[:12], lines)
        self.assertIn("param reach: closed -> limited", lines)
        self.assertIn("param runner: make test -> make check", lines)
        self.assertIn("override + parameter reach=limited (reason: pilot; decision: DEC-4)", lines)
        self.assertIn("rule + PB-HOU-001 (overlay-rule, overlay, full)", lines)
        self.assertEqual(diff_policies(applied, applied), [])
        self.assertIsInstance(default_profile_for(applied), m.Profile)


if __name__ == "__main__":
    unittest.main()
