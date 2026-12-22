"""Rendering: layout, selection by capability, parameters, determinism, the effective policy and every target."""

from __future__ import annotations

import json
import tempfile
import tomllib
import unittest
from dataclasses import replace
from pathlib import Path

import kitfactory as kf
from sapho import model as m
from sapho import render as render_module
from sapho import select as select_module
from sapho.errors import Issue, KitError, UnsupportedBandError, UnsupportedSelectionError
from sapho.estimate import estimate_tokens
from sapho.loader import load_kit
from sapho.overlay import load_overlay, overlay_profile
from sapho.profile import parse_profile, resolve_profile
from sapho.render import POLICY_FILENAME, RenderContext, build_assembler, build_context, render, write_result
from sapho.select import select_items
from sapho.size import FORM_FULL, mandatory_ids, mandatory_size

ALL = ("text", "files", "vcs", "tools")


def profile(**kw: object) -> m.Profile:
    values: dict[str, object] = {"name": "p", "capabilities": ("text",), "target": "boot-prompt", "band": "standard"}
    values.update(kw)
    return m.Profile(**values)  # type: ignore[arg-type]


class Fixture(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = kf.make_kit(Path(self._tmp.name) / "kit")

    def kit(self) -> m.Kit:
        return load_kit(self.root)

    def render(self, **kw: object):  # noqa: ANN201
        return render(self.kit(), profile(**kw))


class Layout(Fixture):
    def test_boot_prompt_structure_in_a_text_only_chat(self) -> None:
        result = self.render()
        text = result.text
        self.assertTrue(text.startswith("<!-- sapho render\n"))
        for needle in (
            "# Session rules",
            "## Authority",
            "### FX-CORE-001",
            "## Rules",
            "### FX-CORE-002",
            "### FX-CORE-003",
            "## Commands",
            "### FX-CMD-PING !ping",
            "Reply with the single word pong.",
            "## Acknowledgement",
            "`fixture 1.0.0 loaded: p`",
        ):
            self.assertIn(needle, text)
        for absent in ("FX-DEL-001", "FX-GRD-001", "Adapters", "the name of the working folder"):
            self.assertNotIn(absent, text)
        self.assertLess(text.index("FX-CORE-001"), text.index("FX-CORE-002"))

    def test_capabilities_select_rules_modules_and_command_forms(self) -> None:
        text = self.render(capabilities=ALL).text
        for needle in ("FX-DEL-001", "FX-DEL-002", "FX-GRD-001", "FX-TRK-001", "the name of the working folder"):
            self.assertIn(needle, text)
        self.assertNotIn("Reply with the single word pong.", text)

    def test_explicit_module_and_command_lists(self) -> None:
        text = self.render(capabilities=ALL, modules=("delivery", "guard"), commands=()).text
        self.assertIn("FX-DEL-001", text)
        self.assertNotIn("FX-TRK-001", text)
        self.assertNotIn("!ping", text)

    def test_model_and_harness_adapters_are_rendered(self) -> None:
        text = self.render(model="alpha", harness="h1", capabilities=ALL).text
        self.assertIn("### FX-ADP-ALPHA", text)
        self.assertIn("### FX-HRN-H1", text.replace("### FX-ADP-ALPHA", ""))
        self.assertIn("model alpha; harness h1", text)

    def test_parameters_are_substituted_into_text_and_short_form(self) -> None:
        self.assertIn("Run make test before", self.render(capabilities=ALL).text)
        self.assertIn("Run make check before", self.render(capabilities=ALL, params={"runner": "make check"}).text)

    def test_header_names_kit_budget_and_estimator(self) -> None:
        kit = self.kit()
        result = render(kit, profile())
        header = result.text.split("-->")[0]
        self.assertIn(f"source: sha256:{kit.digest}", header)
        self.assertIn("overlay: kit-only", header)
        self.assertIn("budget: 1600 tokens (band standard, floor 3200, fraction 0.5); packet ", header)
        self.assertIn("estimator: words-x1.35", header)
        self.assertIn("dropped: none", header)
        self.assertEqual(result.plan.tokens, estimate_tokens(result.text))

    def test_header_states_the_capability_baseline_or_that_there_is_none(self) -> None:
        bare = self.render().text.split("-->")[0]
        self.assertIn("capability baseline: none\n", bare)
        with_harness = self.render(harness="h1", capabilities=ALL)
        self.assertIn("capability baseline: harness declares files,text,tools,vcs", with_harness.text.split("-->")[0])
        policy = json.loads(with_harness.policy_json)["profile"]
        self.assertEqual(policy["capability_baseline"], ["files", "text", "tools", "vcs"])
        self.assertIsNone(json.loads(self.render().policy_json)["profile"]["capability_baseline"])

    def test_a_module_applies_through_the_rules_the_profile_can_use(self) -> None:
        # The tracking module declares text and tools; its rule needs only text, so a text-only profile gets that rule.
        # This is how the renderer reads "modules whose requires the profile meets" (implementation log, decision 1).
        text_only = self.render(capabilities=("text",), modules=("tracking",)).text
        self.assertIn("FX-TRK-001", text_only)
        self.assertNotIn("FX-DEL-001", self.render(capabilities=("text",), modules=("tracking",)).text)

    def test_window_selects_the_band(self) -> None:
        result = self.render(band=None, window_tokens=5000)
        self.assertEqual(result.resolved.band, "standard")


class MinimumWindow(Fixture):
    """A band or window that cannot hold the security and required rules is rejected, and the error says which window can.

    The operator's decision of 2026-10-05 (the log's decision 76): a render for a window below the smallest band that
    holds them fails with the minimum window and the size of the mandatory rules, and never produces a truncated packet.
    """

    def heavy_kit(self) -> m.Kit:
        """The fixture kit plus a required rule of 500 words (675 estimated tokens): the tiny budget (240) and the small
        budget (400) cannot hold it, the standard budget (1,600) can."""
        kf.write(
            self.root,
            "rules/core/FX-CORE-009.toml",
            kf.rule_text("FX-CORE-009", required=True, text=" ".join(f"w{i}" for i in range(500))),
        )
        return load_kit(self.root)

    def rejected(self, kit: m.Kit, **kw: object) -> UnsupportedBandError:
        with self.assertRaises(UnsupportedBandError) as caught:
            render(kit, profile(**kw))
        return caught.exception

    def test_a_band_that_is_too_small_names_the_minimum_window_and_the_mandatory_size(self) -> None:
        kit = self.heavy_kit()
        error = self.rejected(kit, band="tiny")
        self.assertGreater(error.required, error.budget)
        self.assertEqual((error.minimum_band, error.minimum_window), ("standard", 3200))
        self.assertIn(f"need {error.required} tokens", str(error))
        self.assertIn("the minimum window is 3200 tokens (band standard)", str(error))
        self.assertIsNone(error.window)

    def test_a_window_between_two_bands_is_rejected_like_the_band_it_maps_to(self) -> None:
        kit = self.heavy_kit()
        by_band, by_window = self.rejected(kit, band="small"), self.rejected(kit, band=None, window_tokens=1000)
        self.assertEqual(
            (by_window.band, by_window.required, by_window.budget, by_window.minimum_window),
            (by_band.band, by_band.required, by_band.budget, by_band.minimum_window),
        )

    def test_a_window_below_every_band_is_rejected_with_the_same_error(self) -> None:
        kit = self.heavy_kit()
        error = self.rejected(kit, band=None, window_tokens=10)
        self.assertEqual((error.window, error.minimum_band, error.minimum_window), (10, "standard", 3200))
        self.assertIn("a window of 10 tokens is unsupported", str(error))
        self.assertIn("the minimum window is 3200 tokens (band standard)", str(error))

    def test_a_window_below_every_band_is_rejected_even_when_the_rules_would_fit_its_budget(self) -> None:
        """The fixture's own security and required rules are below the budget of a 470-token window (235 tokens),
        and a window below the smallest band is still unsupported: it is never rendered into a fraction of itself."""
        error = self.rejected(self.kit(), band=None, window_tokens=470)
        self.assertEqual((error.window, error.minimum_window), (470, 480))
        self.assertLess(error.required, error.budget)

    def test_the_window_that_reaches_the_minimum_renders(self) -> None:
        kit = self.heavy_kit()
        self.assertEqual(render(kit, profile(band=None, window_tokens=3200)).resolved.band, "standard")
        self.rejected(kit, band=None, window_tokens=3199)

    def test_no_band_that_holds_the_rules_is_said_plainly(self) -> None:
        kf.write(
            self.root,
            "rules/core/FX-CORE-009.toml",
            kf.rule_text("FX-CORE-009", required=True, text=" ".join(f"w{i}" for i in range(20000))),
        )
        error = self.rejected(load_kit(self.root), band="large")
        self.assertIsNone(error.minimum_window)
        self.assertIn("no band of this kit holds them", str(error))

    def test_a_limit_in_bytes_does_not_name_a_window(self) -> None:
        """The byte limit of a harness is not a window: the error keeps its old form."""
        kit = self.kit()
        with self.assertRaises(UnsupportedBandError) as caught:
            render(kit, profile(max_bytes=40))
        self.assertEqual(caught.exception.unit, "bytes")
        self.assertNotIn("minimum window", str(caught.exception))


class Determinism(Fixture):
    def test_repeated_renders_are_byte_identical(self) -> None:
        first = self.render(capabilities=ALL, model="alpha", harness="h1")
        second = self.render(capabilities=ALL, model="alpha", harness="h1")
        self.assertEqual(first.text, second.text)
        self.assertEqual(first.policy_json, second.policy_json)

    def test_independent_checkouts_render_the_same_bytes(self) -> None:
        other = kf.make_kit(Path(self._tmp.name) / "elsewhere" / "copy")
        first = self.render(capabilities=ALL)
        second = render(load_kit(other), profile(capabilities=ALL))
        self.assertEqual(first.text, second.text)
        self.assertEqual(first.policy_json, second.policy_json)
        self.assertNotIn(self._tmp.name, first.text + first.policy_json)

    def test_output_has_no_timestamp_shaped_content(self) -> None:
        import re

        result = self.render(capabilities=ALL)
        self.assertIsNone(re.search(r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}", result.text + result.policy_json))


class EffectivePolicy(Fixture):
    def test_policy_records_every_item_form_and_digest(self) -> None:
        result = self.render(capabilities=ALL, model="alpha")
        policy = json.loads(result.policy_json)
        self.assertEqual(policy["schema"], 1)
        self.assertEqual(policy["kit"]["digest"], self.kit().digest)
        self.assertEqual(policy["overrides"], [])
        self.assertIsNone(policy["overlay"])
        ids = [item["id"] for item in policy["rules"]]
        self.assertEqual(ids, sorted(ids))
        self.assertIn("FX-CMD-PING", ids)
        by_id = {item["id"]: item for item in policy["rules"]}
        self.assertEqual(by_id["FX-CORE-001"]["form"], "full")
        self.assertTrue(by_id["FX-CORE-001"]["security"])
        self.assertEqual(len(by_id["FX-CORE-002"]["digest"]), 64)
        self.assertEqual(policy["profile"]["target"], "boot-prompt")
        self.assertEqual(policy["params"]["runner"], "make test")
        self.assertEqual(policy["packet"]["tokens"], result.plan.tokens)

    def test_parameter_values_change_the_item_digest(self) -> None:
        one = json.loads(self.render(capabilities=ALL).policy_json)
        two = json.loads(self.render(capabilities=ALL, params={"runner": "make check"}).policy_json)
        digest = {i["id"]: i["digest"] for i in one["rules"]}
        digest2 = {i["id"]: i["digest"] for i in two["rules"]}
        self.assertNotEqual(digest["FX-DEL-001"], digest2["FX-DEL-001"])
        self.assertEqual(digest["FX-CORE-002"], digest2["FX-CORE-002"])

    def test_write_result_writes_target_and_policy(self) -> None:
        result = self.render()
        out = Path(self._tmp.name) / "out"
        written = write_result(result, out)
        self.assertEqual({p.name for p in written}, {"boot-prompt.md", POLICY_FILENAME})
        self.assertEqual((out / "boot-prompt.md").read_text(encoding="utf-8"), result.text)


class Targets(Fixture):
    def test_system_prompt_is_plain_text(self) -> None:
        result = self.render(target="system-prompt")
        self.assertEqual(result.filename, "system-prompt.txt")
        self.assertFalse(result.text.startswith("<!--"))
        self.assertTrue(result.text.startswith("sapho render\n"))
        self.assertNotIn("# ", result.text)
        self.assertIn("SESSION RULES", result.text)
        self.assertIn("ACKNOWLEDGEMENT", result.text)
        self.assertIn("fixture 1.0.0 loaded: p", result.text)

    def test_harness_targets_use_the_harness_file_name(self) -> None:
        result = self.render(target="agents-md", capabilities=ALL)
        self.assertEqual(result.filename, "AGENTS.md")
        self.assertEqual(result.resolved.harness.name if result.resolved.harness else None, "h1")
        self.assertEqual(self.render(target="claude-md", capabilities=ALL).filename, "CLAUDE.md")

    def test_noninjectable_reference_ignores_implicit_harness_read_cap(self) -> None:
        kf.edit(self.root, "adapters/harnesses/FX-HRN-H1.toml", "max_bytes = 32768", "max_bytes = 100")
        reference = self.render(target="full-reference", harness="h1", band=None, capabilities=ALL)
        self.assertGreater(len(reference.text.encode()), 100)
        self.assertIsNone(reference.resolved.harness_limit)
        self.assertIsNone(reference.resolved.byte_limit)
        enough = len(reference.text.encode()) + 500
        capped = self.render(target="full-reference", harness="h1", band=None, capabilities=ALL, max_bytes=enough)
        self.assertEqual(capped.resolved.byte_limit, enough)
        with self.assertRaises((KitError, UnsupportedBandError)):
            self.render(target="full-reference", harness="h1", band=None, max_bytes=100, capabilities=ALL)
        with self.assertRaises(UnsupportedBandError):
            self.render(target="agents-md", capabilities=ALL)

    def test_full_reference_is_an_unbudgeted_archive_with_an_index(self) -> None:
        result = self.render(target="full-reference", band=None, capabilities=ALL, model="alpha")
        self.assertIsNone(result.resolved.budget_tokens)
        self.assertIn("budget: none (archive, not an injectable packet)", result.text)
        self.assertIn("| ID | Kind | Layer | Flags | Title |", result.text)
        self.assertIn("### FX-CORE-002 Fixture rule FX-CORE-002", result.text)
        self.assertNotIn("Acknowledgement", result.text)
        self.assertEqual(result.plan.ids("dropped"), ())


class AcknowledgementModes(Fixture):
    """Fixture manifests cover legacy fallback and both declared modes independently of shipped defaults."""

    TARGETS = ("boot-prompt", "system-prompt", "claude-md", "agents-md", "full-reference")

    def declare_mode(self, *, default: str = "ack-only", values: tuple[str, ...] = ()) -> None:
        declaration = (
            "\n[params.acknowledgement_mode]\n"
            f"default = {json.dumps(default)}\n"
            f"values = {json.dumps(values)}\n"
            'description = "First reply acknowledgement behavior."\n'
        )
        kf.write(self.root, "sapho.toml", kf.MANIFEST + declaration)

    def render_target(self, target: str, **kw: object) -> render_module.RenderResult:
        return self.render(
            target=target, band=None if target == "full-reference" else "standard", capabilities=ALL, **kw
        )

    def test_missing_mode_keeps_the_exact_legacy_appendix(self) -> None:
        for target in self.TARGETS:
            with self.subTest(target=target):
                result = self.render_target(target)
                self.assertNotIn("acknowledgement_mode", json.loads(result.policy_json)["params"])
                if target == "full-reference":
                    self.assertNotIn("Acknowledgement", result.text)
                else:
                    line = "fixture 1.0.0 loaded: p"
                    if target != "system-prompt":
                        line = f"`{line}`"
                    self.assertTrue(
                        result.text.endswith(
                            f"Reply to your first message with exactly this line: {line}\n\n"
                            "Only that line, in one final message.\n"
                        )
                    )

    def test_explicit_ack_only_matches_the_declared_legacy_default_byte_for_byte(self) -> None:
        self.declare_mode(values=("ack-only", "ack-and-answer"))
        for target in self.TARGETS:
            with self.subTest(target=target):
                default = self.render_target(target)
                explicit = self.render_target(target, params={"acknowledgement_mode": "ack-only"})
                self.assertEqual(default.files(), explicit.files())
                if target != "full-reference":
                    self.assertIn("Reply to your first message with exactly this line:", explicit.text)
                    self.assertIn("Only that line, in one final message.", explicit.text)

    def test_ack_and_answer_selects_reviewed_wording_and_is_deterministic_and_budgeted(self) -> None:
        self.declare_mode(default="ack-and-answer", values=("ack-only", "ack-and-answer"))
        for target in self.TARGETS:
            with self.subTest(target=target):
                params = {"acknowledgement_mode": "ack-and-answer"}
                result = self.render_target(target, params=params)
                self.assertEqual(json.loads(result.policy_json)["params"]["acknowledgement_mode"], "ack-and-answer")
                self.assertEqual(result.files(), self.render_target(target, params=params).files())
                self.assertEqual(result.files(), self.render_target(target).files())
                self.assertEqual(result.plan.tokens, estimate_tokens(result.text))
                self.assertEqual(result.plan.bytes, len(result.text.encode("utf-8")))
                self.assertNotIn("Only that line, in one final message.", result.text)
                self.assertNotIn("Reply to your first message with exactly this line:", result.text)
                if target == "full-reference":
                    self.assertNotIn("Acknowledgement", result.text)
                    self.assertNotIn("First reply: include this exact line:", result.text)
                    self.assertNotIn("Also answer the user's request in that reply.", result.text)
                else:
                    line = "fixture 1.0.0 loaded: p"
                    if target != "system-prompt":
                        line = f"`{line}`"
                    self.assertTrue(
                        result.text.endswith(
                            f"First reply: include this exact line: {line}\n\n"
                            "Also answer the user's request in that reply.\n"
                        )
                    )

    def test_invalid_profile_mode_uses_existing_parameter_validation(self) -> None:
        self.declare_mode(values=("ack-only", "ack-and-answer"))
        with self.assertRaises(KitError) as caught:
            self.render(params={"acknowledgement_mode": "invalid"})
        self.assertIn("bad-param-value", caught.exception.codes())
        self.assertIn("'acknowledgement_mode' must be one of ack-only, ack-and-answer", str(caught.exception))

    def test_invalid_resolved_mode_is_rejected_even_with_a_permissive_manifest(self) -> None:
        for default in ("ack-only", "invalid"):
            self.declare_mode(default=default)
            for target in self.TARGETS:
                with self.subTest(default=default, target=target):
                    with self.assertRaises(KitError) as caught:
                        params = {} if default == "invalid" else {"acknowledgement_mode": "invalid"}
                        self.render_target(target, params=params)
                    self.assertIn("bad-param-value", caught.exception.codes())
                    self.assertIn(
                        "'acknowledgement_mode' must be one of ack-only, ack-and-answer", str(caught.exception)
                    )


class ClassMarkers(Fixture):
    """Design-gap fix (the log's decision 79): the authority rule treats a security or required rule differently from any
    other, so the packet has to say which rules those are. A heading carries [security] or [required], and the
    Authority section has a legend that ties the markers to the authority rule's terms."""

    TARGETS = (
        ("boot-prompt", {"capabilities": ALL}),
        ("system-prompt", {"capabilities": ALL}),
        ("claude-md", {"capabilities": ALL}),
        ("agents-md", {"capabilities": ALL}),
        ("full-reference", {"band": None, "capabilities": ALL, "model": "alpha"}),
    )

    def heading_lines(self, text: str) -> dict[str, str]:
        """Each rule's heading line, by the ID it starts with (markdown headings lose their hashes)."""
        found: dict[str, str] = {}
        for line in text.splitlines():
            bare = line.lstrip("# ").strip()
            first = bare.split(" ", 1)[0]
            if first.startswith("FX-"):
                found.setdefault(first, bare)
        return found

    def test_a_security_rule_is_marked_security_a_required_rule_required_and_another_rule_not_at_all(self) -> None:
        text = self.render(capabilities=ALL).text
        self.assertIn("### FX-CORE-001 [security]", text)
        self.assertIn("### FX-GRD-001 [security]", text)
        self.assertIn("### FX-CORE-002 [required]", text)
        self.assertIn("\n### FX-CORE-003\n", text)

    def test_exact_ack_wait_is_injectable_only_and_budgeted(self) -> None:
        for target, kw in self.TARGETS:
            with self.subTest(target):
                result = self.render(target=target, **kw)
                if target == "full-reference":
                    self.assertNotIn(render_module.ACK_WAIT, result.text)
                else:
                    self.assertIn(render_module.ACK_WAIT, result.text)
                    self.assertEqual(result.plan.tokens, estimate_tokens(result.text))
                    self.assertEqual(result.text, self.render(target=target, **kw).text)

    def test_first_response_acknowledges_without_suppressing_the_task(self) -> None:
        kf.write(
            self.root,
            "sapho.toml",
            kf.MANIFEST + "\n[params.acknowledgement_mode]\n"
            'values = ["ack-only", "ack-and-answer"]\n'
            'default = "ack-and-answer"\n'
            'description = "First reply acknowledgement behavior."\n',
        )
        for target, kw in self.TARGETS:
            with self.subTest(target):
                text = self.render(target=target, **kw).text
                self.assertNotIn("Only that line, in one final message.", text)
                if target != "full-reference":
                    self.assertIn("First reply: include this exact line:", text)
                    self.assertIn("Also answer the user's request", text)
                    self.assertIn("in that reply.", text)

    def test_every_target_marks_the_same_rules_and_carries_the_legend_once_in_the_authority_section(self) -> None:
        marks = {
            "FX-CORE-001": "[security]",
            "FX-GRD-001": "[security]",
            "FX-CORE-002": "[required]",
            "FX-CORE-003": "",
        }
        for target, kw in self.TARGETS:
            with self.subTest(target):
                text = self.render(target=target, **kw).text
                headings = self.heading_lines(text)
                for rule_id, mark in marks.items():
                    self.assertEqual(
                        headings[rule_id].endswith(mark) if mark else "[" not in headings[rule_id],
                        True,
                        headings[rule_id],
                    )
                self.assertEqual(text.count(render_module.CLASS_LEGEND), 1)
                authority = text.index("AUTHORITY" if target == "system-prompt" else "## Authority")
                rules = text.index("RULES" if target == "system-prompt" else "## Rules", authority)
                self.assertTrue(authority < text.index(render_module.CLASS_LEGEND) < rules)

    def test_a_rule_in_a_small_band_keeps_its_marker(self) -> None:
        """Security and required rules are never shortened, and an optional rule has no marker to lose."""
        text = self.render(band="small", capabilities=ALL).text
        self.assertIn("### FX-CORE-002 [required]", text)
        self.assertIn("### FX-GRD-001 [security]", text)

    def test_the_markers_and_the_legend_count_in_the_mandatory_size(self) -> None:
        resolved = resolve_profile(self.kit(), profile())
        items = select_items(self.kit(), resolved, None)
        context = RenderContext(kit=self.kit(), resolved=resolved, items=items)
        text = build_assembler(context)({item_id: FORM_FULL for item_id in mandatory_ids(items)})
        self.assertIn("[security]", text)
        self.assertIn(render_module.CLASS_LEGEND, text)
        bare = text.replace(render_module.CLASS_LEGEND, "").replace(" [security]", "").replace(" [required]", "")
        added = estimate_tokens(text) - estimate_tokens(bare)
        self.assertGreaterEqual(added, estimate_tokens(render_module.CLASS_LEGEND))
        self.assertEqual(mandatory_size(items, build_assembler(context))[0], estimate_tokens(text))

    def test_a_command_or_adapter_that_is_required_is_marked_too(self) -> None:
        item = next(i for i in self.packet_items() if i.kind == "rule" and i.required and not i.security)
        self.assertEqual(render_module._marker(item), " [required]")
        self.assertEqual(render_module._marker(replace(item, required=False)), "")
        self.assertEqual(render_module._marker(replace(item, security=True)), " [security]")

    def packet_items(self) -> tuple[select_module.Item, ...]:
        resolved = resolve_profile(self.kit(), profile())
        return select_items(self.kit(), resolved, None)


class ProfileValidation(Fixture):
    def findings(self, **kw: object) -> set[str]:
        with self.assertRaises(KitError) as caught:
            self.render(**kw)
        return set(caught.exception.codes())

    def test_each_profile_mistake_is_named(self) -> None:
        cases = {
            "unknown-target": {"target": "nowhere"},
            "unknown-capability": {"capabilities": ("text", "psychic")},
            "text-required": {"capabilities": ("files",)},
            "unknown-model": {"model": "omega"},
            "unknown-harness": {"harness": "h9"},
            "unknown-module": {"modules": ("ghost",)},
            "unknown-command": {"commands": ("nope",)},
            "unknown-param": {"params": {"ghost": "x"}},
            "bad-param-value": {"params": {"reach": "ajar"}},
            "unknown-band": {"band": "huge"},
            "no-band": {"band": None},
            "harness-target-mismatch": {"target": "claude-md", "harness": "h1"},
            "capability-exceeds-harness": {"harness": "h1", "capabilities": ("text", "network")},
            "bad-value": {"lossless": True, "no_drop": True},
        }
        for code, kw in cases.items():
            with self.subTest(code):
                self.assertIn(code, self.findings(**kw))


class Completeness(Fixture):
    BASE = 'name = "p"\ntarget = "boot-prompt"\ncapabilities = ["text"]\nband = "standard"\n'

    @staticmethod
    def parse(body: str) -> m.Profile:
        issues: list[Issue] = []
        profile = parse_profile(tomllib.loads(body), "p.toml", issues)
        if profile is None:
            raise KitError(issues)
        return profile

    def test_the_completeness_key_selects_the_mode(self) -> None:
        self.assertEqual(self.parse(self.BASE).lossless, False)
        self.assertEqual(self.parse(self.BASE + 'completeness = "best-effort"\n').no_drop, False)
        no_drop = self.parse(self.BASE + 'completeness = "no-drop"\n')
        self.assertEqual((no_drop.lossless, no_drop.no_drop), (False, True))
        lossless = self.parse(self.BASE + 'completeness = "lossless"\n')
        self.assertEqual((lossless.lossless, lossless.no_drop), (True, False))
        self.assertTrue(self.parse(self.BASE + "lossless = true\n").lossless)

    def test_contradictory_or_unknown_modes_are_findings(self) -> None:
        for extra in (
            'completeness = "sometimes"\n',
            'lossless = true\ncompleteness = "no-drop"\n',
            'lossless = true\ncompleteness = "best-effort"\n',
        ):
            with self.subTest(extra), self.assertRaises(KitError) as caught:
                self.parse(self.BASE + extra)
            self.assertIn("bad-value", caught.exception.codes())

    def test_the_mode_reaches_the_header_and_the_policy(self) -> None:
        no_drop = render(self.kit(), profile(band="large", no_drop=True))
        self.assertIn("completeness: no-drop", no_drop.text.split("-->")[0])
        self.assertEqual(json.loads(no_drop.policy_json)["profile"]["completeness"], "no-drop")
        default = render(self.kit(), profile(band="large"))
        self.assertIn("completeness: best-effort", default.text.split("-->")[0])
        self.assertEqual(json.loads(default.policy_json)["profile"]["completeness"], "best-effort")

    def test_an_overlay_target_can_ask_for_no_drop(self) -> None:
        overlay_root = kf.make_overlay(Path(self._tmp.name) / "overlay")
        kf.edit(overlay_root, "overlay.toml", 'harness = "h1"', 'harness = "h1"\ncompleteness = "no-drop"')
        kit = self.kit()
        overlay = load_overlay(overlay_root, kit)
        self.assertTrue(overlay_profile(overlay, kit, "agents-md").no_drop)


class MeasuringContext(Fixture):
    def test_the_context_a_tool_builds_measures_the_packet_that_render_produces(self) -> None:
        for kw in ({"band": "large", "lossless": True}, {"band": "standard"}):
            with self.subTest(kw):
                kit, wanted = self.kit(), profile(**kw)
                context = build_context(kit, wanted)
                forms = {item.id: FORM_FULL for item in context.items}
                result = render(kit, wanted)
                self.assertEqual(context.items, result.context.items)
                self.assertEqual(context.applied, result.context.applied)
                if wanted.lossless:
                    self.assertEqual(build_assembler(context)(forms), result.text)


class Selection(Fixture):
    def test_a_command_without_a_form_for_the_profile_is_unsupported_when_asked_for(self) -> None:
        kf.write(
            self.root,
            "commands/FX-CMD-FILESONLY.toml",
            'id = "FX-CMD-FILESONLY"\nname = "!filesonly"\ntitle = "Files only"\ntopics = ["commands"]\n'
            'priority = 20\nsince = "1.0.0"\n\n[forms.files]\nrequires = ["text", "files"]\n'
            'short = "Files."\ntext = """\nWork with files.\n"""\n',
        )
        with self.assertRaises(UnsupportedSelectionError):
            self.render(commands=("filesonly",))
        self.assertNotIn("filesonly", self.render().text)

    def test_a_dependency_that_needs_a_missing_capability_is_unsupported(self) -> None:
        kf.edit(
            self.root,
            "rules/modules/delivery/FX-DEL-002.toml",
            'depends_on = ["FX-CORE-002"]',
            'depends_on = ["FX-GRD-001"]',
        )
        with self.assertRaises(UnsupportedSelectionError) as caught:
            self.render(capabilities=("text", "tools"))
        self.assertIn("FX-DEL-002 depends on FX-GRD-001", str(caught.exception))
        self.assertIn("FX-GRD-001", self.render(capabilities=ALL).text)

    def test_a_dependency_outside_the_selected_modules_is_pulled_in(self) -> None:
        kf.edit(
            self.root,
            "rules/modules/delivery/FX-DEL-002.toml",
            'depends_on = ["FX-CORE-002"]',
            'depends_on = ["FX-TRK-001"]',
        )
        text = self.render(capabilities=("text", "files", "tools"), modules=("delivery",)).text
        self.assertIn("FX-TRK-001", text)


if __name__ == "__main__":
    unittest.main()
