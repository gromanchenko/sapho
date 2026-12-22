"""Regression tests for the first fix loop of the 1.0.7 implementation review.

Each class names the finding it guards (K1 to K11 of the loop-1 kit list). Every test failed before its fix.
"""

from __future__ import annotations

import contextlib
import io
import json
import re
import tempfile
import unittest
from dataclasses import replace as dc_replace
from pathlib import Path
from typing import Any

import fakecodex
import kitfactory as kf
from sapho import model as m
from sapho.cli import main
from sapho.conformance.capture import HARNESS_DISPATCH, Capture, codex_start_count, raw_interpretation, read_captures
from sapho.conformance.native_session import PROCESS_PROOF
from sapho.conformance.packet import select_probes
from sapho.conformance.process import ProcessResult, process_metadata
from sapho.conformance.runner import run_trial
from sapho.conformance.trial import MODE_HARNESS, build_trial
from sapho.diffpolicy import diff_policies, load_policy_json
from sapho.errors import (
    KitError,
    LosslessViolationError,
    NoDropViolationError,
    PolicyViolationError,
    UnsupportedBandError,
    UnsupportedSelectionError,
)
from sapho.estimate import count_words, tokens_for_words
from sapho.loader import collect_kit, load_kit
from sapho.overlay import load_overlay, load_policy, overlay_profile
from sapho.overrides import OverridePolicy
from sapho.paths import default_kit_root
from sapho.render import RenderResult, build_assembler, build_context, render
from sapho.size import FORM_DROPPED, FORM_FULL, mandatory_ids, mandatory_size
from test_codex import HarnessFixture

ALL = ("text", "files", "vcs", "tools")
KIT = Path(__file__).resolve().parents[1]

GUARD_COMMAND = """\
id = "FX-CMD-GUARD"
name = "!guard"
title = "Guard"
security = true
required = true
topics = ["commands"]
priority = 90
since = "1.0.0"

[forms.files]
requires = ["text", "files"]
text = \"\"\"
Refuse any destructive command until the user names it.
\"\"\"
"""

TWO_FORMS = """\
id = "FX-CMD-TWIN"
name = "!twin"
title = "Twin"
topics = ["commands"]
priority = 60
since = "1.0.0"

[forms.{first}]
requires = {first_requires}
short = "{first} short."
text = \"\"\"
The {first} wording.
\"\"\"

[forms.{second}]
requires = {second_requires}
short = "{second} short."
text = \"\"\"
The {second} wording.
\"\"\"
"""


def profile(**kw: object) -> m.Profile:
    values: dict[str, object] = {"name": "p", "capabilities": ("text",), "target": "boot-prompt", "band": "standard"}
    values.update(kw)
    return m.Profile(**values)  # type: ignore[arg-type]


def run_cli(*argv: str) -> tuple[int, str]:
    out = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
        code = main(list(argv))
    return code, out.getvalue()


class Fixture(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmp = Path(self._tmp.name)
        self.root = kf.make_kit(self.tmp / "kit")

    def kit(self) -> m.Kit:
        return load_kit(self.root)

    def codes(self) -> set[str]:
        _, issues = collect_kit(self.root)
        return {issue.code for issue in issues}


class OverlayFixture(Fixture):
    def setUp(self) -> None:
        super().setUp()
        self.overlay_root = kf.make_overlay(self.tmp / "overlay")

    def policy(self, *entries: str) -> OverridePolicy:
        kf.write(self.overlay_root, "override-policy.toml", kf.allow(*entries))
        return load_policy(self.overlay_root / "override-policy.toml")

    def render_overlay(self, target: str, policy: OverridePolicy, **kw: object) -> RenderResult:
        kit = self.kit()
        overlay = load_overlay(self.overlay_root, kit)
        chosen = dc_replace(overlay_profile(overlay, kit, target), **kw)  # type: ignore[arg-type]
        return render(kit, chosen, policy=policy, overlay=overlay)


class ProtectedCommandWithoutForm(Fixture):
    """K1: an explicit command list never removes a security or required command the profile cannot carry."""

    def test_an_explicit_command_list_cannot_bypass_the_unsupported_check(self) -> None:
        kf.write(self.root, "commands/FX-CMD-GUARD.toml", GUARD_COMMAND)
        for commands in ((), ("ping",)):
            with self.subTest(commands=commands):
                with self.assertRaises(UnsupportedSelectionError) as caught:
                    render(self.kit(), profile(commands=commands))
                self.assertIn("!guard has no form", str(caught.exception))

    def test_a_profile_that_can_carry_it_still_needs_the_override(self) -> None:
        kf.write(self.root, "commands/FX-CMD-GUARD.toml", GUARD_COMMAND)
        with self.assertRaises(PolicyViolationError):
            render(self.kit(), profile(capabilities=ALL, commands=("ping",)))


class LintFileIdentity(unittest.TestCase):
    """K2: a named file keeps its tree-relative identity, and no link on its way from the tree is followed."""

    HOME = "/" + "Users"

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmp = Path(self._tmp.name)
        self.tree = self.tmp / "tree"
        self.tree.mkdir()

    def lint(self, *paths: Path) -> tuple[int, str]:
        return run_cli("lint", "--tree", str(self.tree), *(str(path) for path in paths))

    def exception(self, path: str, match: str, rule: str = "home-path") -> str:
        return f'[[exceptions]]\npath = "{path}"\nrule = "{rule}"\nmatch = "{match}"\nreason = "example"\n\n'

    def test_a_nested_file_takes_its_tree_relative_exception(self) -> None:
        nested = self.tree / "src" / "pkg" / "out.md"
        nested.parent.mkdir(parents=True)
        nested.write_text(f"See {self.HOME}/alice for details.\n", encoding="utf-8")
        (self.tree / "lint.toml").write_text(self.exception("src/pkg/out.md", f"{self.HOME}/alice"), encoding="utf-8")
        self.assertEqual(self.lint(nested), (0, "0 finding(s)\n"))

    def test_files_with_the_same_leaf_name_stay_apart(self) -> None:
        for name in ("a", "b"):
            (self.tree / name).mkdir()
            (self.tree / name / "out.md").write_text(f"See {self.HOME}/alice here.\n", encoding="utf-8")
        (self.tree / "lint.toml").write_text(self.exception("a/out.md", f"{self.HOME}/alice"), encoding="utf-8")
        code, out = self.lint(self.tree / "a" / "out.md", self.tree / "b" / "out.md")
        self.assertEqual(code, 1)
        self.assertIn("b/out.md", out)
        self.assertNotIn("a/out.md", out)
        self.assertIn("1 finding(s)", out)

    def test_a_file_under_a_linked_directory_is_not_read(self) -> None:
        elsewhere = self.tmp / "elsewhere"
        elsewhere.mkdir()
        (elsewhere / "secret.md").write_text("Mail someone@example.com.\n", encoding="utf-8")
        (self.tree / "linkdir").symlink_to(elsewhere, target_is_directory=True)
        code, out = self.lint(self.tree / "linkdir" / "secret.md")
        self.assertEqual(code, 1)
        self.assertIn("[symlink]", out)
        self.assertNotIn("someone@example.com", out)

    def test_a_linked_default_configuration_is_refused(self) -> None:
        render_file = self.tree / "out.md"
        render_file.write_text("Mail someone@example.com.\n", encoding="utf-8")
        outside = self.tmp / "lint.toml"
        outside.write_text(self.exception("out.md", "someone@example.com", "email-address"), encoding="utf-8")
        (self.tree / "lint.toml").symlink_to(outside)
        code, out = self.lint(render_file)
        self.assertNotEqual(code, 0)
        self.assertNotIn("0 finding(s)", out)

    def test_the_shipped_nested_exceptions_apply_in_file_mode(self) -> None:
        source = KIT / "src" / "sapho" / "conformance" / "claude_session.py"
        code, out = run_cli("lint", "--tree", str(KIT), str(source))
        self.assertEqual((code, out), (0, "0 finding(s)\n"))


class TranscriptProcessProof(unittest.TestCase):
    """K3: a transcript capture of a trial bound to the process proof cannot drop its process digests."""

    RAW = b"".join(
        json.dumps(row).encode() + b"\n"
        for row in (
            {"type": "item.completed", "item": {"id": "m", "type": "agent_message", "text": "done"}},
            {"type": "turn.completed", "usage": {"input_tokens": 1, "output_tokens": 1}},
        )
    )

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.out = Path(self._tmp.name)
        (self.out / "events").mkdir()
        (self.out / "start-count.json").write_text("1\n", encoding="utf-8")

    def write(self, name: str, content: bytes) -> None:
        path = self.out / "events" / name
        path.write_bytes(content)
        path.chmod(0o600)

    def capture(self, binding: dict[str, Any]) -> Capture:
        return Capture(
            "PRB-X-001",
            "probe",
            1,
            (),
            ("done",),
            "end_turn",
            "tools",
            binding={"events_file": "0001.jsonl", **binding},
            interpretation=raw_interpretation("codex-events", self.RAW),
        )

    def test_a_proof_bound_capture_without_its_digests_is_refused(self) -> None:
        result = ProcessResult(0, self.RAW, b"", None, 1.0)
        self.write("0001.jsonl", self.RAW)
        self.write("0001.process.json", process_metadata(result))
        endpoint = {"kind": "harness", "harness": "codex-cli", "phase_process_proof": PROCESS_PROOF}
        # The metadata changed after the run (a different duration); without digests it would still replay.
        self.write("0001.process.json", process_metadata(dc_replace(result, seconds=9.0)))
        with self.assertRaisesRegex(KitError, "process outcome contradicts"):
            codex_start_count(self.out, [self.capture({"endpoint": endpoint})])


class TranscriptProcessProofSettings(HarnessFixture):
    """K3: the trial endpoint of a Codex transcript harness names the process proof it binds."""

    def test_the_endpoint_records_the_proof_version(self) -> None:
        endpoint = self.config().settings(version="v", login="l", catalog={}, harness_input={})
        self.assertEqual(endpoint["phase_process_proof"], PROCESS_PROOF)


class MalformedPolicyArrays(Fixture):
    """K4: aliases and refines must be lists of strings, on both sides of a policy diff."""

    def test_null_scalar_and_non_string_members_are_findings(self) -> None:
        good = self.tmp / "good.json"
        good.write_text(render(self.kit(), profile()).policy_json, encoding="utf-8")
        complete = json.loads(good.read_text(encoding="utf-8"))
        first = complete["rules"][0]
        for key, value in (("aliases", None), ("aliases", 123), ("aliases", [1]), ("refines", [2]), ("refines", "X")):
            with self.subTest(key=key, value=value):
                data = {**complete, "rules": [{**first, key: value}, *complete["rules"][1:]]}
                path = self.tmp / "bad.json"
                path.write_text(json.dumps(data), encoding="utf-8")
                with self.assertRaises(KitError):
                    load_policy_json(path)
                self.assertEqual(run_cli("--root", str(self.root), "diff-policy", str(path), str(good))[0], 1)
                with self.assertRaises(KitError):
                    diff_policies(complete, data)
                with self.assertRaises(KitError):
                    diff_policies(data, complete)


class WithheldReplacementInPlan(OverlayFixture):
    """K5: a capability-withheld replacement is dropped in the returned plan, the CLI, the header and the policy."""

    REPLACED = 'route = "rule"\ntarget = "FX-CORE-003"\nvalue = "replaced"\nreason = "x"\ndecision = "D"'
    NARROWING = 'route = "requires"\ntarget = "FX-CORE-003"\nvalue = "files,text"\nreason = "x"\ndecision = "D"'

    def setUp(self) -> None:
        super().setUp()
        kf.write(
            self.overlay_root,
            "rules/FX-CORE-003.toml",
            kf.rule_text(
                "FX-CORE-003",
                layer="overlay",
                topics='["brevity"]',
                requires='["text", "files"]',
                short="House short.",
                text="House brevity.",
            ),
        )
        declared = (
            kf.OVERLAY + '\n[[overrides]]\nroute = "rule"\ntarget = "FX-CORE-003"\nvalue = "replaced"\nreason = "x"\n'
        )
        kf.write(self.overlay_root, "overlay.toml", declared)

    def test_every_surface_lists_the_rule_as_dropped(self) -> None:
        result = self.render_overlay("boot-prompt", self.policy(self.REPLACED, self.NARROWING))
        self.assertIn("FX-CORE-003", result.plan.ids(FORM_DROPPED))
        self.assertEqual(result.plan.forms["FX-CORE-003"], FORM_DROPPED)
        code, out = run_cli(
            "--root", str(self.root), "render", "--overlay", str(self.overlay_root), "--target", "boot-prompt",
            "--out", str(self.tmp / "out"),
        )  # fmt: skip
        self.assertEqual(code, 0, out)
        dropped = next(line for line in out.splitlines() if line.startswith("dropped: "))
        self.assertIn("FX-CORE-003", dropped)

    def test_a_complete_target_refuses_to_drop_the_rule(self) -> None:
        policy = self.policy(self.REPLACED, self.NARROWING)
        for completeness, error in (
            ({"no_drop": True}, NoDropViolationError),
            ({"lossless": True, "band": "large"}, LosslessViolationError),
        ):
            with self.subTest(completeness=completeness):
                with self.assertRaises(error) as caught:
                    self.render_overlay("boot-prompt", policy, **completeness)
                self.assertIn("FX-CORE-003", str(caught.exception))
                wide = self.render_overlay("agents-md", policy, **completeness)
                self.assertIn("House brevity.", wide.text)


class OverlaySecurityParameter(OverlayFixture):
    """K6: an overlay security rule may not substitute an unconstrained parameter either."""

    def test_an_overlay_security_rule_with_an_unconstrained_parameter_is_refused(self) -> None:
        kf.write(
            self.overlay_root,
            "rules/PB-SEC-001.toml",
            kf.rule_text(
                "PB-SEC-001",
                layer="overlay",
                security=True,
                required=True,
                topics='["house"]',
                params='["runner"]',
                text="Never skip {{runner}}.",
            ),
        )
        with self.assertRaises(KitError) as caught:
            load_overlay(self.overlay_root, self.kit())
        self.assertIn("unconstrained-param", caught.exception.codes())

    def test_an_optional_overlay_rule_may_use_it(self) -> None:
        kf.write(
            self.overlay_root,
            "rules/PB-RUN-001.toml",
            kf.rule_text(
                "PB-RUN-001",
                layer="overlay",
                topics='["house"]',
                params='["runner"]',
                short="Run the tests.",
                text="Run {{runner}}.",
            ),
        )
        load_overlay(self.overlay_root, self.kit())


class UnequalSpecificityForms(Fixture):
    """K7: forms of unequal specificity have a unique winner; only equally specific winners are ambiguous."""

    def twin(self, first: tuple[str, str], second: tuple[str, str]) -> None:
        text = TWO_FORMS.format(first=first[0], first_requires=first[1], second=second[0], second_requires=second[1])
        kf.write(self.root, "commands/FX-CMD-TWIN.toml", text)

    def test_a_more_specific_incomparable_form_wins_in_either_order(self) -> None:
        files, wide = ("files", '["text", "files"]'), ("wide", '["text", "vcs", "tools"]')
        texts = []
        for order in ((files, wide), (wide, files)):
            self.twin(*order)
            self.assertEqual(self.codes(), set())
            texts.append(render(self.kit(), profile(capabilities=ALL, band="large")).text.split("-->", 1)[1])
        self.assertEqual(texts[0], texts[1])
        self.assertIn("The wide wording.", texts[0])

    def test_equally_specific_winners_are_still_refused(self) -> None:
        self.twin(("files", '["text", "files"]'), ("tools", '["text", "tools"]'))
        self.assertIn("ambiguous-forms", self.codes())


class UnencodableFailureDiagnostic(HarnessFixture):
    """K8: a failed turn whose diagnostic holds an unpaired surrogate resolves the dispatch with an error capture."""

    def test_a_surrogate_in_a_failure_message_is_an_encodable_error_capture(self) -> None:
        fakecodex.control(self.home, scenario="surrogate-failure")
        _, probe_set, packet = self.load()
        selection = select_probes(probe_set, packet, host_channel=False)
        config = self.config()
        trial = build_trial(
            mode=MODE_HARNESS,
            packet=packet,
            probe_set=probe_set,
            selection=selection,
            runs=1,
            model="gpt-fake",
            options={"reasoning_effort": "low"},
            endpoint=config.settings(
                version="v", login="l", catalog={"slug": "gpt-fake"}, harness_input={"messages": 3}
            ),
        )
        out = self.base / "captures"
        summary = run_trial(
            trial=trial,
            probes=selection.probes,
            system=packet.text,
            caller=self.caller(events_dir=self.base / "events"),
            captures_dir=out,
        )
        self.assertGreater(summary.errors, 0)
        self.assertFalse((out / HARNESS_DISPATCH).exists())
        errors = {c.error or "" for c in read_captures(out)}
        self.assertTrue(errors)
        for error in errors:
            error.encode("utf-8")
            self.assertIn("broken", error)


class PinnedNarrowedReplacement(OverlayFixture):
    """K9: a digest pin on a capability-narrowed replacement is checked against the replacement's own text."""

    def test_a_pinned_narrowed_replacement_renders_on_the_narrower_target(self) -> None:
        kf.write(
            self.overlay_root,
            "rules/FX-CORE-003.toml",
            kf.rule_text(
                "FX-CORE-003",
                layer="overlay",
                topics='["brevity"]',
                requires='["text", "files"]',
                short="House short.",
                text="House brevity.",
            ),
        )
        declared = (
            kf.OVERLAY + '\n[[overrides]]\nroute = "rule"\ntarget = "FX-CORE-003"\nvalue = "replaced"\nreason = "x"\n'
        )
        kf.write(self.overlay_root, "overlay.toml", declared)
        replaced = 'route = "rule"\ntarget = "FX-CORE-003"\nvalue = "replaced"\nreason = "x"\ndecision = "D"'
        narrowing = 'route = "requires"\ntarget = "FX-CORE-003"\nvalue = "files,text"\nreason = "x"\ndecision = "D"'
        wide = self.render_overlay("agents-md", self.policy(replaced, narrowing))
        digest = next(r["digest"] for r in json.loads(wide.policy_json)["rules"] if r["id"] == "FX-CORE-003")
        pinned = self.policy(replaced + f'\ndigest = "{digest}"', narrowing)
        self.render_overlay("agents-md", pinned)
        narrow = self.render_overlay("boot-prompt", pinned)
        self.assertNotIn("House brevity.", narrow.text)
        wrong = self.policy(replaced + f'\ndigest = "{"0" * 64}"', narrowing)
        with self.assertRaises(PolicyViolationError):
            self.render_overlay("boot-prompt", wrong)


class ReadmeBandFigures(unittest.TestCase):
    """K11: the README's mandatory-size figures and example error are those of the shipped kit."""

    def setUp(self) -> None:
        self.kit = load_kit(default_kit_root())
        self.readme = (KIT / "README.md").read_text(encoding="utf-8")

    def dropped_list_size(self, capabilities: tuple[str, ...], target: str) -> int:
        """The security and required rules in full, with the header naming every other item as dropped."""
        context = build_context(self.kit, m.Profile("p", capabilities, target, band="large"))
        must = mandatory_ids(context.items)
        forms = {item.id: FORM_FULL if item.id in must else FORM_DROPPED for item in context.items}
        return render_tokens(build_assembler(context)(forms))

    def test_the_figures_match_a_live_assembly(self) -> None:
        system = self.dropped_list_size(("text",), "system-prompt")
        boot = self.dropped_list_size(("text",), "boot-prompt")
        every = self.dropped_list_size(self.kit.manifest.capabilities, "system-prompt")
        small = self.kit.manifest.budget("small")
        expected = (
            f"take about {system:,} tokens ({system:,} for a system prompt, {boot:,} for a boot prompt)",
            f"with about {small - system:,} tokens to spare",
            f"the security and required rules take about {every:,} tokens",
        )
        for phrase in expected:
            self.assertIn(phrase, self.readme)

    def test_the_example_error_is_the_one_a_render_prints(self) -> None:
        example = re.search(r"for example `(band tiny is unsupported: [^`]+)`", self.readme)
        assert example is not None
        with self.assertRaises(UnsupportedBandError) as caught:
            render(self.kit, m.Profile("p", ("text",), "boot-prompt", band="tiny"))
        self.assertEqual(str(caught.exception), example.group(1))
        context = build_context(self.kit, m.Profile("p", ("text",), "boot-prompt", band="large"))
        self.assertIn(f"need {mandatory_size(context.items, build_assembler(context))[0]} tokens", example.group(1))


def render_tokens(text: str) -> int:
    return tokens_for_words(count_words(text))


if __name__ == "__main__":
    unittest.main()
