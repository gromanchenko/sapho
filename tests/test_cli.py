"""The command line: exit codes and output of `validate` and `version`."""

from __future__ import annotations

import contextlib
import io
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import kitfactory as kf
from sapho import __version__
from sapho.cli import EXIT_FINDINGS, EXIT_OK, main


def run(*argv: str) -> tuple[int, str]:
    """Run the CLI in-process; returns the exit code and stdout. Standard error is captured and dropped."""
    out = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
        code = main(list(argv))
    return code, out.getvalue()


class Cli(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = kf.make_kit(Path(self._tmp.name) / "kit")

    def test_validate_clean_kit(self) -> None:
        code, out = run("--root", str(self.root), "validate")
        self.assertEqual(code, EXIT_OK)
        self.assertIn("ok: fixture 1.0.0: 7 rules, 1 commands, 1 model adapters, 2 harness adapters", out)

    def test_validate_prints_every_finding_and_fails(self) -> None:
        kf.edit(self.root, "rules/core/FX-CORE-003.toml", 'topics = ["brevity"]', 'topics = ["whimsy"]')
        code, out = run("--root", str(self.root), "validate")
        self.assertEqual(code, EXIT_FINDINGS)
        self.assertIn("[unknown-topic]", out)
        self.assertIn("1 finding(s)", out)

    def test_manifest_only(self) -> None:
        bare = Path(self._tmp.name) / "bare"
        kf.write(bare, "sapho.toml", kf.MANIFEST)
        code, out = run("--root", str(bare), "validate", "--manifest-only")
        self.assertEqual(code, EXIT_OK)
        self.assertIn("manifest of fixture 1.0.0, 3 modules", out)

    def test_missing_kit_is_a_finding(self) -> None:
        code, out = run("--root", str(Path(self._tmp.name) / "nothing"), "validate")
        self.assertEqual(code, EXIT_FINDINGS)
        self.assertIn("[missing-manifest]", out)

    def profile_file(self, body: str) -> str:
        path = Path(self._tmp.name) / "profile.toml"
        path.write_text(body, encoding="utf-8")
        return str(path)

    def test_render_writes_the_target_and_the_policy(self) -> None:
        profile = self.profile_file(
            'name = "demo"\ntarget = "boot-prompt"\ncapabilities = ["text"]\nband = "standard"\n'
        )
        out = Path(self._tmp.name) / "out"
        code, text = run("--root", str(self.root), "render", "--profile", profile, "--out", str(out))
        self.assertEqual(code, EXIT_OK)
        self.assertIn("rendered boot-prompt:", text)
        self.assertIn("of 1600 tokens, band standard", text)
        self.assertIn("dropped: none", text)
        self.assertTrue((out / "boot-prompt.md").is_file())
        self.assertTrue((out / "effective-policy.json").is_file())
        self.assertIn("`fixture 1.0.0 loaded: demo`", (out / "boot-prompt.md").read_text(encoding="utf-8"))

    def test_render_to_stdout(self) -> None:
        profile = self.profile_file(
            'name = "demo"\ntarget = "system-prompt"\ncapabilities = ["text"]\nband = "standard"\n'
        )
        code, text = run("--root", str(self.root), "render", "--profile", profile, "--stdout")
        self.assertEqual(code, EXIT_OK)
        self.assertTrue(text.startswith("sapho render\n"))

    def test_render_reports_profile_findings(self) -> None:
        profile = self.profile_file('name = "demo"\ntarget = "nowhere"\ncapabilities = ["text"]\nband = "standard"\n')
        code, text = run("--root", str(self.root), "render", "--profile", profile)
        self.assertEqual(code, EXIT_FINDINGS)
        self.assertIn("[unknown-target]", text)

    def test_render_reports_a_malformed_profile_file(self) -> None:
        profile = self.profile_file('name = "demo"\ncolour = "red"\n')
        code, text = run("--root", str(self.root), "render", "--profile", profile)
        self.assertEqual(code, EXIT_FINDINGS)
        self.assertIn("[unknown-key]", text)
        self.assertIn("[missing-key]", text)

    def test_render_reports_an_uncovered_override(self) -> None:
        profile = self.profile_file(
            'name = "demo"\ntarget = "boot-prompt"\ncapabilities = ["text"]\nband = "standard"\n[params]\nreach = "open"\n'
        )
        code, text = run("--root", str(self.root), "render", "--profile", profile)
        self.assertEqual(code, EXIT_FINDINGS)
        self.assertIn("[override-not-in-policy]", text)

    def test_unsupported_band_is_a_failing_exit_without_a_file(self) -> None:
        kf.write(
            self.root,
            "rules/core/FX-CORE-009.toml",
            kf.rule_text("FX-CORE-009", required=True, text=" ".join(f"w{i}" for i in range(600))),
        )
        profile = self.profile_file('name = "demo"\ntarget = "boot-prompt"\ncapabilities = ["text"]\nband = "tiny"\n')
        out = Path(self._tmp.name) / "none"
        code, _ = run("--root", str(self.root), "render", "--profile", profile, "--out", str(out))
        self.assertEqual(code, EXIT_FINDINGS)
        self.assertFalse(out.exists())

    def overlay(self, *entries: str) -> Path:
        root = kf.make_overlay(Path(self._tmp.name) / "overlay")
        kf.edit(root, "overlay.toml", 'runner = "make check"', 'runner = "make check"\nreach = "limited"')
        kf.write(
            root,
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
        kf.write(root, "override-policy.toml", kf.allow(*entries))
        return root

    EXPIRING = (
        'route = "parameter"\ntarget = "reach"\nvalue = "limited"\nreason = "pilot"\ndecision = "DEC-9"\n'
        'expires = "2026-10-31T00:00:00+01:00"\nnotice = "until 2026-10-30 inclusive"\ncarrier = "PB-EXC-002"'
    )

    def test_render_an_overlay_target_with_the_overlays_own_policy(self) -> None:
        overlay = self.overlay(self.EXPIRING)
        out = Path(self._tmp.name) / "out"
        code, text = run(
            "--root", str(self.root), "render", "--overlay", str(overlay), "--target", "boot-prompt", "--out", str(out)
        )
        self.assertEqual(code, EXIT_OK, text)
        rendered = (out / "boot-prompt.md").read_text(encoding="utf-8")
        self.assertIn("overlay: demo sha256:", rendered)
        self.assertIn("overrides: parameter reach=limited (until 2026-10-30 inclusive)", rendered)

    def test_render_an_overlay_without_a_policy_entry_is_refused(self) -> None:
        overlay = self.overlay()
        code, text = run(
            "--root", str(self.root), "render", "--overlay", str(overlay), "--target", "boot-prompt", "--stdout"
        )
        self.assertEqual(code, EXIT_FINDINGS)
        self.assertIn("[override-not-in-policy]", text)

    def test_render_needs_a_profile_or_an_overlay_target(self) -> None:
        code, _ = run("--root", str(self.root), "render")
        self.assertEqual(code, 2)

    def test_check_expiry_exit_codes(self) -> None:
        overlay = self.overlay(self.EXPIRING)
        code, text = run("check", "--overlay", str(overlay), "--as-of", "2026-10-01")
        self.assertEqual((code, "expired:" in text), (EXIT_OK, False), text)
        code, text = run("check", "--overlay", str(overlay), "--as-of", "2026-10-26")
        self.assertEqual(code, EXIT_OK)
        self.assertIn("warning:", text)
        code, text = run("check", "--overlay", str(overlay), "--as-of", "2026-10-31")
        self.assertEqual(code, EXIT_FINDINGS)
        self.assertIn("expired: parameter reach=limited", text)
        self.assertIn("1 expired", text)

    def test_check_takes_the_window_and_a_policy_file(self) -> None:
        overlay = self.overlay(self.EXPIRING)
        policy = str(overlay / "override-policy.toml")
        code, text = run("check", "--policy", policy, "--as-of", "2026-10-26", "--window-days", "2")
        self.assertEqual(code, EXIT_OK)
        self.assertNotIn("warning:", text)

    def test_check_needs_a_policy(self) -> None:
        code, _ = run("check", "--as-of", "2026-10-01")
        self.assertEqual(code, 2)

    def test_diff_policy_against_the_kit_default_and_between_two_files(self) -> None:
        overlay = self.overlay(self.EXPIRING)
        out = Path(self._tmp.name) / "out"
        run("--root", str(self.root), "render", "--overlay", str(overlay), "--target", "boot-prompt", "--out", str(out))
        policy_file = str(out / "effective-policy.json")
        code, text = run("--root", str(self.root), "diff-policy", policy_file)
        self.assertEqual(code, EXIT_OK)
        self.assertIn("param reach: closed -> limited", text)
        self.assertIn("rule + PB-HOU-001", text)
        code, _ = run("--root", str(self.root), "diff-policy", policy_file, "--fail-on-diff")
        self.assertEqual(code, EXIT_FINDINGS)
        code, text = run("diff-policy", policy_file, policy_file, "--fail-on-diff")
        self.assertEqual((code, text.strip()), (EXIT_OK, "0 difference(s)"))

    def render_policy(self, directory: str, *, max_bytes: int | None = None) -> str:
        body = 'name = "demo"\ntarget = "boot-prompt"\ncapabilities = ["text"]\nband = "standard"\n'
        if max_bytes is not None:
            body += f"max_bytes = {max_bytes}\n"
        out = Path(self._tmp.name) / directory
        code, diagnostic = run(
            "--root", str(self.root), "render", "--profile", self.profile_file(body), "--out", str(out)
        )
        self.assertEqual(code, EXIT_OK, diagnostic)
        return str(out / "effective-policy.json")

    def test_default_policy_diff_keeps_explicit_harness_byte_cap(self) -> None:
        baseline = self.render_policy("first", max_bytes=14000)
        different = self.render_policy("second", max_bytes=15000)
        code, output = run("--root", str(self.root), "diff-policy", baseline, "--fail-on-diff")
        self.assertEqual((code, output.strip()), (EXIT_OK, "0 difference(s)"))
        code, output = run("diff-policy", baseline, different, "--fail-on-diff")
        self.assertEqual(code, EXIT_FINDINGS)
        self.assertIn("profile byte_limit: 14000 -> 15000", output)

    def test_policy_decode_failure_is_typed(self) -> None:
        baseline = self.render_policy("valid")
        path = Path(baseline)
        original = path.read_text(encoding="utf-8").rstrip()
        path.write_text(original[:-1] + ', "nested": ' + "[" * 32 + "0" + "]" * 32 + "}")
        self.assertEqual(run("diff-policy", baseline, baseline)[0], EXIT_OK)
        with mock.patch("sapho.diffpolicy.json.loads", side_effect=RecursionError("decoder depth")):
            code, output = run("diff-policy", baseline, baseline)
        self.assertEqual(code, EXIT_FINDINGS)
        self.assertIn("not a readable effective policy", output)

    def test_policy_diff_explains_unsupported_generated_baseline(self) -> None:
        baseline = self.render_policy("valid")
        kf.write(
            self.root,
            "rules/core/FX-CORE-009.toml",
            kf.rule_text("FX-CORE-009", required=True, text="word " * 1800),
        )
        code, output = run("--root", str(self.root), "diff-policy", baseline)
        self.assertEqual(code, EXIT_FINDINGS)
        self.assertIn("generated kit-default baseline", output)
        self.assertIn("two effective-policy files", output)
        self.assertEqual(run("diff-policy", baseline, baseline), (EXIT_OK, "0 difference(s)\n"))

    def test_diff_policy_refuses_a_file_that_is_not_a_policy(self) -> None:
        bogus = Path(self._tmp.name) / "bogus.json"
        bogus.write_text("{}", encoding="utf-8")
        code, text = run("diff-policy", str(bogus), str(bogus))
        self.assertEqual(code, EXIT_FINDINGS)
        self.assertIn("not an effective policy", text)

    def test_version(self) -> None:
        code, out = run("version")
        self.assertEqual(code, EXIT_OK)
        self.assertEqual(out.strip(), __version__)


if __name__ == "__main__":
    unittest.main()
