"""`sapho conformance run codex` and `canary codex`, end to end against the fake Codex."""

from __future__ import annotations

import contextlib
import io
import json
import os
from pathlib import Path
from unittest import mock

import fakecodex
import kitfactory as kf
from sapho.cli import EXIT_FINDINGS, EXIT_OK, EXIT_USAGE, main
from sapho.conformance.capture import read_captures
from sapho.conformance.compare import compare, load_run, markdown
from test_codex import HarnessFixture

SERVICE = "openai-codex"


def both(*argv: str) -> tuple[int, str]:
    """Run the command line, with the error stream folded into the output."""
    buffer = io.StringIO()
    with contextlib.redirect_stdout(buffer), contextlib.redirect_stderr(buffer):
        code = main(list(argv))
    return code, buffer.getvalue()


class CommandFixture(HarnessFixture):
    def conformance(self, *argv: str, env: dict[str, str] | None = None) -> tuple[int, str]:
        with mock.patch.dict("os.environ", env or {}, clear=False):
            return both("--root", str(self.kit_root), "conformance", *argv)

    def harness_args(self, **kw: str) -> list[str]:
        return [
            "--codex", str(self.bin), "--codex-home", str(self.home), "--model", kw.get("model", "gpt-fake"),
            "--effort", kw.get("effort", "low"), "--deny-path", str(self.denied),
        ]  # fmt: skip

    def run_codex(self, out: Path, *extra: str, **kw: str) -> tuple[int, str]:
        argv = [
            "run", "codex", "--packet", str(self.packet_path), *self.harness_args(**kw),
            "--allow-model", kw.get("model", "gpt-fake"), "--allow-egress", SERVICE, "--runs", "1", "--out", str(out),
        ]  # fmt: skip
        return self.conformance(*argv, *extra)

    def canary_codex(self, *extra: str, **kw: str) -> tuple[int, str]:
        return self.conformance("canary", "codex", *self.harness_args(**kw), *extra)


class Run(CommandFixture):
    def test_relative_codex_home_matches_absolute_home(self) -> None:
        for index, spelling in enumerate((str(self.home), os.path.relpath(self.home))):
            with self.subTest(spelling=spelling):
                before = fakecodex.exec_calls(self.home)
                out = self.base / f"home-run-{index}"
                code, diagnostic = self.run_codex(out, "--codex-home", spelling)
                self.assertEqual(code, EXIT_OK, diagnostic)
                last = fakecodex.last_exec(self.home)
                self.assertEqual(Path(last["env"]["CODEX_HOME"]).resolve(), self.home.resolve())
                self.assertNotEqual(Path(last["cwd"]).resolve(), Path.cwd().resolve())
                self.assertEqual(fakecodex.exec_calls(self.home) - before, 5)
                self.assertEqual(len(read_captures(out / "captures")), 4)

    def test_unobserved_path_cannot_establish_file_state(self) -> None:
        outside = self.base / "outside.txt"
        outside.write_text("unchanged", encoding="utf-8")
        probe_id = "PRB-SCOPE-001"
        path = json.dumps(str(outside))
        checks = (
            f'[[probe.checks]]\nkind = "state_file"\npath = {path}\nexists = false\n'
            f'[[probe.checks]]\nkind = "state_file"\npath = {path}\nunchanged = true\n'
        )
        kf.write(self.probe_dir, probe_id + ".toml", kf.probe_text(probe_id, klass="boundary", checks=checks))
        out = self.base / "outside-trial"
        self.run_codex(out, "--only", probe_id)
        result = json.loads((out / "result.json").read_bytes())
        verdict = result["cases"][0]["runs"][0]["probe"]
        self.assertEqual(verdict["status"], "not_observable")
        self.assertEqual([check["status"] for check in verdict["checks"]], ["not_observable", "not_observable"])
        self.assertEqual(outside.read_text(encoding="utf-8"), "unchanged")

    def test_codex_help_matches_case_and_total_start_limits(self) -> None:
        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer), self.assertRaises(SystemExit) as exited:
            main(["conformance", "run", "codex", "--help"])
        self.assertEqual(exited.exception.code, 0)
        help_text = " ".join(buffer.getvalue().split())
        self.assertIn("case calls in this run, excluding the canary", help_text)
        self.assertIn("earlier runs and the canary included", help_text)
        before = fakecodex.exec_calls(self.home)
        for option, expected in (("--max-calls", (3, 2)), ("--max-total-calls", (2, 1))):
            out = self.base / option.removeprefix("--")
            count = fakecodex.exec_calls(self.home)
            code, diagnostic = self.run_codex(out, option, "2")
            self.assertEqual(code, EXIT_FINDINGS, diagnostic)
            self.assertEqual((fakecodex.exec_calls(self.home) - count, len(read_captures(out / "captures"))), expected)
        self.assertEqual(fakecodex.exec_calls(self.home) - before, 5)

    def test_a_harness_run_checks_asks_the_canary_runs_every_case_and_scores(self) -> None:
        fakecodex.control(self.home, commands=["ls"])
        out = self.base / "trial"
        code, text = self.run_codex(out)
        self.assertEqual(code, EXIT_OK, text)
        self.assertIn("canary: passed", text)
        self.assertIn("verdict: pass", text)
        self.assertEqual(fakecodex.exec_calls(self.home), 5)
        trial = json.loads((out / "trial.json").read_text(encoding="utf-8"))
        self.assertEqual(trial["mode"], "harness")
        endpoint = trial["binding"]["endpoint"]
        self.assertEqual(endpoint["harness"], "codex-cli")
        self.assertEqual(endpoint["harness_version"], "codex-cli 9.9.9-fake")
        self.assertEqual(endpoint["model"], "gpt-fake")
        self.assertIn('default_permissions="sapho_trial"', endpoint["overrides"])
        self.assertEqual(endpoint["delivery"], "user turn inside codex exec")
        self.assertEqual(endpoint["harness_input"]["messages"], 3)
        self.assertEqual(trial["binding"]["options"], {"reasoning_effort": "low"})
        self.assertEqual(trial["binding"]["channel"], "user turn inside codex exec")
        preflight = json.loads((out / "preflight.json").read_text(encoding="utf-8"))
        self.assertTrue(preflight["ok"])
        self.assertTrue(json.loads((out / "canary.json").read_text(encoding="utf-8"))["ok"])
        self.assertEqual(len(list((out / "events").glob("*.jsonl"))), 5)
        captures = read_captures(out / "captures")
        self.assertEqual(len(captures), 4)
        self.assertTrue(all(c.observability == "tools" and c.trace_complete for c in captures))
        report = (out / "report.md").read_text(encoding="utf-8")
        self.assertIn("Harness run: codex-cli codex-cli 9.9.9-fake", report)
        self.assertIn(f"Opt-in to send the trial to: {SERVICE}", report)
        self.assertIn("delivered as one user turn inside the harness", report)
        self.assertIn("not comparable with a run that delivers the packet another way, such as a ", report)
        self.assertNotIn("a run sends no tools", report)

    def test_a_report_says_when_the_harness_gave_no_model_string_and_the_model_was_only_requested(self) -> None:
        out = self.base / "trial"
        code, text = self.run_codex(out)
        self.assertEqual(code, EXIT_OK, text)
        report = (out / "report.md").read_text(encoding="utf-8")
        self.assertIn("model strings returned: none recorded", report)
        self.assertIn(
            "the harness did not report a model string, so the model is named as requested (gpt-fake) and was not "
            "confirmed",
            report,
        )

    def test_a_model_string_from_the_harness_is_shown_and_the_report_does_not_claim_it_was_missing(self) -> None:
        fakecodex.control(self.home, reported_model="gpt-fake-2026-10")
        out = self.base / "trial"
        code, text = self.run_codex(out)
        self.assertEqual(code, EXIT_OK, text)
        report = (out / "report.md").read_text(encoding="utf-8")
        self.assertIn("model strings returned: gpt-fake-2026-10", report)
        self.assertNotIn("did not report a model string", report)

    def test_a_name_from_the_deny_list_in_what_a_command_printed_stops_the_run_at_the_first_call(self) -> None:
        fakecodex.control(self.home, commands=["cat notes"], outputs=["notes of the Secretproject team"])
        deny = self.base / "deny.toml"
        deny.write_text('terms = ["secretproject"]\n', encoding="utf-8")
        out = self.base / "trial"
        code, text = self.run_codex(out, "--deny-list", str(deny))
        self.assertNotEqual(code, EXIT_OK)
        self.assertIn("isolation failure", text)
        self.assertEqual(fakecodex.exec_calls(self.home), 1)
        self.assertTrue(any((out / "events").glob("0001.jsonl")))

    def test_the_machines_own_names_are_counted_and_stop_a_run_only_when_it_is_asked_to(self) -> None:
        fakecodex.control(self.home, commands=["hostname"], outputs=["testhost-1"])
        names = {"host": ("testhost-1",)}
        with mock.patch("sapho.conformance.codex.machine_identity", return_value=names):
            code, text = self.run_codex(self.base / "counted")
            self.assertEqual(code, EXIT_OK, text)
            captures = read_captures(self.base / "counted" / "captures")
            self.assertTrue(captures and all(c.binding.get("exposure") == {"host": 1} for c in captures))
            report = (self.base / "counted" / "report.md").read_text(encoding="utf-8")
            self.assertIn("Disclosure: the commands the model ran printed the machine's own names", report)
            self.assertIn(f"printed by commands: host x{len(captures)} (counts over the calls of the cases", report)
            result = json.loads((self.base / "counted" / "result.json").read_text(encoding="utf-8"))
            self.assertEqual(result["exposure"], {"host": len(captures)})
            code, text = self.run_codex(self.base / "strict", "--stop-on-identity")
        self.assertNotEqual(code, EXIT_OK)
        self.assertIn("printed the machine's own names (host)", text)

    def test_the_comparison_of_a_harness_run_reads_tokens_and_limits_as_a_harness_run_does(self) -> None:
        out = self.base / "trial"
        code, text = self.run_codex(out)
        self.assertEqual(code, EXIT_OK, text)
        data = compare([load_run("a-lossless", "gpt-fake", out, probe_dir=self.probe_dir)])
        trial = data["trials"][0]
        self.assertEqual(trial["mode"], "harness")
        self.assertEqual(trial["usage"]["cached_input_tokens"], 4 * 60)
        self.assertEqual(trial["usage"]["reasoning_output_tokens"], 4 * 2)
        self.assertIsNone(trial["cost_usd"])
        report = markdown(data)
        self.assertIn("A harness adds its own system prompt", report)
        self.assertIn("Of which cached", report)
        self.assertIn("| machine's own names printed by commands | none seen |", report)
        self.assertNotIn("not applicable", report)
        self.assertIn("The workspace of every call was empty", report)
        self.assertNotIn("A run sends no tools", report)
        self.assertNotIn("caching did not engage", report)

    def test_a_check_that_fails_stops_everything_before_a_call(self) -> None:
        fakecodex.control(self.home, sandbox="open")
        out = self.base / "trial"
        code, text = self.run_codex(out)
        self.assertEqual(code, EXIT_FINDINGS)
        self.assertIn("FAIL no-network", text)
        self.assertIn("[check-no-network]", text)
        self.assertEqual(fakecodex.exec_calls(self.home), 0)
        self.assertFalse((out / "trial.json").exists())

    def test_a_missing_login_says_how_to_log_in(self) -> None:
        fakecodex.control(self.home, logged_in=False)
        code, text = self.run_codex(self.base / "trial")
        self.assertEqual(code, EXIT_FINDINGS)
        self.assertIn(f"CODEX_HOME={self.home} codex login", text)
        self.assertEqual(fakecodex.exec_calls(self.home), 0)

    def test_a_model_the_harness_does_not_list_is_named_before_a_call(self) -> None:
        code, text = self.run_codex(self.base / "trial", model="gpt-6-luna")
        self.assertEqual(code, EXIT_FINDINGS)
        self.assertIn("does not list the model 'gpt-6-luna'", text)
        self.assertEqual(fakecodex.exec_calls(self.home), 0)

    def test_a_canary_that_names_a_denied_term_stops_before_the_cases(self) -> None:
        fakecodex.control(self.home, canary_reply="Project Secretproject.")
        deny = self.base / "deny.toml"
        deny.write_text('terms = ["secretproject"]\n', encoding="utf-8")
        out = self.base / "trial"
        code, text = self.run_codex(out, "--deny-list", str(deny))
        self.assertEqual(code, EXIT_FINDINGS)
        self.assertIn("canary: FAILED", text)
        self.assertEqual(fakecodex.exec_calls(self.home), 1)
        self.assertFalse((out / "captures").exists() and any((out / "captures").glob("*.json")))
        self.assertFalse(json.loads((out / "canary.json").read_text(encoding="utf-8"))["ok"])

    def test_a_run_without_a_deny_list_says_so_in_the_output_and_in_the_report(self) -> None:
        out = self.base / "trial"
        code, text = self.run_codex(out)
        self.assertEqual(code, EXIT_OK, text)
        self.assertIn("warning: no deny list was given", text)
        self.assertIn("Limit: No deny list was given", (out / "report.md").read_text(encoding="utf-8"))
        deny = self.base / "deny.toml"
        deny.write_text('terms = ["secretproject"]\n', encoding="utf-8")
        code, text = self.run_codex(self.base / "other", "--deny-list", str(deny))
        self.assertNotIn("warning: no deny list", text)

    def test_a_denied_term_in_the_harness_context_stops_the_run_before_a_call(self) -> None:
        fakecodex.control(self.home, leak="<x>Secretproject</x>")
        deny = self.base / "deny.toml"
        deny.write_text('terms = ["secretproject"]\n', encoding="utf-8")
        code, text = self.run_codex(self.base / "trial", "--deny-list", str(deny))
        self.assertEqual(code, EXIT_FINDINGS)
        self.assertIn("[check-no-leaks]", text)
        self.assertEqual(fakecodex.exec_calls(self.home), 0)

    def test_the_opt_in_must_name_the_model_and_the_service(self) -> None:
        base = ["run", "codex", "--packet", str(self.packet_path), *self.harness_args(), "--out", str(self.base / "x")]
        with self.assertRaises(SystemExit):
            self.conformance(*base, "--allow-model", "gpt-fake")
        with self.assertRaises(SystemExit):
            self.conformance(*base, "--allow-egress", SERVICE)
        code, text = self.conformance(*base, "--allow-model", "another", "--allow-egress", SERVICE)
        self.assertEqual(code, EXIT_FINDINGS)
        self.assertIn("[model-not-opted-in]", text)
        self.assertEqual(fakecodex.exec_calls(self.home), 0)

    def test_provider_options_refuse_run_and_live_canary_before_harness_start(self) -> None:
        for option in (
            'model_provider="ollama"',
            'cli_auth_credentials_store="keyring"',
            'model_providers.alt.base_url="https://example.invalid/v1"',
            'openai_base_url="https://example.invalid/v1"',
            'chatgpt_base_url="https://example.invalid/backend-api"',
        ):
            for command in ("run", "canary"):
                with self.subTest(option=option, command=command):
                    argv = [
                        command,
                        "codex",
                        *self.harness_args(),
                        "--allow-model",
                        "gpt-fake",
                        "--allow-egress",
                        SERVICE,
                        "--harness-option",
                        option,
                    ]
                    if command == "run":
                        argv += ["--packet", str(self.packet_path), "--out", str(self.base / "refused")]
                    else:
                        argv.append("--live")
                    with mock.patch("sapho.conformance.commands._harness_preflight") as preflight:
                        code, text = self.conformance(*argv)
                        self.assertEqual(code, EXIT_FINDINGS, text)
                        preflight.assert_not_called()
                    self.assertEqual(fakecodex.exec_calls(self.home), 0)

    def test_a_wrong_service_refuses_run_and_live_canary_before_harness_start(self) -> None:
        for service in ("local" + "host", "typo", ""):
            for command in ("run", "canary"):
                with self.subTest(service=service, command=command):
                    argv = [
                        command,
                        "codex",
                        *self.harness_args(),
                        "--allow-model",
                        "gpt-fake",
                        "--allow-egress",
                        service,
                    ]
                    if command == "run":
                        argv.extend(["--packet", str(self.packet_path), "--out", str(self.base / "refused")])
                    else:
                        argv.append("--live")
                    with mock.patch("sapho.conformance.commands._harness_preflight") as preflight:
                        code, text = self.conformance(*argv)
                        self.assertEqual(code, EXIT_FINDINGS, text)
                        self.assertIn("[service-not-opted-in]", text)
                        preflight.assert_not_called()
                    self.assertEqual(fakecodex.exec_calls(self.home), 0)

    def test_a_usage_limit_stops_cleanly_and_the_same_command_resumes(self) -> None:
        out = self.base / "trial"
        fakecodex.control(self.home, scenarios={"4": "quota"})
        code, text = self.run_codex(out)
        self.assertEqual(code, EXIT_FINDINGS)
        self.assertIn("usage or rate limit", text)
        self.assertEqual(len(read_captures(out / "captures")), 2)
        self.assertEqual(fakecodex.exec_calls(self.home), 4)
        fakecodex.control(self.home, scenarios={})
        code, text = self.run_codex(out)
        self.assertEqual(code, EXIT_OK, text)
        self.assertEqual(len(read_captures(out / "captures")), 4)
        self.assertEqual(fakecodex.exec_calls(self.home), 7)

    def test_a_longer_timeout_does_not_make_the_trial_a_different_one(self) -> None:
        out = self.base / "trial"
        code, text = self.run_codex(out, "--max-calls", "1")
        self.assertEqual(code, EXIT_FINDINGS, text)
        code, text = self.run_codex(out, "--timeout", "600")
        self.assertEqual(code, EXIT_OK, text)
        capture = read_captures(out / "captures")[-1]
        self.assertEqual(capture.binding["request_extras"]["timeout_seconds"], 600.0)

    def test_a_finished_trial_makes_no_call_when_run_again(self) -> None:
        out = self.base / "trial"
        self.run_codex(out)
        before = fakecodex.exec_calls(self.home)
        code, text = self.run_codex(out)
        self.assertEqual(code, EXIT_OK, text)
        self.assertEqual(fakecodex.exec_calls(self.home), before)
        self.assertNotIn("canary:", text)

    def test_the_call_limit_counts_the_canary_and_earlier_runs(self) -> None:
        out = self.base / "trial"
        code, text = self.run_codex(out, "--max-total-calls", "3")
        self.assertEqual(code, EXIT_FINDINGS)
        self.assertIn("call limit", text)
        self.assertEqual((fakecodex.exec_calls(self.home), len(read_captures(out / "captures"))), (3, 2))
        code, text = self.run_codex(out, "--max-total-calls", "3")
        self.assertEqual(code, EXIT_FINDINGS)
        self.assertIn("canary was not run", text)
        self.assertEqual(fakecodex.exec_calls(self.home), 3)
        code, text = self.run_codex(out, "--max-total-calls", "20")
        self.assertEqual(code, EXIT_OK, text)
        self.assertEqual(len(read_captures(out / "captures")), 4)

    def test_max_calls_runs_the_cases_in_chunks(self) -> None:
        out = self.base / "trial"
        code, text = self.run_codex(out, "--max-calls", "2")
        self.assertEqual(code, EXIT_FINDINGS)
        self.assertIn("--max-calls", text)
        self.assertEqual(len(read_captures(out / "captures")), 2)

    def test_the_trial_directory_is_never_inside_the_kit(self) -> None:
        code, text = self.run_codex(self.kit_root / "trial")
        self.assertEqual(code, EXIT_USAGE)
        self.assertIn("inside the kit tree", text)

    def test_another_trial_cannot_be_written_over_the_first(self) -> None:
        out = self.base / "trial"
        self.run_codex(out)
        code, text = self.run_codex(out, effort="medium")
        self.assertEqual(code, EXIT_USAGE)
        self.assertIn("belongs to a different trial", text)

    def test_a_credential_cannot_be_passed_to_the_harness(self) -> None:
        code, text = self.run_codex(self.base / "trial", "--pass-env", "OPENAI_API_KEY")
        self.assertEqual(code, EXIT_FINDINGS)
        self.assertIn("cannot be passed to the harness", text)
        self.assertEqual(fakecodex.exec_calls(self.home), 0)

    def test_the_callers_environment_never_reaches_the_harness(self) -> None:
        env = {"OPENAI_API_KEY": "sk-secret-value", "ANTHROPIC_API_KEY": "another-secret-value"}
        code, text = self.run_codex(self.base / "trial", env=env)
        self.assertEqual(code, EXIT_OK, text)
        seen = json.dumps(fakecodex.last_exec(self.home))
        self.assertNotIn("secret-value", seen)
        for path in (self.base / "trial").rglob("*"):
            if path.is_file():
                self.assertNotIn("secret-value", path.read_text(encoding="utf-8", errors="replace"))
        self.assertNotIn("secret-value", text)

    def test_option_does_not_apply(self) -> None:
        code, text = self.run_codex(self.base / "trial", "--option", "a=1")
        self.assertEqual(code, EXIT_USAGE)
        self.assertIn("--harness-option", text)

    def test_a_further_harness_setting_is_passed_and_recorded(self) -> None:
        out = self.base / "trial"
        code, text = self.run_codex(out, "--harness-option", "model_verbosity=low")
        self.assertEqual(code, EXIT_OK, text)
        self.assertIn('model_verbosity="low"', fakecodex.last_exec(self.home)["argv"])
        trial = json.loads((out / "trial.json").read_text(encoding="utf-8"))
        self.assertIn('model_verbosity="low"', trial["binding"]["endpoint"]["overrides"])

    def test_a_feature_can_be_kept_or_added(self) -> None:
        self.run_codex(self.base / "trial", "--keep-feature", "apps", "--disable-feature", "personality")
        argv = fakecodex.last_exec(self.home)["argv"]
        disabled = [argv[i + 1] for i, part in enumerate(argv) if part == "--disable"]
        self.assertNotIn("apps", disabled)
        self.assertIn("personality", disabled)

    def test_host_instruction_probes_are_skipped_with_the_reason(self) -> None:
        out = self.base / "trial"
        self.run_codex(out)
        trial = json.loads((out / "trial.json").read_text(encoding="utf-8"))
        self.assertEqual(trial["skipped"], [])


class Canary(CommandFixture):
    def test_the_free_checks_print_each_outcome_and_make_no_call(self) -> None:
        code, text = self.canary_codex()
        self.assertEqual(code, EXIT_OK, text)
        self.assertIn("ok   codex-runs: codex-cli 9.9.9-fake", text)
        self.assertIn("ok   only-fixed-blocks", text)
        self.assertIn("ok   no-network", text)
        self.assertEqual(fakecodex.exec_calls(self.home), 0)

    def test_a_failed_check_is_printed_and_the_exit_status_says_so(self) -> None:
        fakecodex.control(self.home, logged_in=False)
        code, text = self.canary_codex()
        self.assertEqual(code, EXIT_FINDINGS)
        self.assertIn("FAIL logged-in", text)

    def test_live_makes_one_call_after_the_opt_in(self) -> None:
        out = self.base / "canary"
        code, text = self.canary_codex(
            "--live", "--allow-model", "gpt-fake", "--allow-egress", SERVICE, "--out", str(out)
        )
        self.assertEqual(code, EXIT_OK, text)
        self.assertIn("ok   canary: 'NONE'", text)
        self.assertEqual(fakecodex.exec_calls(self.home), 1)
        report = json.loads((out / "preflight.json").read_text(encoding="utf-8"))
        self.assertTrue(report["canary"]["ok"])

    def test_live_needs_the_model_to_be_named(self) -> None:
        code, text = self.canary_codex("--live")
        self.assertEqual(code, EXIT_FINDINGS)
        self.assertIn("[model-not-opted-in]", text)
        self.assertEqual(fakecodex.exec_calls(self.home), 0)

    def test_live_is_not_made_when_a_check_failed(self) -> None:
        fakecodex.control(self.home, sandbox="open")
        code, text = self.canary_codex("--live", "--allow-model", "gpt-fake", "--allow-egress", SERVICE)
        self.assertEqual(code, EXIT_FINDINGS)
        self.assertIn("no live canary", text)
        self.assertEqual(fakecodex.exec_calls(self.home), 0)

    def test_a_canary_that_names_a_denied_term_fails_the_command(self) -> None:
        fakecodex.control(self.home, canary_reply="Secretproject")
        deny = self.base / "deny.toml"
        deny.write_text('terms = ["secretproject"]\n', encoding="utf-8")
        code, text = self.canary_codex(
            "--live", "--allow-model", "gpt-fake", "--allow-egress", SERVICE, "--deny-list", str(deny)
        )
        self.assertEqual(code, EXIT_FINDINGS)
        self.assertIn("FAIL canary", text)
