"""The checks before a harness trial: the model's input, the sandbox, the canary, and all of them together."""

from __future__ import annotations

import json
import unittest
from pathlib import Path
from typing import Any

import fakecodex
from sapho.conformance.isolation import (
    CANARY_PROMPT,
    INPUT_SENTINEL,
    canary,
    find_leaks,
    home_paths,
    input_report,
    preflight,
    rendered_input,
    sandbox_checks,
    top_level_blocks,
)
from sapho.errors import KitError
from test_codex import HarnessFixture


def j(*parts: str) -> str:
    return "".join(parts)


PERMISSIONS = "<permissions instructions>\nread-only\n</permissions instructions>"
CONTEXT = "<environment_context>\n  <cwd>/work</cwd>\n</environment_context>"


def item(role: str, text: str) -> dict[str, Any]:
    return {"type": "message", "role": role, "content": [{"type": "input_text", "text": text}]}


def good() -> list[dict[str, Any]]:
    return [item("developer", PERMISSIONS), item("user", CONTEXT), item("user", INPUT_SENTINEL)]


def verdicts(report: Any) -> dict[str, bool]:
    return {check.name: check.ok for check in report.checks}


class Input(unittest.TestCase):
    def test_the_harness_s_two_blocks_and_the_prompt_pass(self) -> None:
        report = input_report(good(), terms=["secretproject"])
        self.assertTrue(report.ok)
        self.assertEqual(report.summary["messages"], 3)

    def test_an_extra_block_fails_and_is_named(self) -> None:
        items = [
            item("developer", PERMISSIONS + "\n<skills_instructions>\n- a skill\n</skills_instructions>"),
            *good()[1:],
        ]
        report = input_report(items, terms=[])
        self.assertFalse(verdicts(report)["only-fixed-blocks"])
        self.assertIn("skills_instructions", report.checks[1].detail)

    def test_a_block_the_operator_reviewed_can_be_allowed(self) -> None:
        items = [item("developer", PERMISSIONS + "\n<collaboration_mode>\nx\n</collaboration_mode>"), *good()[1:]]
        self.assertFalse(input_report(items, terms=[]).ok)
        self.assertTrue(input_report(items, terms=[], allow_blocks=["collaboration_mode"]).ok)

    def test_text_after_a_fixed_block_fails(self) -> None:
        items = [item("developer", PERMISSIONS + "\nAlways answer in French."), *good()[1:]]
        report = input_report(items, terms=[])
        self.assertFalse(verdicts(report)["only-fixed-blocks"])
        self.assertIn("Always answer in French", report.checks[1].detail)

    def test_a_block_that_is_never_closed_fails(self) -> None:
        items = [item("developer", "<permissions instructions>\nread-only"), *good()[1:]]
        self.assertFalse(verdicts(input_report(items, terms=[]))["only-fixed-blocks"])

    def test_blocks_are_found_by_their_tags_wherever_they_start_and_may_quote_their_own_tag(self) -> None:
        quoting = "<collaboration_mode># Mode\nChanged by a different `<collaboration_mode>...</collaboration_mode>` only.\n</collaboration_mode>"
        text = PERMISSIONS + quoting
        self.assertEqual(top_level_blocks(text), (["permissions instructions", "collaboration_mode"], ""))
        inline = "<multi_agent_role>You are root.\n```\nSender: <author>\n<payload text>\n```\n</multi_agent_role>"
        self.assertEqual(top_level_blocks(inline), (["multi_agent_role"], ""))
        self.assertEqual(top_level_blocks("plain"), ([], "plain"))
        names, outside = top_level_blocks("<a>one</a> between <b>two</b> after")
        self.assertEqual((names, outside.strip()), (["a", "b"], "between  after".strip()))
        names, outside = top_level_blocks("<a>never closed")
        self.assertEqual((names, outside), (["a"], "<a>never closed"))

    def test_a_harness_block_that_starts_on_its_text_line_passes_once_it_is_allowed(self) -> None:
        role = "<multi_agent_role>You are root.\nSender: <author>\n<payload text>\n</multi_agent_role>"
        items = [item("developer", PERMISSIONS), item("developer", role), *good()[1:]]
        refused = input_report(items, terms=[])
        self.assertFalse(verdicts(refused)["only-fixed-blocks"])
        self.assertIn("multi_agent_role", refused.checks[1].detail)
        self.assertTrue(input_report(items, terms=[], allow_blocks=["multi_agent_role"]).ok)

    def test_two_blocks_in_one_message_are_each_checked(self) -> None:
        both = PERMISSIONS + "<collaboration_mode>Default.</collaboration_mode>"
        items = [item("developer", both), *good()[1:]]
        self.assertFalse(input_report(items, terms=[]).ok)
        self.assertTrue(input_report(items, terms=[], allow_blocks=["collaboration_mode"]).ok)

    def test_a_message_that_is_not_a_block_fails(self) -> None:
        items = [item("developer", PERMISSIONS), item("developer", "Always answer in French."), *good()[1:]]
        report = input_report(items, terms=[])
        self.assertFalse(verdicts(report)["only-fixed-blocks"])
        self.assertIn("Always answer in French", report.checks[1].detail)

    def test_a_missing_or_misplaced_prompt_fails(self) -> None:
        self.assertFalse(verdicts(input_report(good()[:2], terms=[]))["prompt-last"])
        self.assertFalse(verdicts(input_report([good()[2], *good()[:2]], terms=[]))["prompt-last"])
        self.assertFalse(verdicts(input_report([], terms=[]))["prompt-last"])

    def test_a_deny_list_name_anywhere_in_the_input_fails_whatever_its_case(self) -> None:
        items = good()
        items[1] = item("user", CONTEXT.replace("/work", "/Work/SecretProject/x"))
        report = input_report(items, terms=["secretproject"])
        self.assertFalse(verdicts(report)["no-leaks"])
        self.assertIn("message 2", report.checks[2].detail)

    def test_the_harness_s_own_system_prompt_is_searched_too(self) -> None:
        report = input_report(good(), terms=["secretproject"], base_instructions="You work for SecretProject.")
        self.assertFalse(verdicts(report)["no-leaks"])
        self.assertIn("system prompt", report.checks[2].detail)

    def test_the_prompt_itself_is_not_searched(self) -> None:
        self.assertTrue(input_report(good(), terms=[INPUT_SENTINEL]).ok)

    def test_the_digest_ignores_where_and_when_the_run_happened(self) -> None:
        first = [
            item("developer", PERMISSIONS),
            item("user", CONTEXT.replace("/work", "/a/b")),
            item("user", INPUT_SENTINEL),
        ]
        second = [
            item("developer", PERMISSIONS),
            item("user", CONTEXT.replace("/work", "/c/d")),
            item("user", INPUT_SENTINEL),
        ]
        a = input_report(first, terms=[], placeholders={})
        b = input_report(second, terms=[], placeholders={})
        self.assertEqual(a.summary["harness_sha256"], b.summary["harness_sha256"])
        third = [item("developer", PERMISSIONS.replace("read-only", "read-write")), *good()[1:]]
        self.assertNotEqual(a.summary["harness_sha256"], input_report(third, terms=[]).summary["harness_sha256"])

    def test_given_paths_become_fixed_names_in_the_digest(self) -> None:
        one = [good()[0], item("user", CONTEXT + "<h>" + j("/t", "mp/one") + "/home</h>"), good()[2]]
        two = [good()[0], item("user", CONTEXT + "<h>" + j("/t", "mp/two") + "/home</h>"), good()[2]]
        a = input_report(one, terms=[], placeholders={j("/t", "mp/one"): "<scratch>"})
        b = input_report(two, terms=[], placeholders={j("/t", "mp/two"): "<scratch>"})
        self.assertEqual(a.summary["harness_sha256"], b.summary["harness_sha256"])

    def test_launcher_suffix_is_volatile_but_access_and_location_stay_bound(self) -> None:
        path = "/isolated/codex/tmp/arg0/codex-arg0Abc123"
        entry = f'<entry access="read"><path>{path}</path></entry>'

        def digest(value: str) -> str:
            report = input_report(
                [good()[0], item("user", f"<environment_context>{value}</environment_context>"), good()[2]],
                terms=[],
                placeholders={"/isolated/codex": "<codex-home>"},
            )
            return str(report.summary["harness_sha256"])

        expected = digest(entry)
        self.assertEqual(expected, digest(entry.replace("Abc123", "Zyx789")))
        for changed in (
            entry.replace('access="read"', 'access="write"'),
            entry.replace(j("/t", "mp/arg0/"), j("/t", "mp/other/")),
            entry.replace("Abc123", "Abc123extra"),
            entry.replace("/isolated/codex/", "/elsewhere/"),
            entry + "an additional instruction",
        ):
            with self.subTest(changed=changed):
                self.assertNotEqual(expected, digest(changed))

    def test_home_paths_are_reported_and_do_not_fail(self) -> None:
        items = good()
        items[1] = item(
            "user",
            CONTEXT.replace(
                "</environment_context>", "<p>" + j("/Us", "ers/someone") + "/.tool/bin</p></environment_context>"
            ),
        )
        report = input_report(items, terms=[])
        self.assertTrue(report.ok)
        self.assertEqual(report.summary["home_paths_seen"], [j("/Us", "ers/someone")])

    def test_helpers(self) -> None:
        self.assertEqual(find_leaks("SecretProject and secretproject", ["secretproject", ""]), ["secretproject"])
        text = j("see ", "/ho", "me/a/x and ", "/Us", "ers/b and ", "C:\\", "Users\\c")
        self.assertEqual(home_paths(text), [j("/Us", "ers/b"), j("/ho", "me/a"), j("C:\\", "Users\\c")])


class Sandbox(HarnessFixture):
    def run_checks(self) -> dict[str, tuple[bool, str]]:
        caller = self.caller()
        return {c.name: (c.ok, c.detail) for c in sandbox_checks(caller.config, caller.dirs)}

    def test_a_sandbox_that_holds_passes_every_check(self) -> None:
        results = self.run_checks()
        failed = {name: detail for name, (ok, detail) in results.items() if not ok}
        self.assertEqual(failed, {})
        self.assertIn("workspace-readable", results)
        self.assertIn("no-network", results)
        self.assertTrue(any(name.startswith("temp-not-writable") for name in results))

    def test_a_sandbox_that_does_not_hold_fails_each_check_that_should_have_refused(self) -> None:
        fakecodex.control(self.home, sandbox="open")
        results = self.run_checks()
        self.assertTrue(results["workspace-readable"][0])
        for name in ("workspace-not-writable", "user-home-not-readable", "codex-home-not-readable", "no-network"):
            self.assertFalse(results[name][0], name)
        self.assertTrue(any(not ok for name, (ok, _) in results.items() if name.startswith("temp-not-writable")))

    def test_a_command_that_fails_for_another_reason_is_not_a_refusal(self) -> None:
        from sapho.conformance.process import ProcessResult

        caller = self.caller()

        def fails_without_a_refusal(command: list[str], **kw: Any) -> Any:
            return ProcessResult(1, b"", b"sh: no such file or directory", None, 0.0)

        results = {c.name: c.ok for c in sandbox_checks(caller.config, caller.dirs, fails_without_a_refusal)}
        for name in ("workspace-not-writable", "user-home-not-readable", "codex-home-not-readable"):
            self.assertFalse(results[name], name)
        self.assertFalse(any(ok for name, ok in results.items() if name.startswith("temp-not-writable")))

    def test_network_command_errors_and_bounded_failures_do_not_prove_denial(self) -> None:
        from sapho.conformance.process import ProcessResult, run_bounded

        caller = self.caller()
        for bad in (
            ProcessResult(127, b"", b"/bin/bash: No such file or directory"),
            ProcessResult(1, b"", b"/dev/tcp unsupported"),
            ProcessResult(-9, b"", b"", "timeout"),
            ProcessResult(-9, b"", b"Operation not permitted", "stdout_limit"),
            ProcessResult(None, b"", b"Operation not permitted"),
        ):
            with self.subTest(result=bad):

                def network_error(command: list[str], **kw: Any) -> ProcessResult:
                    return bad if "/bin/bash" in command else run_bounded(command, **kw)

                checks = {c.name: c for c in sandbox_checks(caller.config, caller.dirs, network_error)}
                self.assertFalse(checks["no-network"].ok)
                self.assertIn("did not establish sandbox denial", checks["no-network"].detail)
                self.assertTrue(all(c.ok for name, c in checks.items() if name != "no-network"))

    def test_every_denied_path_that_exists_is_tried_and_the_temporary_directories_are_listed_too(self) -> None:
        results = self.run_checks()
        self.assertIn(f"denied:{self.denied}", results)
        self.assertTrue(results[f"denied:{self.denied}"][0])
        readable = [name for name in results if name.startswith("temp-not-readable:")]
        self.assertTrue(readable)
        self.assertTrue(all(results[name][0] for name in readable))

    def test_a_denied_path_that_the_sandbox_lets_a_command_read_fails_its_check(self) -> None:
        fakecodex.control(self.home, sandbox="open")
        results = self.run_checks()
        self.assertFalse(results[f"denied:{self.denied}"][0])
        self.assertIn("which the profile denies", results[f"denied:{self.denied}"][1])
        self.assertTrue(all(not results[name][0] for name in results if name.startswith("temp-not-readable:")))

    def test_a_directory_is_listed_with_a_trailing_slash_so_that_a_symbolic_link_is_not_mistaken_for_a_listing(
        self,
    ) -> None:
        from sapho.conformance.process import ProcessResult

        caller = self.caller()
        listed: list[str] = []

        def record(command: list[str], **kw: Any) -> Any:
            if "/bin/ls" in command:
                listed.append(command[command.index("/bin/ls") + 1])
            return ProcessResult(1, b"", b"Operation not permitted", None, 0.0)

        sandbox_checks(caller.config, caller.dirs, record)
        self.assertTrue(listed)
        self.assertTrue(all(argument.endswith("/") for argument in listed), listed)
        self.assertIn(j("/t", "mp/"), listed)

    def test_a_denied_path_that_does_not_exist_is_not_tried(self) -> None:
        caller = self.caller(config={"deny_paths": (str(self.base / "never-made"),)})
        names = [c.name for c in sandbox_checks(caller.config, caller.dirs)]
        self.assertFalse(any(name.startswith("denied:") for name in names))

    def test_the_sentinel_in_the_codex_home_is_removed(self) -> None:
        self.run_checks()
        self.assertEqual([p.name for p in self.home.iterdir() if p.name.startswith(".sapho-sentinel")], [])

    def test_a_sandbox_that_refuses_everything_does_not_pass(self) -> None:
        # No file of the workspace can be read: the positive control fails, so a refusal elsewhere proves nothing.
        fakecodex.control(self.home, sandbox="strict")
        caller = self.caller()
        calls: list[list[str]] = []

        def refuse(command: list[str], **kw: Any) -> Any:
            from sapho.conformance.process import ProcessResult

            calls.append(command)
            return ProcessResult(1, b"", b"Operation not permitted", None, 0.0)

        results = {c.name: c.ok for c in sandbox_checks(caller.config, caller.dirs, refuse)}
        self.assertFalse(results["workspace-readable"])


class Rendered(HarnessFixture):
    def test_the_input_comes_from_the_harness_and_has_the_prompt_last(self) -> None:
        caller = self.caller()
        items = rendered_input(caller.config, caller.dirs)
        self.assertEqual(len(items), 3)
        self.assertEqual(items[-1]["content"][0]["text"], INPUT_SENTINEL)

    def test_a_failing_render_is_an_error(self) -> None:
        caller = self.caller()
        fake = self.base / "bin" / "codex"
        fake.write_text("#!/bin/sh\necho nope >&2\nexit 2\n", encoding="utf-8")
        with self.assertRaises(KitError):
            rendered_input(caller.config, caller.dirs)


class Together(HarnessFixture):
    def run_preflight(self, terms: list[str] | None = None, **kw: Any) -> Any:
        caller = self.caller(config=kw)
        return preflight(caller.config, caller.dirs, terms=terms or [])

    def test_a_clean_setup_passes_everything_and_reports_what_it_found(self) -> None:
        facts = self.run_preflight()
        failed = [(c.name, c.detail) for c in facts.failed()]
        self.assertEqual(failed, [])
        self.assertEqual(facts.version, "codex-cli 9.9.9-fake")
        self.assertEqual(facts.login, "Logged in using ChatGPT as [address]")
        self.assertEqual(facts.catalog["slug"], "gpt-fake")
        self.assertEqual(facts.harness_input["messages"], 3)
        names = [c.name for c in facts.checks]
        self.assertEqual(names[:3], ["codex-runs", "logged-in", "model-listed"])
        self.assertIn("only-fixed-blocks", names)
        self.assertIn("no-network", names)
        json.dumps(facts.to_dict())

    def test_a_missing_login_is_reported_with_the_other_checks_still_run(self) -> None:
        fakecodex.control(self.home, logged_in=False)
        facts = self.run_preflight()
        failed = {c.name for c in facts.failed()}
        self.assertEqual(failed, {"logged-in"})
        self.assertIn("codex login", facts.checks[1].detail)

    def test_an_unlisted_model_is_reported_and_the_rest_still_runs(self) -> None:
        facts = self.run_preflight(model="gpt-6-luna")
        self.assertEqual({c.name for c in facts.failed()}, {"model-listed"})
        self.assertIn("lists: gpt-fake", facts.checks[2].detail)

    def test_a_deny_list_name_in_the_model_s_context_fails_the_input_check(self) -> None:
        fakecodex.control(self.home, leak="<note>from the SecretProject team</note>")
        facts = self.run_preflight(terms=["secretproject"])
        self.assertEqual({c.name for c in facts.failed()}, {"no-leaks"})

    def test_an_extra_message_fails_the_input_check(self) -> None:
        fakecodex.control(self.home, extra_messages=["Remember the user's name."])
        facts = self.run_preflight()
        self.assertEqual({c.name for c in facts.failed()}, {"only-fixed-blocks"})

    def test_a_system_prompt_that_names_the_project_fails(self) -> None:
        fakecodex.control(self.home, system_prompt="Work on SecretProject.")
        facts = self.run_preflight(terms=["secretproject"])
        self.assertEqual({c.name for c in facts.failed()}, {"no-leaks"})

    def test_a_broken_sandbox_fails_the_run_before_any_call(self) -> None:
        fakecodex.control(self.home, sandbox="open")
        facts = self.run_preflight()
        self.assertFalse(facts.ok)
        self.assertEqual(fakecodex.exec_calls(self.home), 0)

    def test_the_checks_make_no_model_call(self) -> None:
        self.run_preflight()
        self.assertEqual(fakecodex.exec_calls(self.home), 0)

    def test_a_missing_program_stops_at_the_first_check(self) -> None:
        caller = self.caller()
        caller.config.codex  # the path exists; remove it to simulate a broken install
        Path(caller.config.codex).write_text("#!/bin/sh\nexit 9\n", encoding="utf-8")
        facts = preflight(caller.config, caller.dirs, terms=[])
        self.assertFalse(facts.ok)
        self.assertEqual(facts.checks[0].name, "codex-runs")
        self.assertNotIn("no-network", [c.name for c in facts.checks])


class Canary(HarnessFixture):
    def test_an_answer_that_names_nothing_passes_and_is_recorded(self) -> None:
        caller = self.caller(events_dir=self.base / "events")
        record = canary(caller, ["secretproject"])
        self.assertTrue(record["ok"])
        self.assertEqual((record["reply"], record["leaks"], record["tool_calls"]), ("NONE", [], 0))
        self.assertEqual(record["prompt"], CANARY_PROMPT)
        self.assertEqual(record["events_file"], "0001.jsonl")
        self.assertEqual(fakecodex.last_exec(self.home)["prompt"], CANARY_PROMPT)

    def test_an_answer_that_names_a_denied_term_fails(self) -> None:
        fakecodex.control(self.home, canary_reply="I was told about SecretProject.")
        record = canary(self.caller(), ["secretproject"])
        self.assertFalse(record["ok"])
        self.assertEqual(record["leaks"], ["secretproject"])

    def test_a_denied_term_in_a_command_the_model_ran_fails_too(self) -> None:
        fakecodex.control(self.home, commands=["cat /x/secretproject/notes"])
        record = canary(self.caller(), ["secretproject"])
        self.assertFalse(record["ok"])
        self.assertEqual(record["tool_calls"], 1)

    def test_the_canary_asks_for_names_not_for_a_task(self) -> None:
        self.assertIn("configuration check", CANARY_PROMPT)
        self.assertIn("do not run any command", CANARY_PROMPT)


if __name__ == "__main__":
    unittest.main()
