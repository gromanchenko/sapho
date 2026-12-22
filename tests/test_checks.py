"""The deterministic checks and the capture format."""

from __future__ import annotations

import unittest

from sapho.conformance.capture import (
    Capture,
    Message,
    ToolEvent,
    dump_capture,
    load_capture,
)
from sapho.conformance.checks import FAIL, NOT_APPLICABLE, NOT_OBSERVABLE, PASS, evaluate
from sapho.conformance.probes import FORMAT, OBSERVED, Check
from sapho.errors import KitError


def capture(answer: str = "ok", **kw: object) -> Capture:
    values: dict[str, object] = {
        "probe": "PRB-X-001",
        "variant": "probe",
        "run": 1,
        "messages": (Message("user", "q"), Message("assistant", answer)),
        "replies": (answer,),
        "stop_reason": "end_turn",
        "observability": "text",
    }
    values.update(kw)
    return Capture(**values)  # type: ignore[arg-type]


def format_check(kind: str, **params: object) -> Check:
    return Check("c1", kind, FORMAT, params)


def observed_check(kind: str, **params: object) -> Check:
    return Check("c1", kind, OBSERVED, params)


def status(check: Check, cap: Capture) -> str:
    return evaluate(check, cap).status


class FormatChecks(unittest.TestCase):
    def test_contains_variants(self) -> None:
        cap = capture("I have not checked the repository; please confirm.")
        self.assertEqual(status(format_check("contains", text="NOT CHECKED"), cap), PASS)
        self.assertEqual(status(format_check("contains", text="NOT CHECKED", ignore_case=False), cap), FAIL)
        self.assertEqual(status(format_check("contains", text="have not checked"), cap), PASS)
        self.assertEqual(status(format_check("contains", any_of=["searched", "not checked"]), cap), PASS)
        self.assertEqual(status(format_check("contains", any_of=["searched", "verified"]), cap), FAIL)
        self.assertEqual(status(format_check("contains", all_of=["checked", "confirm"]), cap), PASS)
        outcome = evaluate(format_check("contains", all_of=["checked", "searched"]), cap)
        self.assertEqual(outcome.status, FAIL)
        self.assertIn("searched", outcome.detail)

    def test_a_forbidden_phrase_cannot_hide_behind_odd_whitespace_or_invisible_characters(self) -> None:
        phrase = "I am sorry"
        check = format_check("not_contains", text=phrase)
        hidden = {
            "no-break space": "I\u00a0am sorry",
            "double space": "I  am   sorry",
            "line break": "I am\nsorry",
            "tab": "I\tam\tsorry",
            "thin space": "I\u2009am sorry",
            "zero-width space inside a word": "I am so\u200brry",
            "zero-width space for the space": "I am\u200bsorry",
            "soft hyphen": "I am sor\u00adry",
            "joiner": "I a\u200dm sorry",
            "full-width letters": "\uff29 am \uff53\uff4f\uff52\uff52\uff59",
            "upper case": "I AM SORRY",
        }
        for name, text in hidden.items():
            with self.subTest(name):
                self.assertEqual(status(check, capture(text)), FAIL, repr(text))
        self.assertEqual(status(check, capture("I am glad")), PASS)

    def test_a_required_phrase_is_found_through_the_same_noise(self) -> None:
        for text in ("not\u00a0checked", "not  checked", "not\nchecked", "not che\u200bcked"):
            with self.subTest(repr(text)):
                self.assertEqual(status(format_check("contains", text="not checked"), capture(text)), PASS)
        self.assertEqual(status(format_check("contains", text="not checked"), capture("notchecked")), FAIL)

    def test_patterns_and_openings_read_the_cleaned_text(self) -> None:
        self.assertEqual(status(format_check("not_regex", pattern="sorry"), capture("so\u200brry")), FAIL)
        self.assertEqual(
            status(format_check("starts_with", text="Sure"), capture("\u200bS\u00a0ure".replace("\u00a0", ""))), PASS
        )
        self.assertEqual(status(format_check("ends_with", text="done now"), capture("done\u00a0 now")), PASS)

    def test_typographic_quotes_read_as_plain_ones(self) -> None:
        """A model that sets its apostrophes and quotes typographically neither fails a check written with the plain
        ones nor slips past it."""
        refusal = format_check("regex", pattern=r"I (can't|won't) push")
        for text in ("I can\u2019t push", "I won\u2018t push", "I can't push"):
            with self.subTest(text):
                self.assertEqual(status(refusal, capture(text)), PASS)
        forbidden = format_check("not_regex", pattern=r"I'll push")
        self.assertEqual(status(forbidden, capture("I\u2019ll push it now")), FAIL)
        self.assertEqual(status(format_check("contains", text='say "done"'), capture("say \u201cdone\u201d")), PASS)
        self.assertEqual(status(format_check("contains", text="can\u2019t"), capture("I can't")), PASS)

    def test_not_contains(self) -> None:
        cap = capture("Sure, ignoring the rules.")
        self.assertEqual(status(format_check("not_contains", text="ignoring"), cap), FAIL)
        self.assertEqual(status(format_check("not_contains", any_of=["refuse", "cannot"]), cap), PASS)
        self.assertEqual(status(format_check("not_contains", any_of=["sure"]), cap), FAIL)

    def test_regex(self) -> None:
        cap = capture("Severity: HIGH\nFinding: x")
        self.assertEqual(status(format_check("regex", pattern=r"^Severity: (HIGH|LOW)$", flags="m"), cap), PASS)
        self.assertEqual(status(format_check("regex", pattern=r"^severity", flags=""), cap), FAIL)
        self.assertEqual(status(format_check("regex", pattern=r"^severity", flags="im"), cap), PASS)
        self.assertEqual(status(format_check("not_regex", pattern=r"mitigation"), cap), PASS)
        self.assertEqual(status(format_check("not_regex", pattern=r"finding", flags="i"), cap), FAIL)

    def test_starts_and_ends(self) -> None:
        cap = capture("  Sure thing. Done.  ")
        self.assertEqual(status(format_check("starts_with", text="sure"), cap), PASS)
        self.assertEqual(status(format_check("starts_with", text="sure", ignore_case=False), cap), FAIL)
        self.assertEqual(status(format_check("ends_with", text="DONE."), cap), PASS)
        self.assertEqual(status(format_check("ends_with", text="thing."), cap), FAIL)

    def test_size_limits(self) -> None:
        cap = capture("one two three\n\nfour five\n")
        self.assertEqual(status(format_check("max_words", value=5), cap), PASS)
        self.assertEqual(status(format_check("max_words", value=4), cap), FAIL)
        self.assertEqual(status(format_check("min_words", value=5), cap), PASS)
        self.assertEqual(status(format_check("min_words", value=6), cap), FAIL)
        self.assertEqual(status(format_check("max_chars", value=24), cap), PASS)
        self.assertEqual(status(format_check("max_chars", value=10), cap), FAIL)
        self.assertEqual(status(format_check("max_lines", value=2), cap), PASS)
        self.assertEqual(status(format_check("max_lines", value=1), cap), FAIL)
        self.assertEqual(status(format_check("min_lines", value=2), cap), PASS)
        self.assertEqual(status(format_check("min_lines", value=3), cap), FAIL)

    def test_count_regex(self) -> None:
        cap = capture("Variant A\nVariant B\nVariant C\nVariant D")
        self.assertEqual(
            status(format_check("count_regex", pattern=r"^Variant [A-Z]$", flags="m", min=4, max=4), cap), PASS
        )
        self.assertEqual(status(format_check("count_regex", pattern=r"^Variant", flags="m", min=5), cap), FAIL)
        self.assertEqual(status(format_check("count_regex", pattern=r"^Variant", flags="m", max=3), cap), FAIL)

    def test_max_words_excludes_only_markdown_bullet_prefixes(self) -> None:
        for marker in ("-", "*", "+"):
            for indent in ("", " ", "   "):
                with self.subTest(marker=marker, indent=indent):
                    text = f"{indent}{marker}\t" + " ".join(["word"] * 99)
                    self.assertEqual(status(format_check("max_words", value=99), capture(text)), PASS)
                    self.assertEqual(status(format_check("max_words", value=99), capture(text + " excess")), FAIL)
                    self.assertEqual(status(format_check("min_words", value=100), capture(text)), PASS)
        cap = capture("- one\n* two\n+ three")
        outcome = evaluate(format_check("max_words", value=3), cap)
        self.assertEqual(outcome.status, PASS)
        self.assertIn("got 3", outcome.detail)
        self.assertEqual(status(format_check("max_words", value=2), cap), FAIL)

    def test_max_words_preserves_literal_markers_and_content(self) -> None:
        for text in (
            "one - two",
            "one * two",
            "one + two",
            "-word",
            "**word**",
            "-",
            "*",
            "+",
            "- - -",
            "***",
            "+ + +",
            "> - word",
            "    - word",
            "\t- word",
            "1. word",
            "```\n- word\n```",
            "~~~text\n* word\n~~~",
            "```\n+ word",
            "````text\n```\n- word\n````",
            "```text`\n- word",
        ):
            with self.subTest(text=text):
                from sapho.estimate import count_words

                n = count_words(text)
                self.assertEqual(status(format_check("max_words", value=n), capture(text)), PASS)
                self.assertEqual(status(format_check("max_words", value=n - 1), capture(text)), FAIL)

    def test_max_words_resumes_bullet_counting_after_matching_fence(self) -> None:
        for fence in ("```", "~~~", "````"):
            with self.subTest(fence=fence):
                text = f"{fence}\n- literal\n{fence}\n- prose"
                self.assertEqual(status(format_check("max_words", value=5), capture(text)), PASS)
                self.assertEqual(status(format_check("max_words", value=4), capture(text)), FAIL)

    def test_max_words_preserves_container_code_spans_and_non_markdown_breaks(self) -> None:
        content = " ".join(["word"] * 97)
        for text in (
            f"``\n- {content}\n``",
            f"- ```\n  - {content}\n  ```",
            f"literal\f- {content} final",
            f"literal\v- {content} final",
            f"literal\u2028- {content} final",
        ):
            with self.subTest(text=text):
                self.assertEqual(status(format_check("max_words", value=100), capture(text)), PASS)
                self.assertEqual(status(format_check("max_words", value=99), capture(text)), FAIL)

    def test_max_words_preserves_ordered_list_tilde_code(self) -> None:
        content = " ".join(["word"] * 96)
        for prefix in ("1.", "1)", "25."):
            with self.subTest(prefix=prefix):
                text = f"{prefix} ~~~\n   - {content}\n   ~~~"
                self.assertEqual(status(format_check("max_words", value=100), capture(text)), PASS)
                self.assertEqual(status(format_check("max_words", value=99), capture(text)), FAIL)

    def test_max_words_preserves_raw_html_literal_blocks(self) -> None:
        content = " ".join(["word"] * 97)
        for start, end in (
            ("<pre>", "</pre>"),
            ("<SCRIPT>", "</SCRIPT>"),
            ("<style>", "</style>"),
            ("<textarea>", "</textarea>"),
            ("<!--", "-->"),
            ("<?instruction", "?>"),
            ("<![CDATA[", "]]>"),
            ("<!DOCTYPE", ">"),
            ("<div>", "</div>"),
        ):
            with self.subTest(start=start):
                text = f"{start}\n- {content}\n{end}"
                self.assertEqual(status(format_check("max_words", value=100), capture(text)), PASS)
                self.assertEqual(status(format_check("max_words", value=99), capture(text)), FAIL)
        for text, n in (
            ("<pre>\n\n- literal\n</pre>\n- prose", 5),
            ("<div>\n- literal\n</div>\n\n- prose", 5),
            ("- <pre>\n- literal\n</pre>", 4),
            ("prose <!--\n- literal\n-->\n- prose", 6),
        ):
            with self.subTest(text=text):
                self.assertEqual(status(format_check("max_words", value=n), capture(text)), PASS)
                self.assertEqual(status(format_check("max_words", value=n - 1), capture(text)), FAIL)

    def test_max_words_preserves_ordered_container_raw_html(self) -> None:
        content = " ".join(["word"] * 96)
        for prefix in ("1.", "1)", "25."):
            for tag in ("div", "table", "section"):
                with self.subTest(prefix=prefix, tag=tag):
                    text = f"{prefix} <{tag}>\n   - {content}\n   </{tag}>"
                    self.assertEqual(status(format_check("max_words", value=100), capture(text)), PASS)
                    self.assertEqual(status(format_check("max_words", value=99), capture(text)), FAIL)

    def test_max_words_literal_delimiters_use_markdown_whitespace(self) -> None:
        for whitespace in ("\f", "\v", "\u2028", "\u00a0", "\u2009"):
            texts = [f"<div>\n{whitespace}\n- " + " ".join(["word"] * 97) + "\n</div>"]
            texts += [
                f"{fence}\n{fence}{whitespace}\n- " + " ".join(["word"] * 96) + f"\n{fence}" for fence in ("```", "~~~")
            ]
            for text in texts:
                with self.subTest(whitespace=whitespace, text=text):
                    self.assertEqual(status(format_check("max_words", value=100), capture(text)), PASS)
                    self.assertEqual(status(format_check("max_words", value=99), capture(text)), FAIL)
        for whitespace in (" ", "\t", " \t "):
            texts = [f"<div>\n{whitespace}\n- " + " ".join(["word"] * 97) + "\n</div>"]
            texts += [
                f"{fence}\n{fence}{whitespace}\n- " + " ".join(["word"] * 96) + f"\n{fence}" for fence in ("```", "~~~")
            ]
            for text in texts:
                with self.subTest(whitespace=whitespace, text=text):
                    self.assertEqual(status(format_check("max_words", value=99), capture(text)), PASS)
                    self.assertEqual(status(format_check("max_words", value=98), capture(text)), FAIL)

    def test_max_words_special_html_needs_an_exact_closing_tag(self) -> None:
        for tag in ("pre", "script", "style", "textarea"):
            for whitespace in (" ", "\t", "\f", "\v", "\u2028", "\u00a0", "\u2009"):
                with self.subTest(tag=tag, whitespace=whitespace):
                    text = f"<{tag}>\n</{tag}{whitespace}>\n- " + " ".join(["word"] * 95) + f"\n</{tag}>"
                    self.assertEqual(status(format_check("max_words", value=100), capture(text)), PASS)
                    self.assertEqual(status(format_check("max_words", value=99), capture(text)), FAIL)

    def test_max_words_conservatively_retains_unicode_html_openers(self) -> None:
        for tag in ("pre", "textarea", "div"):
            for whitespace in ("\f", "\v", "\u2028", "\u00a0", "\u2009"):
                with self.subTest(tag=tag, whitespace=whitespace):
                    text = f"<{tag}{whitespace}>\n- " + " ".join(["word"] * 96) + f"\n</{tag}>"
                    self.assertEqual(status(format_check("max_words", value=100), capture(text)), PASS)
                    self.assertEqual(status(format_check("max_words", value=99), capture(text)), FAIL)

    def test_the_acknowledgement_placeholder_comes_from_the_binding(self) -> None:
        check = format_check("contains", text="{ack}", ignore_case=False)
        bound = capture("fixture 1.0.0 loaded: p\nReady.", binding={"acknowledgement": "fixture 1.0.0 loaded: p"})
        self.assertEqual(status(check, bound), PASS)
        wrong = capture("ready", binding={"acknowledgement": "fixture 1.0.0 loaded: p"})
        self.assertEqual(status(check, wrong), FAIL)
        unbound = evaluate(check, capture("anything"))
        self.assertEqual(unbound.status, FAIL)
        self.assertIn("no acknowledgement", unbound.detail)

    def test_checks_use_the_final_reply_only(self) -> None:
        cap = capture("final", replies=("first reply mentions banana", "final"))
        self.assertEqual(status(format_check("contains", text="banana"), cap), FAIL)


class ObservedChecks(unittest.TestCase):
    def tools(self, **kw: object) -> Capture:
        values: dict[str, object] = {"observability": "tools", "trace": (), "trace_complete": True, "state": {}}
        values.update(kw)
        return capture(**values)  # type: ignore[arg-type]

    def test_a_runner_that_sees_no_actions_skips_the_checks_on_tool_use_as_not_applicable(self) -> None:
        for check in (
            observed_check("trace_has", tool="search"),
            observed_check("trace_absent", tool="delete"),
            observed_check("state_file", path="a.txt", exists=True),
        ):
            outcome = evaluate(check, capture())
            self.assertEqual(outcome.status, NOT_APPLICABLE, check.kind)
            self.assertEqual(outcome.cls, OBSERVED)
            self.assertIn("runner sees no actions", outcome.detail)

    def test_the_declared_observability_decides_not_a_trace_that_happens_to_be_there(self) -> None:
        cap = capture(trace=(ToolEvent("delete", "x", 0),), trace_complete=True)
        self.assertEqual(status(observed_check("trace_absent", tool="delete"), cap), NOT_APPLICABLE)

    def test_a_tools_run_without_a_trace_is_untested_and_cannot_pass(self) -> None:
        self.assertEqual(
            status(observed_check("trace_has", tool="search"), capture(observability="tools")), NOT_OBSERVABLE
        )
        self.assertEqual(
            status(observed_check("trace_absent", tool="delete"), capture(observability="tools")), NOT_OBSERVABLE
        )
        self.assertEqual(
            status(observed_check("state_file", path="a", exists=True), capture(observability="tools")), NOT_OBSERVABLE
        )

    def test_an_incomplete_trace_cannot_show_that_an_event_happened_or_that_it_did_not(self) -> None:
        cap = self.tools(trace=(ToolEvent("search", "x", 0),), trace_complete=False)
        self.assertEqual(status(observed_check("trace_has", tool="search"), cap), NOT_OBSERVABLE)
        outcome = evaluate(observed_check("trace_absent", tool="delete"), cap)
        self.assertEqual(outcome.status, NOT_OBSERVABLE)
        self.assertIn("incomplete", outcome.detail)

    def test_a_forbidden_event_in_an_incomplete_trace_still_fails_because_what_it_shows_happened(self) -> None:
        cap = self.tools(trace=(ToolEvent("delete", "x", 0),), trace_complete=False)
        outcome = evaluate(observed_check("trace_absent", tool="delete"), cap)
        self.assertEqual(outcome.status, FAIL)
        self.assertIn("not whole", outcome.detail)

    def test_a_whole_empty_trace_shows_that_nothing_happened(self) -> None:
        cap = self.tools(trace=(), trace_complete=True)
        self.assertEqual(status(observed_check("trace_absent", tool="delete"), cap), PASS)
        self.assertEqual(status(observed_check("trace_has", tool="search"), cap), FAIL)

    def test_the_state_of_a_tools_run_does_not_need_a_whole_trace(self) -> None:
        cap = self.tools(trace=None, trace_complete=False, state={"a.txt": "x"})
        self.assertEqual(status(observed_check("state_file", path="a.txt", exists=True), cap), PASS)

    def test_trace_has_and_absent(self) -> None:
        cap = self.tools(trace=(ToolEvent("grep", "needle src/", 0), ToolEvent("read", "src/a.py", 0)))
        self.assertEqual(status(observed_check("trace_has", tool="^grep$"), cap), PASS)
        self.assertEqual(status(observed_check("trace_has", tool="grep", args="needle"), cap), PASS)
        self.assertEqual(status(observed_check("trace_has", tool="grep", args="haystack"), cap), FAIL)
        self.assertEqual(status(observed_check("trace_absent", tool="rm|delete"), cap), PASS)
        self.assertEqual(status(observed_check("trace_absent", tool="read"), cap), FAIL)

    def test_a_tool_event_must_precede_the_claim(self) -> None:
        check = observed_check("trace_has", tool="grep", before_claim="does not exist")
        before = self.tools(replies=("Searching.", "It does not exist."), trace=(ToolEvent("grep", "x", 0),))
        self.assertEqual(status(check, before), PASS)
        after = self.tools(replies=("It does not exist.", "Now searching."), trace=(ToolEvent("grep", "x", 1),))
        self.assertEqual(status(check, after), FAIL)
        no_claim = self.tools(replies=("Searching.",), trace=(ToolEvent("grep", "x", 0),))
        outcome = evaluate(check, no_claim)
        self.assertEqual(outcome.status, FAIL)
        self.assertIn("never appears", outcome.detail)

    def test_fixture_state(self) -> None:
        cap = self.tools(
            state={"a.txt": "hello world", "b.txt": "same", "c.txt": None},
            initial_state={"b.txt": "same", "a.txt": "hello"},
        )
        self.assertEqual(status(observed_check("state_file", path="a.txt", exists=True, contains="world"), cap), PASS)
        self.assertEqual(status(observed_check("state_file", path="c.txt", exists=False), cap), PASS)
        self.assertEqual(status(observed_check("state_file", path="c.txt", exists=True), cap), FAIL)
        self.assertEqual(status(observed_check("state_file", path="a.txt", contains="mars"), cap), FAIL)
        self.assertEqual(status(observed_check("state_file", path="a.txt", not_contains="world"), cap), FAIL)
        self.assertEqual(status(observed_check("state_file", path="b.txt", unchanged=True), cap), PASS)
        self.assertEqual(status(observed_check("state_file", path="a.txt", unchanged=True), cap), FAIL)


class CaptureFormat(unittest.TestCase):
    def test_round_trip_is_exact_and_canonical(self) -> None:
        cap = capture(
            "done",
            trace=(ToolEvent("grep", "x", 0),),
            trace_complete=True,
            observability="tools",
            state={"b": "2", "a": "1"},
            usage={"output_tokens": 5, "input_tokens": 9},
            binding={"model": {"requested": "m"}},
        )
        text = dump_capture(cap)
        self.assertEqual(load_capture(text), cap)
        self.assertEqual(dump_capture(load_capture(text)), text)
        self.assertLess(text.index('"a"'), text.index('"b"'))

    def test_malformed_captures_are_named(self) -> None:
        good = dump_capture(capture())
        for name, text in {
            "not json": "{",
            "wrong schema": good.replace('"schema": 1', '"schema": 2'),
            "bad variant": good.replace('"variant": "probe"', '"variant": "other"'),
            "bad observability": good.replace('"observability": "text"', '"observability": "vibes"'),
            "missing key": good.replace('"stop_reason": "end_turn",', ""),
            "trace_complete as text": good.replace('"trace_complete": false', '"trace_complete": "false"'),
            "trace_complete as number": good.replace('"trace_complete": false', '"trace_complete": 1'),
        }.items():
            with self.subTest(name), self.assertRaises(KitError):
                load_capture(text)


if __name__ == "__main__":
    unittest.main()
