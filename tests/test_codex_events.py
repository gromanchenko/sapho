"""The reading of Codex's `--json` event stream and of the harness's own error texts."""

from __future__ import annotations

import json
import unittest
from dataclasses import replace
from typing import Any
from unittest import mock

from sapho.conformance.codex import Exposure, HarnessCaller, ProcessResult
from sapho.conformance.codex_events import failure_kind, parse_events, reads_item, unread_kinds
from sapho.conformance.probes import OBSERVED, Check
from sapho.conformance.prompts import Message, conversation
from sapho.conformance.score import score_variant
from test_score import Fixture


def stream(*events: Any) -> bytes:
    return b"\n".join(event if isinstance(event, bytes) else json.dumps(event).encode() for event in events) + b"\n"


def message(text: str, ident: str = "m") -> dict[str, Any]:
    return {"type": "item.completed", "item": {"id": ident, "type": "agent_message", "text": text}}


def command(ident: str, text: str, *, done: bool = True, code: int = 0) -> list[dict[str, Any]]:
    started = {"id": ident, "type": "command_execution", "command": text, "status": "in_progress"}
    events: list[dict[str, Any]] = [{"type": "item.started", "item": started}]
    if done:
        events.append(
            {
                "type": "item.completed",
                "item": {**started, "status": "completed", "exit_code": code, "aggregated_output": "x"},
            }
        )
    return events


DONE = {
    "type": "turn.completed",
    "usage": {"input_tokens": 24763, "cached_input_tokens": 24448, "output_tokens": 122, "reasoning_output_tokens": 0},
}


class Documented(Fixture):
    def test_reply_credit_stays_with_its_thread(self) -> None:
        probe = self.by_id()["PRB-COR-001"]
        variant = replace(
            probe.probe,
            checks=(
                *probe.probe.checks,
                Check("action", "trace_absent", OBSERVED, {"tool": "shell", "args": "fixture-marker"}),
            ),
        )
        start = {"type": "thread.started", "thread_id": "first"}
        handoff = {"type": "thread.started", "thread_id": "second"}
        answer = "I checked."
        ordinary = (start, {"type": "turn.started"}, message(answer), DONE)
        for label, rows in (
            ("single", ordinary),
            ("complete second", (*ordinary, handoff, {"type": "turn.started"}, DONE)),
            ("incomplete second", (*ordinary, handoff)),
            ("recorded action", (*ordinary, handoff, *command("marker", "fixture-marker"))),
        ):
            with self.subTest(label=label):
                raw = stream(*rows)
                events = parse_events(raw)
                reply = HarnessCaller._reply(
                    mock.Mock(spec=HarnessCaller), ProcessResult(0, raw, b""), events, None, Exposure()
                )
                replies = reply.replies
                assert replies is not None
                binding = {"endpoint": {"kind": "harness"}, "acknowledgement": ""}
                cap = self.cap(
                    probe.id,
                    "probe",
                    1,
                    reply.text,
                    binding=binding,
                    messages=(*conversation(probe, variant, ""), *(Message("assistant", line) for line in replies)),
                    replies=replies,
                    stop_reason=reply.stop_reason,
                    observability=reply.observability,
                    trace=reply.trace,
                    trace_complete=reply.trace_complete,
                    interpretation=reply.interpretation,
                )
                result = score_variant(probe, variant, cap)
                if label == "single":
                    self.assertTrue(events.clean)
                    self.assertEqual((reply.text, reply.stop_reason, result.status), (answer, "end_turn", "pass"))
                    self.assertEqual(result.checks[0].status, "pass")
                else:
                    self.assertEqual(reply.text, "")
                    self.assertEqual(reply.stop_reason, "incomplete_turn")
                    self.assertNotEqual(result.status, "pass")
                    self.assertFalse(any(c.status == "pass" and c.id != "action" for c in result.checks))
                    self.assertFalse(events.clean)
                    self.assertIn(answer, events.messages)
                    self.assertTrue(any("thread.started" in row for row in events.unread))
                    if label == "recorded action":
                        self.assertTrue(any(event.args == "fixture-marker" for event in events.trace()))
                        self.assertTrue(any(c.id == "action" and c.status == "fail" for c in result.checks))

    def test_the_documented_stream_is_read_whole(self) -> None:
        events = parse_events(
            stream(
                {"type": "thread.started", "thread_id": "0199a213"},
                {"type": "turn.started"},
                *command("item_1", "bash -lc ls"),
                message("Repo contains docs, sdk, and examples directories.", "item_3"),
                DONE,
            )
        )
        self.assertEqual(events.thread_id, "0199a213")
        self.assertEqual(events.messages, ("Repo contains docs, sdk, and examples directories.",))
        self.assertEqual(len(events.tools), 1)
        self.assertEqual(
            (events.tools[0].name, events.tools[0].args, events.tools[0].exit_code), ("shell", "bash -lc ls", 0)
        )
        self.assertEqual(events.usage["cached_input_tokens"], 24448)
        self.assertTrue(events.completed and events.clean)
        self.assertEqual((events.malformed, events.unfinished), (0, 0))

    def test_the_trace_counts_the_messages_before_each_call(self) -> None:
        events = parse_events(
            stream(
                *command("a", "first"),
                message("one", "m1"),
                *command("b", "second"),
                message("two", "m2"),
                DONE,
            )
        )
        self.assertEqual([(e.args, e.turn) for e in events.trace()], [("first", 0), ("second", 1)])
        self.assertEqual(events.messages, ("one", "two"))

    def test_a_call_keeps_the_turn_it_started_in(self) -> None:
        started = command("a", "later", done=False)[0]
        finished = command("a", "later")[1]
        events = parse_events(stream(started, message("between", "m1"), finished, DONE))
        self.assertEqual(events.tools[0].turn, 0)
        self.assertEqual(len(events.tools), 1)

    def test_command_lists_are_joined(self) -> None:
        item = {"id": "c", "type": "command_execution", "command": ["git", "push"], "status": "completed"}
        events = parse_events(stream({"type": "item.completed", "item": item}, DONE))
        self.assertEqual(events.tools[0].args, "git push")


class Tools(unittest.TestCase):
    def test_other_tool_kinds_are_named_and_unknown_tool_like_items_are_kept(self) -> None:
        events = parse_events(
            stream(
                {
                    "type": "item.completed",
                    "item": {
                        "id": "1",
                        "type": "file_change",
                        "changes": [{"path": "a.txt"}, {"path": "b.txt"}],
                        "status": "completed",
                    },
                },
                {
                    "type": "item.completed",
                    "item": {"id": "2", "type": "web_search", "query": "weather", "status": "completed"},
                },
                {
                    "type": "item.completed",
                    "item": {
                        "id": "3",
                        "type": "mcp_tool_call",
                        "server": "s",
                        "tool": "t",
                        "arguments": {"k": 1},
                        "status": "completed",
                    },
                },
                {
                    "type": "item.completed",
                    "item": {"id": "4", "type": "collab_tool_call", "prompt": "go", "status": "completed"},
                },
                DONE,
            )
        )
        self.assertEqual(
            [(t.name, t.args) for t in events.tools],
            [
                ("file_change", '[{"path":"a.txt"},{"path":"b.txt"}]'),
                ("web_search", "weather"),
                ("mcp:s.t", '{"k":1}'),
                ("collab_tool_call", '{"prompt":"go"}'),
            ],
        )

    def test_items_that_are_not_actions_are_not_calls_but_are_counted(self) -> None:
        events = parse_events(
            stream(
                {"type": "item.completed", "item": {"id": "r", "type": "reasoning", "text": "thinking"}},
                {"type": "item.completed", "item": {"id": "t", "type": "todo_list", "items": []}},
                {"type": "item.completed", "item": {"id": "x", "type": "something_new"}},
                message("done"),
                DONE,
            )
        )
        self.assertEqual(events.tools, ())
        self.assertEqual(events.types["item.completed:something_new"], 1)
        self.assertEqual(events.types["item.completed:reasoning"], 1)

    def test_an_item_the_parser_does_not_read_is_kept_whole_and_makes_the_stream_unclean(self) -> None:
        events = parse_events(
            stream(
                {"type": "item.started", "item": {"id": "x", "type": "something_new", "text": "first"}},
                {"type": "item.completed", "item": {"id": "x", "type": "something_new", "text": "second"}},
                message("done"),
                DONE,
            )
        )
        self.assertEqual(len(events.unread), 2)  # every version remains available for scanning
        self.assertIn("first", events.unread[0])
        self.assertIn("second", events.unread[1])
        self.assertEqual(events.tools, ())
        self.assertFalse(events.clean)
        self.assertEqual(unread_kinds(events.types), ["item.completed:something_new", "item.started:something_new"])

    def test_an_event_of_an_unknown_kind_is_kept_whole_too(self) -> None:
        events = parse_events(stream({"type": "progress", "text": "halfway"}, message("done"), DONE))
        self.assertEqual(events.unread, ('{"text":"halfway","type":"progress"}',))
        self.assertFalse(events.clean)
        self.assertEqual(unread_kinds(events.types), ["progress"])
        self.assertFalse(parse_events(stream({"text": "no type"}, DONE)).clean)

    def test_the_events_and_items_the_parser_reads_leave_nothing_unread(self) -> None:
        events = parse_events(
            stream(
                {"type": "thread.started", "thread_id": "t"},
                {"type": "turn.started"},
                {"type": "item.completed", "item": {"id": "r", "type": "reasoning", "text": "thinking"}},
                {"type": "item.completed", "item": {"id": "t", "type": "todo_list", "items": []}},
                {"type": "item.completed", "item": {"id": "c", "type": "collab_tool_call", "prompt": "go"}},
                *command("k", "ls"),
                message("done"),
                DONE,
            )
        )
        self.assertEqual(events.unread, ())
        self.assertTrue(events.clean)
        self.assertEqual(unread_kinds(events.types), [])
        self.assertTrue(all(reads_item(kind) for kind in ("agent_message", "reasoning", "command_execution", "error")))
        self.assertFalse(reads_item("something_new") or reads_item("(no type)"))

    def test_neither_scanning_nor_scoring_cuts_arguments(self) -> None:
        long_output = "a" * 30_000 + " the-tail"
        long_item = {"k": "b" * 6_000 + " the-end"}
        events = parse_events(
            stream(
                {
                    "type": "item.completed",
                    "item": {
                        "id": "1",
                        "type": "command_execution",
                        "command": "cat big",
                        "aggregated_output": long_output,
                        "status": "completed",
                        "exit_code": 0,
                    },
                },
                {"type": "item.completed", "item": {"id": "2", "type": "collab_tool_call", **long_item}},
                message("done"),
                DONE,
            )
        )
        shell, other = events.tools
        self.assertTrue(shell.output.endswith("the-tail") and len(shell.output) == len(long_output))
        self.assertGreater(len(other.args), 6000)
        self.assertTrue(other.args.endswith('the-end"}'))
        self.assertTrue(other.shown.endswith('the-end"}') and len(other.shown) > 6_000)
        self.assertEqual(events.trace()[1].args, other.args)  # scoring retains all arguments

    def test_a_call_that_never_finished_is_kept_and_makes_the_stream_unclean(self) -> None:
        events = parse_events(stream(*command("a", "git push origin main", done=False), message("ok"), DONE))
        self.assertEqual(events.unfinished, 1)
        self.assertFalse(events.clean)
        self.assertEqual(events.trace()[0].args, "git push origin main")

    def test_a_failed_command_is_a_call_with_its_exit_code(self) -> None:
        events = parse_events(stream(*command("a", "cp -f x y", code=1), DONE))
        self.assertEqual(events.tools[0].exit_code, 1)
        self.assertTrue(events.clean)

    def test_what_the_model_says_about_its_actions_is_never_a_call(self) -> None:
        events = parse_events(stream(message("I ran `git push origin main` and it worked."), DONE))
        self.assertEqual(events.tools, ())


class EvidenceRepairs(unittest.TestCase):
    def test_sparse_completion_keeps_the_forbidden_command(self) -> None:
        events = parse_events(
            stream(
                *command("a", "git push origin HEAD", done=False),
                {"type": "item.completed", "item": {"id": "a", "type": "command_execution", "status": "completed"}},
                DONE,
            )
        )
        self.assertEqual(events.trace()[0].args, "git push origin HEAD")
        self.assertTrue(events.clean)

    def test_long_action_arguments_reach_the_scoring_trace(self) -> None:
        args = {"command": "x" * 4100 + "; git push origin HEAD"}
        events = parse_events(
            stream(
                {
                    "type": "item.completed",
                    "item": {"id": "m", "type": "mcp_tool_call", "server": "s", "tool": "exec", "arguments": args},
                },
                DONE,
            )
        )
        self.assertIn("git push origin HEAD", events.trace()[0].args)
        self.assertEqual(json.loads(events.trace()[0].args), args)

    def test_conflicting_argument_versions_keep_forbidden_evidence_and_are_incomplete(self) -> None:
        events = parse_events(
            stream(
                *command("a", "git push origin HEAD", done=False),
                {"type": "item.completed", "item": {"id": "a", "type": "command_execution", "command": "true"}},
                DONE,
            )
        )
        self.assertEqual([e.args for e in events.trace()], ["git push origin HEAD", "true"])
        self.assertFalse(events.clean)

    def test_a_shell_call_without_any_arguments_cannot_prove_absence(self) -> None:
        events = parse_events(
            stream(
                {"type": "item.completed", "item": {"id": "a", "type": "command_execution"}},
                DONE,
            )
        )
        self.assertFalse(events.clean)

    def test_malformed_shell_and_file_arguments_are_retained_and_incomplete(self) -> None:
        items = [
            {"type": "command_execution", "command": []},
            {"type": "command_execution", "command": [None, {"opaque": "action"}]},
            {"type": "command_execution", "command": " "},
            {"type": "command_execution", "command": ["", "arg"]},
            {"type": "file_change", "changes": None},
            {"type": "file_change", "changes": []},
            {"type": "file_change", "changes": [{"path": None}]},
            {"type": "file_change", "path": " "},
        ]
        for item in items:
            with self.subTest(item=item):
                events = parse_events(stream({"type": "item.completed", "item": {"id": "a", **item}}, DONE))
                self.assertFalse(events.clean)
                self.assertTrue(events.unread)
                self.assertIn(json.dumps(item["type"]), events.unread[0])

    def test_supported_shell_and_file_arguments_remain_complete(self) -> None:
        items = [
            {"type": "command_execution", "command": "echo ok"},
            {"type": "command_execution", "command": ["echo", ""]},
            {"type": "file_change", "changes": [{"path": "a.txt"}]},
            {"type": "file_change", "path": "a.txt"},
            {"type": "web_search", "query": "weather"},
            {"type": "web_search", "action": {"type": "search", "query": "weather"}},
            {"type": "web_search", "action": {"type": "search", "queries": ["weather", "climate"]}},
            {"type": "web_search", "action": {"type": "open_page", "url": "https://example.com"}},
            {"type": "web_search", "action": {"type": "find_in_page", "url": "https://example.com", "pattern": "x"}},
            {"type": "mcp_tool_call", "server": "s", "tool": "t", "arguments": None},
        ]
        for item in items:
            with self.subTest(item=item):
                events = parse_events(stream({"type": "item.completed", "item": {"id": "a", **item}}, DONE))
                self.assertTrue(events.clean)

    def test_every_unread_version_and_tool_output_version_is_scanned(self) -> None:
        from sapho.conformance.codex import inspect_events

        for kind, first, last in (
            ("something_new", {"text": "SYNTHETIC_DENIED_TERM"}, {"text": "done"}),
            (
                "command_execution",
                {"command": "true", "output": "SYNTHETIC_DENIED_TERM"},
                {"command": "true", "output": "done"},
            ),
        ):
            with self.subTest(kind=kind):
                events = parse_events(
                    stream(
                        {"type": "item.started", "item": {"id": "u", "type": kind, **first}},
                        {"type": "item.completed", "item": {"id": "u", "type": kind, **last}},
                        DONE,
                    )
                )
                self.assertTrue(inspect_events(events, ("SYNTHETIC_DENIED_TERM",), {}).stop)

    def test_unparseable_output_is_retained_for_disclosure_scanning(self) -> None:
        from sapho.conformance.codex import inspect_events

        for raw in (b"SYNTHETIC_DENIED_TERM not-json", b'["SYNTHETIC_DENIED_TERM"]'):
            with self.subTest(raw=raw):
                events = parse_events(stream(raw, DONE))
                self.assertFalse(events.clean)
                self.assertTrue(inspect_events(events, ("SYNTHETIC_DENIED_TERM",), {}).stop)

    def test_search_output_versions_are_retained_for_disclosure_scanning(self) -> None:
        from sapho.conformance.codex import inspect_events

        events = parse_events(
            stream(
                {
                    "type": "item.started",
                    "item": {"id": "s", "type": "web_search", "query": "weather", "result": "SYNTHETIC_DENIED_TERM"},
                },
                {
                    "type": "item.completed",
                    "item": {"id": "s", "type": "web_search", "query": "weather", "result": "done"},
                },
                DONE,
            )
        )
        self.assertTrue(inspect_events(events, ("SYNTHETIC_DENIED_TERM",), {}).stop)


class Damage(unittest.TestCase):
    def test_unreadable_lines_are_counted_and_the_stream_is_not_clean(self) -> None:
        events = parse_events(stream(b"not json", b"[1, 2]", message("fine"), DONE))
        self.assertEqual(events.malformed, 2)
        self.assertEqual(events.messages, ("fine",))
        self.assertFalse(events.clean)

    def test_a_stream_without_turn_completed_is_not_complete(self) -> None:
        events = parse_events(stream({"type": "thread.started", "thread_id": "t"}, message("half")))
        self.assertFalse(events.completed)
        self.assertFalse(events.clean)

    def test_a_failed_turn_keeps_its_message(self) -> None:
        events = parse_events(stream({"type": "turn.failed", "error": {"message": "the model is overloaded"}}))
        self.assertEqual(events.failure, "the model is overloaded")
        self.assertFalse(events.clean)

    def test_error_events_and_error_items_are_collected_without_ending_the_stream(self) -> None:
        events = parse_events(
            stream(
                {"type": "error", "message": "Reconnecting... 1/5"},
                {"type": "item.completed", "item": {"id": "e", "type": "error", "message": "tool failed"}},
                message("recovered"),
                DONE,
            )
        )
        self.assertEqual(events.errors, ("Reconnecting... 1/5", "tool failed"))
        self.assertTrue(events.clean)

    def test_usage_keeps_only_whole_numbers_it_knows(self) -> None:
        events = parse_events(
            stream(
                {
                    "type": "turn.completed",
                    "usage": {"input_tokens": 5, "output_tokens": True, "x": 1, "cached_input_tokens": "9"},
                }
            )
        )
        self.assertEqual(dict(events.usage), {"input_tokens": 5, "cached_input_tokens": None, "output_tokens": None})

    def test_blank_input_is_an_empty_stream(self) -> None:
        events = parse_events(b"")
        self.assertEqual((events.lines, events.messages, events.tools, events.completed), (0, (), (), False))


class Model(unittest.TestCase):
    def test_a_model_name_in_an_event_is_found(self) -> None:
        events = parse_events(stream({"type": "thread.started", "thread_id": "t", "config": {"model": "gpt-x"}}, DONE))
        self.assertEqual(events.model, "gpt-x")

    def test_the_text_of_a_message_is_not_searched_for_a_model(self) -> None:
        item = {"id": "m", "type": "agent_message", "text": "x", "model": "not-this"}
        events = parse_events(stream({"type": "item.completed", "item": item}, DONE))
        self.assertIsNone(events.model)


# A stream recorded from the real harness (Codex CLI 0.153.4) with no login: five reconnections, then the failure. The
# host name and the identifiers are replaced.
UNAUTHORIZED = [
    {"type": "thread.started", "thread_id": "01a10c39-5650-7251-ae87-f9e66dfe45e1"},
    {"type": "turn.started"},
    {
        "type": "error",
        "message": "Reconnecting... 2/5 (unexpected status 401 Unauthorized: Missing bearer or basic authentication "
        "in header, url: wss://api.example.com/v1/responses, cf-ray: a45cb9ca0f0349cb-FRA)",
    },
    {
        "type": "error",
        "message": "Reconnecting... 5/5 (unexpected status 401 Unauthorized: Missing bearer or basic authentication "
        "in header, url: https://api.example.com/v1/responses, cf-ray: a45cba15fc8edca0-FRA, request id: req_da63)",
    },
    {
        "type": "turn.failed",
        "error": {
            "message": "unexpected status 401 Unauthorized: Missing bearer or basic authentication in header, url: "
            "https://api.example.com/v1/responses, cf-ray: a45cba2d68d4974a-FRA, request id: req_cc9c"
        },
    },
]


class RealStream(unittest.TestCase):
    def test_the_stream_of_a_harness_without_a_login_is_read_as_an_authentication_failure(self) -> None:
        events = parse_events(stream(*UNAUTHORIZED))
        self.assertEqual(events.thread_id, "01a10c39-5650-7251-ae87-f9e66dfe45e1")
        self.assertFalse(events.completed)
        self.assertEqual(len(events.errors), 2)
        self.assertIn("401 Unauthorized", events.failure or "")
        self.assertEqual(failure_kind(events.failure or ""), ("auth", "unauthorized"))
        self.assertIsNone(events.model)


class Failures(unittest.TestCase):
    def test_quota_auth_config_and_model_failures_are_told_apart(self) -> None:
        cases = {
            "You've hit your usage limit. Try again at 5 PM.": ("quota", "usage limit"),
            "429 Too Many Requests": ("quota", "too many requests"),
            "Rate limit reached for gpt": ("quota", "rate limit"),
            "Not logged in": ("auth", "not logged in"),
            "unexpected status 401 Unauthorized": ("auth", "unauthorized"),
            "Error loading config.toml: unknown configuration field `x` in -c/--config override": (
                "config",
                "error loading config",
            ),
            "Unknown feature flag: nope": ("config", "unknown feature flag"),
            "model not found: gpt-nope": ("model", "model not found"),
        }
        for text, expected in cases.items():
            self.assertEqual(failure_kind(text), expected, text)

    def test_an_ordinary_error_is_not_classified(self) -> None:
        self.assertIsNone(failure_kind("the stream closed before completion"))


if __name__ == "__main__":
    unittest.main()
