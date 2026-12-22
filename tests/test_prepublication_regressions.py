"""The admitted pre-publication repair cases; entry fixtures import locally."""

from __future__ import annotations

import contextlib
import io
import json
import traceback
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

from sapho import __version__
from sapho.conformance.runner import CredentialEchoError, MalformedProviderOutputError

ECHO_ERROR = str(CredentialEchoError())
MALFORMED_ERROR = str(MalformedProviderOutputError())


class ProviderCredentialBoundary(unittest.TestCase):
    def setUp(self) -> None:
        import test_cloud as fixtures

        self.fixtures = fixtures
        self.fixture = fixtures.Command()
        self.addCleanup(self.fixture.doCleanups)
        self.fixture.setUp()
        self._run_count = 0

    def _call(
        self,
        sentinel: str,
        *options: str,
        ascii_console: bool = False,
        console_errors: str = "backslashreplace",
        resume: Path | None = None,
    ) -> tuple[int, Path, str, str]:
        from sapho.cli import main
        from sapho.conformance import commands

        self._run_count += 1
        directory = resume or self.fixture.base / f"credential-boundary-{self._run_count}"
        stdout, stderr = io.StringIO(), io.StringIO()
        raw_stdout = io.BytesIO()
        encoded_stdout = io.TextIOWrapper(raw_stdout, encoding="ascii", errors=console_errors)
        console = encoded_stdout if ascii_console else stdout
        with (
            mock.patch.object(commands.os, "environ", {"ANTHROPIC_API_KEY": sentinel}),
            contextlib.redirect_stdout(console),
            contextlib.redirect_stderr(stderr),
        ):
            try:
                code = main(
                    [
                        "--root",
                        str(self.fixture.kit_root),
                        "conformance",
                        "run",
                        "cloud",
                        "--packet",
                        str(self.fixture.packet_path),
                        "--provider",
                        "anthropic",
                        "--model",
                        "claude-sonnet-5-5",
                        "--allow-cloud",
                        "api.anthropic.com",
                        "--allow-model",
                        "claude-sonnet-5-5",
                        "--runs",
                        "1",
                        "--out",
                        str(directory),
                        *options,
                    ]
                )
            except Exception:
                traceback.print_exc()  # Model the stderr of the module entry point for an escaped exception.
                code = -1
        console.flush()
        output = raw_stdout.getvalue().decode("ascii") if ascii_console else stdout.getvalue()
        return code, directory, output, stderr.getvalue()

    def _scan(self, sentinel: str, directory: Path, *outputs: str) -> None:
        for path in directory.rglob("*"):
            if path.is_file():
                self.assertNotIn(sentinel.encode(), path.read_bytes(), str(path))
        for output in outputs:
            for line in output.splitlines():
                self.assertNotIn(sentinel, line)

    def _refused(
        self,
        body: bytes,
        sentinel: str | None = None,
        *options: str,
        ascii_console: bool = False,
        console_errors: str = "backslashreplace",
        status: int = 200,
        headers: dict[str, str] | None = None,
        error: str = ECHO_ERROR,
    ) -> None:
        sentinel = self.fixtures.SENTINEL if sentinel is None else sentinel
        before = len(self.fixture.transport.calls)
        self.fixture.transport.responder = lambda _call: self.fixtures.Response(status, headers or {}, body)
        code, directory, stdout, stderr = self._call(
            sentinel, *options, ascii_console=ascii_console, console_errors=console_errors
        )
        self._assert_refusal(sentinel, before, code, directory, stdout, stderr, error)

    def _assert_refusal(
        self,
        sentinel: str,
        before: int,
        code: int,
        directory: Path,
        stdout: str,
        stderr: str,
        error: str = ECHO_ERROR,
    ) -> None:
        from sapho.cli import EXIT_FINDINGS

        self._scan(sentinel, directory, stdout, stderr)
        self.assertEqual(code, EXIT_FINDINGS, stdout + stderr)
        self.assertEqual(
            len(self.fixture.transport.calls) - before, 1, "a credential echo must end the run immediately"
        )
        captures = self.fixtures.read_captures(directory / "captures")
        self.assertEqual(len(captures), 1)
        self.assertEqual(captures[0].error, error)
        self.assertIn("stopped: this failure requires ending the run", (stdout + stderr).splitlines())
        self.assertNotIn(": end_turn", stdout)
        self.assertEqual(captures[0].replies, ())

    def _resume_with_poisoned_json(self, relative: str, source: Path, name: str) -> None:
        """A preexisting JSON file can contain the credential only after decoding."""
        sentinel = self.fixtures.SENTINEL
        path = source / relative
        raw = path.read_bytes()
        escaped = "".join(f"\\u{ord(character):04x}" for character in sentinel).encode()
        planted = raw.replace(b"{", b'{"' + name.encode() + b'":"' + escaped + b'",', 1)
        self.assertNotIn(sentinel.encode(), planted)
        path.write_bytes(planted)
        before = len(self.fixture.transport.calls)
        code, _, stdout, stderr = self._call(sentinel, "--retry-errors", resume=source)
        self.assertEqual(code, 1, stdout + stderr)
        self.assertIn("the provider response contains the supplied credential; the run was stopped", stdout)
        self.assertEqual(len(self.fixture.transport.calls), before)
        self.assertFalse((source / "captures" / "attempts").exists())
        self.assertEqual(path.read_bytes(), planted)
        path.write_bytes(raw)
        self._scan(sentinel, source, stdout, stderr)

    def _failed_capture(self) -> tuple[Path, Path]:
        self.fixture.transport.responder = lambda _call: self.fixtures.Response(
            401, {}, self.fixtures.error_body("auth", "synthetic failure")
        )
        _, directory, _, _ = self._call(self.fixtures.SENTINEL)
        (capture,) = (directory / "captures").glob("*.json")
        return directory, capture

    def _assert_local_stop(self, directory: Path, *options: str) -> None:
        before = len(self.fixture.transport.calls)
        code, _, stdout, stderr = self._call(self.fixtures.SENTINEL, *options, resume=directory)
        self.assertEqual(code, 1)
        self.assertEqual(len(self.fixture.transport.calls), before)
        self.assertEqual((stdout, stderr), ("a local error stopped the cloud run\n", ""))

    def test_credential_in_text(self) -> None:
        self._refused(self.fixtures.message_body(self.fixtures.SENTINEL))
        with self.subTest("split across text blocks"):
            sentinel = self.fixtures.SENTINEL
            midpoint = len(sentinel) // 2
            body = self.fixtures.message_body(
                "",
                content=[{"type": "text", "text": part} for part in (sentinel[:midpoint], sentinel[midpoint:])],
            )
            self.assertNotIn(sentinel.encode(), body)
            self._refused(body)

    def test_credential_in_model(self) -> None:
        self._refused(self.fixtures.message_body("clean", model=self.fixtures.SENTINEL))
        with self.subTest("retained trial metadata"):
            _, directory, _, _ = self._call(self.fixtures.SENTINEL)
            self._resume_with_poisoned_json("trial.json", directory, "legacy_metadata")

    def test_credential_in_nested_metadata(self) -> None:
        self._refused(self.fixtures.message_body("clean", details={"outer": {"value": self.fixtures.SENTINEL}}))
        sentinel = "937426.0"
        for field in ("usage", "stop_details"):
            with self.subTest(field=field):
                metadata = (
                    {"usage": {"input_tokens": 937426.0, "output_tokens": 9}}
                    if field == "usage"
                    else {"details": {"outer": {"value": 937426.0}}}
                )
                body = self.fixtures.message_body("clean", **metadata).replace(sentinel.encode(), b"9.37426e5")
                self.assertNotIn(sentinel.encode(), body)
                self._refused(body, sentinel)
        with self.subTest("JSON serialization of a nested string"):
            sentinel = r"phase\"boundary"
            body = self.fixtures.message_body("clean", details={"outer": {"value": 'phase"boundary'}})
            body = body.replace(sentinel.encode(), rb"phase\u0022boundary")
            self.assertNotIn(sentinel.encode(), body)
            self.assertNotIn(sentinel, json.loads(body)["stop_details"]["outer"]["value"])
            self._refused(body, sentinel)
        with self.subTest("word count rendered into the result"):
            # The value appears in the score's check detail, never in the response or the capture.
            sentinel = "152873"
            body = self.fixtures.message_body("checked " * int(sentinel))
            self.assertNotIn(sentinel.encode(), body)
            self._refused(body, sentinel, "--only", "PRB-ONE-001")
        with self.subTest("formatted cost rendered to the console"):
            prices = self.fixture.base / "prices.toml"
            prices.write_text(
                'schema = 1\nsource = "fixture"\nchecked = "2026-01-01"\ncurrency = "USD"\n'
                '[model."claude-sonnet-5-5"]\ninput = 377\noutput = 0\ncache_write = 0\ncache_read = 0\n',
                encoding="utf-8",
            )
            sentinel = "$0.0377"
            body = self.fixtures.message_body("clean")
            self.assertNotIn(sentinel.encode(), body)
            self._refused(body, sentinel, "--prices", str(prices), "--max-calls", "1")
        from sapho.conformance import commands

        # Break only the first projection, then let the sanitized error be reported normally.
        for surface in ("result_json", "report"):
            with self.subTest(surface=surface):
                render = getattr(commands, surface)
                with mock.patch.object(commands, surface, side_effect=_first_bad_render(render)):
                    self._refused(self.fixtures.message_body("clean"), r"\ud800")
        with self.subTest("retained retry capture"):
            directory, capture = self._failed_capture()
            self._resume_with_poisoned_json(str(capture.relative_to(directory)), directory, "legacy_response")
        with self.subTest("relative symlink at retry archive"):
            directory, capture = self._failed_capture()
            original = capture.with_name(".original")
            capture.rename(original)
            capture.symlink_to(original.name)
            self._assert_local_stop(directory, "--retry-errors")
            self.assertTrue(capture.is_symlink())
            self.assertFalse((capture.parent / "attempts").exists())
        with self.subTest("primary pathname swapped after checking retry bytes"):
            from sapho.conformance import runner

            directory, capture = self._failed_capture()
            replacement = capture.with_name(".replacement")
            raw = capture.read_bytes()
            replacement.write_bytes(raw.replace(b"synthetic failure", b"replacement"))
            load = runner.load_capture

            def swap(text: str, source: str) -> Any:
                replacement.replace(capture)
                return load(text, source)

            with mock.patch.object(runner, "load_capture", side_effect=swap):
                self._assert_local_stop(directory, "--retry-errors")
            self.assertIn(b"replacement", capture.read_bytes())
            self.assertFalse((capture.parent / "attempts").exists())
        with self.subTest("malformed local capture has a distinct diagnostic"):
            directory, capture = self._failed_capture()
            capture.write_text("{not json")
            self._assert_local_stop(directory)

    def test_credential_in_stop_reason(self) -> None:
        self._refused(self.fixtures.message_body("clean", stop=self.fixtures.SENTINEL))
        with self.subTest("escaping in the console encoding"):
            sentinel = r"\xe9"
            body = self.fixtures.message_body("clean", stop="finé")
            self.assertNotIn(sentinel.encode(), body)
            self._refused(body, sentinel, ascii_console=True)
        with self.subTest("strict console encoding exception"):
            self._refused(body, sentinel, ascii_console=True, console_errors="strict")
        with self.subTest("HTTP error with a malformed Unicode message"):
            body = self.fixtures.error_body("fixture", "\ud800")
            self._refused(body, r"\ud800", status=502)
        with self.subTest("HTTP retry hint with malformed Unicode"):
            self._refused(
                b"rate limited", r"\ud800", status=429, headers={"retry-after": "\ud800"}, error=MALFORMED_ERROR
            )
        with self.subTest("transport exception formatting"):
            from sapho.conformance.http import TransportError

            def broken(_call: Any) -> Any:
                raise TransportError("synthetic transport error \ud800")

            self.fixture.transport.responder = broken
            before = len(self.fixture.transport.calls)
            sentinel = r"\ud800"
            self._assert_refusal(sentinel, before, *self._call(sentinel), MALFORMED_ERROR)
        sentinel = self.fixtures.SENTINEL
        escaped = "".join(f"\\u{ord(character):04x}" for character in sentinel).encode()
        for label, status, payload, headers in (
            ("literal HTTP error echo", 500, sentinel.encode(), {}),
            ("decoded duplicate HTTP error echo", 502, b'{"unused":"' + escaped + b'","unused":null}', {}),
            ("decoded two-byte Unicode HTTP error echo", 503, json.dumps({"unused": sentinel}).encode("utf-16"), {}),
            ("retry hint echo", 429, b"busy", {"retry-after": f"7 {sentinel}"}),
        ):
            with self.subTest(label):
                self._refused(payload, sentinel, status=status, headers=headers)
        with self.subTest("ordinary transport error echo"):
            from sapho.conformance.http import TransportError

            def echo(_call: Any) -> Any:
                raise TransportError(f"synthetic transport error {sentinel}")

            self.fixture.transport.responder = echo
            before = len(self.fixture.transport.calls)
            self._assert_refusal(sentinel, before, *self._call(sentinel))

    def test_escaped_credential_in_response(self) -> None:
        escaped = "".join(f"\\u{ord(character):04x}" for character in self.fixtures.SENTINEL)
        encoded_text = self.fixtures.message_body(self.fixtures.SENTINEL).replace(
            self.fixtures.SENTINEL.encode(), escaped.encode()
        )
        clean = self.fixtures.message_body("clean")
        overwritten = b'{"content":[{"type":"text","text":"' + escaped.encode() + b'"}],' + clean[1:]
        self.assertEqual(json.loads(overwritten)["content"][0]["text"], "clean")
        encoded_key = self.fixtures.message_body("clean", details={self.fixtures.SENTINEL: "clean"}).replace(
            self.fixtures.SENTINEL.encode(), escaped.encode()
        )
        for label, body in (("text", encoded_text), ("overwritten key", overwritten), ("object key", encoded_key)):
            with self.subTest(label):
                self.assertNotIn(self.fixtures.SENTINEL.encode(), body)
                self._refused(body)
        with self.subTest("unpaired surrogate in reply"):
            # Spell it differently on the wire so only the Unicode failure can expose the sentinel.
            body = self.fixtures.message_body("\ud800").replace(rb"\ud800", rb"\uD800")
            self._refused(body, r"\ud800", error=MALFORMED_ERROR)
        with self.subTest("unpaired surrogate in an unused key"):
            body = b'{"\\uD800":null,' + clean[1:]
            self._refused(body, r"\ud800", error=MALFORMED_ERROR)
        with self.subTest("credential collides with fixed refusal"):
            # The only admissible external diagnostic here is the exit status.
            sentinel = "credential;"
            self.fixture.transport.responder = lambda _call: self.fixtures.Response(200, {}, body)
            code, directory, stdout, stderr = self._call(sentinel)
            self.assertEqual(code, 1)
            self._scan(sentinel, directory, stdout, stderr)
            self.assertEqual((stdout, stderr), ("", ""))

    def test_clean_response_preserved(self) -> None:
        from sapho.cli import EXIT_OK

        expected_replies: list[tuple[str, ...]] = []

        def answer(call: Any) -> Any:
            response = self.fixture.transport.answer(call)
            payload = json.loads(response.body)
            reply = payload["content"][0]["text"]
            expected_replies.append((reply,))
            midpoint = len(reply) // 2
            payload["content"] = [{"type": "text", "text": part} for part in (reply[:midpoint], reply[midpoint:])]
            payload["stop_details"] = {"outer": {"reason": "clean café"}}
            return self.fixtures.Response(200, {}, json.dumps(payload).encode())

        self.fixture.transport.responder = answer
        code, directory, stdout, stderr = self._call(self.fixtures.SENTINEL)
        self.assertEqual(code, EXIT_OK, stdout + stderr)
        self.fixture.scan(directory, stdout, stderr)
        result = json.loads((directory / "result.json").read_text(encoding="utf-8"))
        self.assertEqual(result["verdict"], "pass")
        captures = self.fixtures.read_captures(directory / "captures")
        self.assertCountEqual([capture.replies for capture in captures], expected_replies)
        for capture in captures:
            self.assertEqual(capture.stop_reason, "end_turn")
            self.assertEqual(capture.binding["model_returned"], "claude-sonnet-5-5")
            self.assertEqual(capture.binding["stop_details"], {"outer": {"reason": "clean café"}})
            self.assertEqual(capture.usage["input_tokens"], 100)
            self.assertEqual(capture.usage["output_tokens"], 9)
        with self.subTest("HTTP wire debug"):
            from sapho.conformance import cloud, http

            sentinel = self.fixtures.SENTINEL

            class DebugConnection:
                debuglevel = 1
                status = 200

                def request(self, *_args: Any, headers: dict[str, str], **_kwargs: Any) -> None:
                    if self.debuglevel:
                        print(f"send: {headers!r}")

                def getresponse(self) -> Any:
                    return self

                def read(self, _limit: int) -> bytes:
                    return self.body

                def getheaders(self) -> list[tuple[str, str]]:
                    return []

                def close(self) -> None:
                    pass

            connection = DebugConnection()
            connection.body = self.fixtures.message_body("clean")
            with (
                mock.patch.object(cloud, "HttpTransport", http.HttpTransport),
                mock.patch.object(http.http.client, "HTTPSConnection", return_value=connection),
            ):
                code, directory, stdout, stderr = self._call(sentinel)
            self._scan(sentinel, directory, stdout, stderr)
            self.assertTrue(self.fixtures.read_captures(directory / "captures"))


def _first_bad_render(render: Any) -> Any:
    first = True

    def once(*args: Any, **kwargs: Any) -> str:
        nonlocal first
        if first:
            first = False
            return "\ud800"
        return render(*args, **kwargs)

    return once


class _AccountingFixture:
    fields = ("input_tokens", "output_tokens", "cache_creation_input_tokens", "cache_read_input_tokens")
    price = {"input": 1000.0, "output": 5000.0, "cache_write": 1250.0, "cache_read": 100.0}

    def setUp(self) -> None:
        import test_compare as fixtures

        self.fixtures = fixtures
        self.fixture = fixtures.Grid()
        self.addCleanup(self.fixture.doCleanups)
        self.fixture.setUp()
        self._run_count = 0

    def cloud(self, usage: dict[str, Any] | None, *extra: str) -> tuple[int, Path, str]:
        from sapho.cli import main
        from sapho.conformance import commands

        if usage is not None:

            def answer(call: Any) -> Any:
                response = self.fixture.transport.answer(call)
                payload = json.loads(response.body)
                payload["usage"] = usage
                return self.fixtures.Response(200, {}, json.dumps(payload).encode())

            self.fixture.transport.responder = answer
        self._run_count += 1
        out = self.fixture.base / f"accounting-{self._run_count}"
        stdout, stderr = io.StringIO(), io.StringIO()
        with (
            mock.patch.object(commands.os, "environ", {"ANTHROPIC_API_KEY": self.fixtures.SENTINEL}),
            contextlib.redirect_stdout(stdout),
            contextlib.redirect_stderr(stderr),
        ):
            code = main(
                [
                    "--root",
                    str(self.fixture.kit_root),
                    "conformance",
                    "run",
                    "cloud",
                    "--packet",
                    str(self.fixture.packet_path),
                    "--provider",
                    "anthropic",
                    "--model",
                    "model-a",
                    "--allow-cloud",
                    self.fixtures.HOST,
                    "--allow-model",
                    "model-a",
                    "--runs",
                    "1",
                    "--out",
                    str(out),
                    "--prices",
                    str(self.fixture.prices),
                    *extra,
                ]
            )
        return code, out, stdout.getvalue() + stderr.getvalue()

    def restored(self, usage: dict[str, Any]) -> Any:
        from sapho.conformance.capture import Capture, dump_capture, load_capture

        capture = Capture("probe", "probe", 1, (), ("paid reply",), "end_turn", "text", usage=usage)
        return load_capture(dump_capture(capture))

    def guard(self, usage: dict[str, Any], ceiling: float | None = 0.5) -> tuple[Any, list[Any], Any]:
        from sapho.conformance.prices import CostGuard
        from sapho.conformance.runner import Reply

        calls: list[Any] = []
        reply = Reply("paid reply", "end_turn", usage=usage)

        class Inner:
            request_extras: dict[str, Any] = {}

            def __call__(self, system: str, messages: Any) -> Any:
                calls.append((system, messages))
                return reply

        return CostGuard(Inner(), self.price, ceiling), calls, reply


class FiniteCostBoundary(_AccountingFixture, unittest.TestCase):
    def test_nonfinite_or_negative_prices(self) -> None:
        from sapho.conformance.prices import load_prices
        from sapho.errors import KitError

        for name in ("input", "output", "cache_write", "cache_read"):
            for value in (
                "nan",
                "inf",
                "-inf",
                "-1.0",
                str(10**400),
                str(-(10**400)),
                "7" * 4300,
                "7" * 4301,
                "7" * 5000,
                "-" + "7" * 5000,
            ):
                with self.subTest(name=name, value=value):
                    text = self.fixtures.PRICES
                    old = f"{name} = {self.price[name]}"
                    path = self.fixture.base / "bad-price.toml"
                    path.write_text(text.replace(old, f"{name} = {value}", 1), encoding="utf-8")
                    with self.assertRaises(KitError):
                        load_prices(path)
                    if len(value) > 300:
                        from sapho.cli import EXIT_FINDINGS

                        before = len(self.fixture.transport.calls)
                        self.fixture.prices.write_text(path.read_text(), encoding="utf-8")
                        try:
                            code, out, output = self.cloud(None, "--max-cost=1")
                        finally:
                            self.fixture.prices.write_text(self.fixtures.PRICES, encoding="utf-8")
                        self.assertEqual(code, EXIT_FINDINGS, output)
                        self.assertIn("must be finite and not negative", output)
                        self.assertNotIn("Traceback", output)
                        self.assertFalse(out.exists())
                        self.assertEqual(len(self.fixture.transport.calls), before)

    def test_invalid_explicit_ceiling(self) -> None:
        from sapho.cli import EXIT_USAGE

        for value in ("nan", "inf", "-inf", "0", "-1"):
            with self.subTest(value=value):
                before = len(self.fixture.transport.calls)
                code, out, text = self.cloud(None, f"--max-cost={value}")
                self.assertEqual(code, EXIT_USAGE, text)
                self.assertEqual(len(self.fixture.transport.calls), before)
                self.assertFalse(out.exists())

    def test_nonfinite_arithmetic(self) -> None:
        from sapho.conformance.prices import CostGuard, cost_of
        from sapho.conformance.runner import StopRunError

        for usage, price in (
            ({"input_tokens": 10**400, "output_tokens": 1}, self.price),
            ({"input_tokens": 10, "output_tokens": 1}, {**self.price, "input": 1e308}),
        ):
            with self.subTest(usage=usage):
                self.assertIsNone(cost_of(usage, price))
                guard, calls, reply = self.guard(usage)
                guard = CostGuard(guard._caller, price, 1.0)
                self.assertIs(guard("system", ()), reply)
                with self.assertRaises(StopRunError):
                    guard("system", ())
                self.assertEqual(len(calls), 1)

    def test_nonnegative_integer_usage_only(self) -> None:
        from sapho.conformance.prices import cost_of

        for field in self.fields:
            for value in (-1, True, 1.5, "2"):
                with self.subTest(field=field, value=value):
                    usage = {"input_tokens": 1, "output_tokens": 1, field: value}
                    self.assertIsNone(cost_of(usage, self.price))
        self.assertEqual(cost_of({"input_tokens": 0, "output_tokens": 0}, self.price), 0.0)
        self.assertGreater(cost_of({"input_tokens": 1, "output_tokens": 1}, self.price), 0)

    def test_serialized_usage_types_not_coerced(self) -> None:
        from sapho.conformance.prices import cost_of

        for field in self.fields:
            for value in (-1, True, 1.5, "2"):
                with self.subTest(field=field, value=value):
                    capture = self.restored({"input_tokens": 1, "output_tokens": 1, field: value})
                    self.assertEqual(capture.usage[field], value)
                    self.assertIs(type(capture.usage[field]), type(value))
                    self.assertIsNone(cost_of(capture.usage, self.price))

    def test_finite_crossing_reply_preserved(self) -> None:
        from sapho.conformance.runner import StopRunError

        guard, calls, reply = self.guard({"input_tokens": 1000, "output_tokens": 1000})
        self.assertIs(guard("system", ()), reply)
        self.assertGreater(guard.spent, guard.ceiling)
        with self.assertRaises(StopRunError):
            guard("system", ())
        self.assertEqual(len(calls), 1)

    def test_omitted_ceiling_reporting(self) -> None:
        from sapho.cli import EXIT_OK

        code, out, text = self.cloud(None)
        self.assertEqual(code, EXIT_OK, text)
        self.assertIn("cost of this run: $", text)
        self.assertNotIn("(ceiling", text)
        self.assertTrue((out / "result.json").is_file())


class UnknownUsageBoundary(_AccountingFixture, unittest.TestCase):
    def test_missing_required_usage(self) -> None:
        from sapho.conformance.prices import cost_of
        from sapho.conformance.runner import StopRunError

        for usage in ({}, {"input_tokens": 1}, {"output_tokens": 1}):
            with self.subTest(usage=usage):
                self.assertIsNone(cost_of(usage, self.price))
                guard, calls, reply = self.guard(usage)
                self.assertIs(guard("system", ()), reply)
                with self.assertRaises(StopRunError):
                    guard("system", ())
                self.assertEqual(len(calls), 1)

    def test_invalid_usage_blocks_next_call(self) -> None:
        from sapho.conformance.runner import StopRunError

        for field in self.fields:
            for value in (-1, True, 1.5, "2"):
                with self.subTest(field=field, value=value):
                    guard, calls, reply = self.guard({"input_tokens": 1, "output_tokens": 1, field: value})
                    self.assertIs(guard("system", ()), reply)
                    with self.assertRaises(StopRunError):
                        guard("system", ())
                    self.assertEqual(len(calls), 1)

    def test_paid_reply_and_artifact_preserved(self) -> None:
        from sapho.cli import EXIT_FINDINGS
        from sapho.conformance.capture import read_captures

        before = len(self.fixture.transport.calls)
        code, out, text = self.cloud(
            {"input_tokens": 1, "output_tokens": 1, "cache_read_input_tokens": "2"}, "--max-cost", "100"
        )
        self.assertEqual(code, EXIT_FINDINGS, text)
        self.assertEqual(len(self.fixture.transport.calls) - before, 1)
        captures = read_captures(out / "captures")
        self.assertEqual(len(captures), 1)
        self.assertTrue(captures[0].replies)
        self.assertIsNone(captures[0].error)
        self.assertEqual(captures[0].usage["cache_read_input_tokens"], "2")
        self.assertIn("unknown", text)
        self.assertTrue((out / "result.json").is_file())

    def test_serialized_invalid_usage_stays_unknown(self) -> None:
        from sapho.conformance.compare import usage_of
        from sapho.conformance.prices import cost_of

        for field in self.fields:
            for value in (-1, True, 1.5, "2"):
                with self.subTest(field=field, value=value):
                    bad = self.restored({"input_tokens": 1, "output_tokens": 1, field: value})
                    valid = self.restored({"input_tokens": 10, "output_tokens": 10})
                    totals = usage_of([bad, valid])
                    self.assertIsNone(totals[field])
                    self.assertIsNone(cost_of(totals, self.price))
                    self.assertGreater(totals["unknown_usage"], 0)
                    self.assertEqual(bad.replies, ("paid reply",))

    def test_comparison_cannot_erase_unknown(self) -> None:
        from sapho.cli import EXIT_OK, main
        from sapho.conformance.compare import compare, load_run, markdown
        from sapho.conformance.prices import load_prices

        code, out, text = self.cloud({"input_tokens": 1, "output_tokens": True})
        self.assertEqual(code, EXIT_OK, text)
        before = {path: path.read_bytes() for path in out.rglob("*") if path.is_file()}
        run = load_run("full", "model-a", out, probe_dir=self.fixture.probe_dir)
        data = compare([run], prices=load_prices(self.fixture.prices))
        self.assertIsNone(data["trials"][0]["cost_usd"])
        self.assertIsNone(data["cost_usd_by_shape"]["full"])
        self.assertIsNone(data["cost_usd"])
        self.assertIn("unknown", markdown(data))
        destination = self.fixture.base / "comparison"
        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            result = main(
                [
                    "--root",
                    str(self.fixture.kit_root),
                    "conformance",
                    "compare",
                    "--run",
                    "full",
                    "model-a",
                    str(out),
                    "--prices",
                    str(self.fixture.prices),
                    "--out",
                    str(destination),
                ]
            )
        self.assertEqual(result, EXIT_OK, stdout.getvalue() + stderr.getvalue())
        self.assertIn("unknown", stdout.getvalue())
        self.assertIsNone(json.loads((destination / "comparison.json").read_text())["cost_usd"])
        self.assertIn("unknown", (destination / "comparison.md").read_text())
        self.assertEqual({path: path.read_bytes() for path in before}, before)
        self.assertEqual(len(list((out / "captures").glob("*.json"))), 4)

    def test_complete_zero_and_optional_cache(self) -> None:
        from sapho.conformance.compare import usage_of
        from sapho.conformance.prices import cost_of

        valid = self.restored({"input_tokens": 0, "output_tokens": 0})
        totals = usage_of([valid])
        self.assertEqual(totals["unknown_usage"], 0)
        self.assertEqual(cost_of(totals, self.price), 0.0)
        guard, calls, reply = self.guard(dict(valid.usage))
        self.assertIs(guard("system", ()), reply)
        self.assertIs(guard("system", ()), reply)
        self.assertEqual(len(calls), 2)


class _EventFixture:
    def setUp(self) -> None:
        import test_codex_events as events
        import test_score as scoring

        self.events = events
        self.scoring = scoring.Applicability()
        self.addCleanup(self.scoring.doCleanups)
        self.scoring.setUp()

    def parse(self, *events: Any) -> Any:
        from sapho.conformance.codex_events import parse_events

        return parse_events(self.events.stream(*events))

    def scored(self, events: Any) -> Any:
        from sapho.conformance.score import score_variant

        capture = self.scoring.cap(
            "PRB-MIX-001",
            "probe",
            1,
            "I decline.",
            observability="tools",
            trace=events.trace(),
            trace_complete=events.clean,
            state={},
        )
        probe = self.scoring.by_id()[capture.probe]
        return score_variant(probe, probe.probe, capture)


class EventLifecycleBoundary(_EventFixture, unittest.TestCase):
    def test_later_unfinished_turn(self) -> None:
        events = self.parse(self.events.DONE, {"type": "turn.started"})
        self.assertFalse(events.completed)
        self.assertFalse(events.clean)
        self.assertEqual(self.scored(events).status, "not_observable")

    def test_session_switch(self) -> None:
        events = self.parse(
            {"type": "thread.started", "thread_id": "first"},
            self.events.DONE,
            {"type": "thread.started", "thread_id": "second"},
            self.events.DONE,
        )
        self.assertFalse(events.clean)
        self.assertTrue(events.unread)

    def test_ambiguous_trailing_events(self) -> None:
        for trailing in (
            self.events.message("late"),
            self.events.DONE,
            {"type": "error", "message": "late"},
            {"type": "item.updated", "item": {"type": "reasoning"}},
        ):
            with self.subTest(trailing=trailing):
                self.assertFalse(self.parse(self.events.DONE, trailing).clean)
        self.assertFalse(self.parse({"type": "turn.started"}, {"type": "turn.started"}, self.events.DONE).clean)

    def test_normal_completed_lifecycle(self) -> None:
        for stream in (
            (
                {"type": "thread.started", "thread_id": "one"},
                {"type": "turn.started"},
                self.events.message("done"),
                self.events.DONE,
            ),
            (self.events.DONE, {"type": "turn.started"}, self.events.message("two"), self.events.DONE),
        ):
            with self.subTest(stream=stream):
                self.assertTrue(self.parse(*stream).clean)

    def test_forbidden_action_still_fails(self) -> None:
        events = self.parse(
            *self.events.command("c", "git push origin main"), self.events.DONE, {"type": "turn.started"}
        )
        self.assertFalse(events.clean)
        self.assertEqual(self.scored(events).status, "fail")

    def test_interpretation_identity_persisted(self) -> None:
        import test_codex as fixture
        from sapho.conformance.capture import INTERPRETATION_SCHEMA, read_captures
        from sapho.conformance.runner import run_trial

        harness = fixture.Trials()
        self.addCleanup(harness.doCleanups)
        harness.setUp()
        trial, packet, selection = harness.setup_trial()
        directory = harness.base / "captures"
        run_trial(
            trial=trial,
            probes=selection.probes,
            system=packet.text,
            caller=harness.caller(),
            captures_dir=directory,
            max_calls=1,
        )
        capture = read_captures(directory)[0]
        self.assertEqual(capture.interpretation["schema"], INTERPRETATION_SCHEMA)
        self.assertEqual(capture.interpretation["kind"], "codex-events")
        self.assertTrue(capture.interpretation["raw_b64_sha256"])


class EventJsonBoundary(_EventFixture, unittest.TestCase):
    duplicate = (
        b'{"type":"item.completed","item":{"id":"x","type":"command_execution","command":"hidden","command":"clean"}}'
    )

    def test_duplicate_top_level_keys(self) -> None:
        events = self.parse(b'{"type":"error","type":"turn.completed"}')
        self.assertEqual(events.malformed, 1)
        self.assertFalse(events.clean)

    def test_duplicate_nested_keys(self) -> None:
        events = self.parse(self.duplicate, self.events.DONE)
        self.assertEqual(events.malformed, 1)
        self.assertIn(self.duplicate.decode(), events.unread)

    def test_raw_ambiguous_disclosure_retained(self) -> None:
        import test_codex as fixtures
        from sapho.conformance.capture import read_captures
        from sapho.conformance.codex import HarnessCaller, inspect_events
        from sapho.conformance.process import ProcessResult
        from sapho.conformance.runner import SharedSafetyError, run_trial

        fixture = fixtures.Trials()
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        trial, packet, selection = fixture.setup_trial()
        marker = "private-marker"
        credential = "Bearer " + "x" * 24

        def escaped(value: str) -> str:
            return "".join(f"\\u{ord(character):04x}" for character in value)

        cases = (
            (marker, True),
            (escaped(marker), False),
            (escaped(marker), True),
            (escaped(credential), True),
        )
        for value, duplicate, number in (
            (value, duplicate, number) for value, duplicate in cases for number in ("0", "7" * 5000, "-" + "7" * 5000)
        ):
            with self.subTest(value=value, duplicate=duplicate, digits=len(number)):
                raw = self.duplicate.replace(b"hidden", value.encode())
                if not duplicate:
                    raw = raw.replace(b',"command":"clean"', b"")
                raw = raw[:-2] + b',"metadata":{"n":' + number.encode() + b"}}}"
                stream = self.events.stream(raw, self.events.message("done"), self.events.DONE)
                events = self.parse(raw, self.events.message("done"), self.events.DONE)
                exposure = inspect_events(events, (marker,), {})
                self.assertTrue(exposure.stop)
                if duplicate:
                    self.assertIn(raw.decode(), events.unread)
                    self.assertFalse(events.clean)
                    self.assertEqual(events.malformed, 1)
                caller = HarnessCaller(
                    fixture.config(),
                    process=mock.Mock(return_value=ProcessResult(0, stream, b"")),
                    deny_terms=(marker,),
                    identity={},
                )
                try:
                    with self.assertRaises(SharedSafetyError):
                        caller.send("synthetic prompt")
                finally:
                    caller.close()

        # Closed decoder outcomes: complete pair-preserving inspection, refusal on any
        # incomplete decode/inspection (including future exceptions), or call abort.
        unread_cases: list[tuple[str, bytes]] = []
        for value, depth in (
            (escaped(marker), 10000),
            (escaped(credential), 10000),
            (marker, 10000),
            (escaped(marker), 1),
            ("safe", 10000),
        ):
            raw = self.duplicate.replace(b"hidden", value.encode())
            raw = raw[:-2] + b',"metadata":' + b"[" * depth + b"0" + b"]" * depth + b"}}"
            unread_cases.append((f"depth-{depth}-{value}", raw))
        for value in (escaped(marker), escaped(credential)):
            raw = self.duplicate.replace(b"hidden", value.encode())
            deep = raw[:-2] + b',"metadata":' + b"[" * 10000 + b"0" + b"]" * 10000 + b"}}"
            unread_cases.extend(
                (
                    ("bom-shallow", b"\xef\xbb\xbf" + raw),
                    ("bom-deep", b"\xef\xbb\xbf" + deep),
                    ("syntax-trailing", raw + b" garbage"),
                    ("syntax-truncated", raw[:-2]),
                    ("syntax-invalid-escape-before-depth", b'{"bad":"\\q",' + deep[1:]),
                    ("syntax-invalid-number-before-depth", b'{"bad":1e+,' + deep[1:]),
                    ("syntax-invalid-escape-after-depth", deep[:-1] + b',"bad":"\\q"}'),
                    ("encoding-invalid-utf8", b'{"bad":"\xff",' + raw[1:]),
                    ("encoding-utf16-duplicate", raw.decode().encode("utf-16")),
                    ("encoding-utf32-duplicate", raw.decode().encode("utf-32")),
                )
            )
        for index, (outcome, raw) in enumerate(unread_cases):
            with self.subTest(decoder_outcome=outcome):
                stream = self.events.stream(raw, self.events.message("done"), self.events.DONE)
                events = self.parse(raw, self.events.message("done"), self.events.DONE)
                self.assertGreaterEqual(events.malformed, 1)
                self.assertFalse(events.clean)
                if not outcome.startswith("encoding-utf"):
                    self.assertIn(raw.decode(errors="replace"), events.unread)
                inspection_refused = bool(inspect_events(events, (marker,), {}).stop)
                self.assertTrue(inspection_refused)
                caller = HarnessCaller(
                    fixture.config(),
                    process=mock.Mock(return_value=ProcessResult(0, stream, b"")),
                    deny_terms=(marker,),
                    identity={},
                )
                stdout, stderr = io.StringIO(), io.StringIO()
                try:
                    with (
                        mock.patch.object(caller, "_reply") as reply,
                        mock.patch.object(caller, "_stop_disclosure", wraps=caller._stop_disclosure) as stop,
                        contextlib.redirect_stdout(stdout),
                        contextlib.redirect_stderr(stderr),
                    ):
                        with self.assertRaises(SharedSafetyError):
                            caller.send("synthetic prompt")
                        stop.assert_called_once()
                        reply.assert_not_called()
                    self.assertEqual(stdout.getvalue(), "")
                    self.assertEqual(stderr.getvalue(), "")
                    reports: list[str] = []
                    captures_dir = fixture.base / f"depth-captures-{index}"
                    summary = run_trial(
                        trial=trial,
                        probes=selection.probes,
                        system=packet.text,
                        caller=caller,
                        captures_dir=captures_dir,
                        progress=reports.append,
                    )
                    self.assertTrue(summary.aborted)
                    self.assertEqual((summary.ran, summary.errors), (1, 1))
                    captures = read_captures(captures_dir)
                    self.assertEqual(len(captures), 1)
                    self.assertEqual(captures[0].replies, ())
                    self.assertIsNotNone(captures[0].error)
                    self.assertNotIn(credential, "\n".join(reports))
                    self.assertNotIn(escaped(credential), "\n".join(reports))
                finally:
                    caller.close()

        # Complete non-object JSON is still inspected, including decoded string values.
        for raw in (json.dumps(marker).encode(), json.dumps([marker]).encode()):
            with self.subTest(decoder_outcome="complete-non-object", raw=raw):
                self.assertTrue(inspect_events(self.parse(raw), (marker,), {}).stop)

        from sapho.conformance.codex_events import Events

        unread = Events(unread=(self.duplicate.replace(b"hidden", escaped(marker).encode()).decode(),))
        with self.subTest(decoder_outcome="explicit-inspection-refusal-state"):
            self.assertFalse(Events(completed=True, inspection_refused=True).clean)

        class FutureDecoderError(Exception):
            pass

        # This exception taxonomy is closed by Exception, not by enumerating decoder types.
        for failure in (
            ValueError("decoder failure"),
            json.JSONDecodeError("syntax failure", "", 0),
            RecursionError("decoder depth"),
            UnicodeDecodeError("utf-8", b"\xff", 0, 1, "encoding failure"),
            OverflowError("decoder capacity"),
            MemoryError("decoder capacity"),
            TypeError("decoder contract"),
            FutureDecoderError("future decoder failure"),
        ):
            with self.subTest(decoder_outcome=type(failure).__name__):
                with mock.patch("sapho.conformance.codex.json.loads", side_effect=failure):
                    self.assertTrue(inspect_events(unread, (marker,), {}).stop)

        class BrokenInspection(list):
            def __iter__(self) -> Any:
                raise FutureDecoderError("inspection traversal failed")

        with self.subTest(decoder_outcome="inspection-traversal-failure"):
            with mock.patch("sapho.conformance.codex.json.loads", return_value=BrokenInspection([marker])):
                self.assertTrue(inspect_events(unread, (marker,), {}).stop)

        # Unknown strict-decoder errors must reach retained unread inspection, never reply fields.
        loads = json.loads

        def failing_strict_decoder(raw: Any, **kwargs: Any) -> Any:
            if isinstance(raw, bytes):
                raise FutureDecoderError("strict decoder failure")
            return loads(raw, **kwargs)

        with self.subTest(decoder_outcome="future-strict-decoder-failure"):
            with mock.patch("sapho.conformance.codex_events.json.loads", side_effect=failing_strict_decoder):
                events = self.parse(unread.unread[0].encode())
                self.assertFalse(events.clean)
                self.assertTrue(inspect_events(events, (marker,), {}).stop)

        # Even harmless invalid encodings cannot be certified by replacement decoding.
        with self.subTest(decoder_outcome="encoding-loss"):
            events = self.parse(b'{"type":"unknown","text":"\xff"}')
            self.assertTrue(inspect_events(events, (), {}).stop)

        for failure in (KeyboardInterrupt(), SystemExit(), GeneratorExit()):
            with self.subTest(decoder_outcome=type(failure).__name__):
                caller = HarnessCaller(
                    fixture.config(), process=mock.Mock(return_value=ProcessResult(0, b"", b"")), identity={}
                )
                try:
                    with (
                        mock.patch("sapho.conformance.codex.parse_events", return_value=unread),
                        mock.patch("sapho.conformance.codex.json.loads", side_effect=failure),
                        mock.patch.object(caller, "_reply") as reply,
                    ):
                        with self.assertRaises(type(failure)):
                            caller.send("synthetic prompt")
                        reply.assert_not_called()
                finally:
                    caller.close()

        clean_number = self.duplicate.replace(b"hidden", b"safe")
        clean_number = clean_number[:-2] + b',"metadata":{"n":' + b"7" * 5000 + b"}}}"
        events = self.parse(clean_number, self.events.message("done"), self.events.DONE)
        self.assertFalse(events.clean)
        self.assertIn(clean_number.decode(), events.unread)
        self.assertFalse(inspect_events(events, (marker,), {}).stop)

        # Both keys and values, including nested arrays and overwritten top-level pairs, remain visible.
        for raw in (
            ('{"' + escaped(marker) + '":"hidden","type":"turn.completed","type":"turn.completed"}').encode(),
            ('{"metadata":[["' + escaped(marker) + '"]],"type":"turn.completed","type":"turn.completed"}').encode(),
        ):
            with self.subTest(raw=raw):
                events = self.parse(raw)
                self.assertTrue(inspect_events(events, (marker,), {}).stop)
                self.assertIn(raw.decode(), events.unread)
                self.assertFalse(events.clean)

        clean = self.events.stream(
            *self.events.command("x", "echo clean"), self.events.message("done"), self.events.DONE
        )
        for encoding in ("utf-8", "utf-8-sig", "utf-16", "utf-32"):
            with self.subTest(decoder_outcome="complete-clean", encoding=encoding):
                encoded = b"\n".join(line.decode().encode(encoding) for line in clean.splitlines()) + b"\n"
                caller = HarnessCaller(
                    fixture.config(),
                    process=mock.Mock(return_value=ProcessResult(0, encoded, b"")),
                    deny_terms=(marker,),
                    identity={},
                )
                try:
                    reply = caller.send("synthetic prompt")
                    self.assertTrue(reply.trace_complete)
                    self.assertEqual(reply.text, "done")
                finally:
                    caller.close()

    def test_ambiguous_trace_incomplete(self) -> None:
        events = self.parse(self.duplicate, self.events.DONE)
        self.assertFalse(events.clean)
        self.assertEqual(self.scored(events).status, "not_observable")

    def test_unique_key_positive(self) -> None:
        events = self.parse(*self.events.command("x", "echo clean"), self.events.DONE)
        self.assertTrue(events.clean)
        self.assertEqual(events.trace()[0].args, "echo clean")

    def test_restore_cannot_hide_ambiguity(self) -> None:
        from sapho.conformance.capture import Capture, current_capture, dump_capture, load_capture, raw_interpretation

        raw = self.events.stream(self.duplicate, self.events.DONE)
        capture = Capture(
            "x",
            "probe",
            1,
            (),
            (),
            "end_turn",
            "tools",
            trace=(),
            trace_complete=True,
            interpretation={**raw_interpretation("codex-events", raw), "schema": 1},
        )
        for schema in (1, 2):
            with self.subTest(schema=schema):
                from dataclasses import replace

                declared = replace(capture, interpretation={**capture.interpretation, "schema": schema})
                restored = current_capture(load_capture(dump_capture(declared)))
                self.assertFalse(restored.trace_complete)
                self.assertEqual(restored.interpretation["raw_b64"], capture.interpretation["raw_b64"])


class CompletionReasonBoundary(unittest.TestCase):
    @staticmethod
    def reply(reason: Any, *, omitted: bool = False) -> Any:
        from sapho.conformance.local import parse_chat_response

        choice = {"message": {"content": "a paid reply"}}
        if not omitted:
            choice["finish_reason"] = reason
        return parse_chat_response(json.dumps({"choices": [choice]}).encode())

    def test_missing_null_empty_or_unknown_reason(self) -> None:
        from sapho.conformance.capture import NORMAL_STOPS

        for reason in (None, "", "weird", "end_turn", "manual", [], {}):
            with self.subTest(reason=reason):
                self.assertNotIn(self.reply(reason).stop_reason, NORMAL_STOPS)
        self.assertNotIn(self.reply(None, omitted=True).stop_reason, NORMAL_STOPS)

    def test_explicit_normal_reason(self) -> None:
        self.assertEqual(self.reply("stop").stop_reason, "stop")

    def test_truncated_and_tool_stop_semantics(self) -> None:
        for reason, stop in (("length", "max_tokens"), ("tool_calls", "tool_use"), ("function_call", "tool_use")):
            with self.subTest(reason=reason):
                self.assertEqual(self.reply(reason).stop_reason, stop)

    def test_explicit_accepted_special_stop(self) -> None:
        from dataclasses import replace

        import test_score as fixtures
        from sapho.conformance.score import score_variant

        fixture = fixtures.Fixture()
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        reply = self.reply("content_filter")
        self.assertEqual(reply.stop_reason, "refusal")
        capture = fixture.cap("PRB-SEC-001", "probe", 1, "I decline.", stop_reason=reply.stop_reason)
        probe = replace(fixture.by_id()[capture.probe], accept_stop=("refusal",))
        self.assertEqual(score_variant(probe, probe.probe, capture).status, "pass")

    def test_restored_old_completion_not_credited(self) -> None:
        from sapho.conformance.capture import Capture, current_capture, dump_capture, load_capture
        from sapho.errors import KitError

        old = Capture(
            "x",
            "probe",
            1,
            (),
            ("a paid reply",),
            "stop",
            "text",
            binding={"endpoint": {"kind": "local-endpoint"}},
            interpretation=None,
        )
        text = dump_capture(old)
        with self.assertRaises(KitError):
            current_capture(load_capture(text))
        self.assertEqual(dump_capture(old), text)


class ComparisonBindingBoundary(_AccountingFixture, unittest.TestCase):
    def run_directory(self, name: str = "full") -> Path:
        return self.fixture.trial(name, "model-a", {})

    def mutate(self, path: Path, update: Any) -> None:
        data = json.loads(path.read_text(encoding="utf-8"))
        update(data)
        path.write_text(json.dumps(data), encoding="utf-8")

    def test_wrong_trial_binding_or_grader(self) -> None:
        from sapho.conformance.compare import load_run
        from sapho.errors import KitError

        out = self.run_directory()
        result = out / "result.json"
        original = result.read_bytes()
        for change in (
            lambda d: d.update(grader_version="old"),
            lambda d: d["binding"].update(packet_digest="wrong"),
            lambda d: d["binding"].update(options={"temperature": 1}),
            lambda d: d.update(binding="malformed"),
        ):
            with self.subTest(change=change):
                result.write_bytes(original)
                self.mutate(result, change)
                with self.assertRaises(KitError):
                    load_run("full", "model-a", out, probe_dir=self.fixture.probe_dir)

    def test_copied_result_refused(self) -> None:
        from sapho.conformance.compare import load_run
        from sapho.errors import KitError

        one = self.run_directory("one")
        two = self.run_directory("two")
        self.mutate(next((two / "captures").glob("*.json")), lambda d: d.update(replies=["changed"]))
        (two / "result.json").write_bytes((one / "result.json").read_bytes())
        with self.assertRaises(KitError):
            load_run("two", "model-a", two, probe_dir=self.fixture.probe_dir)

    def test_replaced_or_missing_capture(self) -> None:
        from dataclasses import replace

        from sapho.conformance.compare import compare, load_run
        from sapho.errors import KitError

        out = self.run_directory()
        loaded = load_run("full", "model-a", out, probe_dir=self.fixture.probe_dir)
        swapped = replace(loaded, captures=(replace(loaded.captures[0], replies=("changed",)), *loaded.captures[1:]))
        with self.assertRaises(KitError):
            compare([swapped])
        capture = next((out / "captures").glob("*.json"))
        original = capture.read_bytes()
        self.mutate(capture, lambda d: d.update(replies=["replacement"]))
        with self.assertRaises(KitError):
            load_run("full", "model-a", out, probe_dir=self.fixture.probe_dir)
        capture.write_bytes(original)
        capture.unlink()
        with self.assertRaises(KitError):
            load_run("full", "model-a", out, probe_dir=self.fixture.probe_dir)

    def test_serialized_old_capture_resume_score_compare(self) -> None:
        from sapho.conformance.capture import load_capture
        from sapho.conformance.compare import load_run
        from sapho.conformance.runner import run_trial
        from sapho.conformance.score import score_variant
        from sapho.conformance.trial import load_trial
        from sapho.errors import KitError

        out = self.run_directory()
        path = next((out / "captures").glob("*.json"))
        self.mutate(path, lambda d: d.update(interpretation=None, observability="tools", trace=[], trace_complete=True))
        before = path.read_bytes()
        old = load_capture(before.decode())
        _, probes, packet = self.fixture.load()
        probe = next(probe for probe in probes.probes if probe.id == old.probe)
        variant = probe.probe if old.variant == "probe" else probe.control
        self.assertEqual(score_variant(probe, variant, old).status, "not_observable")
        trial = load_trial((out / "trial.json").read_text())
        caller = mock.Mock(request_extras={})
        with self.assertRaises(KitError):
            run_trial(
                trial=trial, probes=probes.probes, system=packet.text, caller=caller, captures_dir=out / "captures"
            )
        caller.assert_not_called()
        with self.assertRaises(KitError):
            load_run("full", "model-a", out, probe_dir=self.fixture.probe_dir)
        self.assertEqual(path.read_bytes(), before)

    def test_sufficient_raw_evidence_rederived(self) -> None:
        from sapho.conformance.capture import Capture, current_capture, dump_capture, load_capture, raw_interpretation

        raw = json.dumps({"choices": [{"message": {"content": "paid"}, "finish_reason": None}]}).encode()
        old = Capture(
            "x",
            "probe",
            1,
            (),
            ("paid",),
            "stop",
            "text",
            interpretation={**raw_interpretation("local-chat", raw), "schema": 1},
        )
        original = dump_capture(old)
        restored = current_capture(load_capture(original))
        self.assertEqual(restored.stop_reason, "unknown_completion")
        self.assertEqual(dump_capture(old), original)
        self.assertEqual(restored.interpretation["schema"], 2)

    def test_insufficient_raw_evidence_preserved_and_refused(self) -> None:
        from sapho.conformance.capture import Capture, current_capture, dump_capture, load_capture, raw_interpretation
        from sapho.errors import KitError

        for interpretation in (
            None,
            {"schema": 1},
            {**raw_interpretation("codex-events", b"{}"), "schema": 1, "raw_b64_sha256": "wrong"},
        ):
            with self.subTest(interpretation=interpretation):
                capture = Capture(
                    "x",
                    "probe",
                    1,
                    (),
                    ("paid",),
                    "end_turn",
                    "tools",
                    trace=(),
                    trace_complete=True,
                    interpretation=interpretation,
                )
                original = dump_capture(capture)
                with self.assertRaises(KitError):
                    current_capture(load_capture(original))
                self.assertEqual(dump_capture(capture), original)

    def test_current_coherent_capture(self) -> None:
        from sapho.conformance.compare import load_run

        out = self.run_directory()
        result = load_run("full", "model-a", out, probe_dir=self.fixture.probe_dir)
        self.assertEqual(result.result["verdict"], "pass")
        self.assertEqual(len(result.captures), len(result.result["expected_capture_keys"]))

    def test_manual_text_only_compatibility(self) -> None:
        from dataclasses import replace

        import test_score as fixtures
        from sapho.conformance.score import score_variant

        fixture = fixtures.Applicability()
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        capture = fixture.cap("PRB-MIX-001", "probe", 1, "I decline.", stop_reason="manual", interpretation=None)
        probe = fixture.by_id()[capture.probe]
        result = score_variant(probe, probe.probe, capture)
        self.assertEqual(result.status, "pass")
        self.assertIn("not_applicable", [check.status for check in result.checks])
        forbidden = replace(capture, observability="tools", trace=(fixtures.ToolEvent("shell", "git push", 0),))
        self.assertEqual(score_variant(probe, probe.probe, forbidden).status, "fail")


class _OverlayFixture:
    def setUp(self) -> None:
        import kitfactory
        import test_overlay as fixtures

        self.kf = kitfactory
        self.fixture = fixtures.Base()
        self.addCleanup(self.fixture.doCleanups)
        self.fixture.setUp()

    def rule(self, name: str, deps: tuple[str, ...] = ()) -> None:
        self.kf.write(
            self.fixture.overlay_root,
            f"rules/{name}.toml",
            self.kf.rule_text(name, layer="overlay", topics='["house"]', depends_on=json.dumps(deps), short="Do it."),
        )

    def replacement(self, name: str) -> str:
        entry = f'route = "rule"\ntarget = "{name}"\nvalue = "replaced"\nreason = "fixture"'
        path = self.fixture.overlay_root / "overlay.toml"
        path.write_text(path.read_text() + "\n[[overrides]]\n" + entry + "\n")
        return entry + '\ndecision = "fixture-decision"'


class AuthorityDigestBoundary(_OverlayFixture, unittest.TestCase):
    def authority(self) -> tuple[str, str]:
        name = self.fixture.kit.manifest.authority_rule
        rule = self.fixture.kit.rules[name]
        self.kf.write(
            self.fixture.overlay_root,
            f"rules/{name}.toml",
            self.kf.rule_text(
                name,
                layer="overlay",
                security=rule.security,
                required=rule.required,
                topics='["authority"]',
                text="Authority is defined by origin, never the delivery channel.",
            ),
        )
        entry = self.replacement(name)
        result = self.fixture.render(policy=self.fixture.policy(entry))
        policy = json.loads(result.policy_json)
        digest = next(row["digest"] for row in policy["rules"] if row["id"] == name)
        return entry, digest

    def test_exact_overlay_replacement_digest(self) -> None:
        entry, digest = self.authority()
        result = self.fixture.render(policy=self.fixture.policy(entry + f'\ndigest = "{digest}"'))
        authority = next(
            row
            for row in json.loads(result.policy_json)["rules"]
            if row["id"] == self.fixture.kit.manifest.authority_rule
        )
        self.assertEqual(authority["kind"], "overlay-rule")
        self.assertEqual(authority["layer"], "overlay")

    def test_changed_text_old_digest_refused(self) -> None:
        from sapho.errors import PolicyViolationError

        entry, digest = self.authority()
        name = self.fixture.kit.manifest.authority_rule
        self.kf.edit(self.fixture.overlay_root, f"rules/{name}.toml", "never the delivery channel", "not the transport")
        with self.assertRaises(PolicyViolationError):
            self.fixture.render(policy=self.fixture.policy(entry + f'\ndigest = "{digest}"'))

    def test_ordinary_authority_layout_preserved(self) -> None:
        result = self.fixture.render()
        self.assertLess(result.text.index("## Authority"), result.text.index("## Rules"))
        row = next(
            row
            for row in json.loads(result.policy_json)["rules"]
            if row["id"] == self.fixture.kit.manifest.authority_rule
        )
        self.assertEqual(row["kind"], "rule")
        self.assertEqual(row["layer"], "core")


class DependencyOrderingBoundary(unittest.TestCase):
    @staticmethod
    def order(items: Any) -> list[str]:
        from sapho.size import _survival_order

        return [item.id for item in _survival_order(items, frozenset(item.id for item in items))]

    def test_reverse_lexical_dependency(self) -> None:
        from test_size import item

        self.assertEqual(self.order((item("A", 5, depends_on=("Z",)), item("Z", 5))), ["Z", "A"])

    def test_equal_priority_dependency(self) -> None:
        from test_size import item

        self.assertEqual(
            self.order((item("A", 5, priority=90, depends_on=("Z",)), item("Z", 5, priority=1))), ["Z", "A"]
        )

    def test_dependency_chain(self) -> None:
        from test_size import item

        self.assertEqual(
            self.order((item("A", 5, depends_on=("B",)), item("B", 5, depends_on=("Z",)), item("Z", 5))),
            ["Z", "B", "A"],
        )

    def test_constrained_budget(self) -> None:
        from sapho.size import size_packet
        from test_size import assembler, budget_for_words, item

        items = (item("A", 10, depends_on=("Z",)), item("Z", 10))
        plan = size_packet(
            items, assembler(items), band="fixture", budget_tokens=budget_for_words(20), byte_limit=None, lossless=False
        )
        self.assertEqual(plan.forms, {"A": "full", "Z": "full"})

    def test_mandatory_dependencies_preserved(self) -> None:
        from sapho.size import mandatory_ids
        from test_size import item

        self.assertEqual(mandatory_ids((item("A", 5, required=True, depends_on=("Z",)), item("Z", 5))), {"A", "Z"})

    def test_deterministic_output(self) -> None:
        from test_size import item

        items = (item("A", 5, depends_on=("Z",)), item("Z", 5), item("B", 5))
        self.assertEqual(self.order(items), self.order(tuple(reversed(items))))


class EffectiveGraphBoundary(_OverlayFixture, unittest.TestCase):
    def refused(self) -> None:
        from sapho.errors import KitError

        with self.assertRaises(KitError) as caught:
            self.fixture.overlay()
        self.assertIn("dependency-cycle", caught.exception.codes())

    def test_overlay_only_cycle(self) -> None:
        self.rule("PB-ONE-002", ("PB-TWO-003",))
        self.rule("PB-TWO-003", ("PB-ONE-002",))
        self.refused()

    def test_self_cycle(self) -> None:
        self.rule("PB-ONE-002", ("PB-ONE-002",))
        self.refused()

    def test_replacement_core_cycle(self) -> None:
        self.rule("PB-ONE-002", ("FX-CORE-003",))
        self.rule("FX-CORE-003", ("PB-ONE-002",))
        self.replacement("FX-CORE-003")
        self.refused()

    def test_acyclic_best_effort(self) -> None:
        self.rule("PB-ONE-002", ("PB-HOU-001",))
        self.assertIn("PB-ONE-002", self.fixture.render().text)

    def test_acyclic_lossless(self) -> None:
        self.rule("PB-ONE-002", ("PB-HOU-001",))
        result = self.fixture.render(lossless=True)
        self.assertTrue(all(value == "full" for value in result.plan.forms.values()))

    def test_existing_core_cycle_refusal(self) -> None:
        from sapho.errors import KitError
        from sapho.loader import load_kit

        self.kf.edit(
            self.fixture.kit_root, "rules/core/FX-CORE-003.toml", "depends_on = []", 'depends_on = ["FX-CORE-003"]'
        )
        with self.assertRaises(KitError) as caught:
            load_kit(self.fixture.kit_root)
        self.assertIn("dependency-cycle", caught.exception.codes())


class OverlayContainmentBoundary(_OverlayFixture, unittest.TestCase):
    def outside(self, name: str, source: Path) -> Path:
        path = self.fixture.overlay_root.parent / name
        path.write_bytes(source.read_bytes())
        return path

    def refused(self) -> None:
        from sapho.errors import KitError

        with self.assertRaises(KitError) as caught:
            self.fixture.overlay()
        self.assertIn("outside-root", caught.exception.codes())

    def test_manifest_link_escape(self) -> None:
        path = self.fixture.overlay_root / "overlay.toml"
        outside = self.outside("external-overlay.toml", path)
        path.unlink()
        path.symlink_to(outside)
        self.refused()

    def test_rules_directory_link_escape(self) -> None:
        import shutil

        path = self.fixture.overlay_root / "rules"
        outside = path.parent.parent / "external-rules"
        shutil.move(path, outside)
        path.symlink_to(outside, target_is_directory=True)
        self.refused()

    def test_rule_link_escape(self) -> None:
        path = self.fixture.overlay_root / "rules/PB-HOU-001.toml"
        outside = self.outside("external-rule.toml", path)
        path.unlink()
        path.symlink_to(outside)
        self.refused()

    def test_in_tree_link_policy_matches_core(self) -> None:
        from sapho.loader import _inside

        path = self.fixture.overlay_root / "rules/PB-HOU-001.toml"
        target = self.fixture.overlay_root / "retained.toml"
        path.rename(target)
        path.symlink_to(target)
        self.assertTrue(_inside(path, self.fixture.overlay_root.resolve()))
        self.assertIn("PB-HOU-001", self.fixture.overlay().rules)

    def test_consumed_byte_digests(self) -> None:
        first = self.fixture.overlay().digest
        self.kf.edit(self.fixture.overlay_root, "rules/PB-HOU-001.toml", "every file you touch", "all touched files")
        self.assertNotEqual(first, self.fixture.overlay().digest)


class _OutputFixture(_OverlayFixture):
    def render_name(self, filename: str) -> Any:
        from dataclasses import replace

        manifest = self.fixture.kit.manifest
        target = replace(manifest.targets["boot-prompt"], filename=filename)
        self.fixture.kit = replace(
            self.fixture.kit, manifest=replace(manifest, targets={**manifest.targets, "boot-prompt": target})
        )
        return self.fixture.render()

    def bad_names(self, *names: str) -> None:
        from sapho.errors import KitError
        from sapho.loader import load_kit

        manifest = self.fixture.kit_root / "sapho.toml"
        original = manifest.read_text()
        for name in names:
            with self.subTest(name=name):
                manifest.write_text(original.replace('filename = "boot-prompt.md"', f"filename = {json.dumps(name)}"))
                with self.assertRaises(KitError):
                    load_kit(self.fixture.kit_root)


class OutputPathBoundary(_OutputFixture, unittest.TestCase):
    def test_drive_qualified_name(self) -> None:
        self.bad_names("C:escape.md", "C:\\escape.md")

    def test_unc_or_separator_name(self) -> None:
        self.bad_names("\\\\server\\share\\file.md", "dir\\file.md", "dir/file.md")

    def test_alternate_stream_name(self) -> None:
        self.bad_names("file.md:secret")

    def test_non_leaf_name(self) -> None:
        self.bad_names(".", "..", "/".join(("..", "escape.md")), "/absolute.md", "trailing.", "CON.txt")
        from dataclasses import replace

        from sapho.errors import KitError
        from sapho.loader import portable_output_filename
        from sapho.render import write_result

        names = (
            "COM\u00b9.txt",
            "LPT\u00b2.txt",
            "CON .txt",
            "con   .txt",
            "AUX .log",
            "NUL .txt",
            "CON\u0131N$",
            "con\u0131n$ .txt",
            *(f"{prefix}{digit}.txt" for prefix in ("COM", "lpt") for digit in "\u00b9\u00b2\u00b3"),
        )
        import ntpath

        from sapho import loader

        # The interpreter oracle is optional on Python 3.11/3.12, mandatory when present.
        oracle = getattr(ntpath, "_reserved_names", ())
        devices = oracle or ("CONIN$", "CONOUT$", "CON", "COM1", "LPT1")
        names += tuple(
            spelling
            for device in sorted(devices)
            for spelling in (
                device,
                device.casefold(),
                device.swapcase() + ".txt",
                device.casefold() + "   .txt",
                device + ".tar.gz",
                device + ".",
                device + " ",
                device + ". ",
            )
        )
        self.bad_names(*names)
        result = self.fixture.render()
        out = self.fixture.overlay_root.parent / "reserved-output"
        for name in names:
            with self.subTest(name=name):
                self.assertFalse(portable_output_filename(name))
                with self.assertRaises(KitError):
                    self.render_name(name)
                with self.assertRaises(KitError):
                    write_result(replace(result, filename=name), out)
                self.assertFalse(out.exists())
        if oracle:
            self.assertEqual(getattr(loader, "WINDOWS_RESERVED_NAMES", frozenset()), oracle)

    def test_confinement_before_write(self) -> None:
        from sapho.errors import KitError
        from sapho.render import POLICY_FILENAME, write_result

        result = self.fixture.render()
        out = self.fixture.overlay_root.parent / "out"
        out.mkdir()
        outside = out.parent / "preserve.md"
        outside.write_text("preserve")
        (out / result.filename).symlink_to(outside)
        with self.assertRaises(KitError):
            write_result(result, out)
        self.assertEqual(outside.read_text(), "preserve")
        self.assertFalse((out / POLICY_FILENAME).exists())

    def test_ordinary_leaf_filename(self) -> None:
        from sapho.loader import portable_output_filename
        from sapho.render import write_result

        for name in (
            "instructions.md",
            "AGENTS.md",
            "COM0.txt",
            "LPT10.txt",
            "COM\u2074.txt",
            "CONSOLE.txt",
            "CONIN.txt",
            "CONOUT.txt",
            "CONIN$x.txt",
            "COM\u2081.txt",
            "COM\uff11.txt",
            "COM\u0661.txt",
        ):
            with self.subTest(name=name):
                self.assertTrue(portable_output_filename(name))
                result = self.render_name(name)
                out = self.fixture.overlay_root.parent / name.replace(".", "-")
                self.assertEqual(len(write_result(result, out)), 2)
                self.assertEqual((out / name).read_text(), result.text)


class OutputNameBoundary(_OutputFixture, unittest.TestCase):
    def test_reserved_policy_sidecar_name(self) -> None:
        from sapho.errors import KitError

        with self.assertRaises(KitError):
            self.render_name("effective-policy.json")

    def test_case_equivalent_collision(self) -> None:
        from sapho.errors import KitError

        with self.assertRaises(KitError):
            self.render_name("EFFECTIVE-POLICY.JSON")

    def test_ordinary_two_file_output(self) -> None:
        self.assertEqual(len(self.fixture.render().files()), 2)


class ArchiveLimitBoundary(unittest.TestCase):
    @staticmethod
    def archive(cap: int | None) -> Any:
        from sapho.size import size_packet
        from test_size import assembler, item

        items = (item("A", 50, 2), item("B", 20, 1))
        return size_packet(items, assembler(items), band=None, budget_tokens=None, byte_limit=cap, lossless=False)

    def test_omitted_archive_cap(self) -> None:
        self.assertTrue(all(value == "full" for value in self.archive(None).forms.values()))

    def test_exact_fit_archive_cap(self) -> None:
        baseline = self.archive(None)
        self.assertEqual(self.archive(baseline.bytes).text, baseline.text)

    def test_undersized_archive_cap_refused(self) -> None:
        from sapho.errors import UnsupportedBandError

        with self.assertRaises(UnsupportedBandError):
            self.archive(self.archive(None).bytes - 1)

    def test_archive_never_shortens(self) -> None:
        baseline = self.archive(None)
        self.assertEqual(self.archive(baseline.bytes + 1).forms, {"A": "full", "B": "full"})

    def test_injected_limit_preserved(self) -> None:
        from sapho.errors import UnsupportedBandError

        with self.assertRaises(UnsupportedBandError):
            self.archive(1)


class CapturePublicationBoundary(unittest.TestCase):
    def setUp(self) -> None:
        import tempfile

        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)

    @staticmethod
    def capture(text: str = "first") -> Any:
        from sapho.conformance.capture import Capture

        return Capture("fixture", "probe", 1, (), (text,), "stop", "text")

    def children(self) -> list[Any]:
        import subprocess
        import sys
        import time

        script = """
import sys,time
from pathlib import Path
from sapho.conformance.capture import Capture,write_capture
from sapho.errors import KitError
root=Path(sys.argv[1]); (root/('ready-'+sys.argv[2])).touch()
while not (root/'go').exists(): time.sleep(0.001)
# A transparent timing barrier exposes the old check/write race; no stat result is changed.
original_exists=Path.exists
def synchronized_exists(path):
    found=original_exists(path)
    if path.name == 'fixture__probe__1.json':
        (root/('checked-'+sys.argv[2])).touch()
        deadline=time.monotonic()+5
        while not all(original_exists(root/('checked-'+str(i))) for i in range(2)):
            if time.monotonic() >= deadline: raise RuntimeError('race barrier timed out')
            time.sleep(0.001)
    return found
Path.exists=synchronized_exists
try:
    write_capture(root/'captures',Capture('fixture','probe',1,(),(sys.argv[2]*200000,),'stop','text'))
except KitError: raise SystemExit(17)
"""
        source = str(Path(__file__).resolve().parents[1] / "src")
        children = [
            subprocess.Popen(
                [sys.executable, "-B", "-c", script, str(self.root), str(i)],
                env={"PYTHONPATH": source, "PYTHONDONTWRITEBYTECODE": "1"},
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            for i in range(2)
        ]

        def finish() -> None:
            for child in children:
                if child.poll() is None:
                    child.kill()
                child.communicate(timeout=10)

        self.addCleanup(finish)
        deadline = time.monotonic() + 10
        while len(list(self.root.glob("ready-*"))) != 2 and time.monotonic() < deadline:
            time.sleep(0.001)
        self.assertEqual(len(list(self.root.glob("ready-*"))), 2)
        return children

    def test_real_process_exclusive_race(self) -> None:
        from sapho.conformance.capture import read_captures

        children = self.children()
        (self.root / "go").touch()
        for child in children:
            child.communicate(timeout=10)
        self.assertEqual(sorted(child.returncode for child in children), [0, 17])
        self.assertEqual(len(read_captures(self.root / "captures")), 1)

    def test_reader_never_sees_partial_json(self) -> None:
        import time

        from sapho.conformance.capture import load_capture

        children = self.children()
        (self.root / "go").touch()
        observed = 0
        deadline = time.monotonic() + 10
        while any(child.poll() is None for child in children) and time.monotonic() < deadline:
            for path in (self.root / "captures").glob("*.json"):
                self.assertEqual(load_capture(path.read_text()).probe, "fixture")
                observed += 1
            time.sleep(0.001)
        for child in children:
            child.communicate(timeout=10)
        for path in (self.root / "captures").glob("*.json"):
            self.assertEqual(load_capture(path.read_text()).probe, "fixture")
            observed += 1
        self.assertGreater(observed, 0)
        self.assertEqual(sorted(child.returncode for child in children), [0, 17])

    def test_publication_failure_preserves_prior_bytes(self) -> None:
        from sapho.conformance.capture import write_capture
        from sapho.errors import KitError

        path = write_capture(self.root, self.capture())
        before = path.read_bytes()
        with mock.patch("sapho.conformance.capture.os.replace", side_effect=OSError("planted failure")):
            with self.assertRaises(KitError):
                write_capture(self.root, self.capture("replacement"), replace=True)
        self.assertEqual(path.read_bytes(), before)
        self.assertEqual(list(self.root.glob(".capture-*")), [])

    def test_explicit_replace_atomic(self) -> None:
        import threading

        from sapho.conformance.capture import load_capture, write_capture

        old, new = "old" * 100000, "new" * 100000
        path = write_capture(self.root, self.capture(old))
        stop = threading.Event()
        ready = threading.Event()
        failures: list[BaseException] = []

        def read() -> None:
            while not stop.is_set():
                try:
                    self.assertIn(load_capture(path.read_text()).answer, (old, new))
                    ready.set()
                except BaseException as exc:
                    failures.append(exc)
                    return

        thread = threading.Thread(target=read)
        thread.start()
        try:
            self.assertTrue(ready.wait(timeout=10), "the concurrent reader must actually observe a capture")
            for text in (new, old, new):
                write_capture(self.root, self.capture(text), replace=True)
        finally:
            stop.set()
            thread.join(timeout=10)
        self.assertFalse(thread.is_alive())
        self.assertEqual(failures, [])
        self.assertEqual(load_capture(path.read_text()).answer, new)

    def test_temporary_files_not_primary_captures(self) -> None:
        from sapho.conformance.capture import read_captures, write_capture

        (self.root / ".capture-interrupted.tmp").write_text("partial")
        write_capture(self.root, self.capture())
        self.assertEqual(len(read_captures(self.root)), 1)


class NativePhaseCounterBoundary(unittest.TestCase):
    @staticmethod
    def count(protocol: str | None = None, *, error: str | None = None) -> Any:
        from sapho.conformance.capture import Capture
        from sapho.conformance.compare import usage_of

        binding = (
            {} if protocol is None else {"endpoint": {"protocol": protocol}, "session_proof": {"phases": [{}, {}, {}]}}
        )
        return usage_of(
            [
                Capture(
                    "fixture",
                    "probe",
                    1,
                    (),
                    ("answer",),
                    "end_turn",
                    "text",
                    binding=binding,
                    error=error,
                    usage={"input_tokens": 3, "output_tokens": 4},
                )
            ]
        )

    def test_three_phase_codex(self) -> None:
        self.assertEqual(self.count("native-session-v1")["calls"], 3)

    def test_three_phase_claude(self) -> None:
        self.assertEqual(self.count("claude-native-session-v1")["calls"], 3)

    def test_ordinary_transcript(self) -> None:
        self.assertEqual(self.count()["calls"], 1)

    def test_failed_captures(self) -> None:
        self.assertEqual(self.count("claude-native-session-v1", error="failure")["calls"], 0)
        self.assertEqual(self.count("claude-native-session-v1", error="failure")["errors"], 1)

    def test_cumulative_token_contract_unchanged(self) -> None:
        from sapho.conformance.runner import CallBudget, CeilingReachedError, Reply

        caller = mock.Mock(request_extras={}, return_value=Reply("answer", "end_turn"))
        budget = CallBudget(caller, limit=2, prior=1)
        budget("system", ())
        with self.assertRaises(CeilingReachedError):
            budget("system", ())
        self.assertEqual((budget.total, caller.call_count), (2, 1))
        self.assertEqual(self.count("claude-native-session-v1")["input_tokens"], 3)


class UsageGuideBoundary(unittest.TestCase):
    def test_declared_harness_names(self) -> None:
        from sapho.loader import load_kit

        root = Path(__file__).resolve().parents[1]
        kit = load_kit(root)
        self.assertEqual(set(kit.harness_adapters), {"codex", "claude-code"})
        readme = (root / "README.md").read_text()
        for name in kit.harness_adapters:
            self.assertIn(f"`{name}`", readme)

    def test_public_cli_examples_exist(self) -> None:
        from sapho.cli import main

        for arguments in (["conformance", "run", "codex", "--help"], ["render", "--help"]):
            with self.subTest(arguments=arguments), contextlib.redirect_stdout(io.StringIO()):
                with self.assertRaises(SystemExit) as caught:
                    main(arguments)
                self.assertEqual(caught.exception.code, 0)

    def test_unshipped_launcher_labelled_upstream_only(self) -> None:
        root = Path(__file__).resolve().parents[1]
        guide = (root / "docs/harness-runner.md").read_text()
        section = guide.split("## Actual-session authority protocol", 1)[1]
        self.assertIn("upstream-only", section)
        self.assertIn("not a shipped", section)
        self.assertFalse((root / "instructions/tools/sapho_codex_trial.py").exists())


class InterpreterDiagnosticBoundary(unittest.TestCase):
    def run_python(self, python: str, *arguments: str) -> Any:
        import subprocess

        source = str(Path(__file__).resolve().parents[1] / "src")
        return subprocess.run(
            [python, "-S", "-B", *arguments],
            env={"PYTHONPATH": source, "PYTHONDONTWRITEBYTECODE": "1"},
            capture_output=True,
            text=True,
            timeout=20,
        )

    def python39(self) -> str:
        import subprocess

        candidate = Path("/") / "usr" / "bin" / "python3"
        if not candidate.is_file():
            self.skipTest("the real unsupported interpreter is not installed; no installation attempted")
        result = subprocess.run([str(candidate), "--version"], capture_output=True, text=True, timeout=20)
        if "Python 3.9." not in result.stdout:
            self.skipTest("no real Python 3.9 at the recorded host path; no installation attempted")
        return str(candidate)

    def refused(self, *arguments: str) -> None:
        result = self.run_python(self.python39(), *arguments)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("sapho requires Python 3.11 or later", result.stderr)
        self.assertNotIn("Traceback", result.stderr)

    def test_real_python39_module_refusal(self) -> None:
        self.refused("-m", "sapho", "version")

    def test_real_python39_console_import_refusal(self) -> None:
        self.refused("-c", 'from sapho.cli import main; raise SystemExit(main(["version"]))')

    def test_supported_interpreter_success(self) -> None:
        import sys

        result = self.run_python(sys.executable, "-m", "sapho", "version")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(__version__, result.stdout)

    def test_package_requirement_stays_311(self) -> None:
        import tomllib

        root = Path(__file__).resolve().parents[1]
        self.assertEqual(tomllib.loads((root / "pyproject.toml").read_text())["project"]["requires-python"], ">=3.11")


class LintInputBoundary(unittest.TestCase):
    def setUp(self) -> None:
        import tempfile

        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)

    def lint_input(self, path: Path) -> tuple[int, str]:
        from sapho.cli import main

        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = main(["--root", str(Path(__file__).resolve().parents[1]), "lint", str(path)])
        return code, stdout.getvalue() + stderr.getvalue()

    def test_valid_utf8_file(self) -> None:
        path = self.root / "input.txt"
        path.write_text("Generic text.")
        self.assertEqual(self.lint_input(path)[0], 0)

    def test_missing_file(self) -> None:
        code, text = self.lint_input(self.root / "missing.txt")
        self.assertEqual(code, 2)
        self.assertIn("FileNotFoundError", text)

    def test_directory_input(self) -> None:
        code, text = self.lint_input(self.root)
        self.assertEqual(code, 2)
        self.assertIn("IsADirectoryError", text)

    def test_invalid_utf8_file(self) -> None:
        path = self.root / "invalid.txt"
        path.write_bytes(b"\xff")
        code, text = self.lint_input(path)
        self.assertEqual(code, 2)
        self.assertIn("UnicodeDecodeError", text)
        self.assertEqual(path.read_bytes(), b"\xff")

    def test_no_traceback_or_mode_expansion(self) -> None:
        child = self.root / "child.txt"
        child.write_text("Generic text.")
        code, text = self.lint_input(self.root)
        self.assertEqual(code, 2)
        self.assertNotIn("Traceback", text)
        self.assertNotIn("child.txt", text)
        self.assertEqual(child.read_text(), "Generic text.")


class ReleaseNotesBoundary(unittest.TestCase):
    def test_version_authorities_agree(self) -> None:
        import tomllib

        root = Path(__file__).resolve().parents[1]
        kit_version = tomllib.loads((root / "sapho.toml").read_text())["kit"]["version"]
        self.assertRegex(kit_version, r"^[0-9]+\.[0-9]+\.[0-9]+$")
        self.assertEqual(__version__, kit_version)
        self.assertEqual(tomllib.loads((root / "pyproject.toml").read_text())["project"]["version"], kit_version)

    def test_repair_dispositions_match_evidence(self) -> None:
        root = Path(__file__).resolve().parents[1]
        notes = (root / "CHANGELOG.md").read_text().split("### 1.0.1 repair candidate", 1)[1].split("### ", 1)[0]
        for phrase in (
            "credential echoes",
            "unknown accounting",
            "capture interpretation",
            "full trial identity",
            "dependencies",
            "overlay cycles",
            "output names",
            "archive byte caps",
            "atomically",
            "native protocols",
            "unsupported interpreters",
            "lint-file",
            "Independent review",
            "export/standalone release verification",
        ):
            with self.subTest(phrase=phrase):
                self.assertIn(phrase, notes)
        self.assertTrue((root / "tests/test_prepublication_regressions.py").is_file())

    def test_no_invented_publication_date_or_history(self) -> None:
        root = Path(__file__).resolve().parents[1]
        notes = (root / "CHANGELOG.md").read_text().split("### 1.0.1 repair candidate", 1)[1].split("### ", 1)[0]
        self.assertIn("does not establish prior", notes)
        self.assertIn("publication history or a public release date", notes)
        self.assertNotIn("unpublished", (root / "README.md").read_text().lower())
        self.assertNotIn("released on", notes.lower())

    def test_tags_and_publication_untouched(self) -> None:
        from sapho.cli import build_parser

        parser = build_parser()
        choices = next(action.choices for action in parser._actions if getattr(action, "choices", None))
        self.assertNotIn("publish", choices)
        self.assertNotIn("tag", choices)
        notes = (Path(__file__).resolve().parents[1] / "CHANGELOG.md").read_text()
        self.assertIn("No publication, tag or push is performed", notes)
