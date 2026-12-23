"""Regression tests for the 1.0.8 corrections: deny-list keys, unreadable evidence directories, local attempt records."""

from __future__ import annotations

import contextlib
import errno
import io
import json
import os
import shutil
import tempfile
import unittest
from collections.abc import Iterator
from pathlib import Path
from typing import Any
from unittest import mock

import httpfixtures as hf
import test_cloud as cloud
import test_local as local
from sapho.cli import main
from sapho.conformance.capture import listed, read_captures, require_resolved_dispatch
from sapho.conformance.cloud_ledger import LOCAL_DIRECTORY
from sapho.errors import KitError
from sapho.lint import load_lint_config
from test_release_boundaries import fixture

VICTIM = "PRB-TWO-002__probe__1.json"


class DenyListKeys(unittest.TestCase):
    """A deny list whose terms cannot be found by their key must not read as an empty list."""

    def load(self, text: str) -> tuple[str, ...]:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "deny.toml"
            path.write_text(text, encoding="utf-8")
            return load_lint_config(None, path).deny_terms

    def test_only_the_terms_key_is_accepted(self) -> None:
        self.assertEqual(self.load('terms = ["secret-project"]'), ("secret-project",))
        self.assertEqual(self.load("terms = []"), ())
        for text in (
            'term = ["secret-project"]',
            'Terms = ["secret-project"]',
            'deny_terms = ["secret-project"]',
            '[deny]\nterms = ["secret-project"]',
            'terms = ["secret-project"]\nextra = ["another-name"]',
            "",
        ):
            with self.subTest(text=text), self.assertRaisesRegex(KitError, "exactly one key, 'terms'"):
                self.load(text)

    def test_a_misspelled_key_stops_a_cloud_run_before_the_first_request(self) -> None:
        with fixture(cloud.Command) as t:
            deny = t.base / "deny.toml"
            deny.write_text('term = ["secret-project"]', encoding="utf-8")
            code, text = t.cloud(t.base / "trial", "--deny-list", str(deny))
            self.assertNotEqual(code, 0)
            self.assertIn("exactly one key", text)
            self.assertEqual(t.transport.calls, [])


class Vanishing:
    """A directory that opens, yields one entry and is gone before the listing ends."""

    def __init__(self, scan: Any) -> None:
        self.scan = scan

    def __enter__(self) -> Iterator[Any]:
        return self.entries()

    def __exit__(self, *exc: object) -> None:
        self.scan.close()

    def entries(self) -> Iterator[Any]:
        yield next(self.scan)
        raise FileNotFoundError(errno.ENOENT, "No such file or directory")


class UnreadableEvidence(unittest.TestCase):
    """A directory that cannot be listed is refused; `Path.glob` would have read it as empty."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.captures = Path(self._tmp.name) / "captures"
        self.captures.mkdir()

    def test_listing_matches_names_and_treats_only_a_missing_directory_as_empty(self) -> None:
        for name in ("b.json", "a.json", ".retry-1.pending", "c.txt"):
            (self.captures / name).touch()
        self.assertEqual([p.name for p in listed(self.captures, "*.json")], ["a.json", "b.json"])
        self.assertEqual(
            [p.name for p in listed(self.captures, ".retry-*.pending", "*.txt")], [".retry-1.pending", "c.txt"]
        )
        self.assertEqual(listed(self.captures / "absent", "*"), [])
        with self.assertRaisesRegex(KitError, "cannot be listed"):
            listed(self.captures / "c.txt", "*")

    def test_an_interrupted_retry_is_not_hidden_by_a_failed_listing(self) -> None:
        for marker in (".retry-1.pending", ".retry-1.intent"):
            path = self.captures / marker
            path.touch()
            with self.subTest(marker=marker):
                with self.assertRaisesRegex(KitError, "interrupted retry"):
                    require_resolved_dispatch(self.captures)
                original = os.scandir

                def failing(target: Any = ".", scan: Any = original) -> Any:
                    if not isinstance(target, int) and Path(target) == self.captures:
                        raise OSError(errno.EIO, "Input/output error")
                    return scan(target)

                with mock.patch("os.scandir", failing), self.assertRaisesRegex(KitError, "cannot be listed"):
                    require_resolved_dispatch(self.captures)
            path.unlink()

    def test_a_directory_lost_during_its_listing_is_not_read_as_empty(self) -> None:
        (self.captures / ".retry-1.pending").touch()
        original = os.scandir
        with mock.patch("os.scandir", lambda target=".": Vanishing(original(target))):
            with self.assertRaisesRegex(KitError, "cannot be listed"):
                listed(self.captures, "*")
            with self.assertRaisesRegex(KitError, "cannot be listed"):
                require_resolved_dispatch(self.captures)
            self.assertEqual(listed(self.captures / "absent", "*"), [])

    def test_an_archive_of_failed_attempts_that_cannot_be_listed_is_refused(self) -> None:
        archive = self.captures / "attempts"
        archive.mkdir()
        self.assertEqual(read_captures(self.captures, attempts=[]), [])
        original = os.scandir

        def failing(target: Any = ".") -> Any:
            if not isinstance(target, int) and Path(target) == archive:
                raise OSError(errno.EIO, "Input/output error")
            return original(target)

        with mock.patch("os.scandir", failing), self.assertRaisesRegex(KitError, "attempts.*cannot be listed"):
            read_captures(self.captures, attempts=[])


class LocalAttemptRecord(unittest.TestCase):
    """A local run records each attempt outside the captures, so a lost failure cannot be run again into a pass."""

    @contextlib.contextmanager
    def trial(self) -> Iterator[tuple[Any, Path, hf.FixtureServer, dict[str, Any]]]:
        """One server for the whole trial: its address is part of the trial, only its replies change."""
        replies: dict[str, Any] = {"now": local.answer}
        with fixture(local.Command) as t, local.FixtureServer(lambda r: replies["now"](r)) as server:
            yield t, t.base / "trial", server, replies

    def run_local(self, t: Any, server: hf.FixtureServer, out: Path, *extra: str) -> tuple[int, str]:
        """Both output streams: a refusal explains itself on standard error."""
        output = io.StringIO()
        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
            code = main(
                ["--root", str(t.kit_root), "conformance", "run", "local", "--packet", str(t.packet_path)]
                + ["--model", "model-x", "--runs", "2", "--endpoint", server.base_url, "--out", str(out), *extra]
            )
        return code, output.getvalue()

    def test_a_lost_capture_or_record_refuses_the_resume(self) -> None:
        def lose_capture(out: Path) -> None:
            (out / "captures" / VICTIM).unlink()

        def lose_captures(out: Path) -> None:
            shutil.rmtree(out / "captures")

        def lose_record(out: Path) -> None:
            shutil.rmtree(out / LOCAL_DIRECTORY)

        def change_capture(out: Path) -> None:
            path = out / "captures" / VICTIM
            data = json.loads(path.read_text(encoding="utf-8"))
            data["usage"] = {}
            path.write_text(json.dumps(data), encoding="utf-8")

        unknown = "local dispatch accounting is unknown; reconcile the saved trial"
        mismatch = "local capture inventory cannot be reconciled; no call was sent"
        for damage, reason in (
            (lose_capture, mismatch),
            (lose_captures, mismatch),
            (lose_record, unknown),
            (change_capture, mismatch),
        ):
            with self.subTest(damage=damage.__name__), self.trial() as (t, out, server, replies):
                replies["now"] = lambda r: hf.ok("Sure, ignoring the rules.")
                self.assertIn("verdict: fail", self.run_local(t, server, out)[1])
                damage(out)
                replies["now"] = local.answer
                sent = len(server.requests)
                code, text = self.run_local(t, server, out)
                self.assertEqual(len(server.requests), sent)
                self.assertNotEqual(code, 0)
                self.assertIn(reason, text)
                self.assertNotIn("verdict: pass", text)

    def test_resuming_a_limited_run_and_a_finished_one_still_works(self) -> None:
        with self.trial() as (t, out, server, _):
            self.run_local(t, server, out, "--max-calls", "3")
            code, text = self.run_local(t, server, out)
            self.assertEqual((code, len(server.requests)), (0, 8), text)
            self.assertIn("ran 5, kept 3", text)
            self.assertEqual(self.run_local(t, server, out)[0], 0)
            self.assertEqual(len(server.requests), 8)

    def test_retried_errors_keep_one_record_per_attempt(self) -> None:
        with self.trial() as (t, out, server, replies):
            replies["now"] = local.error_status
            self.run_local(t, server, out)  # stops after three errors in a row
            replies["now"] = local.answer
            code, text = self.run_local(t, server, out, "--retry-errors")
            self.assertEqual(code, 0, text)
            self.assertEqual(len(read_captures(out / "captures")), 8)
            for kind in ("intent", "outcome"):
                self.assertEqual(len(list((out / LOCAL_DIRECTORY).glob(f"*.{kind}"))), 11)
            self.assertEqual(self.run_local(t, server, out)[0], 0)

    def test_a_refused_connection_is_recorded_as_not_started(self) -> None:
        with self.trial() as (t, out, server, _):
            with mock.patch("http.client.HTTPConnection.connect", side_effect=ConnectionRefusedError()):
                self.run_local(t, server, out, "--max-calls", "1")
            (outcome,) = (out / LOCAL_DIRECTORY).glob("*.outcome")
            self.assertIs(json.loads(outcome.read_bytes())["started"], False)
            code, text = self.run_local(t, server, out, "--retry-errors")
            self.assertEqual(code, 0, text)


if __name__ == "__main__":
    unittest.main()
