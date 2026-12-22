"""The bounded child process: environment, standard input, deadline, output caps and stray background processes."""

from __future__ import annotations

import os
import selectors
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from typing import Any, NoReturn
from unittest.mock import patch

from sapho.conformance.process import FAIL_STDERR_LIMIT, FAIL_STDOUT_LIMIT, FAIL_TIMEOUT, run_bounded


def run(code: str, *, stdin: bytes = b"", env: dict[str, str] | None = None, timeout: float = 20.0, **kw: int):  # type: ignore[no-untyped-def]
    with tempfile.TemporaryDirectory() as tmp:
        return run_bounded(
            [sys.executable, "-c", code],
            stdin=stdin,
            env=env if env is not None else {},
            cwd=Path(tmp),
            timeout=timeout,
            max_stdout=kw.get("max_stdout", 1_000_000),
            max_stderr=kw.get("max_stderr", 1_000_000),
        )


class Bounded(unittest.TestCase):
    def test_interruption_after_leader_exit_kills_its_same_group_descendant(self) -> None:
        from sapho.conformance.process import _kill_group

        original_popen = subprocess.Popen
        original_selector = selectors.DefaultSelector
        owned: list[subprocess.Popen[bytes]] = []

        def start(*args: Any, **kwargs: Any) -> subprocess.Popen[bytes]:
            process = original_popen(*args, **kwargs)
            owned.append(process)
            return process

        with tempfile.TemporaryDirectory() as tmp:
            ready, release, effect = (Path(tmp) / name for name in ("ready", "release", "effect"))
            child = (
                "import time; from pathlib import Path; "
                f"Path({str(ready)!r}).touch(); "
                f"\nwhile not Path({str(release)!r}).exists(): time.sleep(.01)\n"
                f"Path({str(effect)!r}).touch()"
            )
            leader = f"import subprocess,sys; subprocess.Popen([sys.executable,'-c',{child!r}])"

            class InterruptSelector:
                def __init__(self) -> None:
                    self.inner = original_selector()

                def __getattr__(self, name: str) -> Any:
                    return getattr(self.inner, name)

                def select(self, timeout: float | None = None) -> NoReturn:
                    deadline = time.monotonic() + 5
                    while (owned[0].poll() is None or not ready.exists()) and time.monotonic() < deadline:
                        time.sleep(0.01)
                    if owned[0].poll() != 0 or not ready.exists():
                        raise AssertionError("leader exit and descendant readiness were not observed")
                    raise KeyboardInterrupt

            try:
                with (
                    patch("sapho.conformance.process.subprocess.Popen", start),
                    patch("sapho.conformance.process.selectors.DefaultSelector", InterruptSelector),
                ):
                    with self.assertRaises(KeyboardInterrupt):
                        run_bounded(
                            [sys.executable, "-c", leader],
                            stdin=b"",
                            env={},
                            cwd=Path(tmp),
                            timeout=10,
                            max_stdout=1000,
                            max_stderr=1000,
                        )
                release.touch()
                deadline = time.monotonic() + 0.5
                while not effect.exists() and time.monotonic() < deadline:
                    time.sleep(0.01)
                self.assertFalse(effect.exists(), "descendant performed an effect after interruption returned")
            finally:
                for process in owned:
                    _kill_group(process)

    def test_selector_setup_failure_kills_the_already_started_child(self) -> None:
        from sapho.conformance.process import _kill_group

        owned: list[subprocess.Popen[bytes]] = []
        original_popen = subprocess.Popen

        def start(*args: Any, **kwargs: Any) -> subprocess.Popen[bytes]:
            process = original_popen(*args, **kwargs)
            owned.append(process)
            return process

        try:
            with (
                patch("sapho.conformance.process.subprocess.Popen", start),
                patch("sapho.conformance.process.selectors.DefaultSelector", side_effect=RuntimeError("setup")),
            ):
                with self.assertRaisesRegex(RuntimeError, "setup"):
                    run("import time; time.sleep(30)")
            self.assertIsNotNone(owned[0].poll(), "setup failure left the child alive")
        finally:
            for process in owned:
                _kill_group(process)

    def test_standard_input_reaches_the_child_and_output_comes_back(self) -> None:
        result = run("import sys; sys.stdout.write(sys.stdin.read().upper()); sys.stderr.write('e')", stdin=b"hello")
        self.assertEqual((result.returncode, result.stdout, result.stderr, result.failure), (0, b"HELLO", b"e", None))

    def test_a_large_input_does_not_block(self) -> None:
        data = b"x" * 400_000
        result = run("import sys; sys.stdout.write(str(len(sys.stdin.read())))", stdin=data)
        self.assertEqual(result.stdout, b"400000")

    def test_the_child_gets_exactly_the_environment_it_is_given(self) -> None:
        result = run("import os, json; print(json.dumps(sorted(os.environ)))", env={"ONLY": "1"})
        names = result.stdout.decode()
        self.assertIn("ONLY", names)
        self.assertNotIn("HOME", names)

    def test_the_exit_status_is_reported(self) -> None:
        self.assertEqual(run("import sys; sys.exit(7)").returncode, 7)

    def test_a_child_past_the_deadline_is_killed(self) -> None:
        started = time.monotonic()
        result = run("import time; time.sleep(30)", timeout=0.5)
        self.assertEqual(result.failure, FAIL_TIMEOUT)
        self.assertLess(time.monotonic() - started, 10)

    def test_output_past_the_cap_is_cut_and_the_child_is_killed(self) -> None:
        result = run(
            "import sys, time; sys.stdout.write('x' * 2_000_000); sys.stdout.flush(); time.sleep(30)", max_stdout=1000
        )
        self.assertEqual(result.failure, FAIL_STDOUT_LIMIT)
        self.assertEqual(len(result.stdout), 1000)

    def test_error_output_has_its_own_cap(self) -> None:
        result = run(
            "import sys, time; sys.stderr.write('x' * 50_000); sys.stderr.flush(); time.sleep(30)", max_stderr=500
        )
        self.assertEqual(result.failure, FAIL_STDERR_LIMIT)

    def test_a_background_process_that_holds_the_pipes_does_not_hold_the_run(self) -> None:
        code = (
            "import subprocess, sys; "
            "subprocess.Popen(['sleep', '5'], stdout=sys.stdout, stderr=sys.stderr, start_new_session=True); "
            "sys.stdout.write('done')"
        )
        started = time.monotonic()
        result = run(code, timeout=15)
        self.assertEqual((result.stdout, result.failure), (b"done", None))
        self.assertLess(time.monotonic() - started, 10)

    def test_a_process_the_child_leaves_behind_is_killed_with_its_group_after_a_normal_exit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            marker = Path(tmp) / "pid"
            code = (
                "import subprocess, sys; "
                "p = subprocess.Popen(['sleep', '30']); "
                f"open({str(marker)!r}, 'w').write(str(p.pid)); "
                "sys.stdout.write('done')"
            )
            result = run(code)
            pid = int(marker.read_text())
        self.assertEqual((result.stdout, result.failure), (b"done", None))
        for _ in range(40):
            try:
                os.kill(pid, 0)
            except ProcessLookupError:
                break
            time.sleep(0.05)
        else:
            self.fail("the process left behind is still running")

    def test_a_child_that_closes_its_input_early_is_not_an_error(self) -> None:
        result = run("import sys; sys.stdin.close(); sys.stdout.write('ok')", stdin=b"y" * 2_000_000)
        self.assertEqual(result.stdout, b"ok")


if __name__ == "__main__":
    unittest.main()
