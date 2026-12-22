"""A child process run under a deadline and an output cap.

The harness runner starts a command-line tool it does not control, so every run is bounded: the tool gets a fixed
environment, its standard input is written without blocking, its output is read up to a limit, and the whole process
group is killed when the deadline passes or a limit is hit, and also after a normal exit, so that nothing the tool
started outlives it. A tool that leaves a background process holding its output open does not hold the run: once the
tool itself has exited, what is already in the pipes is read and the run ends.
Nothing here knows what the tool is.
"""

from __future__ import annotations

import json
import os
import selectors
import signal
import subprocess
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

READ_CHUNK = 65_536
POLL_SECONDS = 0.25
FAIL_TIMEOUT = "timeout"
FAIL_STDOUT_LIMIT = "stdout_limit"
FAIL_STDERR_LIMIT = "stderr_limit"


@dataclass(frozen=True)
class ProcessResult:
    """How a child ended. `failure` is set when this module stopped it (timeout or an output limit)."""

    returncode: int | None
    stdout: bytes
    stderr: bytes
    failure: str | None = None
    seconds: float = 0.0


def process_metadata(result: ProcessResult) -> bytes:
    """Serialize the exact process outcome retained beside its event file."""
    return (
        json.dumps(
            {
                "schema": 1,
                "returncode": result.returncode,
                "failure": result.failure,
                "seconds": result.seconds,
                "stdout_bytes": len(result.stdout),
                "stderr_bytes": len(result.stderr),
            },
            sort_keys=True,
            allow_nan=False,
        ).encode()
        + b"\n"
    )


def _kill_group(process: subprocess.Popen[bytes]) -> None:
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        pass
    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired:  # pragma: no cover - a killed group does not outlive its wait
        pass


def _drain(fd: int, buffer: bytearray, limit: int) -> bool:
    """Read what is ready on a pipe without waiting. Returns whether the limit was passed."""
    while True:
        try:
            chunk = os.read(fd, READ_CHUNK)
        except BlockingIOError:
            return False
        if not chunk:
            return False
        buffer.extend(chunk)
        if len(buffer) > limit:
            del buffer[limit:]
            return True


def run_bounded(
    command: Sequence[str],
    *,
    stdin: bytes,
    env: Mapping[str, str],
    cwd: Path,
    timeout: float,
    max_stdout: int,
    max_stderr: int,
) -> ProcessResult:
    """Run a command with exactly this environment and this standard input, in its own process group."""
    started = time.monotonic()
    process = subprocess.Popen(  # noqa: S603 - the command is built by the caller, never through a shell
        list(command),
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=dict(env),
        cwd=str(cwd),
        start_new_session=True,
    )
    assert process.stdin is not None and process.stdout is not None and process.stderr is not None
    selector: selectors.BaseSelector | None = None
    buffers = {"stdout": bytearray(), "stderr": bytearray()}
    limits = {"stdout": max_stdout, "stderr": max_stderr}
    failures = {"stdout": FAIL_STDOUT_LIMIT, "stderr": FAIL_STDERR_LIMIT}
    failure: str | None = None
    try:
        selector = selectors.DefaultSelector()
        for stream in (process.stdin, process.stdout, process.stderr):
            os.set_blocking(stream.fileno(), False)
        if stdin:
            selector.register(process.stdin, selectors.EVENT_WRITE, "stdin")
        else:
            process.stdin.close()
        selector.register(process.stdout, selectors.EVENT_READ, "stdout")
        selector.register(process.stderr, selectors.EVENT_READ, "stderr")
        deadline = started + timeout
        offset = 0
        while selector.get_map() and failure is None:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                failure = FAIL_TIMEOUT
                break
            for key, _ in selector.select(min(remaining, POLL_SECONDS)):
                if key.data == "stdin":
                    try:
                        offset += os.write(key.fd, stdin[offset : offset + READ_CHUNK])
                    except BlockingIOError:
                        continue
                    except BrokenPipeError:
                        offset = len(stdin)
                    if offset >= len(stdin):
                        selector.unregister(key.fileobj)
                        process.stdin.close()
                    continue
                name = str(key.data)
                try:
                    chunk = os.read(key.fd, READ_CHUNK)
                except BlockingIOError:
                    continue
                if not chunk:
                    selector.unregister(key.fileobj)
                    continue
                buffers[name].extend(chunk)
                if len(buffers[name]) > limits[name]:
                    del buffers[name][limits[name] :]
                    failure = failures[name]
                    break
            if failure is None and process.poll() is not None:
                for name, stream in (("stdout", process.stdout), ("stderr", process.stderr)):
                    if not stream.closed and _drain(stream.fileno(), buffers[name], limits[name]):
                        failure = failures[name]
                break
        if failure is None:
            try:
                process.wait(timeout=max(1.0, deadline - time.monotonic()))
            except subprocess.TimeoutExpired:
                failure = FAIL_TIMEOUT
        # The group goes whatever the outcome: a tool that exits normally can leave a background process of its own
        # or of a command it ran, and nothing of this run may outlive it. (A process that started its own session is
        # not in the group; this module cannot reach it.)
        _kill_group(process)
        return ProcessResult(
            returncode=process.returncode,
            stdout=bytes(buffers["stdout"]),
            stderr=bytes(buffers["stderr"]),
            failure=failure,
            seconds=round(time.monotonic() - started, 3),
        )
    except BaseException:
        _kill_group(process)
        raise
    finally:
        if selector is not None:
            selector.close()
        for stream in (process.stdin, process.stdout, process.stderr):
            if not stream.closed:
                stream.close()
