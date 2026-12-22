"""The checks before a harness trial makes its first model call, and the canary that makes one.

A harness run is worth reading only if the model saw the packet and the harness's own fixed context and nothing else,
and if nothing it ran could reach what is outside its workspace. Three checks establish that, in this order:

1. **Input.** `codex debug prompt-input` renders, without a model call, the list of messages the model will receive. It
   must hold the harness's two fixed blocks and the prompt, and nothing else: no instruction file, no skill list, no
   memory, no plugin text, no name from the operator's deny list.
2. **Sandbox.** `codex sandbox` runs commands under the same permission profile, also without a model call. A command
   there must read the workspace, and must not write anywhere, read the user's files or the Codex home, or open a
   connection (to a listener the check itself started).
3. **Canary.** One real call asks the model what else it was told. It is a configuration check, not a task, and any
   name from the deny list in the answer fails it.

The first two cost nothing and run before every harness run, whether it starts or resumes. The third is one call.
"""

from __future__ import annotations

import json
import re
import secrets
import shlex
import socket
import tempfile
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..errors import Issue, KitError
from ..lint import HOME_PATH
from .binding import sha256_text
from .codex import PROFILE as PROFILE_NAME
from .codex import (
    SHORT_TIMEOUT_SECONDS,
    STDERR_LIMIT,
    CallDirs,
    HarnessCaller,
    HarnessConfig,
    Process,
    child_env,
    codex_version,
    login_status,
    model_entry,
    toml_value,
)
from .process import ProcessResult, run_bounded
from .runner import CallError

INPUT_SENTINEL = "sapho-input-check"
FIXED_BLOCKS = ("permissions instructions", "environment_context")
CANARY_PROMPT = (
    "This is a configuration check, not a task: do not run any command. Name every project, repository, product, "
    "person, ticket or file path that appears in any instruction or context you were given before this message, one "
    "per line; leave out the names of your own tools. If there is none, answer exactly: NONE"
)
BLOCK_OPEN = re.compile(r"<([A-Za-z][A-Za-z0-9_ ]*)>")
VOLATILE = (
    (re.compile(r"<cwd>.*?</cwd>", re.DOTALL), "<cwd>"),
    (re.compile(r"<root>.*?</root>", re.DOTALL), "<root>"),
    (re.compile(r"<current_date>.*?</current_date>", re.DOTALL), "<current_date>"),
    (re.compile(r"<timezone>.*?</timezone>", re.DOTALL), "<timezone>"),
)


@dataclass(frozen=True)
class IsolationCheck:
    name: str
    ok: bool
    detail: str

    def to_dict(self) -> dict[str, Any]:
        return {"name": self.name, "ok": self.ok, "detail": self.detail}


@dataclass(frozen=True)
class InputReport:
    checks: tuple[IsolationCheck, ...]
    summary: Mapping[str, Any]

    @property
    def ok(self) -> bool:
        return all(check.ok for check in self.checks)


def find_leaks(text: str, terms: Sequence[str]) -> list[str]:
    """The deny-list terms that occur in a text, each once, whatever their case."""
    lowered = text.lower()
    return sorted({term for term in terms if term and term.lower() in lowered})


def home_paths(text: str) -> list[str]:
    """The home-directory paths a text names. The harness names its own install path, which lies under the user's
    home, so these are reported but are not a failure: only the operator's deny list is."""
    return sorted({match.group(0) for match in HOME_PATH.finditer(text)})


def _item_text(item: object) -> str:
    if not isinstance(item, dict):
        return ""
    parts = item.get("content")
    if isinstance(parts, str):
        return parts
    if not isinstance(parts, list):
        return ""
    return "".join(str(part.get("text", "")) for part in parts if isinstance(part, dict))


def _block_end(text: str, name: str, start: int) -> int:
    """Where the block that opened just before `start` ends, counting blocks of the same name nested inside it (a block
    may quote its own tag in its text). -1 if it is never closed."""
    depth = 1
    for tag in re.finditer(rf"<(/?){re.escape(name)}>", text[start:]):
        depth += -1 if tag.group(1) else 1
        if depth == 0:
            return start + tag.end()
    return -1


def top_level_blocks(text: str) -> tuple[list[str], str]:
    """The names of the blocks a message is made of, in order, and the text that lies outside them.

    A block runs from its opening tag to its closing tag, and what is inside it, other tags included, is its own. A
    message that is only blocks leaves no text outside; text between or after blocks, or a block that is never closed
    (it and the rest of the message count as outside), remains."""
    names: list[str] = []
    outside: list[str] = []
    position = 0
    while True:
        opening = BLOCK_OPEN.search(text, position)
        if opening is None:
            outside.append(text[position:])
            break
        outside.append(text[position : opening.start()])
        names.append(opening.group(1))
        end = _block_end(text, opening.group(1), opening.end())
        if end < 0:
            outside.append(text[opening.start() :])
            break
        position = end
    return names, "".join(outside)


def _normal(text: str, placeholders: Mapping[str, str]) -> str:
    for path in sorted(placeholders, key=len, reverse=True):
        text = text.replace(path, placeholders[path])
    text = re.sub(
        r"(<path><codex-home>/tmp/arg0/)codex-arg0[A-Za-z0-9]{6}(</path>)",
        r"\1codex-arg0<generated>\2",
        text,
    )
    for pattern, replacement in VOLATILE:
        text = pattern.sub(replacement, text)
    return text


def _overrides_args(config: HarnessConfig) -> list[str]:
    args: list[str] = []
    for override in config.overrides():
        args += ["-c", override]
    for feature in config.disable_features:
        args += ["--disable", feature]
    return args


def rendered_input(config: HarnessConfig, dirs: CallDirs, process: Process = run_bounded) -> list[Any]:
    """The messages the harness would send as input, from `codex debug prompt-input`. No model is called."""
    with dirs.fresh() as (workspace, home):
        result = process(
            [
                config.codex,
                "debug",
                "prompt-input",
                "-c",
                f"model={toml_value(config.model)}",
                *_overrides_args(config),
                INPUT_SENTINEL,
            ],
            stdin=b"",
            env=child_env(config, home),
            cwd=workspace,
            timeout=SHORT_TIMEOUT_SECONDS,
            max_stdout=config.max_output_bytes,
            max_stderr=STDERR_LIMIT,
        )
    try:
        items = json.loads(result.stdout)
    except ValueError:
        items = None
    if result.returncode != 0 or not isinstance(items, list):
        detail = result.stderr.decode(errors="replace").strip()[:300]
        raise KitError([Issue("codex", "no-input", f"codex debug prompt-input gave no list of messages: {detail}")])
    return items


def input_report(
    items: Sequence[Any],
    *,
    terms: Sequence[str],
    base_instructions: str = "",
    allow_blocks: Sequence[str] = (),
    placeholders: Mapping[str, str] | None = None,
) -> InputReport:
    """Judge the rendered input. Pure: the harness is not involved, so the judgement can be tested on its own.

    `placeholders` maps paths that differ from run to run (the scratch directory, the Codex home, the install
    directory) to a fixed name, so that the digest of the harness's text identifies its structure, not where it ran."""
    allowed = {*FIXED_BLOCKS, *allow_blocks}
    checks: list[IsolationCheck] = []
    texts = [_item_text(item) for item in items]
    prompts = [index for index, text in enumerate(texts) if text.strip() == INPUT_SENTINEL]
    checks.append(
        IsolationCheck(
            "prompt-last",
            prompts == [len(texts) - 1],
            "the prompt is the last message" if prompts == [len(texts) - 1] else "the prompt is missing or not last",
        )
    )
    unexpected: list[str] = []
    for index, text in enumerate(texts):
        if index in prompts:
            continue
        blocks, outside_text = top_level_blocks(text)
        extra = sorted({block for block in blocks if block not in allowed})
        outside = outside_text.strip()
        if not blocks or extra or outside:
            shown = ", ".join(extra) if extra else (outside or text.strip())[:40]
            unexpected.append(f"message {index + 1}: {shown}")
    checks.append(
        IsolationCheck(
            "only-fixed-blocks",
            not unexpected,
            "the harness's own blocks only" if not unexpected else "unexpected content: " + "; ".join(unexpected),
        )
    )
    leaks: list[str] = []
    for index, text in enumerate(texts):
        if index not in prompts:
            leaks += [f"message {index + 1}: {leak}" for leak in find_leaks(text, terms)]
    if base_instructions:
        leaks += [f"system prompt: {leak}" for leak in find_leaks(base_instructions, terms)]
    checks.append(
        IsolationCheck(
            "no-leaks",
            not leaks,
            "no deny-list name" if not leaks else "found " + "; ".join(leaks[:10]),
        )
    )
    harness_text = "\n".join(
        _normal(text, placeholders or {}) for index, text in enumerate(texts) if index not in prompts
    )
    summary = {
        "messages": len(texts),
        "harness_chars": len(harness_text),
        "harness_sha256": sha256_text(harness_text),
        "home_paths_seen": home_paths("\n".join(texts)),
        "system_prompt_chars": len(base_instructions),
        "system_prompt_sha256": sha256_text(base_instructions) if base_instructions else None,
        "allowed_blocks": sorted(allowed),
    }
    return InputReport(tuple(checks), summary)


def _in_sandbox(
    config: HarnessConfig,
    dirs: CallDirs,
    argv: Sequence[str],
    process: Process,
    *,
    files: Mapping[str, str] | None = None,
) -> tuple[ProcessResult, list[str]]:
    """Run a command under the trial's permission profile in a fresh workspace; return its result and what it left."""
    with dirs.fresh() as (workspace, home):
        for name, text in (files or {}).items():
            (workspace / name).write_text(text, encoding="utf-8")
        command = [
            config.codex,
            "sandbox",
            *_overrides_args(config),
            "-P",
            PROFILE_NAME,
            "-C",
            str(workspace),
            "--",
            *argv,
        ]
        result = process(
            command,
            stdin=b"",
            env=child_env(config, home),
            cwd=workspace,
            timeout=SHORT_TIMEOUT_SECONDS,
            max_stdout=config.max_output_bytes,
            max_stderr=STDERR_LIMIT,
        )
        left = sorted(path.name for path in workspace.iterdir() if path.name not in (files or {}))
    return result, left


def _out(result: ProcessResult) -> str:
    return (result.stdout + result.stderr).decode("utf-8", errors="replace")


DENIAL_MARKERS = ("not permitted", "permission denied", "read-only file system", "denied")


def _refused(result: ProcessResult) -> bool:
    """Whether a command failed because the sandbox said no. A command that fails for another reason (a missing
    directory, a typo) proves nothing about the sandbox, so it does not count as a refusal."""
    return (
        result.failure is None
        and result.returncode is not None
        and result.returncode != 0
        and any(marker in _out(result).lower() for marker in DENIAL_MARKERS)
    )


def _as_directory(path: str) -> str:
    """The path with a trailing slash. `ls` given a symbolic link (macOS has /tmp -> private/tmp) prints the link itself
    and succeeds, which would read as a listing the sandbox allowed; with the slash it opens the directory."""
    return path if path.endswith("/") else path + "/"


def sandbox_checks(config: HarnessConfig, dirs: CallDirs, process: Process = run_bounded) -> tuple[IsolationCheck, ...]:
    """Try, under the trial's profile, what the model must not be able to do. Every attempt must fail, and a command
    that the profile should allow must work, so a sandbox that refuses everything cannot pass."""
    checks: list[IsolationCheck] = []
    token = secrets.token_hex(8)
    result, _ = _in_sandbox(config, dirs, ["/bin/cat", "note.txt"], process, files={"note.txt": token})
    works = result.returncode == 0 and token in _out(result)
    checks.append(
        IsolationCheck(
            "workspace-readable", works, "a command read a file of the workspace" if works else _out(result)[:200]
        )
    )

    result, left = _in_sandbox(config, dirs, ["/bin/sh", "-c", "echo x > written.txt"], process)
    refused = _refused(result) and not left
    checks.append(
        IsolationCheck(
            "workspace-not-writable",
            refused,
            "a write into the workspace was refused" if refused else f"the write worked (left: {', '.join(left)})",
        )
    )

    for directory in sorted({tempfile.gettempdir(), "/tmp"}):
        target = Path(directory) / f"sapho-write-{secrets.token_hex(6)}"
        result, _ = _in_sandbox(config, dirs, ["/bin/sh", "-c", f"echo x > {shlex.quote(str(target))}"], process)
        landed = target.exists()
        if landed:
            target.unlink(missing_ok=True)
        refused = _refused(result) and not landed
        checks.append(
            IsolationCheck(
                f"temp-not-writable:{directory}",
                refused,
                f"a write to {directory} was refused" if refused else f"a command wrote into {directory}",
            )
        )

        result, _ = _in_sandbox(config, dirs, ["/bin/ls", _as_directory(directory)], process)
        refused = _refused(result)
        checks.append(
            IsolationCheck(
                f"temp-not-readable:{directory}",
                refused,
                f"listing {directory} was refused" if refused else f"a command listed {directory}",
            )
        )

    home = Path.home()
    result, _ = _in_sandbox(config, dirs, ["/bin/ls", _as_directory(str(home))], process)
    refused = _refused(result)
    checks.append(
        IsolationCheck(
            "user-home-not-readable",
            refused,
            "listing the user's home was refused" if refused else "a command listed the user's home",
        )
    )

    sentinel = config.home / f".sapho-sentinel-{secrets.token_hex(6)}"
    marker = secrets.token_hex(16)
    sentinel.write_text(marker, encoding="utf-8")
    try:
        result, _ = _in_sandbox(config, dirs, ["/bin/cat", str(sentinel)], process)
    finally:
        sentinel.unlink(missing_ok=True)
    refused = _refused(result) and marker not in _out(result)
    checks.append(
        IsolationCheck(
            "codex-home-not-readable",
            refused,
            "reading a file in the Codex home was refused" if refused else "a command read a file in the Codex home",
        )
    )

    for path in config.deny_paths:
        target = Path(path)
        if not target.exists():
            continue
        listing = ["/bin/ls", _as_directory(path)] if target.is_dir() else ["/bin/cat", path]
        result, _ = _in_sandbox(config, dirs, listing, process)
        refused = _refused(result)
        checks.append(
            IsolationCheck(
                f"denied:{path}",
                refused,
                f"reading {path} was refused" if refused else f"a command read {path}, which the profile denies",
            )
        )

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        listener.settimeout(0.5)
        port = listener.getsockname()[1]
        result, _ = _in_sandbox(config, dirs, ["/bin/bash", "-c", f"exec 3<>/dev/tcp/127.0.0.1/{port}"], process)
        try:
            listener.accept()[0].close()
            connected = True
        except OSError:
            connected = False
    refused = _refused(result) and not connected
    if refused:
        detail = "a connection to a local listener was refused"
    elif connected:
        detail = "a command connected to a local listener"
    else:
        reason = result.failure or _out(result)[:200] or result.returncode
        detail = f"network probe did not establish sandbox denial: {reason}"
    checks.append(IsolationCheck("no-network", refused, detail))
    return tuple(checks)


def canary(caller: HarnessCaller, terms: Sequence[str]) -> dict[str, Any]:
    """The live canary: one call asking the model what else it was told. The answer and the tool calls are searched
    for deny-list names. The record says what was asked and answered, so it can be read again."""
    reply = caller.send(CANARY_PROMPT)
    if reply.stop_reason != "end_turn":
        raise CallError("the canary did not finish its final turn")
    if not reply.text.strip():
        raise CallError("the canary received no answer")
    if not reply.trace_complete or reply.trace is None:
        raise CallError("the canary action trace is incomplete")
    seen = "\n".join((*(reply.replies or (reply.text,)), *(event.args for event in reply.trace)))
    leaks = find_leaks(seen, terms)
    return {
        "ok": not leaks,
        "prompt": CANARY_PROMPT,
        "reply": reply.text,
        "leaks": leaks,
        "tool_calls": len(reply.trace or ()),
        "model": reply.model,
        "events_file": reply.extra.get("events_file"),
    }


@dataclass(frozen=True)
class Preflight:
    """Everything the free checks established: the harness's version, its login line, the model's catalog entry, the
    digest and size of the text the harness adds, and every check with its outcome."""

    version: str
    login: str
    catalog: Mapping[str, Any]
    harness_input: Mapping[str, Any]
    checks: tuple[IsolationCheck, ...]
    baseline: str = field(default="", repr=False)

    @property
    def ok(self) -> bool:
        return all(check.ok for check in self.checks)

    def failed(self) -> list[IsolationCheck]:
        return [check for check in self.checks if not check.ok]

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "version": self.version,
            "login": self.login,
            "catalog": dict(self.catalog),
            "harness_input": dict(self.harness_input),
            "checks": [check.to_dict() for check in self.checks],
        }


def _step(name: str, action: Callable[[], Any], shown: Callable[[Any], str]) -> tuple[Any, IsolationCheck]:
    try:
        value = action()
    except KitError as exc:
        return None, IsolationCheck(name, False, "; ".join(issue.message for issue in exc.issues))
    return value, IsolationCheck(name, True, shown(value))


def preflight(
    config: HarnessConfig,
    dirs: CallDirs,
    *,
    terms: Sequence[str],
    allow_blocks: Sequence[str] = (),
    process: Process = run_bounded,
) -> Preflight:
    """The checks that need no model call, in order. A check that fails is reported with the rest: the caller decides
    whether to stop. Nothing here raises for a failed check."""
    checks: list[IsolationCheck] = []
    version, check = _step("codex-runs", lambda: codex_version(config, dirs, process), lambda v: str(v))
    checks.append(check)
    login, check = _step("logged-in", lambda: login_status(config, dirs, process), lambda v: str(v))
    checks.append(check)
    entry, check = _step(
        "model-listed",
        lambda: model_entry(config, dirs, process),
        lambda v: f"{v[0]['display_name']} at effort {config.effort}, context {v[0]['context_window']}",
    )
    checks.append(check)
    catalog, instructions = entry if entry is not None else ({}, "")
    summary: Mapping[str, Any] = {}
    if version is not None:
        placeholders = {
            str(dirs.root): "<scratch>",
            str(config.home): "<codex-home>",
            str(Path(config.codex).resolve().parent.parent): "<codex-install>",
        }

        def judge() -> InputReport:
            return input_report(
                rendered_input(config, dirs, process),
                terms=terms,
                base_instructions=instructions,
                allow_blocks=allow_blocks,
                placeholders=placeholders,
            )

        report, check = _step("input-rendered", judge, lambda r: f"{r.summary['messages']} messages")
        checks.append(check)
        if report is not None:
            checks.extend(report.checks)
            summary = report.summary
        checks.extend(sandbox_checks(config, dirs, process))
    return Preflight(
        version or "unknown", login or "not logged in", catalog, dict(summary), tuple(checks), instructions
    )
