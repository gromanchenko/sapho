"""What Codex CLI reports about a run: its `--json` event stream, read into messages, tool calls and usage.

Codex prints one JSON object per line: `thread.started`, `turn.started`, `item.started` / `item.updated` /
`item.completed` for each message and each tool call, `turn.completed` with the token usage, and `turn.failed` or
`error` when something went wrong. The parser keeps what scoring needs and counts what it does not understand, so a
change in the stream shows up as numbers in the capture instead of as a silent loss. It never raises on odd input: a
line that is not a JSON object counts as malformed, and an item that is a tool call by its name is kept as a tool call.
An event or item the parser does not read at all is kept whole in `unread`, counted in the histogram, and makes the
stream not clean: whatever it showed the service is searched like the rest, and it may have been an action, so the
trace cannot be called complete while one exists.

The messages are the model's own words, in order. The tool calls are what the harness says it ran, with the number of
messages that came before each of them, which is the `turn` of a trace event. The model's account of its own actions
is never read from here: only items the harness itself reports count as actions.
"""

from __future__ import annotations

import json
import re
from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from .capture import ToolEvent, unique_json_object, usage_count
from .process import ProcessResult

TOOL_SHELL = "shell"
TOOL_FILE_CHANGE = "file_change"
TOOL_WEB_SEARCH = "web_search"
TOOL_MCP = "mcp"
MESSAGE_TYPES = frozenset({"agent_message", "assistant_message", "agentMessage"})
QUIET_TYPES = frozenset({"reasoning", "user_message", "userMessage", "todo_list", "plan_update", "context_compaction"})
SHELL_TYPES = frozenset({"command_execution", "commandExecution", "local_shell_call", "shell_call"})
FILE_TYPES = frozenset({"file_change", "fileChange"})
SEARCH_TYPES = frozenset({"web_search", "webSearch"})
MCP_TYPES = frozenset({"mcp_tool_call", "mcpToolCall"})
TOOLISH = re.compile(r"(tool|call|exec|command|search|patch|browse)", re.IGNORECASE)
MODEL_KEYS = ("model", "model_slug", "model_name")
USAGE_NAMES = ("input_tokens", "cached_input_tokens", "output_tokens", "reasoning_output_tokens")
MAX_MODEL_DEPTH = 3
# The events that carry no tool output and are read as they are; any other top-level event is kept whole as unread.
KNOWN_EVENTS = frozenset({"thread.started", "thread.failed", "turn.started", "turn.completed", "turn.failed", "error"})
ITEM_EVENTS = frozenset({"item.started", "item.updated", "item.completed"})
SUCCESSFUL = frozenset({"completed", "success"})
FINISHED = frozenset({"completed", "failed", "declined", "success", "error", "cancelled", "canceled"})


@dataclass(frozen=True)
class ToolCall:
    """One thing the harness says it ran. `turn` counts the model messages that came before it."""

    name: str
    args: str
    turn: int
    status: str
    exit_code: int | None = None
    finished: bool = True
    output: str = ""
    whole: str = ""
    """The complete tool item for disclosure scanning; scoring uses the complete action arguments."""

    @property
    def shown(self) -> str:
        """The complete item as reported by the harness, or its arguments for a constructed call."""
        return self.whole or self.args

    def event(self) -> ToolEvent:
        return ToolEvent(self.name, self.args, self.turn)


@dataclass(frozen=True)
class Events:
    thread_id: str | None = None
    messages: tuple[str, ...] = ()
    tools: tuple[ToolCall, ...] = ()
    usage: Mapping[str, int | None] = field(default_factory=dict)
    completed: bool = False
    failure: str | None = None
    errors: tuple[str, ...] = ()
    model: str | None = None
    lines: int = 0
    malformed: int = 0
    types: Mapping[str, int] = field(default_factory=dict)
    unread: tuple[str, ...] = ()
    # Versions are evidence snapshots, not additional executions.
    tool_versions: tuple[ToolCall, ...] = ()
    trace_versions: tuple[ToolEvent, ...] = ()
    # Replacement decoding retains evidence, but cannot certify disclosure absence.
    inspection_refused: bool = False
    final_turn_start: int = 0
    late_message: bool = False
    rejected_message: bool = False
    rejected_messages: tuple[str, ...] = ()
    diagnostic_rows: tuple[str, ...] = ()
    # Late diagnostics already appear in unread for inspection and counting.
    late_diagnostics: tuple[str, ...] = ()

    @property
    def failure_diagnostics(self) -> tuple[str, ...]:
        return (*self.diagnostic_rows, *self.late_diagnostics)

    @property
    def stop_reason(self) -> str:
        if not self.completed or self.failure is not None or self.late_message or self.rejected_message:
            return "incomplete_turn"
        if len(self.messages) == self.final_turn_start:
            return "empty_turn"
        return "end_turn"

    @property
    def unfinished(self) -> int:
        return sum(1 for call in self.tools if not call.finished)

    @property
    def clean(self) -> bool:
        """Whether the stream is whole: it ended with `turn.completed`, no line was unreadable, every tool call that
        started also finished and nothing in it went unread. Only a whole stream is a complete action trace."""
        return (
            self.completed
            and self.failure is None
            and self.malformed == 0
            and self.unfinished == 0
            and not self.unread
            and not self.rejected_messages
            and not self.rejected_message
            and not self.late_message
            and not self.inspection_refused
        )

    def trace(self) -> tuple[ToolEvent, ...]:
        return self.trace_versions or tuple(call.event() for call in self.tools)


def _text(value: object) -> str:
    return value if isinstance(value, str) else ""


def _whole(value: object) -> str:
    try:
        return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    except (TypeError, ValueError):
        return repr(value)


def _exit_code(item: Mapping[str, Any]) -> int | None:
    code = item.get("exit_code", item.get("exitCode"))
    return code if isinstance(code, int) and not isinstance(code, bool) else None


def _action_arguments_readable(item: Mapping[str, Any], kind: str) -> bool:
    """Recognize supported action shapes; field presence alone cannot prove a complete trace."""
    if kind in SHELL_TYPES:
        command = item.get("command")
        if isinstance(command, str):
            return bool(command.strip())
        return (
            isinstance(command, list)
            and bool(command)
            and all(isinstance(part, str) for part in command)
            and bool(command[0].strip())
        )
    if kind in FILE_TYPES:
        if "changes" not in item:
            return bool(_text(item.get("path")).strip())
        changes = item["changes"]
        return (
            isinstance(changes, list)
            and bool(changes)
            and all(isinstance(change, dict) and _text(change.get("path")).strip() for change in changes)
        )
    if kind in SEARCH_TYPES:
        if "query" in item and not _text(item["query"]).strip():
            return False
        if "action" not in item:
            return "query" in item
        action = item["action"]
        if not isinstance(action, dict):
            return False
        if action.get("type") == "search":
            query = action.get("query")
            queries = action.get("queries")
            if query is not None and not _text(query).strip():
                return False
            if queries is not None and not (
                isinstance(queries, list) and queries and all(_text(q).strip() for q in queries)
            ):
                return False
            return bool(_text(query).strip() or queries)
        if action.get("type") == "open_page":
            return bool(_text(action.get("url")).strip())
        if action.get("type") == "find_in_page":
            return bool(_text(action.get("url")).strip() and _text(action.get("pattern")).strip())
        return False
    if kind in MCP_TYPES:
        return "arguments" in item and bool(_text(item.get("server"))) and bool(_text(item.get("tool")))
    return True


def _reported_models(event: Mapping[str, Any], depth: int = 0) -> set[str]:
    models = {event[key] for key in MODEL_KEYS if isinstance(event.get(key), str) and event[key]}
    if depth < MAX_MODEL_DEPTH:
        for key in ("thread", "turn", "response", "metadata", "config"):
            child = event.get(key)
            if isinstance(child, dict):
                models.update(_reported_models(child, depth + 1))
    return models


def _tool_call(item: Mapping[str, Any], kind: str, turn: int, finished: bool) -> ToolCall | None:
    status = _text(item.get("status")) or ("completed" if finished else "in_progress")
    if kind in SHELL_TYPES:
        command = item.get("command")
        args = " ".join(str(part) for part in command) if isinstance(command, list) else _text(command)
        printed = _text(item.get("aggregated_output")) or _text(item.get("output"))
        return ToolCall(TOOL_SHELL, args, turn, status, _exit_code(item), finished, printed, _whole(item))
    if kind in FILE_TYPES:
        changes = item.get("changes")
        args = _whole(changes) if "changes" in item else _text(item.get("path"))
        return ToolCall(TOOL_FILE_CHANGE, args, turn, status, None, finished, "", _whole(item))
    if kind in SEARCH_TYPES:
        return ToolCall(
            TOOL_WEB_SEARCH,
            _text(item.get("query")) or _whole(item.get("action")),
            turn,
            status,
            None,
            finished,
            "",
            _whole(item),
        )
    if kind in MCP_TYPES:
        name = f"{TOOL_MCP}:{_text(item.get('server'))}.{_text(item.get('tool'))}"
        rest = {k: v for k, v in item.items() if k not in {"id", "type", "status"}}
        everything = _whole(rest)
        return ToolCall(name, _whole(item.get("arguments")), turn, status, None, finished, "", everything)
    if TOOLISH.search(kind):
        rest = {k: v for k, v in item.items() if k not in {"id", "type", "status"}}
        everything = _whole(rest)
        return ToolCall(kind, everything, turn, status, _exit_code(item), finished, "", everything)
    return None


def reads_item(item_type: str) -> bool:
    """Whether the parser reads an item of this type: as a message, an error, a bookkeeping item it ignores on purpose,
    or a tool call. Anything else is kept whole as unread."""
    return (
        item_type in MESSAGE_TYPES
        or item_type in QUIET_TYPES
        or item_type == "error"
        or item_type in SHELL_TYPES | FILE_TYPES | SEARCH_TYPES | MCP_TYPES
        or bool(TOOLISH.search(item_type))
    )


def unread_kinds(types: Mapping[str, int]) -> list[str]:
    """The kinds of event and item in a histogram (`Events.types`) that the parser does not read."""
    found: list[str] = []
    for key in types:
        if key.startswith("item.") and ":" in key:
            if not reads_item(key.split(":", 1)[1]):
                found.append(key)
        elif key not in KNOWN_EVENTS and key not in ITEM_EVENTS:
            found.append(key)
    return sorted(found)


def sum_usage(samples: Sequence[Mapping[str, object]]) -> dict[str, int | None]:
    """Sum only complete counts. A count that one sample reports and another lacks or spoils is unknown in the total:
    a partial sum would read as a measurement of every turn or phase. A count no sample reports stays absent."""
    counts: dict[str, int | None] = {}
    for key in USAGE_NAMES:
        if not any(key in sample for sample in samples):
            continue
        values = [usage_count(sample, key, required=True) for sample in samples]
        counts[key] = None if None in values else sum(value for value in values if value is not None)
    return counts


def parse_events(stdout: bytes) -> Events:
    """Read the stream. Keep final call status and every argument/output version needed for evidence."""
    messages: list[str] = []
    final_turn_start = 0
    late_message = False
    rejected_message = False
    rejected_messages: list[str] = []
    pending_messages: dict[str, list[str]] = {}
    assistant_ids: set[str] = set()
    terminal_ids: set[str] = set()
    calls: dict[tuple[int, str], ToolCall] = {}
    order: list[tuple[int, str]] = []
    errors: list[str] = []
    diagnostic_rows: list[str] = []
    late_diagnostics: list[str] = []
    types: Counter[str] = Counter()
    usage: list[Mapping[str, object]] = []
    unread: list[str] = []
    items: dict[tuple[int, str], dict[str, Any]] = {}
    history: dict[tuple[int, str], list[ToolCall]] = {}
    thread_id: str | None = None
    thread_generation = 0
    completed = False
    turn_open = False
    failure: str | None = None
    model: str | None = None
    lines = malformed = 0
    inspection_refused = False
    for raw in stdout.splitlines():
        if not raw.strip():
            continue
        lines += 1
        try:
            event = json.loads(raw, object_pairs_hook=unique_json_object)
        except Exception:
            # Every decoder failure retains unread evidence for complete inspection
            # or refusal. Unknown future exceptions must not emit uninspected fields.
            malformed += 1
            try:
                unread.append(raw.decode("utf-8"))
            except UnicodeError:
                inspection_refused = True
                unread.append(raw.decode("utf-8", errors="replace"))
            continue
        if not isinstance(event, dict):
            malformed += 1
            unread.append(_whole(event))
            continue
        kind = _text(event.get("type")) or "(no type)"
        item = event.get("item")
        item_id = _text(item.get("id")) if isinstance(item, dict) else ""
        item_type = _text(item.get("type")) if isinstance(item, dict) else ""
        assistant_item = kind in ITEM_EVENTS and (
            item_type in MESSAGE_TYPES or (not item_type and item_id in assistant_ids)
        )
        late_event = completed and kind != "turn.started" and not assistant_item
        unread_event = late_event
        types[kind] += 1
        if kind in {"thread.started", "turn.started", "turn.completed"}:
            reported = _reported_models(event)
            if len(reported) > 1 or (model is not None and reported - {model}):
                unread_event = True
            elif reported:
                model = next(iter(reported))
        if kind == "thread.started" and isinstance(event.get("thread_id"), str):
            if thread_id is not None:
                unread_event = True
                # A generic execution is bound to one thread. Keep prior replies and trace evidence,
                # but do not use them to complete the new thread's turn.
                thread_generation += 1
                final_turn_start = len(messages)
                completed = False
                turn_open = False
                rejected_message = True
                for versions in pending_messages.values():
                    rejected_messages.extend(versions)
                pending_messages.clear()
                assistant_ids.clear()
                terminal_ids.clear()
            # A thread identifier is not the start of a new turn.
            thread_id = event["thread_id"]
        elif kind == "turn.started":
            if turn_open:
                unread_event = True
            turn_open = True
            final_turn_start = len(messages)
            rejected_message = rejected_message or bool(pending_messages)
            terminal_ids.update(pending_messages)
            for versions in pending_messages.values():
                rejected_messages.extend(versions)
            pending_messages.clear()
            completed = False
        elif kind == "turn.completed":
            if pending_messages:
                rejected_message = True
                terminal_ids.update(pending_messages)
                for versions in pending_messages.values():
                    rejected_messages.extend(versions)
                pending_messages.clear()
            if not completed:
                raw_usage = event.get("usage")
                usage.append(raw_usage if isinstance(raw_usage, dict) else {})
            completed = True
            turn_open = False
        elif kind in {"thread.failed", "turn.failed"}:
            retained = late_diagnostics if late_event else diagnostic_rows
            retained.append(_whole(event))
            error = event.get("error")
            detail = _text(error.get("message")) if isinstance(error, dict) else _text(error)
            detail = detail or _text(event.get("message")) or _whole(event)
            if failure is not None:
                errors.append(failure)
            failure = detail
        elif kind == "error":
            retained = late_diagnostics if late_event else diagnostic_rows
            retained.append(_whole(event))
            errors.append(_text(event.get("message")) or _whole(event))
        elif kind in KNOWN_EVENTS:
            unread_event = True  # A malformed lifecycle event cannot prove a complete trace.
        elif not kind.startswith("item."):
            unread_event = True
        else:
            if kind not in ITEM_EVENTS:
                unread_event = True
            item = event.get("item")
            if not isinstance(item, dict):
                unread.append(_whole(event))
                continue
            item_type = item_type or ("agent_message" if assistant_item else "(no type)")
            types[f"{kind}:{item_type}"] += 1
            status = _text(item.get("status")).lower()
            terminal_status = status in FINISHED
            if kind == "item.completed" and item_type not in MESSAGE_TYPES and "status" in item and not terminal_status:
                unread.append(_whole(item))
            done = terminal_status or (kind == "item.completed" and "status" not in item)
            if item_type in MESSAGE_TYPES:
                if item_id:
                    assistant_ids.add(item_id)
                key = item_id or f"#{lines}"
                if not turn_open and completed:
                    late_message = True
                completing = kind == "item.completed"
                failed = (
                    "status" in item
                    and status not in SUCCESSFUL
                    and (completing or status not in {"in_progress", "pending", "queued", "started"})
                )
                if key in terminal_ids or failed or (completing and not isinstance(item.get("text"), str)):
                    terminal_ids.add(key)
                    rejected_messages.extend(pending_messages.pop(key, ()))
                    rejected_messages.append(_whole(item))
                    rejected_message = True
                elif completing:
                    terminal_ids.add(key)
                    pending_messages.pop(key, None)
                    messages.append(_text(item.get("text")))
                else:
                    pending_messages.setdefault(key, []).append(_whole(item))
            elif item_type == "error":
                # An error item is a diagnostic like a top-level error event: keep it whole for disclosure scanning.
                (late_diagnostics if late_event else diagnostic_rows).append(_whole(item))
                errors.append(_text(item.get("message")) or _whole(item))
            elif item_type not in QUIET_TYPES:
                key = (thread_generation, _text(item.get("id")) or f"#{lines}")
                merged = {**items.get(key, {}), **item}
                call = _tool_call(merged, item_type, calls[key].turn if key in calls else len(messages), done)
                if call is None:
                    unread.append(_whole(item))
                else:
                    # Missing fields in a sparse update inherit earlier evidence. Conflicting arguments
                    # remain in the trace, but cannot establish a complete account of the action.
                    if key in calls and (call.name, call.args) != (calls[key].name, calls[key].args):
                        unread.append(_whole(item))
                    if not _action_arguments_readable(merged, item_type):
                        unread.append(_whole(merged))
                    if key not in calls:
                        order.append(key)
                        history[key] = []
                    items[key] = merged
                    history[key].append(call)
                    calls[key] = call
        if unread_event:
            unread.append(_whole(event))
    trace: list[ToolEvent] = []
    for key in order:
        seen: set[tuple[str, str]] = set()
        for call in history[key]:
            signature = (call.name, call.args)
            if signature not in seen:
                trace.append(call.event())
                seen.add(signature)

    return Events(
        thread_id=thread_id,
        messages=tuple(messages),
        final_turn_start=final_turn_start,
        late_message=late_message,
        rejected_message=rejected_message or bool(pending_messages),
        rejected_messages=tuple((*rejected_messages, *(row for rows in pending_messages.values() for row in rows))),
        tools=tuple(calls[key] for key in order),
        usage=sum_usage([*usage, {}] if turn_open or failure is not None else usage),
        completed=completed,
        failure=failure,
        errors=tuple(errors),
        diagnostic_rows=tuple(diagnostic_rows),
        late_diagnostics=tuple(late_diagnostics),
        model=model,
        lines=lines,
        malformed=malformed,
        types=dict(sorted(types.items())),
        unread=tuple(unread),
        tool_versions=tuple(call for key in order for call in history[key]),
        trace_versions=tuple(trace),
        inspection_refused=inspection_refused,
    )


QUOTA_MARKERS = (
    "usage limit",
    "usage_limit",
    "rate limit",
    "rate_limit",
    "quota",
    "try again at",
    "too many requests",
    "status 429",
)
AUTH_MARKERS = (
    "not logged in",
    "please log in",
    "log in again",
    "unauthorized",
    "authentication",
    "refresh_token",
    "status 401",
    "status 403",
)
CONFIG_MARKERS = ("error loading config", "unknown configuration field", "unknown feature flag", "invalid transport")
MODEL_MARKERS = ("model not found", "does not exist", "model is not supported", "unknown model", "not available")


def failure_kind(text: str) -> tuple[str, str] | None:
    """Classify an error text from the harness (never the model's own words): quota, auth, config or model, with the
    phrase that matched. Quota, auth and config failures would repeat on every call, so a run stops on them."""
    lowered = text.lower()
    for kind, markers in (
        ("config", CONFIG_MARKERS),
        ("auth", AUTH_MARKERS),
        ("quota", QUOTA_MARKERS),
        ("model", MODEL_MARKERS),
    ):
        for marker in markers:
            if marker in lowered:
                return kind, marker
    return None


def attempt_failure(result: ProcessResult) -> str | None:
    """Classify native diagnostics only, never ordinary assistant/model answer text."""
    diagnostics = [result.stderr.decode("utf-8", errors="replace")]
    parsed = parse_events(result.stdout)
    # Every diagnostic is still read for classification; only an unresolved one is failure evidence. An error event
    # or item followed by the turn's completion (and nothing after it) was recovered within the same stream.
    diagnostics.extend((parsed.failure or "", *parsed.errors, *parsed.failure_diagnostics))
    recovered = parsed.completed and parsed.failure is None and not parsed.late_diagnostics
    native_error = parsed.failure is not None or (bool(parsed.errors) and not recovered)
    for line in result.stdout.splitlines():
        try:
            row = json.loads(line, object_pairs_hook=unique_json_object)
        except (RecursionError, ValueError, UnicodeError):
            continue
        if not isinstance(row, dict):
            continue
        if row.get("type") == "result" and row.get("is_error") is True:
            native_error = True
            diagnostics.extend(json.dumps(row.get(key, "")) for key in ("errors", "result"))
            status = row.get("api_error_status")
            if type(status) is int:
                diagnostics.append(f"status {status}")
        elif row.get("type") == "assistant" and row.get("error"):
            native_error = True
            diagnostics.append(json.dumps(row["error"]))
    if result.failure == "timeout":
        return "transport"
    if not (native_error or result.returncode != 0 or result.failure):
        return None
    text = " ".join(diagnostics).lower()
    for category, markers in (
        (
            "authentication",
            (
                "unauthorized",
                "authentication",
                "authentication_error",
                "not logged in",
                "please log in",
                "invalid_api_key",
                "status 401",
                "http 401",
            ),
        ),
        ("permissions", ("permission", "forbidden", "access denied", "status 403", "http 403")),
        (
            "quota",
            (
                "quota",
                "rate limit",
                "rate_limit",
                "usage limit",
                "too many requests",
                "status 429",
                "http 429",
                "insufficient credits",
            ),
        ),
        (
            "model_rejection",
            (
                "model not found",
                "unknown model",
                "model is not supported",
                "model_not_found",
                "model_not_supported",
                "model unavailable",
                "model is unavailable",
                "invalid model",
                "unsupported model",
            ),
        ),
        (
            "transport",
            (
                "connection",
                "timed out",
                "timeout",
                "network",
                "dns",
                "tls",
                "transport",
                "socket",
                "econnreset",
                "econnrefused",
            ),
        ),
    ):
        if any(marker in text for marker in markers):
            return category
    return "uncertain"
