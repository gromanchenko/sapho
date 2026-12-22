"""Validate witnessed Claude 2.1.290 envelopes without discarding raw evidence.

Context, restoration and local effort intent have separate proofs. Rate notices
are observations after requests, never prepaid account-policy assurance.
"""

from __future__ import annotations

import math
import re
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any
from uuid import UUID

MAX_SAFE_INTEGER = 2**53 - 1
LEGACY_CONTRACT = ("2.1.290", "b8412a3826b2dc8ecb1c0605970c28dea28355de5faa740407dd881acdd40237")
LOWEST_CONTRACT = ("2.1.296", "c9b5341637becbd423ddffc5b254afb645682a3868cb708bbc6cc0e7bb419937")
BASE = {"type", "session_id", "uuid"}
RATE_REQUIRED = {"status", "resetsAt", "rateLimitType", "utilization", "isUsingOverage", "unifiedWindows"}
RATE_TYPES = {"five_hour", "seven_day", "seven_day_opus", "seven_day_sonnet"}
WINDOWS = {"five_hour", "seven_day"}
TIMINGS = {
    "duration_ms",
    "duration_api_ms",
    "ttft_ms",
    "ttft_stream_ms",
    "time_to_request_ms",
    "first_content_frame_ms",
}
RESULT_REQUIRED = BASE | {
    "subtype",
    "is_error",
    "num_turns",
    "stop_reason",
    "result",
    "usage",
    "modelUsage",
    "permission_denials",
    "terminal_reason",
    "api_error_status",
    "queued_turn_count",
    "result_index",
    "fast_mode_state",
    "fast_mode_disabled_reason",
    "subagent_stats",
    "duration_ms",
    "duration_api_ms",
    "total_cost_usd",
}
RESULT_ALLOWED = RESULT_REQUIRED | TIMINGS
ZERO_STATS = {
    "spawned": 0,
    "requested": {"background": 0, "foreground": 0, "unset": 0},
    "started_in_background": 0,
    "max_depth": 0,
    "spawned_by_subagents": 0,
    "completed": 0,
    "failed": 0,
    "killed": {"parent": 0, "user": 0, "system": 0},
    "refused": {"depth_limit": 0, "concurrency_limit": 0, "budget": 0},
    "by_type": {},
}


def exact_keys(value: object, required: set[str], allowed: set[str]) -> dict[str, Any]:
    if not isinstance(value, dict) or not required <= value.keys() or value.keys() - allowed:
        raise ValueError("missing or unsupported stream-envelope fields")
    return value


def integer(value: object, *, positive: bool = False) -> int:
    if type(value) is not int or not (1 if positive else 0) <= value <= MAX_SAFE_INTEGER:
        raise ValueError("invalid safe nonnegative integer")
    return value


def number(value: object) -> int | float:
    if not isinstance(value, (int, float)) or isinstance(value, bool):
        raise ValueError("invalid finite nonnegative number")
    try:
        valid = math.isfinite(value) and value >= 0
    except OverflowError:
        valid = False
    if not valid:
        raise ValueError("invalid finite nonnegative number")
    return value


def uuid(value: object) -> str:
    if not isinstance(value, str) or str(UUID(value)) != value:
        raise ValueError("invalid envelope UUID")
    return value


def zero_stats(value: object, expected: dict[str, Any] = ZERO_STATS) -> None:
    row = exact_keys(value, set(expected), set(expected))
    for key, target in expected.items():
        if isinstance(target, dict):
            zero_stats(row[key], target)
        elif integer(row[key]) != 0:
            raise ValueError("subagent activity is unsupported")


def timestamp(value: object) -> None:
    # Native fragment timestamps use Date.toISOString; do not order by this.
    if not isinstance(value, str) or not re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z", value):
        raise ValueError("invalid native display timestamp")
    datetime.fromisoformat(value)


def rate_info(value: object) -> None:
    # Schema183236842, Pa197490096, LOo197491567. Deliberately narrower than SDK.
    overage_fields = {"overageStatus", "overageDisabledReason"}
    row = exact_keys(value, RATE_REQUIRED - {"utilization"}, RATE_REQUIRED | overage_fields)
    if overage_fields & row.keys():
        if row.get("overageStatus") != "rejected" or row.get("overageDisabledReason") != "org_level_disabled":
            raise ValueError("unsupported or unpaired disabled-overage state")
    elif "utilization" not in row:
        raise ValueError("missing classic rate utilization")
    if row["status"] not in {"allowed", "allowed_warning"}:
        raise ValueError("quota failure or unknown rate status")
    if row["rateLimitType"] not in RATE_TYPES or row["isUsingOverage"] is not False:
        raise ValueError("unsupported rate route or overage state")
    integer(row["resetsAt"])
    if "utilization" in row:
        number(row["utilization"])  # SDK permits utilization > 1; no upper cap.
    windows = exact_keys(row["unifiedWindows"], set(), WINDOWS)
    if not windows:
        raise ValueError("missing witnessed subscription window")
    for window in windows.values():
        item = exact_keys(window, {"utilization", "resetsAt"}, {"utilization", "resetsAt"})
        number(item["utilization"])
        integer(item["resetsAt"])


def context_noop(value: object) -> None:
    if value is None:
        return None
    if not isinstance(value, dict) or set(value) != {"applied_edits"} or value["applied_edits"] != []:
        raise ValueError("unsupported material or malformed context-management effect")
    return None


def reviewed_contract(contract: tuple[str, str]) -> None:
    if contract not in (LEGACY_CONTRACT, LOWEST_CONTRACT):
        raise ValueError("unreviewed native version/binary contract")


def result_state(row: dict[str, Any], contract: tuple[str, str] = LEGACY_CONTRACT) -> None:
    # Terminal enum183167000; queued sends183272193; index183273416/wk206502742.
    reviewed_contract(contract)
    exact_keys(row, RESULT_REQUIRED, RESULT_ALLOWED | ({"safety_stops"} if contract == LOWEST_CONTRACT else set()))
    # Pinned 2.1.296 schema187899444: count, never a permissive status flag.
    if "safety_stops" in row and integer(row["safety_stops"]) != 0:
        raise ValueError("native safety stop occurred")
    if (
        row["subtype"] != "success"
        or row["is_error"] is not False
        or row["stop_reason"] != "end_turn"
        or row["terminal_reason"] != "completed"
        or row["api_error_status"] is not None
        or row["permission_denials"] != []
    ):
        raise ValueError("result contains failed or incomplete execution state")
    if integer(row["queued_turn_count"]) or integer(row["result_index"]):
        raise ValueError("queued turn or lost/earlier result")
    integer(row["num_turns"], positive=True)
    zero_stats(row["subagent_stats"])
    if row["fast_mode_state"] != "off" or row["fast_mode_disabled_reason"] != "sdk_opt_in_required":
        raise ValueError("unreviewed fast-mode posture")
    for key in TIMINGS & row.keys():
        integer(row[key])
    number(row["total_cost_usd"])  # Estimate only, never prepaid-account proof.
    if not isinstance(row["result"], str):
        raise ValueError("invalid result text")
    # Existing parser must still validate model, usage, fragments and selected text.


@dataclass
class StreamTelemetry:
    session: str
    # API request display, not the CLI --thinking-display choices. Root must bind
    # the actual native request posture independently; this witnesses updates only.
    expected_api_display: str = "updates"
    contract: tuple[str, str] = LEGACY_CONTRACT
    active: str | None = None
    display: str | None = None
    request: str | None = None
    seen_result: bool = False
    seen_uuids: set[str] = field(default_factory=set)

    def __post_init__(self) -> None:
        uuid(self.session)
        reviewed_contract(self.contract)
        if self.expected_api_display != "updates":
            raise ValueError("unsupported bound API display")

    def validate(self, row: dict[str, Any]) -> None:
        if self.seen_result or row.get("session_id") != self.session:
            raise ValueError("record after terminal result or session changed")
        uid = uuid(row.get("uuid"))
        if uid in self.seen_uuids:
            raise ValueError("duplicate stream-envelope UUID")
        self.seen_uuids.add(uid)
        kind = row.get("type")
        if kind == "system":
            subtype = row.get("subtype")
            if subtype == "init":
                # Root's init/context/medium validator owns the full init shape.
                if len(self.seen_uuids) != 1:
                    raise ValueError("noninitial init")
                if ("claude_code_version" in row or self.contract == LOWEST_CONTRACT) and row.get(
                    "claude_code_version"
                ) != self.contract[0]:
                    raise ValueError("stream version differs from selected native binary contract")
            elif subtype == "status":
                exact_keys(row, BASE | {"subtype", "status"}, BASE | {"subtype", "status"})
                if row["status"] != "requesting" or self.active is not None:
                    raise ValueError("unsupported context/status transition")
            elif subtype == "thinking_tokens":
                keys = BASE | {"subtype", "estimated_tokens", "estimated_tokens_delta"}
                exact_keys(row, keys, keys)
                if self.active is None:
                    raise ValueError("thinking counter outside response")
                integer(row["estimated_tokens"])
                integer(row["estimated_tokens_delta"])
            else:
                raise ValueError("unsupported system record")
        elif kind == "rate_limit_event":
            exact_keys(row, BASE | {"rate_limit_info"}, BASE | {"rate_limit_info"})
            rate_info(row["rate_limit_info"])
        elif kind == "stream_event":
            keys = BASE | {"event", "parent_tool_use_id"}
            allowed = keys | {"thinking_display", "ttft_ms"}
            if self.contract == LOWEST_CONTRACT:
                allowed.add("api_message_id")
            exact_keys(row, keys, allowed)
            if row["parent_tool_use_id"] is not None:
                raise ValueError("nested response is unsupported")
            event = row["event"]
            if not isinstance(event, dict):
                raise ValueError("partial event is not an object")
            typ = event.get("type")
            if "context_management" in event:
                context_noop(event["context_management"])
            delta = event.get("delta")
            if isinstance(delta, dict) and "context_management" in delta:
                context_noop(delta["context_management"])
            if typ == "message_start":
                if self.active is not None:
                    raise ValueError("overlapping response")
                message = event.get("message")
                if not isinstance(message, dict) or not isinstance(message.get("id"), str):
                    raise ValueError("missing active API message")
                context_noop(message.get("context_management"))
                self.active = message["id"]
                self.display, self.request = None, None
            elif self.active is None:
                raise ValueError("partial event outside response")
            # Pinned 2.1.296 schema187924680: response id, not envelope UUID.
            if "api_message_id" in row and row["api_message_id"] != self.active:
                raise ValueError("partial event API correlation changed")
            if "ttft_ms" in row:
                if typ != "message_start":
                    raise ValueError("TTFT outside sourced placement")
                integer(row["ttft_ms"])
            if "thinking_display" in row:
                # PQt192421958, stream emitter192596315, wrapper206404864.
                placement = (
                    typ == "message_start"
                    or typ == "content_block_start"
                    and event.get("content_block", {}).get("type") == "thinking"
                    or typ == "content_block_delta"
                    and event.get("delta", {}).get("type") == "thinking_delta"
                )
                if not placement or row["thinking_display"] != self.expected_api_display:
                    raise ValueError("unreviewed API display or invalid placement")
                if self.display is not None and self.display != row["thinking_display"]:
                    raise ValueError("API display changed within response")
                self.display = row["thinking_display"]
            if typ == "message_stop":
                self.active = None
        elif kind == "assistant":
            required = BASE | {"message", "parent_tool_use_id"}
            allowed = required | {"timestamp", "request_id", "thinking_duration_ms", "apiBlockIndex"}
            exact_keys(row, required, allowed)
            if self.active is None or row["parent_tool_use_id"] is not None:
                raise ValueError("SDK fragment outside top-level response")
            message = row["message"]
            if not isinstance(message, dict) or message.get("id") != self.active:
                raise ValueError("SDK fragment API identity changed")
            context_noop(message.get("context_management"))
            if "request_id" in row:
                request = row["request_id"]
                if not isinstance(request, str) or not request:
                    raise ValueError("invalid request correlation")
                if self.request is not None and self.request != request:
                    raise ValueError("request correlation changed within response")
                self.request = request
            if "timestamp" in row:
                timestamp(row["timestamp"])
            if "thinking_duration_ms" in row:
                integer(row["thinking_duration_ms"], positive=True)
                blocks = message.get("content")
                if not isinstance(blocks, list) or len(blocks) != 1 or blocks[0].get("type") != "thinking":
                    raise ValueError("duration outside singleton thinking fragment")
        elif kind == "result":
            if self.active is not None:
                raise ValueError("result before API completion")
            result_state(row, self.contract)
            self.seen_result = True
        else:
            raise ValueError("unsupported stream record")
