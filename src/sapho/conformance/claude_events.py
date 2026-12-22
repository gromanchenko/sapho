"""Pinned text-only Claude CLI streams and finalized transcript fragments."""

from __future__ import annotations

import copy
import json
import re
from collections import Counter
from dataclasses import dataclass
from typing import Any
from uuid import UUID

from .claude_stream_telemetry import LEGACY_CONTRACT, StreamTelemetry
from .codex_events import Events


@dataclass(frozen=True)
class Parsed:
    events: Events
    init: dict[str, Any]
    result: dict[str, Any]
    raw_rows: tuple[str, ...]
    message_ids: tuple[str, ...]
    final_fragments: dict[str, dict[str, Any]]
    fragment_order: tuple[str, ...]
    api_messages: dict[str, dict[str, Any]]
    contract: tuple[str, str] = LEGACY_CONTRACT


_DEFAULT_USAGE: dict[str, Any] = {
    "input_tokens": 0,
    "output_tokens": 0,
    "cache_creation_input_tokens": 0,
    "cache_read_input_tokens": 0,
    "output_tokens_details": {"thinking_tokens": 0},
    "server_tool_use": {"web_search_requests": 0, "web_fetch_requests": 0},
    "service_tier": "standard",
    "cache_creation": {"ephemeral_1h_input_tokens": 0, "ephemeral_5m_input_tokens": 0},
    "inference_geo": "",
    "iterations": [],
    "speed": "standard",
    "fallback_credit": None,
}


def _integer(value: object) -> int:
    if type(value) is not int or value < 0:
        raise ValueError("invalid nonnegative integer")
    return value


def _uuid(value: object) -> str:
    if not isinstance(value, str) or str(UUID(value)) != value:
        raise ValueError("invalid UUID")
    return value


def tokens(value: object, *, complete: bool = False, camel: bool = False) -> dict[str, int]:
    """Validate reported counters without inventing absent optional cache fields."""
    if not isinstance(value, dict):
        raise ValueError("usage is not an object")
    if complete:
        for key in ("inputTokens", "outputTokens") if camel else ("input_tokens", "output_tokens"):
            _integer(value.get(key))
    counted: dict[str, int] = {}
    for key, number in value.items():
        if key.endswith("_tokens") or key.endswith("Tokens"):
            if number is not None:
                counted[key] = _integer(number)
        elif key in {"webSearchRequests", "webFetchRequests"}:
            if number is not None and _integer(number):
                raise ValueError("forbidden server action")
        elif key == "server_tool_use":
            if number is None:
                continue
            if not isinstance(number, dict):
                raise ValueError("invalid server tool usage")
            for request, count in number.items():
                if request not in {"web_search_requests", "web_fetch_requests"}:
                    raise ValueError("unknown server tool counter")
                if count is not None and _integer(count):
                    raise ValueError("forbidden server action")
        elif isinstance(number, dict):
            tokens(number)
        elif key in {"cache_creation", "output_tokens_details"} and number is not None:
            raise ValueError("invalid nested usage")
    return counted


def merge_usage(previous: dict[str, Any], update: object) -> dict[str, Any]:
    """CLI Hpe, pinned 2.1.290 byte192618721; output deltas are replacements."""
    tokens(update)
    assert isinstance(update, dict)
    merged = copy.deepcopy(previous)
    for key in ("input_tokens", "cache_read_input_tokens"):
        if update.get(key) is not None and update[key] > 0:
            merged[key] = update[key]
    creation = update.get("cache_creation") or {}
    if not isinstance(creation, dict):
        raise ValueError("invalid cache creation usage")
    cache_sum = sum(creation.get(key) or 0 for key in ("ephemeral_1h_input_tokens", "ephemeral_5m_input_tokens"))
    if update.get("cache_creation_input_tokens") is not None and update["cache_creation_input_tokens"] > 0:
        merged["cache_creation_input_tokens"] = update["cache_creation_input_tokens"]
    elif cache_sum > 0:
        merged["cache_creation_input_tokens"] = cache_sum
    if cache_sum > 0:
        for key in ("ephemeral_1h_input_tokens", "ephemeral_5m_input_tokens"):
            if creation.get(key) is not None:
                merged["cache_creation"][key] = creation[key]
    if update.get("output_tokens") is not None:
        merged["output_tokens"] = update["output_tokens"]
    for key, subkeys in (
        ("output_tokens_details", ("thinking_tokens",)),
        ("server_tool_use", ("web_search_requests", "web_fetch_requests")),
    ):
        nested = update.get(key) or {}
        if not isinstance(nested, dict):
            raise ValueError("invalid nested usage")
        for subkey in subkeys:
            if nested.get(subkey) is not None:
                merged[key][subkey] = nested[subkey]
    for key in ("service_tier", "inference_geo", "iterations", "speed", "fallback_credit"):
        if update.get(key) is not None:
            merged[key] = copy.deepcopy(update[key])
    tokens(merged, complete=True)
    return merged


def _block(value: object, *, complete: bool) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ValueError("invalid content block")
    typ = value.get("type")
    if not isinstance(typ, str):
        raise ValueError("content block type is not text")
    required = {"text": ("text",), "thinking": ("thinking", "signature"), "redacted_thinking": ("data",)}.get(typ)
    if required is None:
        raise ValueError("unknown content or forbidden action")
    for key in required:
        if complete or key in value:
            if not isinstance(value.get(key), str):
                raise ValueError("invalid content text")
    return copy.deepcopy(value)


_MEMORY_TAG = re.compile(r"</?(?:cc-memory|cc_memory|ccmemory|CC-MEMORY|CC_MEMORY|CCMEMORY)(?=[\s/>])[^>]{0,1024}>")


def _selected_text(block: dict[str, Any]) -> str:
    # Pinned fh removes tags, not their contents; evidence keeps the original.
    return _MEMORY_TAG.sub("", block["text"]) if block["type"] == "text" else ""


def _object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def _message(value: object) -> dict[str, Any]:
    if not isinstance(value, dict) or value.get("role") != "assistant" or value.get("type") != "message":
        raise ValueError("invalid assistant role or message type")
    if not isinstance(value.get("id"), str) or not value["id"]:
        raise ValueError("missing API message identity")
    if not isinstance(value.get("model"), str) or not value["model"]:
        raise ValueError("missing model")
    tokens(value.get("usage"), complete=True)
    return value


def record_json(line: str | bytes) -> dict[str, Any]:
    value = json.loads(
        line,
        object_pairs_hook=_object,
        parse_constant=lambda _: (_ for _ in ()).throw(ValueError("nonfinite JSON number")),
    )
    if not isinstance(value, dict):
        raise ValueError("not an object")
    return value


def parse(raw: bytes, *, contract: tuple[str, str] = LEGACY_CONTRACT) -> Parsed:
    rows: list[dict[str, Any]] = []
    whole: list[str] = []
    unread: list[str] = []
    types: Counter[str] = Counter()
    malformed = 0
    inspection_refused = False
    for line in raw.splitlines():
        try:
            whole.append(line.decode("utf-8"))
        except UnicodeDecodeError:
            whole.append(line.decode(errors="replace"))
            inspection_refused = True
        try:
            item = record_json(line)
            rows.append(item)
        except (ValueError, UnicodeError):
            malformed += 1
            unread.append(whole[-1])
    init: dict[str, Any] = {}
    result: dict[str, Any] = {}
    session: str | None = None
    active: dict[str, Any] | None = None
    states: dict[str, dict[str, Any]] = {}
    final_fragments: dict[str, dict[str, Any]] = {}
    fragment_order: list[str] = []
    api_messages: dict[str, dict[str, Any]] = {}
    try:
        if not rows or rows[0].get("type") != "system" or rows[0].get("subtype") != "init":
            raise ValueError("missing initial init")
        init = rows[0]
        session = _uuid(init.get("session_id"))
        admission = StreamTelemetry(session, contract=contract)
        for position, row in enumerate(rows):
            admission.validate(row)
            kind = row.get("type")
            types[f"{kind}:{row.get('subtype', '')}"] += 1
            if row.get("session_id") != session:
                raise ValueError("session changed")
            if kind == "system":
                if position == 0 and row.get("subtype") == "init":
                    pass
                elif row.get("subtype") == "status":
                    pass  # Exact requesting envelope was validated above.
                elif row.get("subtype") == "thinking_tokens" and active is not None:
                    _integer(row.get("estimated_tokens"))
                    _integer(row.get("estimated_tokens_delta"))
                else:
                    raise ValueError("unexpected system context or hook record")
            elif kind == "rate_limit_event":
                pass  # Exact non-overage notice was validated above.
            elif kind == "assistant":
                message = _message(row.get("message"))
                identity = message["id"]
                state = states.get(identity)
                if state is None or active is not state or state["done"]:
                    raise ValueError("SDK fragment outside its active API message")
                uid = _uuid(row.get("uuid"))
                if uid in final_fragments:
                    raise ValueError("duplicate SDK fragment UUID")
                if (
                    row.get("parent_tool_use_id") is not None
                    or row.get("error") is not None
                    or any(row.get(key) not in (None, []) for key in ("tool_use_meta", "tool_result_meta"))
                ):
                    raise ValueError("nested action or SDK error")
                content = message.get("content")
                if not isinstance(content, list) or len(content) != 1:
                    raise ValueError("SDK fragment must contain one closed block")
                block = _block(content[0], complete=True)
                available = [index for index in state["blocks"] if index not in state["fragments"]]
                if not available or state["delta_seen"]:
                    raise ValueError("fragment without content block or after terminal delta")
                index = min(available)
                if index in state["stopped"]:
                    raise ValueError("SDK fragment was emitted after its forwarded block stop")
                if "apiBlockIndex" in row and (type(row["apiBlockIndex"]) is not int or row["apiBlockIndex"] != index):
                    raise ValueError("fragment block index differs")
                if block != state["blocks"][index] or message["model"] != state["start"]["model"]:
                    raise ValueError("SDK fragment content or model differs")
                expected_usage = state["usage"] if state["delta_seen"] else state["start"]["usage"]
                if message["usage"] != expected_usage or message.get("stop_reason") != state["stop_reason"]:
                    raise ValueError("SDK fragment usage or stop differs at emission")
                state["fragments"][index] = uid
                fragment_order.append(uid)
                final_fragments[uid] = copy.deepcopy(message)
            elif kind == "stream_event":
                event = row.get("event")
                if not isinstance(event, dict):
                    raise ValueError("invalid partial event")
                typ = event.get("type")
                if typ == "message_start":
                    message = _message(event.get("message"))
                    identity = message["id"]
                    if (
                        active is not None
                        or identity in states
                        or message.get("content") != []
                        or message.get("stop_reason") is not None
                    ):
                        raise ValueError("overlapping, reused or nonempty message start")
                    active = {
                        "start": copy.deepcopy(message),
                        "usage": merge_usage(copy.deepcopy(_DEFAULT_USAGE), message["usage"]),
                        "stop_reason": None,
                        "late": {},
                        "blocks": {},
                        "stopped": set(),
                        "fragments": {},
                        "done": False,
                        "delta_seen": False,
                    }
                    states[identity] = active
                elif typ == "content_block_start":
                    index = event.get("index")
                    if (
                        active is None
                        or active["delta_seen"]
                        or type(index) is not int
                        or index < 0
                        or index != len(active["blocks"])
                    ):
                        raise ValueError("invalid block start")
                    block = _block(event.get("content_block"), complete=False)
                    if block["type"] == "text":
                        block["text"] = ""
                    elif block["type"] == "thinking":
                        block["thinking"], block["signature"] = "", ""
                    active["blocks"][index] = block
                elif typ == "content_block_delta":
                    index, delta = event.get("index"), event.get("delta")
                    if (
                        active is None
                        or active["delta_seen"]
                        or type(index) is not int
                        or index not in active["blocks"]
                        or index in active["stopped"]
                        or index in active["fragments"]
                        or not isinstance(delta, dict)
                    ):
                        raise ValueError("invalid block delta")
                    delta_type = delta.get("type")
                    if not isinstance(delta_type, str):
                        raise ValueError("delta type is not text")
                    field, required_type = {
                        "text_delta": ("text", "text"),
                        "thinking_delta": ("thinking", "thinking"),
                        "signature_delta": ("signature", "thinking"),
                    }.get(delta_type, ("", ""))
                    block = active["blocks"][index]
                    if delta.get("type") == "thinking_delta" and block["type"] == "redacted_thinking":
                        if not isinstance(delta.get("thinking"), str):
                            raise ValueError("malformed ignored thinking delta")
                        continue
                    if not field or block["type"] != required_type or not isinstance(delta.get(field), str):
                        raise ValueError("invalid delta payload or forbidden action")
                    block[field] = delta[field] if field == "signature" else block[field] + delta[field]
                elif typ == "content_block_stop":
                    index = event.get("index")
                    if (
                        active is None
                        or type(index) is not int
                        or index not in active["blocks"]
                        or index in active["stopped"]
                        or index not in active["fragments"]
                    ):
                        raise ValueError("invalid block stop or missing preceding SDK fragment")
                    _block(active["blocks"][index], complete=True)
                    active["stopped"].add(index)
                elif typ == "message_delta":
                    delta = event.get("delta")
                    if active is None or not isinstance(delta, dict) or set(active["blocks"]) != active["stopped"]:
                        raise ValueError("invalid terminal delta or open blocks")
                    stop = delta.get("stop_reason")
                    if stop is not None:
                        if stop != "end_turn":
                            raise ValueError("forbidden or incomplete terminal stop")
                        active["stop_reason"] = stop
                        active["late"]["stop_details"] = copy.deepcopy(delta.get("stop_details"))
                    active["usage"] = merge_usage(active["usage"], event.get("usage"))
                    active["delta_seen"] = True
                    for key in ("context_management", "resumable"):
                        if key in delta:
                            active["late"][key] = copy.deepcopy(delta[key])
                        elif key in event:
                            active["late"][key] = copy.deepcopy(event[key])
                elif typ == "message_stop":
                    if (
                        active is None
                        or not active["blocks"]
                        or set(active["blocks"]) != active["stopped"]
                        or set(active["blocks"]) != set(active["fragments"])
                        or active["stop_reason"] != "end_turn"
                        or not active["delta_seen"]
                    ):
                        raise ValueError("missing fragments, stops or completed end_turn")
                    identity = active["start"]["id"]
                    full = copy.deepcopy(active["start"])
                    full.pop("resumable", None)
                    full.update(active["late"])
                    full.update(
                        content=[copy.deepcopy(active["blocks"][index]) for index in sorted(active["blocks"])],
                        usage=copy.deepcopy(active["usage"]),
                        stop_reason="end_turn",
                    )
                    api_messages[identity] = full
                    for uid in active["fragments"].values():
                        final_fragments[uid].update(copy.deepcopy(active["late"]))
                        final_fragments[uid].update(usage=copy.deepcopy(active["usage"]), stop_reason="end_turn")
                    active["done"] = True
                    active = None
                else:
                    raise ValueError("unknown partial record")
            elif kind == "result":
                if position != len(rows) - 1 or result or active is not None:
                    raise ValueError("nonterminal, duplicate or premature result")
                result = row
                tokens(result.get("usage"), complete=True)
                if (
                    result.get("subtype") != "success"
                    or result.get("is_error") is not False
                    or result.get("permission_denials", []) != []
                ):
                    raise ValueError("phase failed")
                if "stop_reason" in result and result["stop_reason"] != "end_turn":
                    raise ValueError("result stop differs")
            else:
                raise ValueError("unknown record, hook or forbidden action")
        if active is not None or not result or not api_messages or any(not state["done"] for state in states.values()):
            raise ValueError("partial or missing stream evidence")
        models = {message["model"] for message in api_messages.values()}
        model_usage = result.get("modelUsage")
        if len(models) != 1 or not isinstance(model_usage, dict) or set(model_usage) != models:
            raise ValueError("result model differs")
        for reported_usage in model_usage.values():
            tokens(reported_usage, complete=True, camel=True)
        last_block = final_fragments[fragment_order[-1]]["content"][0]
        selected_text = _selected_text(last_block)
        if not isinstance(result.get("result"), str) or result["result"] != selected_text:
            raise ValueError("terminal selected fragment reply differs")
    except (KeyError, TypeError, ValueError, AttributeError) as exc:
        unread.extend(whole)
        unread.append(str(exc))
    texts = tuple(
        block["text"] for uid in fragment_order for block in final_fragments[uid]["content"] if block["type"] == "text"
    )
    usage: Counter[str] = Counter()
    for message in api_messages.values():
        usage.update(tokens(message["usage"], complete=True))
        details = message["usage"].get("output_tokens_details") or {}
        usage["reasoning_output_tokens"] += _integer(details.get("thinking_tokens", 0))
    usage["uncached_input_tokens"] = usage["input_tokens"]
    usage["input_tokens"] += usage["cache_read_input_tokens"] + usage["cache_creation_input_tokens"]
    usage["cached_input_tokens"] = usage["cache_read_input_tokens"]
    models = {message["model"] for message in api_messages.values()}
    events = Events(
        thread_id=session,
        messages=texts,
        tools=(),
        usage=dict(usage),
        completed=bool(result) and not unread,
        model=next(iter(models)) if len(models) == 1 else None,
        lines=len(whole),
        malformed=malformed,
        types=dict(types),
        unread=tuple(unread),
        inspection_refused=inspection_refused,
    )
    return Parsed(
        events,
        init,
        result,
        tuple(whole),
        tuple(api_messages),
        final_fragments,
        tuple(fragment_order),
        api_messages,
        contract,
    )
