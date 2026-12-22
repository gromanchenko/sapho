"""The local-endpoint runner (RFC section 12, mode 2): an OpenAI-compatible chat endpoint on loopback or a LAN.

It talks to a server somebody else started. It never starts a model, a daemon or a command-line tool, and it never reads
proxy settings from the environment. The packet is sent as the system message.
"""

from __future__ import annotations

import json
import math
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any

from ..errors import Issue, KitError
from .capture import HOST_ROLE, Message, raw_interpretation, unique_json_object
from .http import HttpTransport, Resolver, Transport, TransportError, UnsentError, resolve_local
from .runner import (
    BeforeDispatchError,
    CallError,
    FatalCallError,
    Reply,
    UncertainDispatchError,
    clean_error,
    int_fields,
)

AUTH_REFUSALS = frozenset({401, 403})
CHAT_PATH = "/chat/completions"
RESERVED_FIELDS = frozenset({"model", "messages", "stream", "max_tokens"})
FINISH_REASONS = {
    "stop": "stop",
    "length": "max_tokens",
    "content_filter": "refusal",
    "tool_calls": "tool_use",
    "function_call": "tool_use",
}
DEFAULT_TIMEOUT_SECONDS = 120.0
DEFAULT_MAX_TOKENS = 1024
USAGE_FIELDS = (
    "prompt_tokens",
    "completion_tokens",
    "total_tokens",
    "cache_creation_input_tokens",
    "cache_read_input_tokens",
)


@dataclass(frozen=True)
class LocalConfig:
    """Where the endpoint is and what to send with each request. `options` are request fields, sent verbatim."""

    url: str
    allow_networks: tuple[str, ...] = ()
    timeout: float = DEFAULT_TIMEOUT_SECONDS
    max_tokens: int = DEFAULT_MAX_TOKENS
    options: Mapping[str, Any] = field(default_factory=dict)
    _options_json: str = field(init=False, repr=False)

    def __post_init__(self) -> None:
        try:
            snapshot = json.dumps(dict(self.options), sort_keys=True, ensure_ascii=False, allow_nan=False)
        except (ValueError, TypeError) as exc:
            raise KitError([Issue("options", "bad-value", "request options must be JSON values")]) from exc
        object.__setattr__(self, "_options_json", snapshot)
        options = dict(self.options)
        clash = sorted(RESERVED_FIELDS & options.keys())
        if clash:
            raise KitError([Issue("options", "reserved-option", f"{', '.join(clash)} are set by the runner")])
        if self.max_tokens < 1 or not math.isfinite(self.timeout) or self.timeout <= 0:
            raise KitError([Issue("options", "bad-value", "max_tokens and timeout must be positive")])
        object.__setattr__(self, "options", MappingProxyType(options))

    @property
    def extras(self) -> dict[str, Any]:
        return {"max_tokens": self.max_tokens, **json.loads(self._options_json)}

    def settings(self) -> dict[str, Any]:
        """What the binding records about the endpoint."""
        return {
            "kind": "local-endpoint",
            "url": self.url,
            "allow_networks": sorted(self.allow_networks),
            "delivery": "system",
            "timeout_seconds": self.timeout,
        }


def _content(message: Mapping[str, Any]) -> str:
    content = message.get("content")
    if content is None:
        return ""
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        text = []
        for part in content:
            if (
                not isinstance(part, dict)
                or part.get("type", "text") != "text"
                or not isinstance(part.get("text"), str)
            ):
                raise CallError("expected a local response text part")
            text.append(part["text"])
        return "".join(text)
    raise CallError("the reply content is neither text nor a list of parts")


def parse_chat_response(body: bytes) -> Reply:
    """The reply of an OpenAI-style chat completion."""
    try:
        data = json.loads(body, object_pairs_hook=unique_json_object)
        choice = data["choices"][0]
        if not isinstance(choice, dict) or not isinstance(choice.get("message"), dict):
            raise TypeError("expected a message object")
        if choice["message"].get("role", "assistant") != "assistant":
            raise ValueError("the response must be an assistant message")
        text = _content(choice["message"])
        finish = choice.get("finish_reason")
    except (ValueError, KeyError, IndexError, RecursionError, TypeError) as exc:
        raise CallError(f"the response is not a chat completion ({type(exc).__name__})") from exc
    stop = (
        FINISH_REASONS.get(finish, finish)
        if isinstance(finish, str) and finish and finish not in {"end_turn", "manual"}
        else "unknown_completion"
    )
    usage = int_fields(data.get("usage"), USAGE_FIELDS)
    model = data.get("model") if isinstance(data.get("model"), str) else None
    return Reply(text, stop, model, usage, interpretation=raw_interpretation("local-chat", body))


class LocalCaller:
    """Sends one chat completion per call. The address is checked again on every call, at connect time."""

    def __init__(
        self,
        config: LocalConfig,
        model: str,
        *,
        transport: Transport | None = None,
        resolver: Resolver | None = None,
    ) -> None:
        self._config = config
        self._model = model
        self._transport = transport or HttpTransport()
        self._resolver = resolver

    @property
    def request_extras(self) -> Mapping[str, Any]:
        return self._config.extras

    def __call__(self, system: str, messages: Sequence[Message]) -> Reply:
        config = self._config
        try:
            target = resolve_local(config.url.rstrip("/") + CHAT_PATH, config.allow_networks, self._resolver)
        except KitError as exc:
            raise BeforeDispatchError("; ".join(issue.message for issue in exc.issues)) from exc
        body = json.dumps(
            {
                "model": self._model,
                "messages": [{"role": "system", "content": system}]
                + [{"role": "system" if m.role == HOST_ROLE else m.role, "content": m.text} for m in messages],
                "stream": False,
                **config.extras,
            },
            ensure_ascii=False,
        ).encode("utf-8")
        try:
            response = self._transport.post(
                target, {"Content-Type": "application/json", "Accept": "application/json"}, body, config.timeout
            )
        except UnsentError as exc:
            raise BeforeDispatchError(str(exc)) from exc
        except TransportError as exc:
            if exc.status in AUTH_REFUSALS:
                raise FatalCallError(f"HTTP {exc.status}: local endpoint rejected the request") from exc
            if exc.uncertain:
                raise UncertainDispatchError(str(exc)) from exc
            raise CallError(str(exc)) from exc
        if response.status in AUTH_REFUSALS:
            raise FatalCallError(f"HTTP {response.status}: local endpoint rejected the request")
        if not 200 <= response.status < 300:
            excerpt = clean_error(response.body.decode("utf-8", errors="replace"))
            raise CallError(f"HTTP {response.status}: {excerpt}")
        return parse_chat_response(response.body)
