"""The cloud-API runner (RFC section 12, mode 4): a trial against a hosted model through the Messages API.

Sending prompts to a service outside the machine is a decision, so nothing here happens by default. The operator names
the host and the models in the opt-in, supplies the credential by exporting an environment variable, and approves
disclosure explicitly if the packet contains project text. The request is plain HTTPS from `http.client`: certificates
and host names are verified, redirects are refused, proxy settings are ignored, and the credential travels in one
header and nowhere else.
"""

from __future__ import annotations

import json
import math
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from ..errors import Issue, KitError
from .binding import sha256_text
from .capture import CLOUD_FOREIGN_STOPS, HOST_ROLE, Message, unique_json_object
from .http import HttpTransport, Transport, TransportError, UnsentError, resolve_remote
from .providers import Credential, Provider
from .runner import (
    BeforeDispatchError,
    CallError,
    FatalCallError,
    Reply,
    check_provider_output,
    clean_error,
    provider_output_boundary,
)

RESERVED_FIELDS = frozenset({"model", "messages", "system", "stream", "max_tokens"})
USAGE_FIELDS = ("input_tokens", "output_tokens", "cache_creation_input_tokens", "cache_read_input_tokens")
FATAL_STATUSES = frozenset({401, 403})
DEFAULT_TIMEOUT_SECONDS = 120.0
DEFAULT_MAX_TOKENS = 1024
CACHE_CONTROL = {"type": "ephemeral"}


@dataclass(frozen=True)
class CloudConfig:
    """What a cloud run is allowed to do and how it asks. The opt-in is part of the configuration, not a flag."""

    provider: Provider
    allow_hosts: tuple[str, ...]
    allow_models: tuple[str, ...]
    credential_env: str
    timeout: float = DEFAULT_TIMEOUT_SECONDS
    max_tokens: int = DEFAULT_MAX_TOKENS
    options: Mapping[str, Any] = field(default_factory=dict)
    _options_json: str = field(init=False, repr=False)
    workspace_id: str | None = None

    def __post_init__(self) -> None:
        try:
            snapshot = json.dumps(dict(self.options), sort_keys=True, ensure_ascii=False, allow_nan=False)
        except (ValueError, TypeError) as exc:
            raise KitError([Issue("options", "bad-value", "request options must be JSON values")]) from exc
        object.__setattr__(self, "_options_json", snapshot)
        issues: list[Issue] = []
        if self.provider.host.lower() not in {h.lower() for h in self.allow_hosts}:
            issues.append(
                Issue(
                    "opt-in",
                    "host-not-opted-in",
                    f"{self.provider.host} is not among the hosts named in the cloud opt-in",
                )
            )
        clash = sorted(RESERVED_FIELDS & set(self.options))
        if clash:
            issues.append(Issue("options", "reserved-option", f"{', '.join(clash)} are set by the runner"))
        if self.max_tokens < 1 or not math.isfinite(self.timeout) or self.timeout <= 0:
            issues.append(Issue("options", "bad-value", "max_tokens and timeout must be positive"))
        if self.workspace_id is not None and not re.fullmatch(r"[A-Za-z0-9_-]{1,100}", self.workspace_id):
            issues.append(Issue("options", "bad-value", "the workspace id may hold only letters, digits, _ and -"))
        if issues:
            raise KitError(issues)

    def check_model(self, model: str) -> None:
        if model not in self.allow_models:
            raise KitError(
                [Issue("opt-in", "model-not-opted-in", f"{model} is not among the models named in the cloud opt-in")]
            )

    @property
    def extras(self) -> dict[str, Any]:
        return {"max_tokens": self.max_tokens, **json.loads(self._options_json)}

    def settings(self) -> dict[str, Any]:
        """What the binding records about the endpoint. The credential's value is never among it, only its name."""
        return {
            "kind": "cloud-api",
            "provider": self.provider.name,
            "host": self.provider.host,
            "path": self.provider.path,
            "api_version": self.provider.api_version,
            "credential_env": self.credential_env,
            "delivery": "system",
            "system": "the packet as one cached text block, then one text block per host instruction",
            "workspace_id_sent": self.workspace_id is not None,
            "workspace_sha256": sha256_text(self.workspace_id) if self.workspace_id is not None else None,
            "timeout_seconds": self.timeout,
        }


def _reject_credential_echo(body: bytes, secret: str) -> None:
    """Inspect raw and decoded responses before normalization or redaction."""
    redact = (secret,)
    check_provider_output(redact, body)
    try:
        # Preserve every object pair: ordinary decoding discards overwritten credential echoes.
        decoded = json.loads(body, object_pairs_hook=tuple)
    except (ValueError, UnicodeError):
        return  # The normal response parser refuses malformed JSON without exposing its bytes.
    except RecursionError:
        raise FatalCallError("the provider response could not be inspected safely; the run was stopped") from None
    check_provider_output(redact, values=(decoded,))


def parse_messages_response(body: bytes) -> Reply:
    """The reply of a Messages API call. The stop reason is read first: a refusal may come with no content at all."""
    try:
        data = json.loads(body, object_pairs_hook=unique_json_object)
        if data.get("role", "assistant") != "assistant":
            raise ValueError("the response must be an assistant message")
        stop = data["stop_reason"]
        if not isinstance(stop, str) or not stop or stop in CLOUD_FOREIGN_STOPS:
            raise ValueError("invalid Messages stop_reason")
        blocks = data.get("content", [])
        if not isinstance(blocks, list) or any(
            not isinstance(block, dict) or not isinstance(block.get("type"), str) or not block["type"]
            for block in blocks
        ):
            raise TypeError("expected message content blocks")
        texts = [block.get("text") for block in blocks if block.get("type") == "text"]
        if any(not isinstance(text, str) for text in texts):
            raise TypeError("message text must be a string")
        text = "".join(texts)
    except (ValueError, KeyError, RecursionError, TypeError, AttributeError) as exc:
        raise CallError(f"the response is not a message ({type(exc).__name__})") from None
    model = data.get("model") if isinstance(data.get("model"), str) else None
    details = data.get("stop_details")
    extra = {"stop_details": details} if isinstance(details, dict) else {}
    raw_usage = data.get("usage")
    usage = {key: raw_usage[key] for key in USAGE_FIELDS if key in raw_usage} if isinstance(raw_usage, dict) else {}
    return Reply(text, stop, model, usage, extra)


def error_text(status: int, body: bytes, retry_after: str | None) -> str:
    """One line for a failed call: the status, the error type and message the service gave, and a retry hint."""
    kind = message = ""
    try:
        error = json.loads(body).get("error", {})
        kind = str(error.get("type", ""))
        message = str(error.get("message", ""))
    except (ValueError, AttributeError):
        message = body.decode("utf-8", errors="replace")
    text = f"HTTP {status}" + (f" {kind}" if kind else "") + (f": {message}" if message else "")
    return text + (f" (retry-after {retry_after})" if retry_after else "")


class CloudCaller:
    """Sends one Messages API request per call. The packet goes in as a single cached system block."""

    def __init__(
        self,
        config: CloudConfig,
        model: str,
        credential: Credential,
        secret: str,
        *,
        transport: Transport | None = None,
    ) -> None:
        config.check_model(model)
        self._config = config
        self._model = model
        self._credential = credential
        self._secret = secret
        self._transport = transport or HttpTransport()

    @property
    def request_extras(self) -> Mapping[str, Any]:
        return self._config.extras

    def __call__(self, system: str, messages: Sequence[Message]) -> Reply:
        config = self._config
        provider = config.provider
        try:
            target = resolve_remote(provider.url, config.allow_hosts)
        except KitError as exc:
            raise BeforeDispatchError("; ".join(issue.message for issue in exc.issues)) from exc
        hosts = [{"type": "text", "text": m.text} for m in messages if m.role == HOST_ROLE]
        body = json.dumps(
            {
                "model": self._model,
                "system": [{"type": "text", "text": system, "cache_control": CACHE_CONTROL}, *hosts],
                "messages": [{"role": m.role, "content": m.text} for m in messages if m.role != HOST_ROLE],
                **config.extras,
            },
            ensure_ascii=False,
        ).encode("utf-8")
        headers = {
            "content-type": "application/json",
            "anthropic-version": provider.api_version,
            **self._credential.headers(self._secret),
        }
        if config.workspace_id is not None:
            headers["anthropic-workspace-id"] = config.workspace_id
        redact = (self._secret,)
        with provider_output_boundary(redact):
            try:
                response = self._transport.post(target, headers, body, config.timeout)
            except TransportError as exc:
                raw_error = str(exc)
                _reject_credential_echo(exc.body, self._secret)
                check_provider_output(redact, values=(raw_error, exc.detail, exc.retry_hints))
                text = clean_error(raw_error, redact)
                check_provider_output(redact, values=(text,))
                if isinstance(exc, UnsentError):
                    raise BeforeDispatchError(text) from None
                if exc.status in FATAL_STATUSES:
                    rejected = f"HTTP {exc.status}: {text}"
                    check_provider_output(redact, values=(rejected,))
                    raise FatalCallError(rejected) from None
                raise CallError(text) from None
            _reject_credential_echo(response.body, self._secret)
            retry_after = response.headers.get("retry-after")
            check_provider_output(redact, values=(retry_after, response.retry_hints))
            if not 200 <= response.status < 300:
                raw_error = error_text(response.status, response.body, retry_after)
                check_provider_output(redact, values=(raw_error,))
                text = clean_error(raw_error, redact)
                check_provider_output(redact, values=(text,))
                raise (FatalCallError if response.status in FATAL_STATUSES else CallError)(text)
            reply = parse_messages_response(response.body)
            check_provider_output(redact, values=(reply.text,))
            return reply
