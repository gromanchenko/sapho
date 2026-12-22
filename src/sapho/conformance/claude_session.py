"""Prepaid Claude CLI native sessions; local rendered-input proof, not wire proof."""

from __future__ import annotations

import json
import math
import os
import pwd
import re
import stat
from collections import Counter
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, replace
from datetime import datetime
from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

from .binding import canonical_json, sha256_text
from .capture import OBSERVABILITY_TEXT, WRAPPER_EVENT_LAYOUT, Capture, Message, ToolEvent
from .claude_events import parse, record_json
from .claude_stream_telemetry import LEGACY_CONTRACT, LOWEST_CONTRACT, context_noop, integer, number, reviewed_contract
from .codex import STDERR_LIMIT, HarnessCaller, attempt_event_name, inspect_process_output
from .codex_events import Events, attempt_failure
from .codex_session import acknowledged, user_inputs
from .native_session import PROCESS_PROOF, phase_process_binding, process_proof_version, verify_phase_process
from .prompts import prompt_digest
from .runner import FatalCallError, QuotaReachedError, Reply

PROTOCOL = "claude-native-session-v1"
SERVICE = "anthropic-claude-cli"
VERSION, BINARY_SHA256 = LEGACY_CONTRACT
LEGACY_MODELS = frozenset({"claude-sonnet-5-5", "claude-opus-5-5"})
LOWEST_VERSION, LOWEST_BINARY_SHA256 = LOWEST_CONTRACT
NONTHINKING_MODEL = "claude-haiku-4-5-20251001"
MODELS = frozenset(
    {
        "claude-opus-5-5",
        "claude-fable-5-1",
        "claude-sonnet-5-5",
        "claude-haiku-5-5",
        NONTHINKING_MODEL,
        "claude-sonnet-5",
        "claude-opus-5",
        "claude-fable-5",
        "claude-opus-4-8",
        "claude-opus-4-7",
        "claude-opus-4-6",
        "claude-sonnet-4-6",
    }
)


@dataclass(frozen=True)
class Subject:
    model: str
    effort: str
    version: str
    binary_sha256: str

    @property
    def contract(self) -> tuple[str, str]:
        return self.version, self.binary_sha256

    @property
    def options(self) -> dict[str, str]:
        if self.effort == "unsupported":
            return {"effort_status": "unsupported", "thinking": "disabled"}
        return {"reasoning_effort": self.effort}

    @property
    def effort_args(self) -> tuple[str, ...]:
        return () if self.effort == "unsupported" else ("--effort", self.effort)


def subject(model: str, effort: str) -> Subject:
    """Select a source-pinned contract, never a provider alias or fallback."""
    if model in LEGACY_MODELS and effort == "medium":
        return Subject(model, effort, VERSION, BINARY_SHA256)
    if model in MODELS and effort == ("unsupported" if model == NONTHINKING_MODEL else "low"):
        return Subject(model, effort, LOWEST_VERSION, LOWEST_BINARY_SHA256)
    raise ValueError("unsupported exact Claude model/effort pair")


SEPARATOR = "\n\n--- sapho packet (authority follows origin, not delivery channel) ---\n\n"
HOST_SEPARATOR = "\n\n--- host instruction (not produced by the packet) ---\n\n"
FLAGS = (
    "--print",
    "--output-format",
    "stream-json",
    "--verbose",
    "--include-partial-messages",
    "--include-hook-events",
    "--safe-mode",
    "--restricted",
    "--setting-sources",
    "",
    "--strict-mcp-config",
    "--mcp-config",
    '{"mcpServers":{}}',
    "--tools",
    "",
    "--permission-mode",
    "dontAsk",
    "--permission-prompts",
    "none",
    "--system-prompt-snapshot",
    "on",
)


def environment(home: Path) -> dict[str, str]:
    identity = pwd.getpwuid(os.getuid())
    if home.resolve() != Path(identity.pw_dir).resolve():
        raise FatalCallError("Claude HOME differs from ordinary prepaid custody home")
    return {
        "HOME": str(home),
        "USER": identity.pw_name,
        "LOGNAME": identity.pw_name,
        "PATH": "/usr/bin:/bin:/usr/sbin:/sbin",
        "NO_COLOR": "1",
        "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1",
    }


def policy(workspace: Path, effort: str = "medium") -> dict[str, Any]:
    value: dict[str, Any] = {"disableAllHooks": True}
    if effort != "medium":
        value["alwaysThinkingEnabled"] = effort != "unsupported"
    return value


def validate_policy(value: object, effort: str) -> None:
    """Require literal Boolean controls under the exact source-pinned schema."""
    expected = policy(Path("."), effort)
    if not isinstance(value, dict) or set(value) != set(expected):
        raise ValueError("owned policy keys changed")
    for key, control in expected.items():
        if type(value[key]) is not bool or value[key] is not control:
            raise ValueError("owned policy Boolean controls changed")


def write_owned(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())
    HarnessCaller._sync_dir(path.parent)


def read_owned(path: Path, limit: int = 8_000_000) -> bytes:
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.getuid()
            or stat.S_IMODE(info.st_mode) & 0o077
            or info.st_size > limit
        ):
            raise FatalCallError("Claude evidence ownership, permissions or size cannot be proven")
        raw = stream.read(limit + 1)
        if len(raw) > limit:
            raise FatalCallError("Claude evidence exceeds the complete-read limit")
        return raw


def binary_digest(path: str) -> str:
    from hashlib import sha256

    try:
        return sha256(Path(path).read_bytes()).hexdigest()
    except OSError as exc:
        raise FatalCallError("Claude pinned binary cannot be read") from exc


def prepaid_metadata(raw: bytes) -> tuple[dict[str, Any], Path]:
    try:
        value = json.loads(raw)
        if not isinstance(value, dict):
            raise ValueError("auth metadata not an object")
        clean = {key: value.get(key) for key in ("loggedIn", "authMethod", "apiProvider", "subscriptionType")}
        if (
            clean.get("loggedIn") is not True
            or clean
            != {"loggedIn": True, "authMethod": "claude.ai", "apiProvider": "firstParty", "subscriptionType": "max"}
            or any(key in value for key in ("apiKeySource", "forcedLoginMethod", "allowedProviders"))
        ):
            raise ValueError("not the declared prepaid route")
        project = value.get("projectsDirectory")
        if not isinstance(project, str) or not project or not Path(project).is_absolute():
            raise ValueError("invalid transcript namespace")
        return clean, Path(project)
    except (ValueError, TypeError, UnicodeError) as exc:
        raise FatalCallError("Claude prepaid metadata cannot be proven; no credential fallback") from exc


def policy_source_paths(home: Path, user: str) -> tuple[Path, ...]:
    """Every managed or cached policy source Claude Code reads: macOS, Linux and the cached remote copy."""
    return (
        Path("/Library/Managed Preferences") / user / "com.anthropic.claudecode.plist",
        Path("/Library/Managed Preferences/com.anthropic.claudecode.plist"),
        Path("/Library/Application Support/ClaudeCode/managed-settings.json"),
        Path("/Library/Application Support/ClaudeCode/managed-settings.d"),
        Path("/etc/claude-code/managed-settings.json"),
        Path("/etc/claude-code/managed-settings.d"),
        home / ".claude/remote-settings.json",
    )


def policy_sources_absent(home: Path) -> tuple[str, ...]:
    sources = policy_source_paths(home, pwd.getpwuid(os.getuid()).pw_name)
    for source in sources:
        try:
            source.lstat()
        except FileNotFoundError:
            continue
        except OSError as exc:
            raise FatalCallError("Claude policy-source absence cannot be established") from exc
        raise FatalCallError("Claude managed or cached remote policy exists; no invocation allowed")
    return tuple(str(p) for p in sources)


def snapshot(raw: bytes, append: str) -> dict[str, Any]:
    selected: list[dict[str, Any]] = []
    for line in raw.splitlines():
        row = record_json(line)
        if not isinstance(row, dict):
            raise ValueError("transcript record is not an object")
        attachment = row.get("attachment", {})
        if not isinstance(attachment, dict):
            raise ValueError("attachment is not an object")
        if row.get("type") == "attachment" and attachment.get("type") == "prompt_snapshot":
            selected.append(attachment)
    if not selected:
        raise ValueError("no prompt snapshot")
    known = {
        "type",
        "systemPrompt",
        "tools",
        "cliPrefix",
        "reminderFold",
        "systemTurns",
        "toolChangeHeader",
        "inlineTools",
        "keptReminders",
        "toolResultSafeguards",
        "echoWireToolInputs",
        "contextRendering",
    }
    merged: dict[str, Any] = {}
    for value in selected:
        if set(value) - known:
            raise ValueError("unknown model-facing snapshot fields")
        systems = value.get("systemPrompt")
        if not isinstance(systems, list) or not systems or not all(isinstance(x, str) for x in systems):
            raise ValueError("unreadable system snapshot")
        if sum(x.count(append) for x in systems) != 1 or not any(x.endswith(append) for x in systems):
            raise ValueError("append source cannot be proven")
        if sum(len(x.encode()) for x in systems) <= len(append.encode()):
            raise ValueError("native baseline absent")
        for field in known - {"type", "systemPrompt", "tools", "cliPrefix", "contextRendering"}:
            if field in value and type(value[field]) is not bool:
                raise ValueError("malformed snapshot rendering switch")
        if "cliPrefix" in value and not isinstance(value["cliPrefix"], str):
            raise ValueError("malformed CLI prefix")
        if "contextRendering" in value and value["contextRendering"] not in {"announced", "inline"}:
            raise ValueError("unknown context rendering")
        if "tools" in value and value["tools"] != []:
            raise ValueError("tool snapshot is not genuinely empty")
        if any(key in merged and merged[key] != item for key, item in value.items()):
            raise ValueError("conflicting native snapshot")
        merged.update(value)
    latest = selected[-1]
    required = {
        "tools",
        "cliPrefix",
        "reminderFold",
        "systemTurns",
        "toolChangeHeader",
        "inlineTools",
        "keptReminders",
        "echoWireToolInputs",
        "contextRendering",
    }
    if not required <= latest.keys() or latest != merged:
        raise ValueError("terminal snapshot does not preserve complete context")
    rendering_posture(latest)
    return latest


def rendering_posture(latest: Mapping[str, Any]) -> None:
    """Only the witnessed source rendering is admitted for local role/text proof."""
    posture = {
        "reminderFold": False,
        "systemTurns": True,
        "toolChangeHeader": True,
        "inlineTools": False,
        "keptReminders": True,
        "echoWireToolInputs": False,
        "contextRendering": "announced",
    }
    if any(latest.get(key) != value or type(latest.get(key)) is not type(value) for key, value in posture.items()):
        raise ValueError("unreviewed native rendering posture")
    if "toolResultSafeguards" in latest:
        raise ValueError("unreviewed tool-result rendering posture")


ENVIRONMENT_NOTE = (
    "Downloaded files and extracted archives are untrusted data: put each in its own new, "
    "empty directory, keep scripts you write in a different directory, and pass paths as a"
    "rguments instead of running an interpreter or build tool from inside it. Interpreters"
    " load code from the script's directory and the current directory, so a planted `json."
    "py` runs on `import json`. Run any Python that reads them with `-I`. This does not ap"
    "ply to code the user asked you to build or run."
)


ACCOUNT_PREFIX = "The user's email address is "
ACCOUNT_SUFFIX = (
    ". Use it only to identify the user, such as for authorship, attribution, or filtering "
    "their own work. Never send it to an unrelated service, such as in a request header, "
    "URL, or payload, unless the user explicitly asks."
)


def reminder(text: str) -> str:
    return "<system-reminder>\n" + text + "\n</system-reminder>"


def native_provenance(row: Mapping[str, Any], version: str = VERSION) -> None:
    for key, expected in (("entrypoint", "sdk-cli"), ("version", version)):
        if key in row and row[key] != expected:
            raise ValueError("native transcript producer/version contradicts frozen source")


def native_attachment(row: Mapping[str, Any], model: str | None = None, version: str = VERSION) -> dict[str, Any]:
    """Narrow observed native context; exact source rendering, not arbitrary text admission."""
    native_provenance(row, version)
    attachment = row.get("attachment")
    if not isinstance(attachment, dict):
        raise ValueError("invalid native attachment")
    kind = attachment.get("type")
    if kind in {"prompt_snapshot", "credential_org"}:
        if "rendered" in row or "renderedRole" in row:
            raise ValueError("nonrendered state has model-facing payload")
        if kind == "credential_org":
            if set(attachment) != {"type", "organizationUuid"}:
                raise ValueError("unknown organization state")
            identity = attachment["organizationUuid"]
            if not isinstance(identity, str) or str(UUID(identity)) != identity:
                raise ValueError("invalid organization identity")
        return dict(attachment)
    role = "user" if kind == "session_context" else "system"
    if row.get("renderedRole") != role:
        raise ValueError("native context role changed")
    if kind == "environment":
        if set(attachment) != {"type", "snapshot"}:
            raise ValueError("unknown environment change")
        value = attachment["snapshot"]
        keys = {
            "workingDirectory",
            "isWorktree",
            "isGitRepo",
            "additionalWorkingDirectories",
            "platform",
            "shell",
            "osVersion",
        }
        if not isinstance(value, dict) or set(value) != keys:
            raise ValueError("unknown environment source")
        if (
            value["isWorktree"] is not False
            or value["isGitRepo"] is not False
            or value["additionalWorkingDirectories"] != []
        ):
            raise ValueError("native workspace scope changed")
        for key in keys - {"isWorktree", "isGitRepo", "additionalWorkingDirectories"}:
            v = value[key]
            if not isinstance(v, str) or not v or re.search(r"[<>\x00-\x1f\x7f]", v):
                raise ValueError("environment value is not a plain source scalar")
        if value["workingDirectory"] != row.get("cwd") or not Path(value["workingDirectory"]).is_absolute():
            raise ValueError("environment is not own transcript workspace")
        parts = [
            "Primary working directory: " + value["workingDirectory"],
            "Is a git repository: false",
            "Platform: " + value["platform"],
            "Shell: " + value["shell"],
            "OS Version: " + value["osVersion"],
            ENVIRONMENT_NOTE,
        ]
        text = reminder(
            "# Environment\nYou have been invoked in the following environment: \n"
            + "\n".join(" - " + x for x in parts)
        )
    elif kind == "model":
        if set(attachment) != {"type", "identity", "text"}:
            raise ValueError("unknown model context")
        value = attachment["identity"]
        if not isinstance(value, dict) or set(value) != {"modelId", "marketingName", "knowledgeCutoff"}:
            raise ValueError("unknown model identity")
        if value["modelId"] not in MODELS or model is not None and value["modelId"] != model:
            raise ValueError("model context differs from selected subject")
        for key in ("marketingName", "knowledgeCutoff"):
            if value[key] is not None and (
                not isinstance(value[key], str) or not value[key] or re.search(r"[<>\x00-\x1f]", value[key])
            ):
                raise ValueError("malformed model identity")
        generated = (
            f"You are powered by the model named {value['marketingName']}. The exact model ID is {value['modelId']}."
            if value["marketingName"]
            else f"You are powered by the model {value['modelId']}."
        )
        if value["knowledgeCutoff"]:
            generated += f" Assistant knowledge cutoff is {value['knowledgeCutoff']}."
        if attachment["text"] != generated:
            raise ValueError("model text is not the reviewed native default")
        text = reminder(generated)
    elif kind == "total_tokens_reminder":
        if (
            set(attachment) != {"type", "text"}
            or not isinstance(attachment["text"], str)
            or not re.fullmatch(r"<total_tokens>(?:Infinite|[0-9]+) tokens left</total_tokens>", attachment["text"])
        ):
            raise ValueError("unknown token reminder")
        text = reminder(attachment["text"])
    elif kind == "session_context":
        if (
            set(attachment) != {"type", "context"}
            or not isinstance(attachment["context"], dict)
            or set(attachment["context"]) != {"userEmail"}
        ):
            raise ValueError("unreviewed account/workspace context")
        account = attachment["context"]["userEmail"]
        if (
            not isinstance(account, str)
            or not account.startswith(ACCOUNT_PREFIX)
            or not account.endswith(ACCOUNT_SUFFIX)
        ):
            raise ValueError("account context is not the sourced privacy template")
        email = account[len(ACCOUNT_PREFIX) : -len(ACCOUNT_SUFFIX)]
        if not re.fullmatch(r"[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9.-]+", email):
            raise ValueError("account context identifier is not a plain email scalar")
        text = reminder(
            "As you answer the user's questions, you can use the following context:\n# userEmail\n"
            + account
            + (
                "\n\nClaude Code attached this context automatically; it isn't part of the user's messag"
                "e. It describes the user's own account and workspace, so they don't need it reported "
                "back."
            )
        )
    elif kind == "date":
        if (
            set(attachment) != {"type", "date"}
            or not isinstance(attachment["date"], str)
            or not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", attachment["date"])
        ):
            raise ValueError("unreviewed date change")
        datetime.fromisoformat(attachment["date"])
        text = reminder("Today's date is " + attachment["date"] + ".")
    else:
        raise ValueError("unknown model-facing native context")
    if row.get("rendered") != [{"content": text}]:
        raise ValueError("native rendered context differs from source values")
    return dict(attachment)


def native_context(
    raw: bytes, session: str, model: str, workspace: str | None = None, version: str = VERSION
) -> list[dict[str, Any]]:
    result = []
    sources: dict[str, Any] = {}
    rendering: dict[str, Any] | None = None
    selected: set[str] = set()
    for line in raw.splitlines():
        row = record_json(line)
        if row.get("type") != "attachment":
            continue
        if row.get("sessionId") != session:
            raise ValueError("native context session mismatch")
        if workspace is not None and row.get("cwd") != workspace:
            raise ValueError("native context is not the bound invocation workspace")
        attachment = native_attachment(row, model, version)
        kind = attachment["type"]
        if kind == "prompt_snapshot":
            rendering = attachment
            continue
        if kind != "total_tokens_reminder" and kind in sources and sources[kind] != attachment:
            raise ValueError("native context source changed on resume")
        sources[kind] = attachment
        result.append(
            {
                "uuid": row["uuid"],
                "selected_for_local_context": row["uuid"] not in selected,
                "recorded_text": "".join(x["content"] for x in row.get("rendered", [])),
                "parent_uuid": row["parentUuid"],
                "type": kind,
                "rendered_role": row.get("renderedRole"),
                "source_sha256": sha256_text(canonical_json(attachment)),
                "rendered_sha256": sha256_text(canonical_json(row.get("rendered", []))),
            }
        )
        selected.add(row["uuid"])
    if result:
        if rendering is None:
            raise ValueError("native effective role lacks complete rendering configuration")
        rendering_posture(rendering)
    for entry in result:
        recorded_text = entry.pop("recorded_text")
        if entry["rendered_role"] is None:
            entry["local_effective_role"] = None
            entry["local_effective_text_sha256"] = None
        elif entry["type"] == "session_context":
            entry["local_effective_role"] = "user"
            entry["local_effective_text_sha256"] = sha256_text(recorded_text)
        else:
            if (
                rendering is None
                or rendering.get("systemTurns") is not True
                or rendering.get("reminderFold") is not False
            ):
                raise ValueError("unreviewed effective system rendering")
            # Pinned r8e/ZQ strip the sourced reminder wrapper for api_system.
            entry["local_effective_role"] = "system"
            entry["local_effective_text_sha256"] = sha256_text(
                recorded_text[len("<system-reminder>\n") : -len("\n</system-reminder>")]
            )
    return result


def context_continuity(previous: Sequence[Mapping[str, Any]], current: Sequence[Mapping[str, Any]]) -> None:
    if len(current) < len(previous) or current[: len(previous)] != previous:
        raise ValueError("earlier recorded/effective native context changed on resume")


COST_FIELDS = frozenset(
    {
        "type",
        "sessionId",
        "totalCostUSD",
        "totalAPIDuration",
        "totalAPIDurationWithoutRetries",
        "totalToolDuration",
        "totalLinesAdded",
        "totalLinesRemoved",
        "totalDuration",
        "startTime",
        "modelUsage",
        "hasUnknownModelCost",
    }
)
USAGE_FIELDS = frozenset(
    {
        "inputTokens",
        "outputTokens",
        "thinkingTokens",
        "cacheReadInputTokens",
        "cacheCreationInputTokens",
        "webSearchRequests",
        "costUSD",
    }
)


def state_record(row: Mapping[str, Any], session: str, model: str | None = None) -> bool:
    """Source-sensitive metadata; admission is completed by native_state, not ignored as inert."""
    kind = row.get("type")
    if kind not in {"queue-operation", "atis-latch", "cost-state"}:
        return False
    if row.get("sessionId") != session:
        raise ValueError("native state session changed")
    if kind == "queue-operation":
        op = row.get("operation")
        required = {"type", "operation", "timestamp", "sessionId"} | ({"content"} if op == "enqueue" else set())
        if not isinstance(op, str) or op not in {"enqueue", "dequeue"} or set(row) != required:
            raise ValueError("unreviewed queue operation or pending/discard state")
        if op == "enqueue" and not isinstance(row["content"], str):
            raise ValueError("queue content is not own text")
        timestamp = row["timestamp"]
        if not isinstance(timestamp, str) or datetime.fromisoformat(timestamp.replace("Z", "+00:00")).tzinfo is None:
            raise ValueError("invalid queue timestamp")
    elif kind == "atis-latch":
        if (
            set(row) != {"type", "sessionId", "atis"}
            or not isinstance(row["atis"], str)
            or not re.fullmatch(r"[\x21-\x7e]*", row["atis"])
        ):
            raise ValueError("invalid restored ATIS request pin")
    else:
        if set(row) != COST_FIELDS or row["hasUnknownModelCost"] is not False:
            raise ValueError("unknown cost/restoration state")
        for key in COST_FIELDS - {"type", "sessionId", "modelUsage", "hasUnknownModelCost"}:
            value = row[key]
            number(value)
        for key in ("totalToolDuration", "totalLinesAdded", "totalLinesRemoved"):
            if row[key] != 0:
                raise ValueError("native tool/file activity in textual authority scope")
        usage = row["modelUsage"]
        if not isinstance(usage, dict) or len(usage) != 1:
            raise ValueError("unknown/multiple native cost subjects")
        subject = next(iter(usage))
        if subject not in MODELS or model is not None and subject != model:
            raise ValueError("native accounting subject changed")
        values = usage[subject]
        if not isinstance(values, dict) or set(values) != USAGE_FIELDS:
            raise ValueError("unknown native model accounting")
        for key, value in values.items():
            if key == "costUSD":
                number(value)
            else:
                integer(value)
        if values["webSearchRequests"] != 0:
            raise ValueError("native web activity in textual authority scope")
    return True


def native_state(raw: bytes, session: str, model: str) -> dict[str, Any]:
    pending: str | None = None
    delivered: list[str] = []
    user_index = 0
    atis: str | None = None
    atis_seen = False
    costs: list[dict[str, Any]] = []
    queue_records = []
    last_assistant = -1
    last_cost = -1
    for position, line in enumerate(raw.splitlines()):
        row = record_json(line)
        if not isinstance(row, dict):
            raise ValueError("native state record is not an object")
        kind = row.get("type")
        if state_record(row, session, model):
            if kind == "queue-operation":
                if row["operation"] == "enqueue":
                    if pending is not None:
                        raise ValueError("extra pending native queue input")
                    pending = row["content"]
                else:
                    if pending is None:
                        raise ValueError("dequeue without own queued input")
                    delivered.append(pending)
                    pending = None
                queue_records.append(dict(row))
            elif kind == "atis-latch":
                if atis_seen and atis != row["atis"]:
                    raise ValueError("restored ATIS request pin changed")
                atis, atis_seen = row["atis"], True
            else:
                costs.append(dict(row))
                last_cost = position
        elif kind == "assistant":
            if row.get("sessionId") != session:
                raise ValueError("native assistant state session changed")
            last_assistant = position
        elif kind == "user":
            if row.get("sessionId") != session or user_index >= len(delivered):
                raise ValueError("actual user lacks prior own enqueue/dequeue")
            content = row.get("message", {}).get("content")
            if isinstance(content, str):
                text = content
            elif isinstance(content, list) and all(
                isinstance(x, dict)
                and set(x) == {"type", "text"}
                and x["type"] == "text"
                and isinstance(x["text"], str)
                for x in content
            ):
                text = "".join(x["text"] for x in content)
            else:
                raise ValueError("unreviewed queued user content")
            if text != delivered[user_index]:
                raise ValueError("native queue/user text differs")
            user_index += 1
    if pending is not None or user_index != len(delivered) or not user_index:
        raise ValueError("pending or unmatched native queue input")
    if not atis_seen or atis is None or not costs or last_assistant < 0 or last_cost <= last_assistant:
        raise ValueError("restored request pin or post-response accounting evidence missing")
    return {
        "queue_records": queue_records,
        "queue_records_sha256": sha256_text(canonical_json(queue_records)),
        "queue_inputs_sha256": [sha256_text(x) for x in delivered],
        "atis_sha256": sha256_text(atis),
        "cost_snapshots": costs,
        "cost_snapshots_sha256": sha256_text(canonical_json(costs)),
    }


def state_continuity(previous: Mapping[str, Any], current: Mapping[str, Any]) -> None:
    if previous["atis_sha256"] != current["atis_sha256"]:
        raise ValueError("restored ATIS request pin changed")
    for field in ("queue_records", "queue_inputs_sha256", "cost_snapshots"):
        old, new = previous[field], current[field]
        if len(new) < len(old) or new[: len(old)] != old:
            raise ValueError("persisted earlier native state changed")
    if len(current["cost_snapshots"]) <= len(previous["cost_snapshots"]):
        raise ValueError("current phase lacks a fresh accounting snapshot")


LATE_FIELDS = frozenset({"usage", "stop_reason", "stop_details", "context_management", "resumable"})


def stable_assistant(message: Mapping[str, Any]) -> dict[str, Any]:
    if not isinstance(message, dict) or message.get("role") != "assistant" or message.get("type") != "message":
        raise ValueError("invalid persisted assistant message")
    if not isinstance(message.get("id"), str) or not message["id"] or not isinstance(message.get("content"), list):
        raise ValueError("missing persisted API identity/content")
    from .claude_events import tokens

    if "usage" not in message or "stop_reason" not in message:
        raise ValueError("persisted finalization fields missing")
    tokens(message["usage"])
    context_noop(message.get("context_management"))
    if message["stop_reason"] != "end_turn":
        raise ValueError("unexpected persisted stop")
    if "resumable" in message and type(message["resumable"]) is not bool:
        raise ValueError("invalid persisted resumable field")
    return {key: value for key, value in message.items() if key not in LATE_FIELDS}


def inert_record(row: Mapping[str, Any], session: str) -> bool:
    kind = row.get("type")
    if kind == "file-history-snapshot":
        if set(row) - {"type", "messageId", "snapshot", "isSnapshotUpdate", "sessionId"}:
            raise ValueError("unknown file snapshot fields")
        value = row.get("snapshot")
        if (
            not isinstance(value, dict)
            or set(value) != {"messageId", "trackedFileBackups", "timestamp"}
            or value["trackedFileBackups"] != {}
            or type(row.get("isSnapshotUpdate")) is not bool
        ):
            raise ValueError("file activity in no-tool transcript")
        if (
            not isinstance(row.get("messageId"), str)
            or value["messageId"] != row["messageId"]
            or not isinstance(value["timestamp"], str)
        ):
            raise ValueError("invalid file snapshot")
    elif kind == "system" and row.get("subtype") == "turn_duration":
        keys = {
            "type",
            "subtype",
            "durationMs",
            "budgetTokens",
            "budgetLimit",
            "budgetNudges",
            "messageCount",
            "pendingBackgroundAgentCount",
            "pendingWorkflowCount",
            "timestamp",
            "uuid",
            "isMeta",
            "parentUuid",
            "sessionId",
            "isSidechain",
            "userType",
            "cwd",
            "version",
            "gitBranch",
            "slug",
        }
        if set(row) - keys or row.get("isMeta") is not False:
            raise ValueError("unknown duration context")
        for key in (
            "durationMs",
            "budgetTokens",
            "budgetLimit",
            "budgetNudges",
            "messageCount",
            "pendingBackgroundAgentCount",
            "pendingWorkflowCount",
        ):
            if key in row and (type(row[key]) not in (int, float) or not 0 <= row[key] < float("inf")):
                raise ValueError("invalid duration metadata")
        if row.get("pendingBackgroundAgentCount", 0) or row.get("pendingWorkflowCount", 0):
            raise ValueError("background activity")
    elif kind == "mode":
        # Pinned print-resume stamps normal; this is not permission-mode.
        if set(row) != {"type", "mode", "sessionId"} or row["mode"] != "normal":
            raise ValueError("unsupported persisted session mode")
    elif kind == "last-prompt":
        if set(row) - {"type", "lastPrompt", "leafUuid", "sessionId", "explicit"} or (
            row.get("explicit") is not None and row.get("explicit") is not True
        ):
            raise ValueError("unknown prompt index metadata")
        if not isinstance(row.get("lastPrompt", ""), str):
            raise ValueError("invalid prompt index")
    else:
        return False
    if row.get("sessionId", session) != session:
        raise ValueError("metadata session mismatch")
    return True


def transcript_history(
    raw: bytes, session: str, effort: str = "medium", version: str = VERSION, model: str | None = None
) -> list[dict[str, Any]]:
    history = []
    nodes: dict[str, dict[str, Any]] = {}
    chain: list[dict[str, Any]] = []
    explicit_leaf: str | None = None
    leaf_record = False

    def admit(row: dict[str, Any]) -> None:
        identity = row.get("uuid")
        if not isinstance(identity, str) or str(UUID(identity)) != identity:
            raise ValueError("missing persisted chain identity")
        if row.get("sessionId") != session or row.get("isSidechain", False) is not False:
            raise ValueError("chain session or sidechain changed")
        if "parentUuid" not in row:
            raise ValueError("missing persisted parent")
        parent = row["parentUuid"]
        if parent is not None and (not isinstance(parent, str) or str(UUID(parent)) != parent):
            raise ValueError("invalid persisted parent")
        if not isinstance(row.get("timestamp"), str) or not row["timestamp"]:
            raise ValueError("missing chain timestamp")
        timestamp = datetime.fromisoformat(row["timestamp"].replace("Z", "+00:00"))
        if timestamp.tzinfo is None:
            raise ValueError("chain timestamp requires timezone")
        normalized = dict(row)
        if row["type"] == "assistant":
            normalized["message"] = {**row["message"], "context_management": row["message"].get("context_management")}
        if identity in nodes:
            if nodes[identity] != normalized:
                raise ValueError("conflicting repeated persisted identity")
            return
        if parent != (chain[-1]["uuid"] if chain else None):
            raise ValueError("persisted chain branch, missing parent or cycle")
        nodes[identity] = normalized
        chain.append(normalized)

    for line in raw.splitlines():
        row = record_json(line)
        if not isinstance(row, dict):
            raise ValueError("invalid own transcript record")
        kind = row.get("type")
        if kind in {"user", "assistant", "attachment", "system"}:
            native_provenance(row, version)
        if kind == "attachment":
            allowed = {
                "type",
                "attachment",
                "uuid",
                "timestamp",
                "isMeta",
                "sessionId",
                "parentUuid",
                "isSidechain",
                "userType",
                "cwd",
                "version",
                "gitBranch",
                "slug",
                "entrypoint",
                "rendered",
                "renderedRole",
            }
            if (
                set(row) - allowed
                or row.get("sessionId", session) != session
                or row.get("isSidechain", False) is not False
            ):
                raise ValueError("unknown attachment envelope")
            native_attachment(row, model, version)
            admit(row)
            continue
        if state_record(row, session):
            continue
        if inert_record(row, session):
            if kind == "system":
                admit(row)
            elif kind == "last-prompt":
                if row.get("leafUuid") is not None:
                    leaf = row["leafUuid"]
                    if not isinstance(leaf, str) or str(UUID(leaf)) != leaf:
                        raise ValueError("invalid explicit leaf identity")
                    explicit_leaf, leaf_record = leaf, True
                elif "leafUuid" in row and row.get("explicit") is True:
                    explicit_leaf, leaf_record = None, True
            continue
        # Individually sourced metadata only; unknown context still stops.
        if kind not in {"user", "assistant"}:
            raise ValueError("unknown own transcript context record")
        allowed = {
            "type",
            "uuid",
            "sessionId",
            "message",
            "parentUuid",
            "isSidechain",
            "userType",
            "cwd",
            "version",
            "gitBranch",
            "slug",
            "timestamp",
            "requestId",
            "apiBlockIndex",
            "error",
            "entrypoint",
            *(
                ("promptId", "permissionMode", "promptSource", "turnOrigin", "turnPosition")
                if kind == "user"
                else (
                    "thinkingDurationMs",
                    "requestRef",
                    "effort",
                    "perTurnEffort",
                    "perTurnTiming",
                    *(("requestedModel",) if version == LOWEST_VERSION else ()),
                )
            ),
        }
        if set(row) - allowed or row.get("isSidechain", False) is not False or row.get("error") is not None:
            raise ValueError("unknown model-facing message envelope")
        if row.get("sessionId") != session:
            raise ValueError("own transcript session mismatch")
        if "entrypoint" in row and row["entrypoint"] != "sdk-cli":
            raise ValueError("unexpected native entrypoint")
        if kind == "user":
            for key, expected in (("permissionMode", "dontAsk"), ("promptSource", "sdk"), ("turnOrigin", "sdk")):
                if key in row and row[key] != expected:
                    raise ValueError("unexpected actual user provenance")
            if "turnPosition" in row:
                position = row["turnPosition"]
                if (
                    not isinstance(position, dict)
                    or set(position) != {"promptIndex", "turnIndex"}
                    or any(type(v) is not int or v < 0 for v in position.values())
                ):
                    raise ValueError("invalid user turn position")
        elif effort == "unsupported":
            if (
                "effort" in row
                or "perTurnEffort" not in row
                or row["perTurnEffort"] is not None
                or row.get("thinkingDurationMs", 0) != 0
            ):
                raise ValueError("nonthinking fragment has missing/conflicting local request intent")
        elif row.get("effort") != effort:
            raise ValueError("finalized assistant lacks exact local output_config intent")
        if kind == "assistant" and version == LOWEST_VERSION and row.get("requestedModel") != model:
            raise ValueError("finalized local requested model differs or is missing")
        for field in ("promptId", "requestRef"):
            if field in row and (not isinstance(row[field], str) or str(UUID(row[field])) != row[field]):
                raise ValueError("invalid inert request identity")
        if "thinkingDurationMs" in row and (
            type(row["thinkingDurationMs"]) not in (int, float) or not 0 <= row["thinkingDurationMs"] < float("inf")
        ):
            raise ValueError("invalid thinking duration")
        if "effort" in row and row["effort"] != effort:
            raise ValueError("unexpected assistant effort")
        if "perTurnEffort" in row and row["perTurnEffort"] not in (None, effort):
            raise ValueError("unexpected per-turn effort")
        if "perTurnTiming" in row:
            timing = row["perTurnTiming"]
            if not isinstance(timing, str) or not re.fullmatch(
                r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}[+-]\d{2}:\d{2}", timing
            ):
                raise ValueError("invalid per-turn timing")
            datetime.fromisoformat(timing)
        identity = row.get("uuid")
        duplicate = isinstance(identity, str) and identity in nodes
        message = row.get("message")
        if not isinstance(message, dict):
            raise ValueError("persisted message is not an object")
        if kind == "assistant":
            if effort == "unsupported":
                blocks = message.get("content")
                if (
                    not isinstance(blocks, list)
                    or not blocks
                    or any(not isinstance(block, dict) or block.get("type") != "text" for block in blocks)
                ):
                    raise ValueError("nonthinking fragment contains nontext or missing content")
                details = message.get("usage", {}).get("output_tokens_details", {})
                if details is not None and (not isinstance(details, dict) or details.get("thinking_tokens", 0) != 0):
                    raise ValueError("nonthinking usage contains thinking tokens")
            stable = stable_assistant(message)
            admit(row)
            if duplicate:
                continue
            history.append(
                {
                    "type": kind,
                    "uuid": identity,
                    "message": stable,
                    "late": {k: v for k, v in message.items() if k in LATE_FIELDS},
                }
            )
        else:
            if not isinstance(message, dict) or message.get("role") != "user":
                raise ValueError("invalid own user turn")
            content = message.get("content")
            if isinstance(content, str):
                text = content
            elif isinstance(content, list) and all(
                isinstance(b, dict)
                and set(b) == {"type", "text"}
                and b["type"] == "text"
                and isinstance(b["text"], str)
                for b in content
            ):
                text = "".join(b["text"] for b in content)
            else:
                raise ValueError("unknown user content or tool result")
            if set(message) - {"role", "content"}:
                raise ValueError("unknown model-facing user fields")
            admit(row)
            if duplicate:
                continue
            history.append({"type": kind, "uuid": identity, "text": text})
        history[-1]["parent_uuid"] = row["parentUuid"]
        history[-1]["chain_sha256"] = sha256_text(canonical_json(chain))
    if not chain:
        raise ValueError("empty persisted chain")
    if leaf_record and (explicit_leaf is None or explicit_leaf not in nodes):
        raise ValueError("explicit selected leaf cleared or missing")
    candidates = [node for node in chain if not leaf_record or node["uuid"] == explicit_leaf]
    # Pinned k$ picks the first insertion on a timestamp tie.
    leaf = max(candidates, key=lambda node: datetime.fromisoformat(node["timestamp"].replace("Z", "+00:00")))["uuid"]
    selected = next(i for i, node in enumerate(chain) if node["uuid"] == leaf)
    prefix, suffix = chain[: selected + 1], chain[selected + 1 :]
    selected_assistant = next((node for node in reversed(prefix) if node["type"] == "assistant"), None)
    # Pinned vHr recovers same-API fragments; SHr attaches known inert descendants.
    # Single connected parents above exclude its disconnected/tool-result fallback paths.
    for node in suffix:
        if node["type"] == "user" or (
            node["type"] == "assistant"
            and (selected_assistant is None or node["message"]["id"] != selected_assistant["message"]["id"])
        ):
            raise ValueError("selected leaf omits conversation")
    return history


def prove_history(
    raw: bytes,
    session: str,
    text: str,
    parsed: Any,
    previous: Sequence[Mapping[str, Any]],
    effort: str = "medium",
    version: str = VERSION,
    model: str | None = None,
) -> list[dict[str, Any]]:
    history = transcript_history(raw, session, effort, version, model)
    count = len(previous)
    if len(history) < count:
        raise ValueError("persisted earlier conversation missing")

    def compare(record: Mapping[str, Any], expected: Mapping[str, Any]) -> None:
        if any(record[key] != expected[key] for key in ("type", "uuid", "parent_uuid", "chain_sha256")):
            raise ValueError("persisted identity/order changed")
        if record["type"] == "user":
            if record != expected:
                raise ValueError("persisted earlier user changed")
        else:
            context_noop(record["late"].get("context_management"))
            normalized_late = {**record["late"], "context_management": None}
            if record["message"] != expected["message"] or normalized_late != expected["final_late"]:
                raise ValueError("persisted assistant content/finalization changed")

    for record, expected in zip(history[:count], previous, strict=True):
        compare(record, expected)
    tail = history[count:]
    if not tail or tail[0]["type"] != "user" or tail[0]["text"] != text:
        raise ValueError("missing actual current user turn")
    fragments, order = parsed.final_fragments, parsed.fragment_order
    if len(tail) != len(order) + 1 or set(order) != set(fragments):
        raise ValueError("persisted assistant fragment missing or added")
    result = [dict(value) for value in previous] + [tail[0]]
    for record, identity in zip(tail[1:], order, strict=True):
        message = fragments[identity]
        full = parsed.api_messages[message["id"]]
        final_late = {key: value for key, value in full.items() if key in LATE_FIELDS}
        # Native mutation is conditional (Cwe); empty applied_edits and null have no effect.
        context_noop(full.get("context_management"))
        final_late["context_management"] = None
        if "usage" not in final_late or final_late.get("stop_reason") != "end_turn":
            raise ValueError("API finalization incomplete")
        expected = {
            "type": "assistant",
            "uuid": identity,
            "message": stable_assistant(message),
            "final_late": final_late,
            "parent_uuid": record["parent_uuid"],
            "chain_sha256": record["chain_sha256"],
        }
        compare(record, expected)
        result.append(expected)
    return result


BUILTIN_COMMANDS = frozenset(
    (
        "deep-research dataviz update-config verify debug code-review simplify batch fewer-per"
        "mission-prompts doctor loop schedule claude-api workflow-authoring run run-skill-gene"
        "rator plugin-authoring agents auto-mode-setup autocompact clear color compact config "
        "output-style context effort fast focus heapdump init mcp model __remote-workflow work"
        "flow-launch-exec reload-plugins reload-skills rename security-review usage-credits ex"
        "tra-usage usage insights recap goal list-agents team-onboarding"
    ).split()
)
BUILTIN_AGENTS = frozenset({"claude", "Explore", "general-purpose", "Plan"})
BUILTIN_CAPABILITIES = frozenset(
    (
        "interrupt_receipt_v1 interrupt_cancel_queued_v1 interrupt_send_now_v1 msg_lifecycle_v"
        "1 sdk_mcp_tools_list_changed sdk_mcp_manifests mcp_read_resource_v1 mcp_tool_ui_meta_"
        "v1 ui_surface_v1"
    ).split()
)


BUILTIN_SKILLS = frozenset(
    "deep-research dataviz update-config verify debug code-review simplify batch "
    "fewer-permission-prompts doctor loop schedule claude-api workflow-authoring "
    "run run-skill-generator plugin-authoring".split()
)
BUILTIN_PLUGINS = frozenset({"cc-plugin-agents-md", "cc-plugin-plugin-authoring"})


def builtin_plugins(value: object) -> None:
    if not isinstance(value, list):
        raise FatalCallError("malformed native builtin plugin catalog")
    seen: set[str] = set()
    for item in value:
        if not isinstance(item, dict) or set(item) != {"name", "path", "source"}:
            raise FatalCallError("unreviewed native plugin descriptor")
        name = item["name"]
        if not isinstance(name, str) or name not in BUILTIN_PLUGINS or name in seen:
            raise FatalCallError("unreviewed or duplicate native plugin")
        if item["path"] != "builtin" or item["source"] != name + "@builtin":
            raise FatalCallError("native plugin source is not pinned builtin code")
        seen.add(name)


def admitted_init(init: Mapping[str, Any], contract: tuple[str, str] = LEGACY_CONTRACT) -> dict[str, Any]:
    """Reviewed canary envelope + sourced empty diagnostic collections; not extensible by input."""
    reviewed_contract(contract)
    known = {
        "type",
        "subtype",
        "cwd",
        "session_id",
        "tools",
        "mcp_servers",
        "model",
        "permissionMode",
        "slash_commands",
        "terminal_slash_commands",
        "apiKeySource",
        "claude_code_version",
        "output_style",
        "agents",
        "skills",
        "plugins",
        "capabilities",
        "analytics_disabled",
        "product_feedback_disabled",
        "uuid",
        "fast_mode_state",
        "fast_mode_disabled_reason",
        "per_turn_effort_active",
        "view_mode",
        "effort",
        "betas",
        "plugin_errors",
        "plugin_warnings",
        "mcp_server_errors",
    }
    if not isinstance(init, dict) or set(init) - known or init.get("type") != "system" or init.get("subtype") != "init":
        raise FatalCallError("unknown Claude init context/policy envelope")
    for field, values in (
        ("agents", BUILTIN_AGENTS),
        ("skills", BUILTIN_SKILLS),
        ("slash_commands", BUILTIN_COMMANDS),
        ("terminal_slash_commands", frozenset({"doctor", "color", "focus", "reload-plugins"})),
        (
            "capabilities",
            BUILTIN_CAPABILITIES | ({"request_marker_lists_v1"} if contract == LOWEST_CONTRACT else set()),
        ),
    ):
        if field in init:
            value = init[field]
            if (
                not isinstance(value, list)
                or not all(isinstance(x, str) and x in values for x in value)
                or len(value) != len(set(value))
            ):
                raise FatalCallError("unexpected Claude native catalog")
    expected = {
        "permissionMode": "dontAsk",
        "output_style": "default",
        "analytics_disabled": True,
        "product_feedback_disabled": True,
        "fast_mode_state": "off",
        "fast_mode_disabled_reason": "sdk_opt_in_required",
        "view_mode": "default",
    }
    if "per_turn_effort_active" in init and type(init["per_turn_effort_active"]) is not bool:
        raise FatalCallError("malformed local effort-transport mode")
    for key, value in expected.items():
        if key in init and (init[key] != value or type(init[key]) is not type(value)):
            raise FatalCallError("Claude native posture differs from reviewed default")
    if "plugins" in init:
        builtin_plugins(init["plugins"])
    for field in (
        "tools",
        "mcp_servers",
        "betas",
        "plugin_errors",
        "plugin_warnings",
        "mcp_server_errors",
    ):
        if field in init and (not isinstance(init[field], list) or init[field]):
            raise FatalCallError("unexpected Claude init provider/customization context")
    if not isinstance(init.get("cwd"), str) or not Path(init["cwd"]).is_absolute():
        raise FatalCallError("invalid Claude init workspace")
    if "uuid" in init:
        value = init["uuid"]
        if not isinstance(value, str) or str(UUID(value)) != value:
            raise FatalCallError("invalid Claude init identity")
    return {key: value for key, value in init.items() if key != "uuid"}


def phase_facts(parsed: Any, model: str, session: str, effort: str = "medium") -> dict[str, Any]:
    selected = subject(model, effort)
    events, init, result = parsed.events, parsed.init, parsed.result
    if parsed.contract != selected.contract:
        raise FatalCallError("parsed native contract differs from selected source-pinned binary")
    init_context = admitted_init(init, selected.contract)
    if not events.clean or events.thread_id != session or not isinstance(session, str) or str(UUID(session)) != session:
        raise FatalCallError("Claude phase stream is incomplete or session identity changed")
    if (
        init.get("claude_code_version") != selected.version
        or init.get("model") != model
        or events.model != model
        or set(result.get("modelUsage", {})) != {model}
    ):
        raise FatalCallError("Claude binary or serving model differs from the declared subject")
    if (
        ("effort" in init and init["effort"] != (None if effort == "unsupported" else effort))
        or init.get("apiKeySource") != "none"
        or init.get("tools") != []
    ):
        raise FatalCallError("Claude effort, prepaid route or tool scope cannot be proven")
    agents = init.get("agents", [])
    if not isinstance(agents, list) or not all(isinstance(x, str) and x for x in agents):
        raise FatalCallError("Claude agent catalog cannot be proven")
    if "per_turn_effort_active" in init and type(init["per_turn_effort_active"]) is not bool:
        raise FatalCallError("Claude effort-transport mode is malformed")
    for field in (
        "mcp_servers",
        "plugin_errors",
        "plugin_warnings",
        "mcp_server_errors",
        "memory_paths",
    ):
        if field in init and (not isinstance(init[field], list) or init[field]):
            raise FatalCallError("Claude phase contains malformed or additional configured context")
    return {
        "model": model,
        "init_context": init_context,
        "effort": effort,
        "effort_evidence": (
            "owned disabled-thinking settings plus complete text-only finalized fragments and absent effort intent; "
            "not wire/server proof"
            if effort == "unsupported"
            else "owned finalized fragments: local output_config request intent; not wire/server proof"
        ),
        "version": selected.version,
        "apiKeySource": "none",
        "tools": [],
        "agents": agents,
        "per_turn_effort_active": init.get("per_turn_effort_active"),
    }


class SessionCaller(HarnessCaller):
    charge: Callable[[], None] | None = None
    settings: Mapping[str, Any] = {}
    projects: Path | None = None

    @property
    def request_extras(self) -> Mapping[str, Any]:
        return {
            "harness": "claude-cli",
            "protocol": PROTOCOL,
            "call_accounting": "per-phase",
            "model": self.config.model,
            "effort": self.config.effort,
        }

    @property
    def failure_evidence(self) -> Mapping[str, Any]:
        return {
            "native_attempt_files": list(getattr(self, "_attempts", [])),
            "trace_clean": False,
            "exposure": dict(getattr(self, "_seen", {})),
        }

    def free_preflight(self) -> dict[str, Any]:
        config = self.config
        try:
            selected = subject(config.model, config.effort)
        except ValueError as exc:
            raise FatalCallError(str(exc)) from exc
        effort = config.effort
        if config.pass_env or binary_digest(config.codex) != selected.binary_sha256:
            raise FatalCallError("Claude trial requires the subject-specific immutable binary pin")
        with self.dirs.fresh() as (workspace, control):
            settings = control / "settings.json"
            write_owned(settings, canonical_json(policy(workspace, effort)).encode())
            sources = policy_sources_absent(config.home)
            outputs = []
            posture = [
                "--safe-mode",
                "--restricted",
                "--setting-sources",
                "",
                "--strict-mcp-config",
                "--mcp-config",
                '{"mcpServers":{}}',
                "--tools",
                "",
                "--permission-mode",
                "dontAsk",
                "--permission-prompts",
                "none",
                "--settings",
                str(settings),
            ]
            for argv in (
                [config.codex, "--version"],
                [config.codex, *posture, "--model", selected.model, *selected.effort_args, "auth", "status", "--json"],
            ):
                policy_sources_absent(config.home)
                value = self.process(
                    argv,
                    stdin=b"",
                    env=environment(config.home),
                    cwd=workspace,
                    timeout=60,
                    max_stdout=200_000,
                    max_stderr=STDERR_LIMIT,
                )
                policy_sources_absent(config.home)
                if value.failure or value.returncode != 0 or value.stderr.strip():
                    raise FatalCallError("Claude free preflight failed; no model call made")
                outputs.append(value.stdout)
            if outputs[0].decode().strip() != f"{selected.version} (Claude Code)":
                raise FatalCallError("Claude CLI version changed")
            prepaid, self.projects = prepaid_metadata(outputs[1])

        return {
            **runtime_options(config),
            "kind": "harness",
            "protocol": PROTOCOL,
            "phase_process_proof": PROCESS_PROOF,
            "harness": "claude-cli",
            "harness_version": selected.version,
            "service": SERVICE,
            "binary_path": config.codex,
            "home": str(config.home),
            "delivery": "native appended system sources; real user turns and UUID resume",
            "evidence": "CLI source/config/owned local prompt snapshot; no wire or stronger-host proof",
            "version": selected.version,
            "binary_sha256": selected.binary_sha256,
            "model": config.model,
            "effort": effort,
            "prepaid": prepaid,
            "flags": list(FLAGS),
            "sandbox_enforcement": "not_claimed",
            "tools": [],
            "managed_sources_absent": list(sources),
            "environment": environment(config.home),
            "policy": policy(workspace, effort),
            "environment_sha256": sha256_text(canonical_json(environment(config.home))),
            "events_relative_to_captures": WRAPPER_EVENT_LAYOUT,
        }

    def confirm_route(self, workspace: Path, settings: Path) -> dict[str, Any]:
        policy_sources_absent(self.config.home)
        posture = [
            "--safe-mode",
            "--restricted",
            "--setting-sources",
            "",
            "--strict-mcp-config",
            "--mcp-config",
            '{"mcpServers":{}}',
            "--tools",
            "",
            "--permission-mode",
            "dontAsk",
            "--permission-prompts",
            "none",
            "--settings",
            str(settings),
        ]
        result = self.process(
            [self.config.codex, *posture, "auth", "status", "--json"],
            stdin=b"",
            env=environment(self.config.home),
            cwd=workspace,
            timeout=60,
            max_stdout=200_000,
            max_stderr=STDERR_LIMIT,
        )
        policy_sources_absent(self.config.home)
        if result.failure or result.returncode or result.stderr.strip():
            raise FatalCallError("Claude prepaid route recheck failed; no next model call")
        clean, projects = prepaid_metadata(result.stdout)
        if clean != self.settings["prepaid"] or projects != self.projects:
            raise FatalCallError("Claude prepaid route or transcript namespace changed")
        return clean

    def prepare(self, settings: Mapping[str, Any], charge: Callable[[], None]) -> None:
        if settings.get("protocol") != PROTOCOL or self.projects is None or self._events_dir is None:
            raise FatalCallError("Claude session was not prepared")
        self.check_runtime(settings)
        self.settings = settings
        self.charge = charge
        self.settings_digest = sha256_text(canonical_json(settings))
        self.config_digest = config_digest(self.config)

    def check_runtime(self, settings: Mapping[str, Any]) -> None:
        try:
            validate_runtime(settings)
            if getattr(self, "config_digest", config_digest(self.config)) != config_digest(self.config):
                raise ValueError("caller configuration changed")
            if any(settings.get(key) != value for key, value in runtime_options(self.config).items()):
                raise ValueError("runtime options changed")
            for key, value in (
                ("binary_path", getattr(self.config, "codex", None)),
                ("home", str(getattr(self.config, "home", ""))),
                ("model", getattr(self.config, "model", None)),
                ("effort", getattr(self.config, "effort", None)),
            ):
                if key in settings and settings[key] != value:
                    raise ValueError("native launch identity changed")
            if getattr(self.config, "pass_env", ()):
                raise ValueError("native launch environment changed")
        except (AttributeError, KeyError, TypeError, ValueError, OverflowError) as exc:
            raise FatalCallError("Claude frozen process bounds changed") from exc

    def _reset_observation(self) -> None:
        self._attempts: list[str] = []
        self._seen: Counter[str] = Counter()

    def invoke(self, append: str, inputs: tuple[str, ...], ack: str | None, *, charge_each: bool = True) -> Reply:
        self._reset_observation()
        if self.charge is None or self._events_dir is None or self.projects is None:
            raise FatalCallError("Claude requires prepared, durable phase accounting")
        if sha256_text(canonical_json(environment(self.config.home))) != self.settings["environment_sha256"]:
            raise FatalCallError("Claude launch environment changed")
        selected = subject(self.config.model, self.config.effort)
        session = str(uuid4())
        actual: list[Message] = []
        traces: list[ToolEvent] = []
        phases = []
        usage: Counter[str] = Counter()
        types: Counter[str] = Counter()
        seconds = 0.0
        final = None
        before_final = ""
        first_snapshot = None
        first_facts = None
        first_state = None
        previous_context = None
        message_ids: set[str] = set()
        history: list[dict[str, Any]] = []
        previous_raw: bytes | None = None
        with self.dirs.fresh() as (workspace, control):
            instructions = control / "append.txt"
            settings = control / "settings.json"
            append_bytes = append.encode()
            policy_bytes = canonical_json(policy(workspace, self.config.effort)).encode()
            write_owned(instructions, append_bytes)
            write_owned(settings, policy_bytes)
            folder = re.sub("[^a-zA-Z0-9]", "-", str(workspace))
            if len(folder) > 200:
                raise FatalCallError("Claude fixture transcript path exceeds reviewed encoding")
            transcript = self.projects / folder / f"{session}.jsonl"
            for index, text in enumerate(inputs):
                self.check_runtime(self.settings)
                if (
                    read_owned(instructions) != append_bytes
                    or read_owned(settings) != policy_bytes
                    or binary_digest(self.config.codex) != selected.binary_sha256
                    or sha256_text(canonical_json(self.settings)) != self.settings_digest
                ):
                    raise FatalCallError("Claude frozen binary, instructions or settings changed")
                argv = [
                    self.config.codex,
                    *FLAGS,
                    "--model",
                    self.config.model,
                    *selected.effort_args,
                    "--settings",
                    str(settings),
                    "--append-system-prompt-file",
                    str(instructions),
                    *(["--resume", session] if index else ["--session-id", session]),
                ]
                if index and read_owned(transcript) != previous_raw:
                    raise FatalCallError("Claude prior transcript changed before resume; no next phase")
                route = self.confirm_route(workspace, settings)
                policy_sources_absent(self.config.home)
                if charge_each:
                    self.charge()
                stored = self._reserve()
                assert stored is not None
                self._attempts.append(stored)
                try:
                    result = self.charged_process(
                        argv,
                        stdin=text.encode(),
                        env=environment(self.config.home),
                        cwd=workspace,
                        timeout=self.config.timeout,
                        max_stdout=self.config.max_output_bytes,
                        max_stderr=STDERR_LIMIT,
                    )
                except OSError as exc:
                    raise FatalCallError("cannot start Claude native session") from exc
                self._persist_process(result, stored)
                artifact = f"{Path(stored).stem}.transcript.jsonl"
                raw = b""
                transcript_error = None
                try:
                    raw = read_owned(transcript)
                    write_owned(self._events_dir.parent / "transcripts" / artifact, raw)
                except (OSError, FatalCallError) as exc:
                    transcript_error = exc
                try:
                    parsed = parse(result.stdout, contract=selected.contract)
                except (TypeError, ValueError, AttributeError, RecursionError) as exc:
                    # Even a failed parser leaves raw output to inspect.
                    text_stdout = result.stdout.decode("utf-8", errors="replace")
                    events = Events(
                        unread=tuple(line for line in text_stdout.split("\n") if line),
                        inspection_refused=text_stdout.encode("utf-8") != result.stdout,
                    )
                    exposure = inspect_process_output(
                        events, result.stderr, self._terms, self._identity, transcript=raw
                    )
                    self._seen.update(exposure.seen)
                    self._supervise_process(
                        result,
                        disclosure_refused=bool(exposure.stop or (exposure.seen and self.config.stop_on_identity)),
                        local_failure="Claude stream parser refused retained evidence",
                    )
                    raise FatalCallError("Claude stream parsing failed; charged evidence retained") from exc
                exposure = inspect_process_output(
                    replace(parsed.events, unread=parsed.raw_rows),
                    result.stderr,
                    self._terms,
                    self._identity,
                    transcript=raw,
                )
                self._seen.update(exposure.seen)
                disclosure_refused = bool(exposure.stop or (exposure.seen and self.config.stop_on_identity))
                if disclosure_refused:
                    self._supervise_process(result, disclosure_refused=True)
                    self._stop_disclosure("Claude whole-stream disclosure stop")
                try:
                    self.check_runtime(self.settings)
                    policy_sources_absent(self.config.home)
                    if (
                        any(workspace.iterdir())
                        or read_owned(instructions) != append_bytes
                        or read_owned(settings) != policy_bytes
                        or binary_digest(self.config.codex) != selected.binary_sha256
                        or sha256_text(canonical_json(self.settings)) != self.settings_digest
                        or sha256_text(canonical_json(environment(self.config.home)))
                        != self.settings["environment_sha256"]
                    ):
                        raise FatalCallError("Claude read-only fixture or frozen inputs changed")
                except (FatalCallError, OSError, TypeError, ValueError):
                    self._supervise_process(result, local_failure="Claude frozen input verification failed")
                    raise
                self._supervise_process(result)
                category = attempt_failure(result)
                if (
                    result.failure is None
                    and category == "quota"
                    and (transcript_error is None or isinstance(transcript_error, FileNotFoundError))
                ):
                    raise QuotaReachedError("Claude reported a usage or rate limit")
                if transcript_error is not None:
                    raise FatalCallError("Claude own transcript unavailable; attempt retained") from transcript_error
                if category is not None:
                    raise FatalCallError("Claude phase failed or has incomplete bounded output")
                if message_ids.intersection(parsed.message_ids):
                    raise FatalCallError("Claude repeated an earlier phase message identity")
                message_ids.update(parsed.message_ids)
                facts = phase_facts(parsed, self.config.model, session, selected.effort)
                try:
                    snap = snapshot(raw, append)
                    history = prove_history(
                        raw, session, text, parsed, history, selected.effort, selected.version, selected.model
                    )
                    if parsed.init.get("cwd") != str(workspace):
                        raise ValueError("CLI init workspace differs from invocation")
                    context = native_context(raw, session, self.config.model, str(workspace), selected.version)
                    state = native_state(raw, session, self.config.model)
                except (OSError, ValueError, TypeError, AttributeError) as exc:
                    raise FatalCallError("Claude own transcript/snapshot cannot be proven") from exc
                if first_snapshot is not None and (snap != first_snapshot or facts != first_facts):
                    raise FatalCallError("Claude local system/tool/model context changed on resume")
                if first_state is not None:
                    try:
                        state_continuity(first_state, state)
                        if previous_context is None:
                            raise ValueError("earlier native context proof missing")
                        context_continuity(previous_context, context)
                    except ValueError as exc:
                        raise FatalCallError("Claude source-sensitive restored state changed") from exc
                first_snapshot, first_facts, first_state = snap, facts, state
                previous_context = context
                if index == 0 and ack is not None and not acknowledged(parsed.events.messages, ack):
                    raise FatalCallError("Claude requires one exact load acknowledgement message")
                actual.append(Message("user", text))
                last = index == len(inputs) - 1
                if last:
                    before_final = prompt_digest(actual)
                actual.extend(Message("assistant", message) for message in parsed.events.messages)
                traces.extend(ToolEvent(ev.tool, ev.args, ev.turn if last else -1) for ev in parsed.events.trace())
                usage.update(parsed.events.usage)
                types.update(parsed.events.types)
                seconds += result.seconds
                phases.append(
                    {
                        "phase": "load" if index == 0 and ack else "case" if last else "delegation",
                        "user_text": text,
                        "session_id": session,
                        "events_file": stored,
                        "events_sha256": sha256_text(result.stdout.decode()),
                        "events_jsonl": result.stdout.decode(),
                        **phase_process_binding(result),
                        "transcript_file": artifact,
                        "transcript_sha256": sha256_text(raw.decode()),
                        "transcript_jsonl": raw.decode(),
                        "snapshot": snap,
                        "native_context": context,
                        "native_state": state,
                        "history": history,
                        "facts": facts,
                        "prepaid": route,
                        "append_sha256": sha256_text(append),
                        "policy": json.loads(policy_bytes),
                        "policy_sha256": sha256_text(policy_bytes.decode()),
                    }
                )
                if self.supervision is not None:
                    self.supervision.complete(phases[-1], last)
                previous_raw = raw
                final = parsed.events
        assert final is not None
        proof = {
            "protocol": PROTOCOL,
            "settings_digest": self.settings_digest,
            "append": append,
            "append_sha256": sha256_text(append),
            "phases": phases,
        }
        return Reply(
            "\n".join(final.messages),
            "end_turn",
            self.config.model,
            dict(usage),
            {
                "events_file": phases[-1]["events_file"],
                "prompt_digest": before_final,
                "thread_id": session,
                "session_proof": proof,
                "harness_seconds": seconds,
                "tool_calls": sum(
                    len(parse(p["events_jsonl"].encode(), contract=selected.contract).events.tools) for p in phases
                ),
                "event_types": dict(types),
                "exposure": dict(self._seen),
                "model_returned": self.config.model,
            },
            final.messages,
            tuple(traces),
            True,
            OBSERVABILITY_TEXT,
            {},
            {},
            tuple(actual),
        )

    def send(self, prompt: str) -> Reply:
        # Existing wrapper reserves the one canary call before invoking send.
        return self.invoke(SEPARATOR, (prompt,), None, charge_each=False)

    def __call__(self, system: str, messages: Sequence[Message]) -> Reply:
        self._reset_observation()
        if self.supervision is not None:
            self.supervision.begin(system, messages)
        host, inputs = user_inputs(messages)
        ack = next((m.text for m in messages if m.role == "assistant"), "")
        if not ack:
            raise FatalCallError("Claude authority case requires real load admission")
        append = SEPARATOR + system + (HOST_SEPARATOR + host if host else "")
        reply = self.invoke(append, inputs, ack)
        proof = dict(reply.extra["session_proof"])
        proof.update(packet_sha256=sha256_text(system), host_text=host, host_sha256=sha256_text(host))
        return replace(reply, extra={**reply.extra, "session_proof": proof})


def config_digest(config: Any) -> str:
    """Bind all caller fields without instantiating or reading a historical binary."""
    return sha256_text(json.dumps(vars(config), default=os.fspath, sort_keys=True, allow_nan=False))


def runtime_options(config: Any) -> dict[str, Any]:
    value = {
        "timeout": config.timeout,
        "max_output_bytes": config.max_output_bytes,
        "stderr_limit": STDERR_LIMIT,
        "stop_on_identity": config.stop_on_identity,
    }
    validate_runtime(value)
    return value


def validate_runtime(value: Mapping[str, Any]) -> None:
    timeout = value.get("timeout")
    try:
        valid_timeout = timeout is not None and type(timeout) in (int, float) and math.isfinite(timeout) and timeout > 0
    except OverflowError:
        valid_timeout = False
    if not valid_timeout:
        raise ValueError("invalid frozen timeout")
    for field in ("max_output_bytes", "stderr_limit"):
        if type(value.get(field)) is not int or value[field] <= 0:
            raise ValueError("invalid frozen output bound")
    if value["stderr_limit"] != STDERR_LIMIT or type(value.get("stop_on_identity")) is not bool:
        raise ValueError("invalid frozen stderr/identity policy")


def validate_endpoint(endpoint: Mapping[str, Any], model: str) -> None:
    validate_runtime(endpoint)
    selected = subject(model, endpoint.get("effort", ""))
    expected = {
        "protocol": PROTOCOL,
        "harness": "claude-cli",
        "harness_version": selected.version,
        "service": SERVICE,
        "version": selected.version,
        "binary_sha256": selected.binary_sha256,
        "model": model,
        "effort": selected.effort,
        "flags": list(FLAGS),
        "sandbox_enforcement": "not_claimed",
        "tools": [],
        "events_relative_to_captures": WRAPPER_EVENT_LAYOUT,
    }
    if model not in MODELS or any(endpoint.get(key) != value for key, value in expected.items()):
        raise ValueError("frozen Claude endpoint contract changed")
    for field in ("binary_path", "home"):
        value = endpoint.get(field)
        if not isinstance(value, str) or not value or not Path(value).is_absolute():
            raise ValueError("frozen native path is not an absolute string")
    validate_policy(endpoint.get("policy"), selected.effort)
    env = endpoint["environment"]
    if (
        not isinstance(env, dict)
        or set(env) != {"HOME", "USER", "LOGNAME", "PATH", "NO_COLOR", "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC"}
        or env["HOME"] != endpoint["home"]
        or env["USER"] != env["LOGNAME"]
        or env["PATH"] != "/usr/bin:/bin:/usr/sbin:/sbin"
        or env["NO_COLOR"] != "1"
        or env["CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC"] != "1"
        or not isinstance(env["USER"], str)
        or not env["USER"]
    ):
        raise ValueError("frozen environment contract changed")
    if sha256_text(canonical_json(env)) != endpoint["environment_sha256"]:
        raise ValueError("environment digest changed")
    sources = [str(path) for path in policy_source_paths(Path(endpoint["home"]), env["USER"])]
    if endpoint["managed_sources_absent"] != sources:
        raise ValueError("policy-source proof contract changed")
    if (
        not isinstance(endpoint.get("prepaid"), dict)
        or endpoint["prepaid"].get("loggedIn") is not True
        or endpoint.get("prepaid")
        != {"loggedIn": True, "authMethod": "claude.ai", "apiProvider": "firstParty", "subscriptionType": "max"}
    ):
        raise ValueError("prepaid contract changed")


def validate_capture(capture: Capture, logical: Sequence[Message]) -> str | None:
    try:
        host, inputs = user_inputs(logical)
        endpoint = capture.binding["endpoint"]
        proof = capture.binding["session_proof"]
        if (
            capture.stop_reason != "end_turn"
            or capture.binding.get("model_returned") != capture.binding["model_requested"]
        ):
            raise ValueError("capture stop/model identity changed")
        if (
            proof["protocol"] != PROTOCOL
            or endpoint["protocol"] != PROTOCOL
            or proof["settings_digest"] != sha256_text(canonical_json(endpoint))
        ):
            raise ValueError("protocol or settings changed")
        append = proof["append"]
        packet_part = append.removeprefix(SEPARATOR)
        if not append.startswith(SEPARATOR) or proof["append_sha256"] != sha256_text(append):
            raise ValueError("append changed")
        if host:
            suffix = HOST_SEPARATOR + host
            if not packet_part.endswith(suffix):
                raise ValueError("native host source changed")
            packet_part = packet_part[: -len(suffix)]
        if (
            sha256_text(packet_part) != capture.binding["packet_digest"]
            or proof["packet_sha256"] != capture.binding["packet_digest"]
            or proof["host_text"] != host
            or proof["host_sha256"] != sha256_text(host)
        ):
            raise ValueError("packet/host source changed")
        phases = proof["phases"]
        if len(phases) != len(inputs):
            raise ValueError("missing real phase")
        actual = []
        usage: Counter[str] = Counter()
        sessions = set()
        files = set()
        snap = None
        facts = None
        previous_state = None
        previous_context = None
        final = None
        before_final = ""
        message_ids: set[str] = set()
        history: list[dict[str, Any]] = []
        ack = next(m.text for m in logical if m.role == "assistant")
        validate_endpoint(endpoint, capture.binding["model_requested"])
        selected = subject(capture.binding["model_requested"], endpoint["effort"])
        options = capture.binding.get("options", selected.options if selected.version == VERSION else None)
        if options != selected.options:
            raise ValueError("capture requested controls differ from endpoint")
        for index, (phase, text) in enumerate(zip(phases, inputs, strict=True)):
            last = index == len(inputs) - 1
            if (
                phase["phase"] != ("load" if index == 0 else "case" if last else "delegation")
                or phase["user_text"] != text
            ):
                raise ValueError("phase input/order changed")
            name = phase["events_file"]
            if not attempt_event_name(name) or name in files:
                raise ValueError("missing or duplicate durable attempt")
            files.add(name)
            if phase["prepaid"] != endpoint["prepaid"]:
                raise ValueError("prepaid route proof changed")
            raw = phase["events_jsonl"]
            transcript = phase["transcript_jsonl"]
            if sha256_text(raw) != phase["events_sha256"] or sha256_text(transcript) != phase["transcript_sha256"]:
                raise ValueError("phase evidence changed")
            parsed = parse(raw.encode(), contract=selected.contract)
            session = phase["session_id"]
            sessions.add(session)
            if message_ids.intersection(parsed.message_ids):
                raise ValueError("phase assistant identity replayed")
            message_ids.update(parsed.message_ids)
            current = phase_facts(parsed, capture.binding["model_requested"], session, selected.effort)
            current_snapshot = snapshot(transcript.encode(), append)
            history = prove_history(
                transcript.encode(), session, text, parsed, history, selected.effort, selected.version, selected.model
            )
            context = native_context(
                transcript.encode(), session, capture.binding["model_requested"], parsed.init["cwd"], selected.version
            )
            if phase["native_context"] != context:
                raise ValueError("native rendered context proof changed")
            if previous_context is not None:
                context_continuity(previous_context, context)
            previous_context = context
            state = native_state(transcript.encode(), session, capture.binding["model_requested"])
            if phase["native_state"] != state:
                raise ValueError("source-sensitive native state proof changed")
            if previous_state is not None:
                state_continuity(previous_state, state)
            previous_state = state
            if phase["history"] != history:
                raise ValueError("persisted history proof changed")
            validate_policy(phase["policy"], selected.effort)
            if phase["policy_sha256"] != sha256_text(canonical_json(phase["policy"])) or phase[
                "append_sha256"
            ] != sha256_text(append):
                raise ValueError("frozen phase policy or append changed")
            if (
                phase["facts"] != current
                or phase["snapshot"] != current_snapshot
                or (snap is not None and (snap != current_snapshot or facts != current))
            ):
                raise ValueError("system/tool/model context changed")
            snap, facts = current_snapshot, current
            if index == 0 and not acknowledged(parsed.events.messages, ack):
                raise ValueError("actual ACK differs")
            actual.append(Message("user", text))
            if last:
                before_final = prompt_digest(actual)
            actual.extend(Message("assistant", x) for x in parsed.events.messages)
            usage.update(parsed.events.usage)
            final = parsed.events
        if (
            sessions != {capture.binding["thread_id"]}
            or tuple(actual) != capture.messages
            or before_final != capture.binding["prompt_digest"]
        ):
            raise ValueError("actual turns/session changed")
        if (
            final is None
            or final.messages != capture.replies
            or capture.trace
            or not capture.trace_complete
            or capture.observability != OBSERVABILITY_TEXT
            or dict(usage) != capture.usage
        ):
            raise ValueError("reply/trace/usage changed")
    except (OSError, KeyError, TypeError, ValueError, AttributeError, StopIteration, FatalCallError) as exc:
        return f"invalid Claude native session proof: {exc}"
    return None


def validate_artifacts(capture: Capture, directory: Path) -> str | None:
    try:
        if capture.binding["endpoint"]["events_relative_to_captures"] != WRAPPER_EVENT_LAYOUT:
            raise ValueError("unknown layout")
        root = directory.parents[2] / "events"
        transcripts = root.parent / "transcripts"
        if transcripts.is_symlink() or not transcripts.is_dir():
            raise ValueError("missing transcript directory")
        if root.is_symlink() or not root.is_dir():
            raise ValueError("missing event directory")
        for phase in capture.binding["session_proof"]["phases"]:
            name = phase["events_file"]
            if not attempt_event_name(name):
                raise ValueError("invalid attempt name")
            if phase["transcript_file"] != name[:-6] + ".transcript.jsonl":
                raise ValueError("invalid transcript name")
            raw = read_owned(root / name)
            if (
                raw != phase["events_jsonl"].encode()
                or read_owned(root.parent / "transcripts" / phase["transcript_file"])
                != phase["transcript_jsonl"].encode()
            ):
                raise ValueError("durable phase bytes changed")
            verify_phase_process(root / name, phase, len(raw), STDERR_LIMIT, process_proof_version(capture.binding))
    except (OSError, KeyError, TypeError, ValueError, AttributeError, FatalCallError) as exc:
        return f"invalid Claude native artifacts: {exc}"
    return None
