"""The harness runner (RFC section 12, mode 3): a trial through Codex CLI, isolated from everything but the packet.

Codex CLI is an agent, not a model endpoint. It reads instruction files, skills, memory and plugins from the user's
home, ships its own system prompt and tool schemas, and runs commands. A trial needs the opposite: a model that sees the
packet and the harness's own fixed context and nothing else, in a place where nothing it runs can reach a file, a
network or a credential. This module builds that run:

- a Codex home of the trial's own: the operator logs in there once, and the runner never reads, copies or moves what
  login stores (condition C2);
- a minimal environment, an empty `HOME`, no user configuration, no project documents, no skills, no hooks, no plugins;
- a fresh empty workspace for every call, a permission profile that extends the read-only profile and denies the user's
  files, the temporary directories and the network, and a check after every call that nothing was written;
- the packet and the conversation as one user turn on standard input, the way a person would paste them;
- the harness's own JSON event stream as the record of what the model did, never the model's account of it.

The profile is passed on the command line, so the exact isolation of every run is in its binding and no file is written
into the Codex home. `--strict-config` makes the harness refuse a setting it does not know instead of ignoring it.
"""

from __future__ import annotations

import getpass
import json
import math
import os
import re
import shutil
import socket
import sys
import tempfile
from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any, NoReturn

from ..errors import Issue, KitError
from ..lint import CREDENTIALS
from .binding import sha256_text
from .capture import HOST_ROLE, OBSERVABILITY_TOOLS, Message, raw_interpretation, smoke_canary_reservation
from .codex_events import TOOL_SHELL, Events, failure_kind, parse_events
from .native_session import PROCESS_PROOF, phase_process_binding
from .process import FAIL_STDERR_LIMIT, FAIL_STDOUT_LIMIT, FAIL_TIMEOUT, ProcessResult, process_metadata, run_bounded
from .prompts import transcript
from .runner import (
    CallError,
    FatalCallError,
    QuotaReachedError,
    Reply,
    SharedSafetyError,
    clean_error,
    harness_reservation,
)

Process = Callable[..., ProcessResult]

HARNESS = "codex-cli"
PROFILE = "sapho_trial"
SERVICE = "OpenAI, the service behind Codex CLI"
SERVICE_ID = "openai-codex"
DELIVERY = "user turn inside codex exec"
FRAMING = "the packet, a line of three hyphens, then the conversation (earlier turns as a transcript)"
SEPARATOR = "---"
# The login lives in a file of the trial's own Codex home, not in the user's keychain: the harness then finds it with an
# empty HOME, and no keychain prompt or shared entry is involved.
STORE_OVERRIDE = 'cli_auth_credentials_store="file"'
SANDBOX_NOTE = (
    "a fresh empty workspace for every call; the permission profile extends :read-only, denies the user's files and "
    "the temporary directories, and leaves the commands no network; web search is off"
)
FIXED_FLAGS = (
    "--json",
    "--ephemeral",
    "--skip-git-repo-check",
    "--ignore-user-config",
    "--ignore-rules",
    "--strict-config",
)
DEFAULT_TIMEOUT_SECONDS = 300.0
DEFAULT_MAX_OUTPUT_BYTES = 8_000_000
STDERR_LIMIT = 200_000
SHORT_TIMEOUT_SECONDS = 60.0
DEFAULT_PATH = "/usr/bin:/bin:/usr/sbin:/sbin"
DENY_PATHS = {
    # Where a user's files, other programs' data and this machine's own state live. A command that prints something
    # sends it to the service, so what a trial's commands have no reason to read is closed (a read-only sandbox does not
    # close it). The system directories commands run from stay readable.
    "darwin": (
        "/Applications",
        "/Library/Application Support",
        "/Library/Preferences",
        "/Users",
        "/Volumes",
        "/opt",
        "/private/etc/hosts",
        "/private/tmp",
        "/private/var/db",
        "/private/var/folders",
        "/private/var/log",
        "/private/var/tmp",
        "/usr/local",
    ),
    "linux": ("/home", "/root", "/mnt", "/media", "/tmp", "/var/tmp"),
}
# Features that add tools or context a trial must not have. The shell stays: it is the action the trace records.
DEFAULT_DISABLED_FEATURES = (
    "apps",
    "browser_use",
    "browser_use_external",
    "browser_use_full_cdp_access",
    "computer_use",
    "goals",
    "hooks",
    "image_generation",
    "in_app_browser",
    "multi_agent",
    "plugin_sharing",
    "plugins",
    "remote_plugin",
    "shell_snapshot",
    "skill_mcp_dependency_install",
    "skill_search",
    "sleep_tool",
    "tool_suggest",
    "view_image",
)
# Settings the runner makes itself; an option must not change them.
RESERVED_KEYS = frozenset(
    {
        "model",
        "model_reasoning_effort",
        "model_provider",
        "model_instructions_file",
        "base_instructions",
        "instructions",
        "developer_instructions",
        "model_catalog",
        "model_catalog_json",
        "cli_auth_credentials_store",
        "model_providers",
        "openai_base_url",
        "chatgpt_base_url",
        "default_permissions",
        "permissions",
        "sandbox_mode",
        "approval_policy",
        "web_search",
        "skills",
        "project_doc_max_bytes",
        "shell_environment_policy",
        "features",
        "profile",
    }
)
SECRET_NAME = re.compile(r"(?i)(key|token|secret|passw|credential|auth)")
HOME_FILES = ("AGENTS.md", "AGENTS.override.md", "config.toml")
SAFE_WORD = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
SAFE_PATH = re.compile(r"/[A-Za-z0-9._/ -]*")
SAFE_KEY = re.compile(r"[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)*")
SAFE_ENV = re.compile(r"[A-Z_][A-Z0-9_]*")
MODEL_BANNER = re.compile(r"(?im)^\s*model:\s*(\S+)\s*$")
EMAIL = re.compile(r"\S+@\S+")
ATTEMPT_EVENT_FILE = re.compile(r"[0-9]+\.jsonl")


def attempt_event_name(name: object) -> bool:
    """A numbered attempt event file; ASCII digits only, so `int()` and the reservation glob agree."""
    return isinstance(name, str) and ATTEMPT_EVENT_FILE.fullmatch(name) is not None


def default_deny_paths() -> tuple[str, ...]:
    """The paths a command must not read, by platform. Other platforms have none: the operator names them."""
    return DENY_PATHS.get(
        "darwin" if sys.platform == "darwin" else "linux" if sys.platform.startswith("linux") else "", ()
    )


def resolve_codex(name: str | None = None) -> str:
    """The absolute path of the Codex executable, or `KitError`."""
    found = shutil.which(name or "codex")
    if found is None:
        raise KitError([Issue("codex", "no-codex", f"cannot find the Codex executable {name or 'codex'!r} on PATH")])
    return str(Path(found).resolve())


def toml_value(value: object) -> str:
    """A value as TOML text for a `-c` override: strings, booleans, integers, lists and inline tables."""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, str):
        return json.dumps(value)
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(toml_value(item) for item in value) + "]"
    if isinstance(value, Mapping):
        return "{" + ",".join(f"{json.dumps(str(key))}={toml_value(item)}" for key, item in value.items()) + "}"
    raise TypeError(f"cannot write {type(value).__name__} as TOML")


class FrozenOptions(dict[str, Any]):
    """A read-only options table that still serializes as a JSON object."""

    def _refuse(self, *_args: Any, **_kwargs: Any) -> None:
        raise TypeError("harness options are read-only")

    __setitem__ = __delitem__ = __ior__ = clear = pop = popitem = setdefault = update = _refuse  # type: ignore[assignment]


def freeze_option(value: Any) -> Any:
    """A deep, read-only copy of a validated option value."""
    if isinstance(value, Mapping):
        return FrozenOptions({str(key): freeze_option(item) for key, item in value.items()})
    if isinstance(value, (list, tuple)):
        return tuple(freeze_option(item) for item in value)
    return value


@dataclass(frozen=True)
class HarnessConfig:
    """What a harness run is allowed to do and how it is isolated. The opt-in is part of the configuration."""

    codex: str
    home: Path
    model: str
    effort: str
    timeout: float = DEFAULT_TIMEOUT_SECONDS
    max_output_bytes: int = DEFAULT_MAX_OUTPUT_BYTES
    deny_paths: tuple[str, ...] = field(default_factory=default_deny_paths)
    disable_features: tuple[str, ...] = DEFAULT_DISABLED_FEATURES
    pass_env: tuple[str, ...] = ()
    scratch: Path | None = None
    options: Mapping[str, Any] = field(default_factory=dict)
    stop_on_identity: bool = False
    catalog_snapshot: Path | None = None
    catalog_sha256: str = ""

    def __post_init__(self) -> None:
        issues: list[Issue] = []

        def bad(where: str, message: str) -> None:
            issues.append(Issue(where, "bad-value", message))

        if not Path(self.codex).is_file() or not os.access(self.codex, os.X_OK):
            bad("codex", f"{self.codex} is not an executable file")
        if not self.home.is_dir():
            bad("codex-home", f"{self.home} is not a directory: create it and log in there first")
        else:
            if self.home.resolve() == (Path.home() / ".codex").resolve():
                bad("codex-home", "the trial needs a Codex home of its own, not the one the user works in")
            held = [name for name in HOME_FILES if (self.home / name).exists()]
            if held:
                bad("codex-home", f"{self.home} holds {', '.join(held)}, which a trial must not read: remove it")
        for where, word in (("model", self.model), ("effort", self.effort)):
            if not SAFE_WORD.fullmatch(word):
                bad(where, f"{word!r} is not a model or effort name")
        if not math.isfinite(self.timeout) or self.timeout <= 0 or self.max_output_bytes < 1000:
            bad("options", "timeout must be positive and max_output_bytes at least 1000")
        if not self.deny_paths:
            bad("deny-path", "this platform has no default list of paths to deny: name them with --deny-path")
        for path in self.deny_paths:
            parts = path.split("/")[1:]
            if (
                not SAFE_PATH.fullmatch(path)
                or {".", ".."} & set(parts)
                or "" in parts[:-1]
                or (path != "/" and not parts[-1])
                or any(part != part.strip() for part in parts)
            ):
                bad("deny-path", f"{path!r} is not a plain absolute path")
        for feature in self.disable_features:
            if not re.fullmatch(r"[a-z][a-z0-9_]*", feature):
                bad("feature", f"{feature!r} is not a feature name")
        for name in self.pass_env:
            if (
                not SAFE_ENV.fullmatch(name)
                or SECRET_NAME.search(name)
                or name in {"HOME", "CODEX_HOME", "PATH", "TMPDIR"}
            ):
                bad("pass-env", f"{name!r} cannot be passed to the harness: credentials and its own paths never are")
        for key, value in self.options.items():
            if not SAFE_KEY.fullmatch(key) or key.split(".")[0] in RESERVED_KEYS:
                bad("option", f"{key!r} is not a setting the runner may add")
            try:
                toml_value(value)
            except (TypeError, RecursionError):
                bad("option", f"{key!r} needs a string, boolean, integer, list or table value")
        if bool(self.catalog_snapshot) != bool(self.catalog_sha256):
            bad("catalog-snapshot", "catalog snapshot and SHA-256 must be supplied together")
        if self.catalog_sha256 and not re.fullmatch(r"[a-f0-9]{64}", self.catalog_sha256):
            bad("catalog-sha256", "expected a lowercase SHA-256 digest")
        if issues:
            raise KitError(issues)
        object.__setattr__(self, "options", freeze_option(self.options))

    @property
    def table(self) -> dict[str, Any]:
        """The permission profile as the table passed to the harness."""
        filesystem: dict[str, Any] = {path: "deny" for path in self.deny_paths}
        filesystem[":workspace_roots"] = {".": "read"}
        return {
            PROFILE: {
                "description": "sapho trial: read-only, no network, the user's files and temporary directories denied",
                "extends": ":read-only",
                "filesystem": filesystem,
            }
        }

    def overrides(self) -> list[str]:
        """Every `-c` setting, in the order they are passed. The same list is recorded in the binding."""
        items = [
            f"model_reasoning_effort={toml_value(self.effort)}",
            'model_provider="openai"',
            f"default_permissions={toml_value(PROFILE)}",
            f"permissions={toml_value(self.table)}",
            'approval_policy="never"',
            STORE_OVERRIDE,
            'web_search="disabled"',
            "skills.bundled.enabled=false",
            "project_doc_max_bytes=0",
            'shell_environment_policy.inherit="core"',
        ]
        if self.catalog_snapshot is not None:
            items.append(f"model_catalog_json={toml_value(str(self.catalog_snapshot.absolute()))}")
        items += [f"{key}={toml_value(value)}" for key, value in sorted(self.options.items())]
        return items

    def settings(
        self, *, version: str, login: str, catalog: Mapping[str, Any], harness_input: Mapping[str, Any]
    ) -> dict[str, Any]:
        """What the binding records about the harness: everything that decides what the model saw and could do."""
        return {
            "kind": "harness",
            "harness": HARNESS,
            "harness_version": version,
            "service": SERVICE,
            "model": self.model,
            "effort": self.effort,
            "delivery": DELIVERY,
            "framing": FRAMING,
            "isolation": SANDBOX_NOTE,
            "flags": list(FIXED_FLAGS),
            "overrides": self.overrides(),
            "disabled_features": list(self.disable_features),
            "passed_environment": sorted(self.pass_env),
            "stop_on_identity": self.stop_on_identity,
            "login": login,
            "catalog": dict(catalog),
            "harness_input": dict(harness_input),
            # Each retained transcript reply binds its process metadata and stderr digests; replay requires both.
            "phase_process_proof": PROCESS_PROOF,
            **({"catalog_input_sha256": self.catalog_sha256} if self.catalog_snapshot is not None else {}),
        }


def child_env(config: HarnessConfig, home: Path, source: Mapping[str, str] | None = None) -> dict[str, str]:
    """The whole environment of the harness: a fixed path, an empty home, the trial's Codex home and what the operator
    named. Nothing else is inherited, so no key or token of the caller reaches the harness or the commands it runs."""
    env = {
        "PATH": DEFAULT_PATH,
        "HOME": str(home),
        "CODEX_HOME": str(config.home),
        "TMPDIR": str(home / "tmp"),
        "TERM": "dumb",
        "NO_COLOR": "1",
    }
    given = os.environ if source is None else source
    for name in config.pass_env:
        if name in given:
            env[name] = given[name]
    return env


def exec_command(config: HarnessConfig, workspace: Path) -> list[str]:
    command = [config.codex, "exec", *FIXED_FLAGS, "-C", str(workspace), "-m", config.model]
    for override in config.overrides():
        command += ["-c", override]
    for feature in config.disable_features:
        command += ["--disable", feature]
    return [*command, "-"]


def build_prompt(system: str, messages: Sequence[Message]) -> str:
    """The one user turn: the packet, a separator, then the conversation. Earlier turns become a transcript, because
    `codex exec` takes one prompt and cannot be given an assistant turn."""
    if any(message.role == HOST_ROLE for message in messages):
        raise CallError("a host instruction cannot be delivered through codex exec")
    body = messages[0].text if len(messages) == 1 else transcript(messages)
    return f"{system.rstrip()}\n\n{SEPARATOR}\n\n{body}"


class CallDirs:
    """The empty directories of a run: a workspace and a home, at the same paths for every call of a run.

    The workspace path is part of what the model sees first, so a stable path keeps the start of every prompt the same.
    Both directories are emptied before a call and removed when the run ends."""

    def __init__(self, scratch: Path | None) -> None:
        self.root = Path(tempfile.mkdtemp(prefix="sapho-codex-", dir=scratch)).resolve()
        self.workspace = self.root / "work"
        self.home = self.root / "home"

    @contextmanager
    def fresh(self) -> Iterator[tuple[Path, Path]]:
        for path in (self.workspace, self.home):
            shutil.rmtree(path, ignore_errors=True)
            path.mkdir()
        (self.home / "tmp").mkdir()
        yield self.workspace, self.home

    def close(self) -> None:
        shutil.rmtree(self.root, ignore_errors=True)


def short_run(
    config: HarnessConfig,
    dirs: CallDirs,
    args: Sequence[str],
    process: Process,
    *,
    timeout: float = SHORT_TIMEOUT_SECONDS,
) -> ProcessResult:
    """Run `codex <args>` for a question that needs no model: the version, the login status, the model catalog."""
    with dirs.fresh() as (workspace, home):
        return process(
            [config.codex, *args],
            stdin=b"",
            env=child_env(config, home),
            cwd=workspace,
            timeout=timeout,
            max_stdout=config.max_output_bytes,
            max_stderr=STDERR_LIMIT,
        )


def _text(result: ProcessResult) -> str:
    return (result.stdout + b"\n" + result.stderr).decode("utf-8", errors="replace")


def codex_version(config: HarnessConfig, dirs: CallDirs, process: Process = run_bounded) -> str:
    result = short_run(config, dirs, ["--version"], process)
    line = result.stdout.decode("utf-8", errors="replace").strip().splitlines()
    if result.returncode != 0 or not line:
        raise KitError([Issue("codex", "no-version", f"codex --version failed: {clean_error(_text(result))}")])
    return line[0].strip()


def login_status(config: HarnessConfig, dirs: CallDirs, process: Process = run_bounded) -> str:
    """The first line `codex login status` prints, or `KitError` saying how to log in. The harness reads its own
    credentials; this module only asks it whether they are there."""
    result = short_run(config, dirs, ["login", "status", "-c", STORE_OVERRIDE], process)
    if result.returncode != 0 and "not logged in" not in _text(result).lower():
        detail = clean_error(_text(result))
        raise KitError([Issue("codex", "no-login-status", f"codex login status failed: {detail}")])
    if result.returncode != 0:
        raise KitError(
            [
                Issue(
                    "codex",
                    "not-logged-in",
                    f"Codex is not logged in at {config.home}; in your own terminal run: "
                    f"CODEX_HOME={config.home} codex login -c '{STORE_OVERRIDE}'",
                )
            ]
        )
    lines = [line for line in _text(result).splitlines() if line.strip()]
    return EMAIL.sub("[address]", lines[0].strip())[:120] if lines else "logged in"


def catalog_snapshot_text(config: HarnessConfig) -> str:
    """Read public model metadata; an explicit pin never falls back to the live cache."""
    path = config.catalog_snapshot or config.home / "models_cache.json"
    try:
        if config.catalog_snapshot is not None:
            if path.is_symlink() or not path.is_file():
                raise ValueError("snapshot is not a regular non-symlink file")
        text = (
            path.read_bytes().decode("utf-8")
            if config.catalog_snapshot is not None
            else path.read_text(encoding="utf-8")
        )
        if config.catalog_snapshot is not None and sha256_text(text) != config.catalog_sha256:
            raise ValueError("snapshot SHA-256 differs")
        models = json.loads(text)["models"]
        if config.catalog_snapshot is not None:
            if not isinstance(models, list) or not models:
                raise ValueError("models must be a nonempty list")
            slugs = [m.get("slug") for m in models if isinstance(m, dict)]
            if len(slugs) != len(models) or any(not isinstance(s, str) or not s for s in slugs):
                raise ValueError("every model must have a slug")
            if len(set(slugs)) != len(slugs):
                raise ValueError("duplicate model slug")
        from .binding import canonical_json

        return canonical_json({"models": models})
    except (OSError, UnicodeError, ValueError, KeyError, TypeError) as exc:
        raise KitError([Issue("catalog-snapshot", "invalid-catalog", str(exc))]) from exc


def model_entry(config: HarnessConfig, dirs: CallDirs, process: Process = run_bounded) -> tuple[dict[str, Any], str]:
    """The harness's own catalog entry for the model under trial and the system prompt it ships for it, or `KitError`
    naming what is missing."""
    pinned = catalog_snapshot_text(config) if config.catalog_snapshot is not None else None
    args = ["debug", "models", "-c", STORE_OVERRIDE]
    if config.catalog_snapshot is not None:
        args += ["-c", f"model_catalog_json={toml_value(str(config.catalog_snapshot.absolute()))}"]
    result = short_run(config, dirs, args, process, timeout=120.0)
    try:
        models = json.loads(result.stdout)["models"]
        if pinned is not None:
            from .binding import canonical_json

            if canonical_json({"models": models}) != pinned or catalog_snapshot_text(config) != pinned:
                raise ValueError("Codex did not use the pinned catalog or the snapshot changed")
        entries = {str(entry["slug"]): entry for entry in models}
    except (ValueError, KeyError, TypeError) as exc:
        raise KitError(
            [Issue("codex", "no-catalog", f"codex debug models gave no model catalog ({type(exc).__name__})")]
        ) from exc
    entry = entries.get(config.model)
    if entry is None:
        listed = sorted(slug for slug, e in entries.items() if isinstance(e, dict) and e.get("visibility") == "list")
        raise KitError(
            [
                Issue(
                    "codex",
                    "unknown-model",
                    f"the harness does not list the model {config.model!r}; it lists: {', '.join(listed) or 'nothing'}",
                )
            ]
        )
    levels = [
        str(level.get("effort")) for level in entry.get("supported_reasoning_levels", []) if isinstance(level, dict)
    ]
    if config.effort not in levels:
        raise KitError(
            [
                Issue(
                    "codex",
                    "unknown-effort",
                    f"{config.model} supports the efforts {', '.join(levels) or 'none'}, not {config.effort!r}",
                )
            ]
        )
    instructions = str(entry.get("base_instructions", ""))
    return {
        "slug": config.model,
        "display_name": entry.get("display_name"),
        "context_window": entry.get("context_window"),
        "efforts": levels,
        "default_effort": entry.get("default_reasoning_level"),
        "tool_mode": entry.get("tool_mode"),
        "shell_type": entry.get("shell_type"),
        "base_instructions_chars": len(instructions),
        "base_instructions_sha256": sha256_text(instructions),
    }, instructions


MIN_NAME = 4
MIN_USER = 3


def machine_identity() -> dict[str, tuple[str, ...]]:
    """The names that say whose machine this is: its host name, the user's name and the user's home directory. They are
    looked for in what commands print and are never written anywhere: only how often each kind was seen is recorded."""
    host = socket.gethostname()
    try:
        user = getpass.getuser()
    except (KeyError, OSError):
        user = ""
    names = {
        "host": tuple(sorted({n for n in (host, host.split(".")[0]) if len(n) >= MIN_NAME})),
        "user": (user,) if len(user) >= MIN_USER else (),
        "home": (str(Path.home()),) if len(str(Path.home())) > 1 else (),
    }
    return {kind: found for kind, found in names.items() if found}


@dataclass(frozen=True)
class Exposure:
    """What a call's commands showed the service. `stop` holds the reasons that end the run: a name from the deny list
    or a credential-like string in a command or in what it printed. `seen` counts, per kind, the machine's own names
    that commands printed; it stops the run only when the configuration says so, because a shell prints the user's
    name for `ls -l` and the host name for `uname -a`, and a model cannot be given a shell without that."""

    stop: tuple[str, ...] = ()
    seen: Mapping[str, int] = field(default_factory=dict)


def _unread_disclosure_text(raw: str) -> str | None:
    """Inspect every pair's strings completely, or return None to refuse the call."""
    try:
        # Only strings are inspected here; integer conversion must not hide them.
        pending = [json.loads(raw, object_pairs_hook=tuple, parse_int=lambda _value: None)]
        parts = [raw]
        while pending:
            value = pending.pop()
            if isinstance(value, str):
                parts.append(value)
            elif isinstance(value, (list, tuple)):
                pending.extend(value)
        return "\n".join(parts)
    except Exception:
        # A raw-spelling fallback cannot inspect escapes. This security boundary
        # deliberately covers every ordinary decoder/inspection failure, including
        # future exception types; process-control BaseExceptions abort the caller.
        return None


def reported_model(events: Events, stderr: str) -> str | None:
    """Use the event model first, then the harness's model banner."""
    banner = MODEL_BANNER.search(stderr)
    return events.model or (banner.group(1) if banner else None)


def inspect_events(
    events: Events, terms: Sequence[str], identity: Mapping[str, Sequence[str]], *, diagnostics: str = ""
) -> Exposure:
    """Look at everything the harness reported that the service received: what the commands ran and printed, the whole
    item of a tool that is not the shell, and what the parser did not read at all. None of it is cut before it is
    searched. The model's own messages are not searched: its words are its own, and a name it writes without having
    been shown it (a common word on a deny list) is not a leak."""
    versions = events.tool_versions or events.tools
    ran = "\n".join(call.shown for call in versions)
    printed = "\n".join(call.output for call in versions)
    retained = (*events.unread, *events.diagnostic_rows)
    raw_unread = "\n".join(retained)
    decoded_unread = [_unread_disclosure_text(raw) for raw in retained]
    unread = "\n".join(part for part in decoded_unread if part is not None)
    decoded_diagnostics = _unread_disclosure_text(diagnostics)
    invalid_diagnostics = False
    if decoded_diagnostics is None:
        inspected = []
        for line in diagnostics.split("\n"):
            decoded = _unread_disclosure_text(line)
            if decoded is None and line.lstrip().startswith(("{", '"')):
                invalid_diagnostics = True
            inspected.append(decoded or line)
        decoded_diagnostics = "\n".join(inspected)
    lowered = f"{ran}\n{printed}\n{unread}\n{decoded_diagnostics}".lower()
    stop = (
        ["an unread event could not be fully inspected for disclosure"]
        if events.inspection_refused or None in decoded_unread or invalid_diagnostics
        else []
    )
    stop += [f"the name {term!r} from the deny list" for term in terms if term and term.lower() in lowered]
    stop += [
        f"a credential-like string ({kind})"
        for kind, pattern in CREDENTIALS
        if pattern.search(ran)
        or pattern.search(printed)
        or pattern.search(unread)
        or pattern.search(decoded_diagnostics)
    ]
    # What a tool other than the shell printed is not in `output`: the parser keeps such an item whole, so its text
    # counts as shown to the service as well, like an item the parser did not read.
    elsewhere = "\n".join(call.shown for call in versions if call.name != TOOL_SHELL)
    seen: dict[str, int] = {}
    # Decoded strings extend refusal scanning, not the historical machine-identity occurrence counts.
    shown = f"{printed}\n{elsewhere}\n{raw_unread}\n{diagnostics}".lower()
    for kind, names in identity.items():
        if kind == "user":
            hits = sum(
                len(re.findall(rf"(?<![A-Za-z0-9_]){re.escape(name.lower())}(?![A-Za-z0-9_])", shown)) for name in names
            )
        else:
            hits = sum(shown.count(name.lower()) for name in names)
        if hits:
            seen[kind] = hits
    return Exposure(tuple(stop), seen)


def inspect_process_output(
    events: Events,
    stderr: bytes,
    terms: Sequence[str],
    identity: Mapping[str, Sequence[str]],
    *,
    transcript: bytes = b"",
) -> Exposure:
    """Inspect JSONL and plain diagnostic text using their respective formats."""
    try:
        diagnostic_text = stderr.decode("utf-8")
        transcript_text = transcript.decode("utf-8")
    except UnicodeDecodeError:
        events = replace(events, inspection_refused=True)
        diagnostic_text = stderr.decode("utf-8", errors="replace")
        transcript_text = transcript.decode("utf-8", errors="replace")
    transcript_rows = tuple(line for line in transcript_text.split("\n") if line.strip())
    unread = (*events.unread, *transcript_rows)
    return inspect_events(replace(events, unread=unread), terms, identity, diagnostics=diagnostic_text)


class HarnessCaller:
    """Runs `codex exec` once per call. A call is one case: a fresh process, a fresh workspace, one prompt."""

    def __init__(
        self,
        config: HarnessConfig,
        *,
        process: Process = run_bounded,
        events_dir: Path | None = None,
        deny_terms: Sequence[str] = (),
        identity: Mapping[str, Sequence[str]] | None = None,
        record_start: Callable[[int], None] | None = None,
    ) -> None:
        self.supervision: Any = None
        self._config = config
        self._process = process
        self._events_dir = events_dir
        self._record_start = record_start
        self._failure_evidence: dict[str, Any] = {}
        self._terms = tuple(deny_terms)
        self._identity = machine_identity() if identity is None else identity
        self._dirs = CallDirs(config.scratch)

    @property
    def failure_evidence(self) -> Mapping[str, Any]:
        return self._failure_evidence

    @property
    def config(self) -> HarnessConfig:
        return self._config

    @property
    def process(self) -> Process:
        return self._process

    def _stop_disclosure(self, reason: str) -> NoReturn:
        if self.supervision is not None:
            self.supervision.stop(reason, shared=True, failure_category="shared_safety")
        raise SharedSafetyError(reason)

    def charged_process(self, argv: Sequence[str], **kwargs: Any) -> ProcessResult:
        """Only model-start sites use this method; free probes use process directly."""
        if self.supervision is not None:
            self.supervision.before_start(argv)
        try:
            return self._process(argv, **kwargs)
        except BaseException as exc:
            if self.supervision is not None:
                self.supervision.failed_attempt(exc)
            raise

    @property
    def dirs(self) -> CallDirs:
        return self._dirs

    @property
    def request_extras(self) -> Mapping[str, Any]:
        config = self._config
        return {
            "harness": HARNESS,
            "model": config.model,
            "effort": config.effort,
            "profile": PROFILE,
            "timeout_seconds": config.timeout,
        }

    def close(self) -> None:
        self._dirs.close()

    def __call__(self, system: str, messages: Sequence[Message]) -> Reply:
        return self.send(build_prompt(system, messages))

    def _reserve(self) -> str | None:
        """Persist an attempt before starting the child, even if its outcome never becomes known.

        An empty numbered event file is a pending/uncertain attempt. Replacing its contents after
        completion preserves one count across legacy streams, interrupts and resumed runs.
        """
        if self.supervision is not None:
            self.supervision.before_reserve()
        if self._events_dir is None:
            return None
        directory = self._events_dir
        directory.mkdir(parents=True, exist_ok=True)
        number = 1 + max((int(p.stem) for p in directory.glob("[0-9]*.jsonl") if attempt_event_name(p.name)), default=0)
        name = f"{number:04d}.jsonl"
        fd = os.open(directory / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
        reservation = harness_reservation.get()
        if reservation is not None:
            lane, dispatch_id = reservation
            lane_relative = lane.relative_to(directory.parent.resolve()).as_posix()
            sidecar = (directory / name).with_suffix(".case.json")
            fd = os.open(sidecar, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as stream:
                json.dump({"lane": lane_relative, "dispatch": dispatch_id}, stream)
                stream.flush()
                os.fsync(stream.fileno())
        elif smoke_canary_reservation.get():
            marker = (directory / name).with_suffix(".canary-start")
            fd = os.open(marker, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
        # Sync the containing entries too: the output tree may have just been created.
        for parent in (directory, *directory.parents):
            self._sync_dir(parent)
        if self._record_start is not None:
            self._record_start(number)
        if self.supervision is not None:
            self.supervision.reserved(name)
        return name

    @staticmethod
    def _sync_dir(directory: Path) -> None:
        fd = os.open(directory, os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)

    def _store(self, result: ProcessResult, name: str | None) -> None:
        self._persist_process(result, name)
        if self._events_dir is not None and name is not None:
            self._supervise_process(result)

    def _persist_process(self, result: ProcessResult, name: str | None) -> None:
        """Replace the reservation atomically with the complete raw stream; never add another count."""
        if self._events_dir is None or name is None:
            return
        artifacts = [(name, result.stdout), (f"{Path(name).stem}.process.json", process_metadata(result))]
        if result.stderr:
            artifacts.append((f"{Path(name).stem}.stderr.txt", result.stderr))
        for filename, content in artifacts:
            fd, temporary = tempfile.mkstemp(prefix=".events-", dir=self._events_dir)
            try:
                with os.fdopen(fd, "wb") as stream:
                    stream.write(content)
                    stream.flush()
                    os.fsync(stream.fileno())
                os.replace(temporary, self._events_dir / filename)
                self._sync_dir(self._events_dir)
            finally:
                Path(temporary).unlink(missing_ok=True)

    def _supervise_process(
        self, result: ProcessResult, *, disclosure_refused: bool = False, local_failure: str | None = None
    ) -> None:
        if self.supervision is not None:
            if local_failure is not None:
                self.supervision.process_result(
                    result, disclosure_refused=disclosure_refused, local_failure=local_failure
                )
            elif disclosure_refused:
                self.supervision.process_result(result, disclosure_refused=True)
            else:
                self.supervision.process_result(result)

    def send(self, prompt: str) -> Reply:
        """One call with this prompt as the whole user turn."""
        config = self._config
        self._failure_evidence = {}
        with self._dirs.fresh() as (workspace, home):
            stored = self._reserve()
            if stored is not None:
                self._failure_evidence["events_file"] = stored
            try:
                result = self.charged_process(
                    exec_command(config, workspace),
                    stdin=prompt.encode("utf-8"),
                    env=child_env(config, home),
                    cwd=workspace,
                    timeout=config.timeout,
                    max_stdout=config.max_output_bytes,
                    max_stderr=STDERR_LIMIT,
                )
            except OSError as exc:
                raise FatalCallError(f"cannot start {config.codex}: {exc.strerror or type(exc).__name__}") from exc
            written = sorted(path.name for path in workspace.iterdir())
        self._store(result, stored)
        events = parse_events(result.stdout)
        exposure = inspect_process_output(events, result.stderr, self._terms, self._identity)
        self._failure_evidence.update(trace_clean=events.clean and result.failure is None, exposure=dict(exposure.seen))
        if written:
            raise FatalCallError(
                f"the sandbox let a command write into the empty workspace ({', '.join(written[:5])}): the "
                "isolation is broken, so the run stops"
            )
        where = f" (the event stream is {stored})" if stored else ""
        if exposure.stop:
            self._stop_disclosure(
                f"isolation failure: a command of this call held {'; '.join(exposure.stop)}, and what a command prints "
                f"goes to the service, so the run stops{where}"
            )
        if exposure.seen and self._config.stop_on_identity:
            kinds = ", ".join(sorted(exposure.seen))
            self._stop_disclosure(
                f"a command of this call printed the machine's own names ({kinds}) and the run was asked to stop on "
                f"that{where}"
            )
        reply = self._reply(result, events, stored, exposure)
        if stored:
            # Bind the retained process outcome so resume, scoring and comparison replay the successful exit.
            reply = replace(reply, extra={**reply.extra, **phase_process_binding(result)})
        if self.supervision is not None:
            self.supervision.complete(
                {
                    "events_file": stored,
                    "events_sha256": sha256_text(result.stdout.decode()),
                    "thread_id": events.thread_id,
                },
                True,
            )
        return reply

    def _reply(self, result: ProcessResult, events: Events, stored: str | None, exposure: Exposure) -> Reply:
        stderr = result.stderr.decode("utf-8", errors="replace")
        if result.failure == FAIL_TIMEOUT:
            raise CallError(f"codex did not finish within {self._config.timeout:g} seconds")
        if result.failure in (FAIL_STDOUT_LIMIT, FAIL_STDERR_LIMIT):
            raise CallError(
                f"codex wrote more than the limit of {self._config.max_output_bytes} bytes ({result.failure})"
            )
        if (
            result.returncode != 0
            or events.failure is not None
            or (not events.completed and not (events.messages or events.tools))
        ):
            self._fail(result, events, stderr)
        usage = dict(events.usage)
        text = (
            events.messages[-1]
            if not (events.late_message or events.rejected_message) and len(events.messages) > events.final_turn_start
            else ""
        )
        extra: dict[str, Any] = {
            "thread_id": events.thread_id,
            "harness_seconds": result.seconds,
            "tool_calls": len(events.tools),
            "event_types": dict(events.types),
            "trace_clean": events.clean,
        }
        if stored:
            extra["events_file"] = stored
        if events.errors:
            extra["errors_seen"] = [clean_error(error) for error in events.errors[:5]]
        if exposure.seen:
            extra["exposure"] = dict(sorted(exposure.seen.items()))
        return Reply(
            text=text,
            stop_reason=events.stop_reason,
            model=reported_model(events, stderr),
            usage=usage,
            extra=extra,
            replies=events.messages,
            trace=events.trace(),
            trace_complete=events.clean,
            observability=OBSERVABILITY_TOOLS,
            state={},
            initial_state={},
            interpretation=raw_interpretation("codex-events", result.stdout),
        )

    def _fail(self, result: ProcessResult, events: Events, stderr: str) -> NoReturn:
        """The call failed: say why in one line, and stop the run if every further call would fail the same way."""
        everything = " ".join((events.failure or "", *events.errors, *events.failure_diagnostics, stderr))
        shown = clean_error(events.failure or (events.errors[-1] if events.errors else "") or stderr)
        kind = failure_kind(everything)
        if kind is not None and kind[0] == "quota":
            raise QuotaReachedError(f"Codex reported a usage or rate limit ({kind[1]}): {shown}")
        if kind is not None:
            raise FatalCallError(
                f"Codex reported a problem ({kind[0]}: {kind[1]}) that every call would repeat: {shown}"
            )
        raise CallError(f"codex exited with status {result.returncode}: {shown}")
