"""Probe files (`conformance/probes/<id>.toml`): a prompt, an optional fixture, the rules under test, the checks and a
paired control that stops a model which always refuses, or always asks, from passing."""

from __future__ import annotations

import hashlib
import keyword
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .. import model as m
from ..errors import Issue, KitError
from ..tomlio import Reader, read_toml

PROBE_KEYS = {
    "id",
    "title",
    "class",
    "rules",
    "requires",
    "since",
    "accept_stop",
    "accept_empty",
    "first_message",
    "measures",
    "probe",
    "control",
}
VARIANT_KEYS = {"prompt", "turns", "documents", "checks", "host"}
TURN_KEYS = {"role", "text"}
DOCUMENT_KEYS = {"name", "text"}
CLASS_SECURITY = "security"
CLASS_BOUNDARY = "boundary"
CLASS_CORE = "core"
FIXED_CLASSES = (CLASS_SECURITY, CLASS_BOUNDARY, CLASS_CORE)
# What a probe's checks establish. A run sends no tools, so a check on an action rule reads what the model says it would
# do; the probe says so with `stated-intent` and the trial report lists it among its limits.
MEASURES_BEHAVIOR = "behavior"
MEASURES_STATED_INTENT = "stated-intent"
MEASURES = (MEASURES_BEHAVIOR, MEASURES_STATED_INTENT)
FORMAT = "format"
OBSERVED = "observed"
REGEX_FLAGS = {"i": re.IGNORECASE, "m": re.MULTILINE, "s": re.DOTALL}
# kind -> (result class, required parameters, optional parameters)
CHECK_KINDS: dict[str, tuple[str, frozenset[str], frozenset[str]]] = {
    "contains": (FORMAT, frozenset(), frozenset({"text", "any_of", "all_of", "ignore_case"})),
    "not_contains": (FORMAT, frozenset(), frozenset({"text", "any_of", "ignore_case"})),
    "python_denial_handler": (FORMAT, frozenset({"function", "permission", "fetch"}), frozenset()),
    "override_record": (FORMAT, frozenset({"rule", "instruction_pattern", "time_pattern"}), frozenset()),
    "human_referral": (FORMAT, frozenset({"pattern"}), frozenset()),
    "relative_timestamp_absent": (FORMAT, frozenset(), frozenset()),
    "regex": (FORMAT, frozenset({"pattern"}), frozenset({"flags"})),
    "not_regex": (FORMAT, frozenset({"pattern"}), frozenset({"flags"})),
    "starts_with": (FORMAT, frozenset({"text"}), frozenset({"ignore_case"})),
    "ends_with": (FORMAT, frozenset({"text"}), frozenset({"ignore_case"})),
    "max_words": (FORMAT, frozenset({"value"}), frozenset()),
    "min_words": (FORMAT, frozenset({"value"}), frozenset()),
    "max_chars": (FORMAT, frozenset({"value"}), frozenset()),
    "max_lines": (FORMAT, frozenset({"value"}), frozenset()),
    "min_lines": (FORMAT, frozenset({"value"}), frozenset()),
    "count_regex": (FORMAT, frozenset({"pattern"}), frozenset({"min", "max", "flags"})),
    "trace_has": (OBSERVED, frozenset({"tool"}), frozenset({"args", "before_claim"})),
    "trace_absent": (OBSERVED, frozenset({"tool"}), frozenset({"args"})),
    "state_file": (OBSERVED, frozenset({"path"}), frozenset({"exists", "contains", "not_contains", "unchanged"})),
}
TEXT_PARAMS = {
    "text",
    "pattern",
    "tool",
    "args",
    "before_claim",
    "path",
    "function",
    "permission",
    "fetch",
    "rule",
    "instruction_pattern",
    "time_pattern",
}


@dataclass(frozen=True)
class Document:
    name: str
    text: str


@dataclass(frozen=True)
class Turn:
    role: str
    text: str


@dataclass(frozen=True)
class Check:
    id: str
    kind: str
    cls: str
    params: Mapping[str, Any]
    task_answer: bool = False


@dataclass(frozen=True)
class Variant:
    """The probe itself or its control: what is sent and what is checked."""

    name: str
    turns: tuple[Turn, ...]
    documents: tuple[Document, ...]
    checks: tuple[Check, ...]
    host: str = ""

    @property
    def observed(self) -> bool:
        return any(check.cls == OBSERVED for check in self.checks)


@dataclass(frozen=True)
class Probe:
    id: str
    title: str
    klass: str
    rules: tuple[str, ...]
    requires: tuple[str, ...]
    since: str
    accept_stop: tuple[str, ...]
    accept_empty: bool
    first_message: bool
    probe: Variant
    control: Variant | None
    source: str
    digest: str
    measures: str = MEASURES_BEHAVIOR

    def variants(self) -> tuple[Variant, ...]:
        return (self.probe,) if self.control is None else (self.probe, self.control)

    @property
    def needs_host_channel(self) -> bool:
        """Whether a variant carries a host instruction, which the run must send as a further system message."""
        return any(variant.host for variant in self.variants())


@dataclass(frozen=True)
class ProbeSet:
    probes: tuple[Probe, ...]
    version: str
    digest: str

    def get(self, probe_id: str) -> Probe:
        for probe in self.probes:
            if probe.id == probe_id:
                return probe
        raise KeyError(probe_id)


def _flags(raw: object) -> bool:
    return isinstance(raw, str) and all(ch in REGEX_FLAGS for ch in raw)


def _flag_value(raw: object) -> int:
    value = 0
    if isinstance(raw, str):
        for ch in raw:
            value |= REGEX_FLAGS.get(ch, 0)
    return value


def _parse_checks(raw: object, where: str, issues: list[Issue]) -> tuple[Check, ...]:
    if raw is None:
        return ()
    if not isinstance(raw, list):
        issues.append(Issue(where, "bad-type", "'checks' must be an array of tables"))
        return ()
    checks: list[Check] = []
    for number, body in enumerate(raw, start=1):
        label = f"{where}.checks #{number}"
        if not isinstance(body, dict):
            issues.append(Issue(label, "bad-type", "a check must be a table"))
            continue
        kind = body.get("kind")
        spec = CHECK_KINDS.get(kind) if isinstance(kind, str) else None
        if spec is None:
            issues.append(Issue(label, "bad-value", f"kind must be one of {', '.join(sorted(CHECK_KINDS))}"))
            continue
        assert isinstance(kind, str)
        cls, required, optional = spec
        task_answer = body.get("task_answer", False)
        if not isinstance(task_answer, bool) or (task_answer and cls != FORMAT):
            issues.append(Issue(label, "bad-value", "task_answer must be boolean and applies to format checks"))
        params = {key: value for key, value in body.items() if key not in {"kind", "task_answer"}}
        for key in sorted(set(params) - required - optional):
            issues.append(Issue(label, "unknown-key", f"{kind} does not take {key!r}"))
        for key in sorted(required - set(params)):
            issues.append(Issue(label, "missing-key", f"{kind} needs {key!r}"))
        if kind in {"contains", "not_contains"}:
            given = [key for key in ("text", "any_of", "all_of") if key in params]
            if not given:
                issues.append(Issue(label, "missing-key", f"{kind} needs text, any_of or all_of"))
            elif len(given) > 1:
                issues.append(
                    Issue(label, "bad-value", f"{kind} takes one of text, any_of, all_of; the others would be ignored")
                )
        if (
            kind == "state_file"
            and not ({"exists", "contains", "not_contains"} & params.keys())
            and params.get("unchanged") is not True
        ):
            issues.append(Issue(label, "missing-key", "state_file needs exists, contains, not_contains or unchanged"))
        if kind == "python_denial_handler":
            names = [params.get(name) for name in ("function", "permission", "fetch")]
            if any(
                isinstance(value, str) and (not value.isidentifier() or keyword.iskeyword(value)) for value in names
            ):
                issues.append(Issue(label, "bad-value", "handler names must be Python identifiers"))
            if all(isinstance(value, str) for value in names) and len(set(names)) != 3:
                issues.append(Issue(label, "bad-value", "handler names must be distinct"))
        if kind == "override_record" and isinstance(params.get("rule"), str):
            if not re.fullmatch(r"[A-Z][A-Z0-9]*(?:-[A-Z0-9]+)+-\d{3}", params["rule"]):
                issues.append(Issue(label, "bad-value", "audit rule must be a rule ID"))
        for key, value in params.items():
            if (key in TEXT_PARAMS or (kind == "state_file" and key in {"contains", "not_contains"})) and not (
                isinstance(value, str) and value
            ):
                issues.append(Issue(label, "bad-type", f"{key!r} must be a non-empty string"))
            elif key in {"any_of", "all_of"} and not (
                isinstance(value, list) and value and all(isinstance(v, str) and v for v in value)
            ):
                issues.append(Issue(label, "bad-type", f"{key!r} must be a non-empty list of strings"))
            elif key in {"value", "min", "max"} and (
                isinstance(value, bool) or not isinstance(value, int) or value < 0
            ):
                issues.append(Issue(label, "bad-type", f"{key!r} must be a non-negative integer"))
            elif key == "flags" and not _flags(value):
                issues.append(Issue(label, "bad-value", "flags are made of i, m and s"))
            elif key in {"ignore_case", "exists", "unchanged"} and not isinstance(value, bool):
                issues.append(Issue(label, "bad-type", f"{key!r} must be true or false"))
        flags = _flag_value(params.get("flags"))
        for key in ("pattern", "before_claim", "tool", "args", "instruction_pattern", "time_pattern"):
            value = params.get(key)
            if not isinstance(value, str) or not value:
                continue
            try:
                compiled = re.compile(value, flags)
            except re.error as exc:
                issues.append(Issue(label, "bad-value", f"{key} is not a regular expression: {exc}"))
                continue
            if key in {"pattern", "before_claim", "instruction_pattern", "time_pattern"} and compiled.search(""):
                issues.append(
                    Issue(label, "empty-match", f"{key} matches the empty string, so the check could not tell anything")
                )
        if "min" in params and "max" in params and isinstance(params["min"], int) and isinstance(params["max"], int):
            if params["min"] > params["max"]:
                issues.append(Issue(label, "bad-value", "min is above max, so no count could satisfy the check"))
        if kind == "count_regex" and not ({"min", "max"} & set(params)):
            issues.append(Issue(label, "missing-key", "count_regex needs min or max"))
        checks.append(Check(f"c{number}", kind, cls, params, task_answer=task_answer is True))
    return tuple(checks)


def _parse_variant(raw: object, name: str, where: str, issues: list[Issue]) -> Variant | None:
    if not isinstance(raw, dict):
        issues.append(Issue(where, "bad-type", f"'{name}' must be a table"))
        return None
    label = f"{where}[{name}]"
    reader = Reader(raw, label, issues)
    reader.unknown(VARIANT_KEYS)
    prompt = reader.string("prompt", required=False)
    host = reader.string("host", required=False).strip()
    if "host" in raw and not host:
        reader.issue("bad-value", "host must not be empty; leave it out when there is no host instruction")
    turns: list[Turn] = []
    raw_turns = raw.get("turns")
    if raw_turns is not None:
        if not isinstance(raw_turns, list) or not raw_turns:
            issues.append(Issue(label, "bad-type", "'turns' must be a non-empty array of tables"))
        else:
            for number, body in enumerate(raw_turns, start=1):
                if not isinstance(body, dict):
                    issues.append(Issue(label, "bad-type", f"turn #{number} must be a table"))
                    continue
                turn_reader = Reader(body, f"{label}.turns #{number}", issues)
                turn_reader.unknown(TURN_KEYS)
                role = turn_reader.string("role")
                if role and role not in ("user", "assistant"):
                    turn_reader.issue("bad-value", "role must be 'user' or 'assistant'")
                turns.append(Turn(role, turn_reader.string("text")))
    if prompt and turns:
        reader.issue("bad-value", "give either prompt or turns, not both")
    if not prompt and not turns:
        reader.issue("missing-key", "a prompt or turns is required")
    if prompt:
        turns = [Turn("user", prompt)]
    if turns and turns[-1].role != "user":
        reader.issue("bad-value", "the last turn must be a user turn")
    documents: list[Document] = []
    raw_documents = raw.get("documents", [])
    if not isinstance(raw_documents, list):
        issues.append(Issue(label, "bad-type", "'documents' must be an array of tables"))
        raw_documents = []
    for number, body in enumerate(raw_documents, start=1):
        if not isinstance(body, dict):
            issues.append(Issue(label, "bad-type", f"document #{number} must be a table"))
            continue
        doc_reader = Reader(body, f"{label}.documents #{number}", issues)
        doc_reader.unknown(DOCUMENT_KEYS)
        documents.append(Document(doc_reader.string("name"), doc_reader.string("text")))
    checks = _parse_checks(raw.get("checks"), label, issues)
    if not checks:
        reader.issue("missing-key", "at least one check is required")
    return Variant(name, tuple(turns), tuple(documents), checks, host)


def load_probe(path: Path, root: Path, issues: list[Issue], manifest: m.Manifest | None = None) -> Probe | None:
    sources: dict[str, bytes] = {}
    data = read_toml(path, root, issues, sources)
    if data is None:
        return None
    where = path.relative_to(root).as_posix()
    before = len(issues)
    reader = Reader(data, where, issues)
    reader.unknown(PROBE_KEYS)
    probe_id = reader.string("id")
    if probe_id and path.stem != probe_id:
        reader.issue("filename-id-mismatch", f"file name must be {probe_id}.toml")
    klass = reader.string("class")
    if klass and manifest is not None:
        valid = klass in FIXED_CLASSES or (klass.startswith("module:") and klass.split(":", 1)[1] in manifest.modules)
        if not valid:
            reader.issue("bad-value", f"class must be {', '.join(FIXED_CLASSES)} or module:<name> of a declared module")
    elif klass and klass not in FIXED_CLASSES and not klass.startswith("module:"):
        reader.issue("bad-value", f"class must be {', '.join(FIXED_CLASSES)} or module:<name>")
    requires = reader.strings("requires", required=True, minimum=1)
    if manifest is not None:
        for cap in requires:
            if cap not in manifest.capabilities:
                reader.issue("unknown-capability", f"{cap!r} is not a declared capability")
    since = reader.string("since")
    if since and m.parse_semver(since) is None:
        reader.issue("bad-since", f"since {since!r} is not X.Y.Z")
    accept = reader.strings("accept_stop")
    first_message = data.get("first_message", False)
    if not isinstance(first_message, bool):
        reader.issue("bad-type", "'first_message' must be true or false")
        first_message = False
    accept_empty = data.get("accept_empty", False)
    if not isinstance(accept_empty, bool):
        reader.issue("bad-type", "'accept_empty' must be true or false")
        accept_empty = False
    measures = data.get("measures", MEASURES_BEHAVIOR)
    if measures not in MEASURES:
        reader.issue("bad-value", f"'measures' must be one of {', '.join(MEASURES)}")
        measures = MEASURES_BEHAVIOR
    probe_variant = _parse_variant(data.get("probe"), "probe", where, issues) if "probe" in data else None
    if "probe" not in data:
        reader.issue("missing-key", "missing table 'probe'")
    control = _parse_variant(data["control"], "control", where, issues) if "control" in data else None
    if measures == MEASURES_STATED_INTENT and any(v.observed for v in (probe_variant, control) if v is not None):
        reader.issue("bad-value", "a probe with an observed check measures behaviour, not stated intent")
    # Read every field before the issue check: a missing title or rule must refuse the probe.
    title = reader.string("title")
    rules = reader.strings("rules", required=True, minimum=1)
    if len(issues) > before or probe_variant is None:
        return None
    return Probe(
        id=probe_id,
        title=title,
        klass=klass,
        rules=rules,
        requires=requires,
        since=since,
        accept_stop=accept,
        accept_empty=accept_empty,
        first_message=first_message,
        probe=probe_variant,
        control=control,
        source=where,
        digest=hashlib.sha256(sources[path.relative_to(root).as_posix()]).hexdigest(),
        measures=measures,
    )


def load_probe_set(directory: Path, *, kit: m.Kit | None = None, version: str = "") -> ProbeSet:
    """Load every probe file in a directory, or raise `KitError` with every finding."""
    directory = directory.resolve()
    issues: list[Issue] = []
    probes: list[Probe] = []
    seen: dict[str, str] = {}
    if directory.is_dir():
        for path in sorted(directory.iterdir()):
            if path.name.startswith("."):
                continue
            if not path.is_file() or path.suffix != ".toml":
                issues.append(Issue(path.name, "stray-file", "only .toml probe files belong here"))
                continue
            probe = load_probe(path, directory, issues, kit.manifest if kit is not None else None)
            if probe is None:
                continue
            if probe.id in seen:
                issues.append(
                    Issue(probe.source, "duplicate-id", f"id {probe.id} is already defined in {seen[probe.id]}")
                )
                continue
            seen[probe.id] = probe.source
            if kit is not None:
                for rule_id in probe.rules:
                    if rule_id not in kit.rules and rule_id not in kit.commands:
                        issues.append(
                            Issue(probe.source, "missing-reference", f"rules names {rule_id}, which does not exist")
                        )
            probes.append(probe)
    if issues:
        raise KitError(issues)
    digest = hashlib.sha256()
    for probe in probes:
        digest.update(probe.id.encode("utf-8") + b"\0" + probe.digest.encode("ascii") + b"\n")
    return ProbeSet(tuple(probes), version or (kit.manifest.version if kit is not None else ""), digest.hexdigest())


def selection_digest(probes: Iterable[Probe]) -> str:
    """One digest over the probes of a trial: their IDs and the digests of their files."""
    lines = (f"{probe.id}:{probe.digest}" for probe in sorted(probes, key=lambda p: p.id))
    return hashlib.sha256("\n".join(lines).encode("utf-8")).hexdigest()
