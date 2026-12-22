"""Comparing two effective policies, or one against the kit default for the same profile (RFC 5.7)."""

from __future__ import annotations

import json
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from . import model as m
from .errors import Issue, KitError

_STR = (str,)
_OPT_STR = (str, type(None))
_OVERLAY_FIELDS = {"name": _STR, "digest": _STR}
_PROFILE_FIELDS = {
    "name": _STR,
    "target": _STR,
    "capabilities": (list,),
    "modules": (list,),
    "capability_baseline": (list, type(None)),
    "band": _OPT_STR,
    "model": _OPT_STR,
    "harness": _OPT_STR,
    "completeness": _OPT_STR,
    "lossless": (bool, type(None)),
    "native_max_bytes": (int, type(None)),
    "max_bytes": (int,),
    "byte_limit": (int, type(None)),
    "harness_limit": (int, type(None)),
}
_OVERRIDE_FIELDS = {"route": _STR, "target": _STR, "value": _STR, "reason": _STR, "decision": _STR}
_RULE_FIELDS = {
    "id": _STR,
    "kind": _STR,
    "layer": _STR,
    "digest": _STR,
    "form": _STR,
    "security": (bool,),
    "required": (bool,),
    "priority": (int,),
}
_OPTIONAL = {
    "capability_baseline",
    "band",
    "model",
    "harness",
    "completeness",
    "lossless",
    "native_max_bytes",
    "max_bytes",
    "byte_limit",
    "harness_limit",
}


POLICY_SCHEMA = 1


def _unencodable(value: object) -> bool:
    """Whether a decoded JSON value holds a string, as a key or a value, that is not valid Unicode text (an unpaired
    surrogate, which a JSON escape can carry). Iterative, so any nesting the JSON decoder accepts is walked."""
    pending = [value]
    while pending:
        current = pending.pop()
        if isinstance(current, str):
            try:
                current.encode("utf-8")
            except UnicodeEncodeError:
                return True
        elif isinstance(current, dict):
            pending.extend(current.keys())
            pending.extend(current.values())
        elif isinstance(current, list):
            pending.extend(current)
    return False


def _policy_shape(data: dict[str, Any]) -> list[str]:
    """What is missing or mistyped in a schema-1 effective policy, so a diff never fails on a lookup or on printing."""
    problems: list[str] = []
    schema = data.get("schema")
    if type(schema) is not int or schema != POLICY_SCHEMA:
        problems.append(f"schema must be the integer {POLICY_SCHEMA}")
    if _unencodable(data):
        # Not echoed: printing the string, or the key that holds it, would fail the same way.
        problems.append("a string is not valid Unicode text")

    def check(where: str, table: object, fields: Mapping[str, tuple[type, ...]]) -> None:
        if not isinstance(table, dict):
            problems.append(f"{where} must be a table")
            return
        for key, types in fields.items():
            if key not in table:
                if key not in _OPTIONAL:
                    problems.append(f"{where}.{key} is missing")
            elif isinstance(table[key], bool) and bool not in types:
                problems.append(f"{where}.{key} has the wrong type")
            elif not isinstance(table[key], types):
                problems.append(f"{where}.{key} has the wrong type")

    def check_list(where: str, value: object, fields: Mapping[str, tuple[type, ...]]) -> None:
        if not isinstance(value, list):
            problems.append(f"{where} must be a list")
            return
        for index, entry in enumerate(value):
            check(f"{where}[{index}]", entry, fields)

    check("kit", data.get("kit"), {"digest": _STR})
    if data.get("overlay") is not None:
        check("overlay", data["overlay"], _OVERLAY_FIELDS)
    check("profile", data.get("profile"), _PROFILE_FIELDS)
    profile = data.get("profile")
    if isinstance(profile, dict):
        for key in ("capabilities", "modules", "capability_baseline"):
            if isinstance(profile.get(key), list) and not all(isinstance(v, str) for v in profile[key]):
                problems.append(f"profile.{key} must list strings")
    if not isinstance(data.get("params"), dict):
        problems.append("params must be a table")
    check_list("overrides", data.get("overrides"), _OVERRIDE_FIELDS)
    check_list("rules", data.get("rules"), _RULE_FIELDS)
    rules = data.get("rules")
    for index, entry in enumerate(rules if isinstance(rules, list) else []):
        for key in ("aliases", "refines"):
            if isinstance(entry, dict) and key in entry:
                value = entry[key]
                if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
                    problems.append(f"rules[{index}].{key} must list strings")
    check("packet", data.get("packet"), {"tokens": (int,)})
    return problems


def load_policy_json(path: Path) -> dict[str, Any]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, RecursionError) as exc:
        raise KitError([Issue(path.name, "bad-value", f"not a readable effective policy: {exc}")]) from exc
    if not isinstance(data, dict) or type(data.get("schema")) is not int or data["schema"] != POLICY_SCHEMA:
        raise KitError([Issue(path.name, "bad-value", f"not an effective policy (schema {POLICY_SCHEMA})")])
    problems = _policy_shape(data)
    if problems:
        raise KitError([Issue(path.name, "bad-value", f"not a complete effective policy: {p}") for p in problems])
    return data


def default_profile_for(policy: Mapping[str, Any]) -> m.Profile:
    """The profile that produced a policy with every kit default restored: all modules, all commands."""
    prof = policy["profile"]
    # Older policy files record only the effective and native caps.
    max_bytes = prof.get("max_bytes")
    if max_bytes is None and prof.get("byte_limit") != prof.get("harness_limit"):
        max_bytes = prof.get("byte_limit")
    return m.Profile(
        name=str(prof["name"]),
        capabilities=tuple(prof.get("capability_baseline") or prof["capabilities"]),
        target=str(prof["target"]),
        band=prof.get("band"),
        model=prof.get("model"),
        harness=prof.get("harness"),
        lossless=bool(prof.get("lossless", False)),
        no_drop=prof.get("completeness") == "no-drop",
        # A recorded harness setting is not a weakening: the kit default for the same harness reads the same bytes.
        native_max_bytes=prof.get("native_max_bytes"),
        max_bytes=max_bytes,
    )


def _override_label(item: Mapping[str, Any]) -> str:
    label = f"{item['route']} {item['target']}={item['value']}"
    if item.get("notice"):
        label += f" ({item['notice']})"
    return label


def diff_policies(base: Mapping[str, Any], other: Mapping[str, Any]) -> list[str]:
    """Human-readable differences from `base` to `other`, in a fixed order. Empty when they agree.

    Raises `KitError` when either side is not a complete schema-1 effective policy, so a diff never fails on a lookup.
    """
    issues = [
        Issue(side, "bad-value", f"not a complete effective policy: {problem}")
        for side, policy in (("base", base), ("other", other))
        for problem in (_policy_shape(dict(policy)) if isinstance(policy, Mapping) else ["not a table"])
    ]
    if issues:
        raise KitError(issues)
    lines: list[str] = []
    if base["kit"]["digest"] != other["kit"]["digest"]:
        lines.append(f"kit: digest {base['kit']['digest'][:12]} -> {other['kit']['digest'][:12]}")
    if base.get("overlay") != other.get("overlay"):

        def name(policy: Mapping[str, Any]) -> str:
            overlay = policy.get("overlay")
            return "kit-only" if overlay is None else f"{overlay['name']} sha256:{overlay['digest'][:12]}"

        lines.append(f"overlay: {name(base)} -> {name(other)}")
    for key in (
        "name",
        "target",
        "model",
        "harness",
        "band",
        "completeness",
        "byte_limit",
        "harness_limit",
        "native_max_bytes",
        "budget_tokens",
    ):
        if base["profile"].get(key) != other["profile"].get(key):
            lines.append(f"profile {key}: {base['profile'].get(key)} -> {other['profile'].get(key)}")
    if base["profile"]["capabilities"] != other["profile"]["capabilities"]:
        before = ",".join(base["profile"]["capabilities"])
        after = ",".join(other["profile"]["capabilities"])
        lines.append(f"profile capabilities: {before} -> {after}")
    base_mods, other_mods = set(base["profile"]["modules"]), set(other["profile"]["modules"])
    for module in sorted(other_mods - base_mods):
        lines.append(f"module + {module}")
    for module in sorted(base_mods - other_mods):
        lines.append(f"module - {module}")
    for param in sorted(set(base["params"]) | set(other["params"])):
        if base["params"].get(param) != other["params"].get(param):
            lines.append(f"param {param}: {base['params'].get(param)} -> {other['params'].get(param)}")
    base_over = {_override_label(o): o for o in base["overrides"]}
    other_over = {_override_label(o): o for o in other["overrides"]}
    for label in sorted(set(other_over) - set(base_over)):
        item = other_over[label]
        lines.append(f"override + {label} (reason: {item['reason']}; decision: {item['decision']})")
    for label in sorted(set(base_over) - set(other_over)):
        lines.append(f"override - {label}")
    for label in sorted(set(base_over) & set(other_over)):
        if base_over[label] != other_over[label]:
            lines.append(f"override ~ {label}: approval details changed")
    if base["packet"].get("acknowledgement") != other["packet"].get("acknowledgement"):
        lines.append("packet acknowledgement changed")
    base_rules = {r["id"]: r for r in base["rules"]}
    other_rules = {r["id"]: r for r in other["rules"]}
    for rule_id in sorted(set(other_rules) - set(base_rules)):
        r = other_rules[rule_id]
        lines.append(f"rule + {rule_id} ({r['kind']}, {r['layer']}, {r['form']})")
    for rule_id in sorted(set(base_rules) - set(other_rules)):
        lines.append(f"rule - {rule_id}")
    for rule_id in sorted(set(base_rules) & set(other_rules)):
        a, b = base_rules[rule_id], other_rules[rule_id]
        if a["digest"] != b["digest"]:
            lines.append(f"rule ~ {rule_id}: text changed ({a['digest'][:12]} -> {b['digest'][:12]})")
        elif a["form"] == b["form"] and "shown_digest" in a and "shown_digest" in b:
            shown_a, shown_b = a["shown_digest"], b["shown_digest"]
            if shown_a != shown_b:
                lines.append(f"rule ~ {rule_id}: shown wording changed ({str(shown_a)[:12]} -> {str(shown_b)[:12]})")
        for key in ("form", "security", "required", "layer", "priority"):
            if a[key] != b[key]:
                lines.append(f"rule ~ {rule_id}: {key} {a[key]} -> {b[key]}")
        for key in ("aliases", "refines"):
            before, after = ",".join(a.get(key, [])) or "none", ",".join(b.get(key, [])) or "none"
            if before != after:
                lines.append(f"rule ~ {rule_id}: {key} {before} -> {after}")
    if base["packet"]["tokens"] != other["packet"]["tokens"]:
        lines.append(f"packet tokens: {base['packet']['tokens']} -> {other['packet']['tokens']}")
    if not lines and base["packet"].get("digest") != other["packet"].get("digest"):
        lines.append("rendered packet digest changed")
    return lines
