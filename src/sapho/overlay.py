"""A consumer's overlay and override policy (RFC 5.1, 5.7 and 8).

The overlay holds a project's own rules, its parameter values, its module and capability choices per target, and the
overrides it asks for. The override policy, a separate file, says which overrides are permitted. Both are plain TOML
read with the standard library; neither is part of the kit.

    overlay/
      overlay.toml          name, id pattern, extra topics, parameter values, targets, requested overrides, aliases,
                            citation check
      override-policy.toml  the permitted overrides, each with a reason and the decision that approved it
      rules/<ID>.toml       project-only rules, same schema as kit rules, `layer = "overlay"`
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field, replace
from datetime import datetime
from pathlib import Path

from . import model as m
from .errors import Issue, KitError
from .loader import _find_cycle, _inside, _toml_files, load_rule_file, tree_digest, unconstrained_param_issues
from .overrides import ROUTE_RULE, ROUTES, Override, OverridePolicy, PolicyEntry
from .profile import parse_profile
from .tomlio import Reader, read_toml

OVERLAY_FILE = "overlay.toml"
POLICY_FILE = "override-policy.toml"
OVERLAY_KEYS = {"overlay", "params", "targets", "overrides", "aliases", "citations"}
CITATION_KEYS = {"pattern", "allow"}
OVERLAY_TABLE_KEYS = {"name", "id_pattern", "extra_topics"}
TARGET_KEYS = {
    "capabilities",
    "band",
    "window_tokens",
    "model",
    "harness",
    "modules",
    "commands",
    "lossless",
    "completeness",
    "max_bytes",
    "native_max_bytes",
    "params",
}
OVERRIDE_KEYS = {"route", "target", "value", "reason"}
POLICY_KEYS = {"allow"}
ALLOW_KEYS = {"route", "target", "value", "reason", "decision", "expires", "notice", "carrier", "digest"}
REPLACED = "replaced"
# The render's Source line names the overlay after this text (render.py `_body`); a name must not imitate it.
SOURCE_MARKER = ". Source:"
DISABLED = "disabled"


@dataclass(frozen=True)
class OverlaySpec:
    """A loaded overlay."""

    root: Path
    name: str
    id_pattern: str
    extra_topics: tuple[str, ...]
    params: Mapping[str, str]
    targets: Mapping[str, Mapping[str, object]]
    requests: tuple[Override, ...]
    rules: Mapping[str, m.Rule]
    digest: str
    files: tuple[str, ...]
    aliases: Mapping[str, str] = field(default_factory=dict)
    citation_pattern: str = ""
    citation_allow: tuple[str, ...] = ()

    def replaced(self) -> frozenset[str]:
        return frozenset(o.target for o in self.requests if o.route == ROUTE_RULE and o.value == REPLACED)

    def disabled(self) -> frozenset[str]:
        return frozenset(o.target for o in self.requests if o.route == ROUTE_RULE and o.value == DISABLED)


def overlay_manifest(kit: m.Kit, spec_id_pattern: str, extra_topics: tuple[str, ...]) -> m.Manifest:
    """The kit manifest as an overlay rule file is validated against: the overlay's ID pattern and extra topics."""
    manifest = kit.manifest
    return replace(manifest, id_pattern=spec_id_pattern, topics=manifest.topics + extra_topics)


def load_overlay(root: Path, kit: m.Kit) -> OverlaySpec:
    """Load and validate an overlay directory against a kit, or raise `KitError` with every finding."""
    root = root.resolve()
    issues: list[Issue] = []
    path = root / OVERLAY_FILE
    if not _inside(path, root):
        raise KitError([Issue(OVERLAY_FILE, "outside-root", "overlay manifest link leads outside its root")])
    if not path.is_file():
        raise KitError([Issue(OVERLAY_FILE, "missing-overlay", f"{OVERLAY_FILE} not found in {root.name}")])
    sources: dict[str, bytes] = {}
    data = read_toml(path, root, issues, sources)
    if data is None:
        raise KitError(issues)
    top = Reader(data, OVERLAY_FILE, issues)
    top.unknown(OVERLAY_KEYS)
    table = Reader(top.table("overlay"), f"{OVERLAY_FILE}[overlay]", issues)
    table.unknown(OVERLAY_TABLE_KEYS)
    name = table.string("name")
    if not name.isprintable() or SOURCE_MARKER in name:
        # The name is printed in the render header and the Source line, which decide the packet's provenance.
        table.issue("bad-value", f"name must be one line of printable text without {SOURCE_MARKER!r}")
    id_pattern = table.string("id_pattern")
    try:
        re.compile(id_pattern)
    except re.error as exc:
        table.issue("bad-value", f"id_pattern is not a regular expression: {exc}")
        id_pattern = r"^$"
    extra_topics = table.strings("extra_topics")
    for topic in extra_topics:
        if topic in kit.manifest.topics:
            table.issue("duplicate-entry", f"topic {topic!r} is already in the kit's list")

    params: dict[str, str] = {}
    params_reader = Reader(top.table("params", required=False), f"{OVERLAY_FILE}[params]", issues)
    for key, value in params_reader.data.items():
        spec = kit.manifest.params.get(key)
        if not isinstance(value, str):
            params_reader.issue("bad-type", f"parameter {key!r} must be a string")
        elif spec is None:
            params_reader.issue("unknown-param", f"parameter {key!r} is not declared in the kit manifest")
        elif spec.values and value not in spec.values:
            params_reader.issue("bad-param-value", f"{key!r} must be one of {', '.join(spec.values)}")
        elif not spec.accepts(value):
            params_reader.issue("bad-param-value", f"{key!r} must match the declared pattern {spec.pattern!r}")
        else:
            params[key] = value

    aliases: dict[str, str] = {}
    alias_reader = Reader(top.table("aliases", required=False), f"{OVERLAY_FILE}[aliases]", issues)
    for legacy, target in alias_reader.data.items():
        if not isinstance(target, str):
            alias_reader.issue("bad-type", f"alias {legacy!r} must name a rule ID as a string")
        elif not re.fullmatch(id_pattern, legacy):
            alias_reader.issue("bad-id", f"alias {legacy!r} does not match the overlay id_pattern")
        else:
            aliases[legacy] = target

    citation_pattern = ""
    citation_allow: tuple[str, ...] = ()
    if "citations" in top.data:
        citations = Reader(top.table("citations"), f"{OVERLAY_FILE}[citations]", issues)
        citations.unknown(CITATION_KEYS)
        citation_pattern = citations.string("pattern")
        citation_allow = citations.strings("allow")
        for expression in (citation_pattern, *citation_allow):
            try:
                re.compile(expression)
            except re.error as exc:
                citations.issue("bad-value", f"{expression!r} is not a regular expression: {exc}")
                citation_pattern, citation_allow = "", ()
                break

    targets: dict[str, Mapping[str, object]] = {}
    for target_name, body in top.table("targets", required=False).items():
        where = f"{OVERLAY_FILE}[targets.{target_name}]"
        if target_name not in kit.manifest.targets:
            issues.append(Issue(where, "unknown-target", f"target {target_name!r} is not declared in the kit manifest"))
        if not isinstance(body, dict):
            issues.append(Issue(where, "bad-type", "a target must be a table"))
            continue
        target = Reader(body, where, issues)
        target.unknown(TARGET_KEYS)
        target.table("params", required=False)
        targets[target_name] = body

    requests: list[Override] = []
    raw_overrides = top.data.get("overrides", [])
    if not isinstance(raw_overrides, list):
        top.issue("bad-type", "'overrides' must be an array of tables")
        raw_overrides = []
    for number, body in enumerate(raw_overrides, start=1):
        where = f"{OVERLAY_FILE}[[overrides]] #{number}"
        if not isinstance(body, dict):
            issues.append(Issue(where, "bad-type", "an override must be a table"))
            continue
        reader = Reader(body, where, issues)
        reader.unknown(OVERRIDE_KEYS)
        route = reader.string("route")
        target = reader.string("target")
        value = reader.string("value")
        reason = reader.string("reason")
        if route and route != ROUTE_RULE:
            reader.issue("bad-value", "only rule overrides are declared here; the other routes are detected")
        if value and value not in (REPLACED, DISABLED):
            reader.issue("bad-value", f"value must be {REPLACED!r} or {DISABLED!r}")
        if target and target not in kit.rules:
            reader.issue("missing-reference", f"{target} is not a kit rule")
        requests.append(Override(route, target, value, reason))

    manifest = overlay_manifest(kit, id_pattern, extra_topics)
    rules: dict[str, m.Rule] = {}
    rules_dir = root / "rules"
    if not _inside(rules_dir, root):
        issues.append(Issue("rules", "outside-root", "overlay rules directory link leads outside its root"))
    elif rules_dir.is_dir():
        for entry in _toml_files(rules_dir, root, issues):
            rel = entry.relative_to(root).as_posix()
            rule = load_rule_file(entry, root, manifest, m.OVERLAY_LAYER, issues, sources)
            if rule is None:
                continue
            if rule.id in rules:
                issues.append(Issue(rel, "duplicate-id", f"id {rule.id} is defined twice in the overlay"))
            rules[rule.id] = rule
    # An overlay security rule, new or a replacement, takes the same parameter constraint as a kit security rule.
    issues += unconstrained_param_issues(
        manifest, [(rule.source, rule.params) for rule in rules.values() if rule.security]
    )

    kit_ids = kit.all_ids()
    declared_replace = {o.target for o in requests if o.value == REPLACED}
    declared_disable = {o.target for o in requests if o.value == DISABLED}
    for rule in rules.values():
        if rule.id in kit_ids and rule.id not in declared_replace:
            issues.append(
                Issue(
                    rule.source,
                    "undeclared-collision",
                    f"{rule.id} is a kit ID; replacing a kit rule needs an override request in {OVERLAY_FILE}",
                )
            )
        for ref_field, refs in (
            ("depends_on", rule.depends_on),
            ("refines", rule.refines),
            ("supersedes", rule.supersedes),
        ):
            for ref in refs:
                known = ref in kit_ids or ref in rules
                if not known or (ref_field == "refines" and ref not in kit.rules and ref not in rules):
                    issues.append(
                        Issue(rule.source, "missing-reference", f"{ref_field} names {ref}, which does not exist")
                    )
                elif ref == rule.id:
                    issues.append(Issue(rule.source, "self-reference", f"{ref_field} names the rule itself"))
    for target in sorted(declared_replace):
        if target not in rules:
            issues.append(
                Issue(
                    OVERLAY_FILE,
                    "missing-replacement",
                    f"{target} is declared replaced but the overlay has no rule {target}",
                )
            )
        if target in declared_disable:
            issues.append(Issue(OVERLAY_FILE, "bad-value", f"{target} is declared both replaced and disabled"))
        original, replacement = kit.rules.get(target), rules.get(target)
        if original is not None and replacement is not None:
            # One approval to reword a rule must not also be an approval to make it droppable under budget.
            for flag in ("security", "required"):
                if getattr(original, flag) and not getattr(replacement, flag):
                    issues.append(
                        Issue(
                            replacement.source,
                            "replacement-weakens",
                            f"{target} is {flag} in the kit and its replacement must stay {flag}; "
                            "to take the rule out, disable it, which the override policy must allow",
                        )
                    )
            added_capabilities = set(replacement.requires) - set(original.requires)
            if target == kit.manifest.authority_rule and added_capabilities:
                issues.append(
                    Issue(
                        replacement.source,
                        "replacement-weakens",
                        f"{target} cannot acquire new capability prerequisites: "
                        + ", ".join(sorted(added_capabilities)),
                    )
                )
    for target in sorted(declared_disable):
        if target in rules:
            issues.append(Issue(OVERLAY_FILE, "bad-value", f"{target} is declared disabled but the overlay defines it"))
    for legacy, target in sorted(aliases.items()):
        if legacy in kit_ids or legacy in rules:
            issues.append(
                Issue(f"{OVERLAY_FILE}[aliases]", "alias-collision", f"alias {legacy} is already the ID of a rule")
            )
        if target not in kit_ids and target not in rules:
            issues.append(
                Issue(
                    f"{OVERLAY_FILE}[aliases]",
                    "missing-reference",
                    f"alias {legacy} names {target}, which does not exist",
                )
            )
        elif target in declared_disable:
            issues.append(
                Issue(
                    f"{OVERLAY_FILE}[aliases]",
                    "bad-value",
                    f"alias {legacy} names {target}, which the overlay disabled",
                )
            )
    if citation_pattern:
        issues.extend(
            citation_issues(
                kit, rules, set(aliases), re.compile(citation_pattern), tuple(map(re.compile, citation_allow))
            )
        )
    authority = kit.manifest.authority_rule
    effective = {**{key: value for key, value in kit.rules.items() if key not in declared_disable}, **rules}
    graph = {key: value.depends_on for key, value in effective.items()}
    graph.update({key: value.depends_on for key, value in kit.commands.items()})
    graph.update({value.id: value.depends_on for value in kit.model_adapters.values()})
    graph.update({value.id: () for value in kit.harness_adapters.values()})
    cycle = _find_cycle(graph)
    if cycle:
        issues.append(Issue(OVERLAY_FILE, "dependency-cycle", " -> ".join(cycle)))
    if authority in declared_disable:
        issues.append(
            Issue(OVERLAY_FILE, "bad-value", "the authority rule cannot be disabled; replace it through the policy")
        )
    if issues:
        raise KitError(issues)
    return OverlaySpec(
        root=root,
        name=name,
        id_pattern=id_pattern,
        extra_topics=extra_topics,
        params=params,
        targets=targets,
        requests=tuple(sorted(requests)),
        rules=rules,
        digest=tree_digest(sources),
        files=tuple(sorted(sources)),
        aliases=dict(sorted(aliases.items())),
        citation_pattern=citation_pattern,
        citation_allow=citation_allow,
    )


def _cited_texts(kit: m.Kit, rules: Mapping[str, m.Rule]) -> list[tuple[str, str, str]]:
    """Every text a render can show, as (where, field, text): rules, command forms, adapters and overlay rules."""
    texts: list[tuple[str, str, str]] = []
    for rule in (*kit.rules.values(), *rules.values()):
        texts += [
            (rule.source, "title", rule.title),
            (rule.source, "short", rule.short),
            (rule.source, "text", rule.text),
        ]
    for command in kit.commands.values():
        texts.append((command.source, "title", command.title))
        for form in command.forms:
            texts += [
                (command.source, f"form {form.key} short", form.short),
                (command.source, f"form {form.key}", form.text),
            ]
    adapters: list[m.ModelAdapter | m.HarnessAdapter] = [*kit.model_adapters.values(), *kit.harness_adapters.values()]
    for adapter in adapters:
        texts += [
            (adapter.source, "title", adapter.title),
            (adapter.source, "short", adapter.short),
            (adapter.source, "text", adapter.text),
        ]
    return texts


def citation_issues(
    kit: m.Kit,
    rules: Mapping[str, m.Rule],
    aliases: set[str],
    pattern: re.Pattern[str],
    allow: tuple[re.Pattern[str], ...],
    *,
    texts: Iterable[tuple[str, str, str]] | None = None,
) -> list[Issue]:
    """Findings for every citation-shaped token in a rendered text that is no rule, no alias and not allowed.

    A citation is whatever `pattern` matches. It resolves when it is the ID of a kit or overlay item, an alias, or a
    term that an `allow` expression matches in full (a digest name such as SHA-256, for instance).
    """
    known = kit.all_ids() | frozenset(rules) | aliases
    found: set[tuple[str, str, str]] = set()
    sources = _cited_texts(kit, rules) if texts is None else texts
    for where, label, text in sources:
        for match in pattern.finditer(text):
            token = match.group(0)
            if token in known or any(expression.fullmatch(token) for expression in allow):
                continue
            found.add((where, label, token))
    return [
        Issue(where, "unresolved-citation", f"the {label} cites {token}, which is no rule, no alias and not allowed")
        for where, label, token in sorted(found)
    ]


def overlay_profile(spec: OverlaySpec, kit: m.Kit, target_name: str) -> m.Profile:
    """The profile an overlay target stands for: the overlay's parameter values, then the target's own."""
    body = spec.targets.get(target_name)
    if body is None:
        raise KitError([Issue(OVERLAY_FILE, "unknown-target", f"the overlay defines no target {target_name!r}")])
    issues: list[Issue] = []
    data: dict[str, object] = dict(body)
    data["name"] = f"{spec.name}-{target_name}"
    data["target"] = target_name
    own = data.get("params", {})
    merged = dict(spec.params)
    if isinstance(own, dict):
        merged.update(own)
    data["params"] = merged
    profile = parse_profile(data, f"{OVERLAY_FILE}[targets.{target_name}]", issues)
    if profile is None:
        raise KitError(issues)
    return profile


def load_policy(path: Path, *, root: Path | None = None) -> OverridePolicy:
    """Read an override policy file, or raise `KitError` naming every problem."""
    issues: list[Issue] = []
    where = path.name
    if root is not None and not path.resolve().is_relative_to(root.resolve()):
        raise KitError([Issue(where, "outside-root", "the implicit policy must stay within the overlay tree")])
    sources: dict[str, bytes] = {}
    data = read_toml(path, path.parent, issues, sources)
    if data is None:
        raise KitError(issues)
    top = Reader(data, where, issues)
    top.unknown(POLICY_KEYS)
    raw = top.data.get("allow", [])
    if not isinstance(raw, list):
        top.issue("bad-type", "'allow' must be an array of tables")
        raw = []
    entries: list[PolicyEntry] = []
    seen: set[tuple[str, str, str]] = set()
    for number, body in enumerate(raw, start=1):
        label = f"{where}[[allow]] #{number}"
        if not isinstance(body, dict):
            issues.append(Issue(label, "bad-type", "an entry must be a table"))
            continue
        reader = Reader(body, label, issues)
        reader.unknown(ALLOW_KEYS)
        route = reader.string("route")
        if route and route not in ROUTES:
            reader.issue("bad-value", f"route must be one of {', '.join(ROUTES)}")
        target = reader.string("target")
        value = reader.string("value")
        reason = reader.string("reason")
        decision = reader.string("decision")
        expires = reader.string("expires", required=False) or None
        notice = reader.string("notice", required=False) or None
        carrier = reader.string("carrier", required=False) or None
        digest = reader.string("digest", required=False) or None
        if digest is not None and not (
            route == ROUTE_RULE and value == REPLACED and re.fullmatch(r"[0-9a-f]{64}", digest)
        ):
            reader.issue("bad-value", "digest belongs to a replaced rule and is a lower-case SHA-256")
        if expires is not None:
            try:
                parsed = datetime.fromisoformat(expires)
            except ValueError:
                reader.issue("bad-value", f"expires {expires!r} is not an ISO 8601 date and time")
            else:
                if parsed.tzinfo is None:
                    reader.issue("bad-value", "expires needs an offset, for example +01:00 or Z")
            if notice is None:
                reader.issue("missing-key", "an entry with expires needs a notice: the end-date phrase to render")
            if carrier is None and route != ROUTE_RULE:
                reader.issue(
                    "missing-key", "an entry with expires needs a carrier: the item whose text states the end date"
                )
        elif notice is not None or carrier is not None:
            reader.issue("bad-value", "notice and carrier belong to an entry with expires")
        key = (route, target, value)
        if key in seen:
            reader.issue("duplicate-entry", f"{route} {target}={value} is allowed twice")
        seen.add(key)
        entries.append(PolicyEntry(route, target, value, reason, decision, expires, notice, carrier, digest))
    if issues:
        raise KitError(issues)
    return OverridePolicy(entries=tuple(sorted(entries)), source=where, digest=tree_digest(sources))
