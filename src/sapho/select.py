"""Rule selection (RFC 9.1, step 3): the core, the selected modules, commands, adapters and everything they depend on.

Nothing is cut silently. If a selected item needs a capability the profile lacks, or depends on something that cannot
be selected, the selection is reported unsupported.
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from dataclasses import dataclass, replace

from . import model as m
from .errors import UnsupportedSelectionError
from .overlay import OverlaySpec
from .profile import ResolvedProfile

SECTION_AUTHORITY = "authority"
SECTION_RULES = "rules"
SECTION_COMMANDS = "commands"
SECTION_ADAPTERS = "adapters"
SECTION_PROJECT = "project"
SECTION_ORDER = (SECTION_AUTHORITY, SECTION_RULES, SECTION_COMMANDS, SECTION_ADAPTERS, SECTION_PROJECT)

KIND_RULE = "rule"
KIND_COMMAND = "command"
KIND_MODEL_ADAPTER = "model-adapter"
KIND_HARNESS_ADAPTER = "harness-adapter"
KIND_OVERLAY_RULE = "overlay-rule"


@dataclass(frozen=True)
class Item:
    """One unit of the packet: a rule, a command form or an adapter, with its parameters filled in."""

    id: str
    kind: str
    layer: str
    section: str
    title: str
    security: bool
    required: bool
    priority: int
    depends_on: tuple[str, ...]
    text: str
    short: str
    source: str
    digest: str
    drop_first: bool = False
    sort_key: tuple[int, str] = (0, "")
    aliases: tuple[str, ...] = ()
    refines: tuple[str, ...] = ()
    retain_full: bool = False

    @property
    def mandatory_by_flags(self) -> bool:
        return self.security or self.required or self.retain_full


def substitute(text: str, params: Mapping[str, str]) -> str:
    """Fill `{{name}}` placeholders with parameter values."""
    return re.sub(m.PARAM_PLACEHOLDER, lambda match: params[match.group(1)], text)


def _clean(text: str) -> str:
    return m.normalize_text(text).rstrip("\n")


def _rule_item(
    rule: m.Rule,
    params: Mapping[str, str],
    layer_rank: int,
    drop_first: bool,
    *,
    replacement: bool = False,
    section: str = SECTION_RULES,
    kind: str = KIND_RULE,
    aliases: tuple[str, ...] = (),
) -> Item:
    text = _clean(substitute(rule.text, params))
    short = _clean(substitute(rule.short, params)) if rule.short else ""
    # An approved replacement can appear in either form. Frame the two
    # substituted strings unambiguously, even if they contain newlines.
    approved = text
    if replacement and short and not (rule.required or rule.security):
        approved = json.dumps(["replacement-v2", text, short], ensure_ascii=False, separators=(",", ":"))
    return Item(
        id=rule.id,
        kind=kind,
        layer=rule.layer,
        section=section,
        title=rule.title,
        security=rule.security,
        required=rule.required,
        priority=rule.priority,
        depends_on=rule.depends_on,
        text=text,
        short=short,
        source=rule.source,
        digest=m.text_digest(approved),
        drop_first=drop_first,
        sort_key=(layer_rank, rule.id),
        aliases=aliases,
        refines=rule.refines if rule.layer == m.OVERLAY_LAYER else (),
    )


def _command_item(command: m.Command, form: m.Form, params: Mapping[str, str], aliases: tuple[str, ...] = ()) -> Item:
    text = _clean(substitute(form.text, params))
    return Item(
        id=command.id,
        kind=KIND_COMMAND,
        layer=f"command:{command.name.lstrip('!')}",
        section=SECTION_COMMANDS,
        title=f"{command.name} {command.title}",
        security=command.security,
        required=command.required,
        priority=command.priority,
        depends_on=command.depends_on,
        text=text,
        short=_clean(substitute(form.short, params)) if form.short else "",
        source=command.source,
        digest=m.text_digest(text),
        sort_key=(0, command.id),
        aliases=aliases,
    )


def _adapter_item(
    adapter: m.ModelAdapter | m.HarnessAdapter, kind: str, params: Mapping[str, str], aliases: tuple[str, ...] = ()
) -> Item:
    text = _clean(substitute(adapter.text, params))
    security = adapter.security if isinstance(adapter, m.ModelAdapter) else False
    required = adapter.required if isinstance(adapter, m.ModelAdapter) else False
    depends_on = adapter.depends_on if isinstance(adapter, m.ModelAdapter) else ()
    return Item(
        id=adapter.id,
        kind=kind,
        layer="adapter:model" if kind == KIND_MODEL_ADAPTER else "adapter:harness",
        section=SECTION_ADAPTERS,
        title=adapter.title,
        security=security,
        required=required,
        priority=adapter.priority,
        depends_on=depends_on,
        text=text,
        short=_clean(substitute(adapter.short, params)) if adapter.short else "",
        source=adapter.source,
        digest=m.text_digest(text),
        sort_key=(0 if kind == KIND_MODEL_ADAPTER else 1, adapter.id),
        aliases=aliases,
    )


def applies(rule: m.Rule, resolved: ResolvedProfile) -> bool:
    """Whether a kit rule belongs in a render for this profile: a core rule or one of a selected module, whose own
    requirements the capabilities meet."""
    in_scope = rule.layer == m.CORE_LAYER or rule.module in resolved.modules
    return in_scope and frozenset(rule.requires) <= resolved.capabilities


def withheld_items(
    kit: m.Kit, resolved: ResolvedProfile, overlay: OverlaySpec | None, items: tuple[Item, ...]
) -> tuple[Item, ...]:
    """Replacements of kit rules that apply to this profile, where the replacement itself is not selected.

    A replacement that needs more capabilities than the rule it replaces takes the rule out of narrower renders. Those
    renders list it as dropped, so the rule never vanishes while the header only says it was replaced.
    """
    if overlay is None:
        return ()
    present = {item.id for item in items}
    found = []
    for rule_id in sorted(overlay.replaced()):
        original, rule = kit.rules.get(rule_id), overlay.rules.get(rule_id)
        if original is None or rule is None or rule_id in present or not applies(original, resolved):
            continue
        found.append(
            _rule_item(rule, resolved.params, 0, False, kind=KIND_OVERLAY_RULE, replacement=True, section=SECTION_RULES)
        )
    return tuple(found)


def select_items(kit: m.Kit, resolved: ResolvedProfile, overlay: OverlaySpec | None = None) -> tuple[Item, ...]:
    """The items of a render in assembly order: authority, rules, commands, adapters, project rules.

    With an overlay, replaced and disabled kit rules are taken out of the pool and the overlay's own rules join it.
    """
    caps = resolved.capabilities
    params = resolved.params
    manifest = kit.manifest
    layer_rank = {m.CORE_LAYER: 0, m.OVERLAY_LAYER: 0}
    for index, name in enumerate(manifest.modules, start=1):
        layer_rank[f"module:{name}"] = index
    drop_first = frozenset(resolved.model.drop_first) if resolved.model is not None else frozenset()
    excluded = (overlay.replaced() | overlay.disabled()) if overlay is not None else frozenset()
    disabled = overlay.disabled() if overlay is not None else frozenset()
    pool: dict[str, m.Rule] = {rule_id: rule for rule_id, rule in kit.rules.items() if rule_id not in excluded}
    if overlay is not None:
        pool.update(overlay.rules)

    chosen: dict[str, Item] = {}
    legacy: dict[str, list[str]] = {}
    if overlay is not None:
        for alias, target in overlay.aliases.items():
            legacy.setdefault(target, []).append(alias)

    def aliases_of(item_id: str) -> tuple[str, ...]:
        return tuple(sorted(legacy.get(item_id, ())))

    def add_rule(rule: m.Rule) -> None:
        if rule.id in chosen:
            return
        original = kit.rules.get(rule.id) if rule.layer == m.OVERLAY_LAYER else None
        if original is not None:
            # A replacement takes the place of the kit rule: same section, module rank and drop-first standing.
            chosen[rule.id] = _rule_item(
                rule,
                params,
                layer_rank.get(original.layer, 99),
                rule.id in drop_first,
                kind=KIND_OVERLAY_RULE,
                replacement=True,
                aliases=aliases_of(rule.id),
            )
        elif rule.layer == m.OVERLAY_LAYER:
            chosen[rule.id] = _rule_item(
                rule, params, 0, False, section=SECTION_PROJECT, kind=KIND_OVERLAY_RULE, aliases=aliases_of(rule.id)
            )
        else:
            chosen[rule.id] = _rule_item(
                rule, params, layer_rank.get(rule.layer, 99), rule.id in drop_first, aliases=aliases_of(rule.id)
            )

    authority = pool[manifest.authority_rule]
    chosen[authority.id] = replace(
        _rule_item(
            authority,
            params,
            -1,
            False,
            aliases=aliases_of(authority.id),
            kind=KIND_OVERLAY_RULE if authority.layer == m.OVERLAY_LAYER else KIND_RULE,
        ),
        section=SECTION_AUTHORITY,
    )

    def scope(rule: m.Rule) -> m.Rule:
        """The kit rule whose module scope a rule takes: the rule it replaces, else itself."""
        return kit.rules.get(rule.id, rule) if rule.layer == m.OVERLAY_LAYER else rule

    for rule in pool.values():
        if scope(rule).layer == m.CORE_LAYER and frozenset(rule.requires) <= caps:
            add_rule(rule)
    for rule in pool.values():
        if not frozenset(rule.requires) <= caps:
            continue
        if scope(rule).module in resolved.modules or scope(rule).layer == m.OVERLAY_LAYER:
            add_rule(rule)

    unsupported: list[str] = []
    for command in sorted(kit.commands.values(), key=lambda c: c.id):
        bare = command.name.lstrip("!")
        wanted = resolved.command_names is None or bare in resolved.command_names
        form = command.form_for(caps)
        if form is None:
            # A security or required command never just disappears: the profile cannot carry it, whatever its
            # command list says. Leaving one out of the list is an override only where a form would be rendered.
            if command.security or command.required or (wanted and resolved.command_names is not None):
                unsupported.append(f"command {command.name} has no form for the capabilities {', '.join(sorted(caps))}")
            continue
        if not wanted:
            continue
        chosen[command.id] = _command_item(command, form, params, aliases_of(command.id))

    if resolved.model is not None:
        chosen[resolved.model.id] = _adapter_item(
            resolved.model, KIND_MODEL_ADAPTER, params, aliases_of(resolved.model.id)
        )
    if resolved.harness is not None:
        harness_params = {**params, "max_bytes": str(resolved.harness_limit)}
        chosen[resolved.harness.id] = _adapter_item(
            resolved.harness, KIND_HARNESS_ADAPTER, harness_params, aliases_of(resolved.harness.id)
        )

    queue = list(chosen.values())
    while queue:
        item = queue.pop()
        for dep_id in item.depends_on:
            if dep_id in chosen:
                continue
            dep_rule = pool.get(dep_id)
            dep_command = kit.commands.get(dep_id)
            if dep_id in disabled:
                unsupported.append(f"{item.id} depends on {dep_id}, which the overlay disabled")
            elif dep_rule is not None:
                if not frozenset(dep_rule.requires) <= caps:
                    unsupported.append(f"{item.id} depends on {dep_id}, which needs {', '.join(dep_rule.requires)}")
                    continue
                add_rule(dep_rule)
                queue.append(chosen[dep_id])
            elif dep_command is not None:
                dep_form = dep_command.form_for(caps)
                if dep_form is None:
                    unsupported.append(f"{item.id} depends on command {dep_id}, which has no form for this profile")
                    continue
                chosen[dep_id] = _command_item(dep_command, dep_form, params, aliases_of(dep_id))
                queue.append(chosen[dep_id])
            else:
                unsupported.append(f"{item.id} depends on {dep_id}, which cannot be selected")
    if unsupported:
        raise UnsupportedSelectionError("; ".join(sorted(set(unsupported))))

    def order(item: Item) -> tuple[int, int, str]:
        return (SECTION_ORDER.index(item.section), item.sort_key[0], item.id)

    ordered = [chosen[authority.id]] + sorted((i for i in chosen.values() if i.id != authority.id), key=order)
    return tuple(ordered)
