"""Overlay merge checks (RFC 9.1, step 4): which overrides an overlay asks for, beyond the ones it declares.

Three things come out of a merge. The overrides the overlay declares (replace or disable a rule). The narrowing of a
rule's applicability by a replacement. And every undeclared overlap: an overlay rule that shares a topic with
a security rule it neither refines nor replaces. Each is an override that the override policy must allow.
"""

from __future__ import annotations

from dataclasses import replace

from . import model as m
from .overlay import REPLACED, OverlaySpec
from .overrides import ROUTE_REQUIRES, ROUTE_RULE, ROUTE_TOPIC, Override
from .profile import ResolvedProfile
from .select import KIND_OVERLAY_RULE, KIND_RULE, Item, applies


def overlay_overrides(
    kit: m.Kit,
    overlay: OverlaySpec,
    items: tuple[Item, ...],
    resolved: ResolvedProfile,
    withheld: tuple[Item, ...] = (),
) -> list[Override]:
    """All overrides an overlay needs permission for, given the profile and the items selected for a render.

    A replacement is an override of this render only where it matters: its text is rendered, or the rule it replaces
    would have been. On a narrower target neither is true, and a digest pinned to the replacement's text is not checked.
    A replacement `withheld` for its capabilities (see `select.withheld_items`) is checked against its own text.
    """
    rendered = {item.id: item.digest for item in (*items, *withheld) if item.kind == KIND_OVERLAY_RULE}
    found: list[Override] = []
    for request in overlay.requests:
        if request.route == ROUTE_RULE and request.value == REPLACED:
            original = kit.rules.get(request.target)
            if request.target not in rendered and (original is None or not applies(original, resolved)):
                continue
            found.append(replace(request, digest=rendered.get(request.target, "")))
        else:
            found.append(request)
    rule_sources = {**kit.rules, **overlay.rules}
    effective_guards = {
        item.id: rule_sources[item.id]
        for item in items
        if item.kind in {KIND_RULE, KIND_OVERLAY_RULE} and item.security
    }
    for rule_id, rule in sorted(overlay.rules.items()):
        original = kit.rules.get(rule_id)
        # Any replacement that needs more than the rule it replaces takes the rule out of narrower renders.
        if original is not None and not set(rule.requires) <= set(original.requires):
            found.append(Override(ROUTE_REQUIRES, rule_id, ",".join(sorted(rule.requires))))
        if not any(item.id == rule_id and item.kind == KIND_OVERLAY_RULE for item in items):
            continue
        for guard_id, guarded in effective_guards.items():
            if guard_id == rule_id or guard_id in rule.refines:
                continue
            if set(rule.topics) & set(guarded.topics):
                found.append(Override(ROUTE_TOPIC, rule_id, guard_id))
    return found
