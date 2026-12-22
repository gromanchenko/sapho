"""Overrides: the ways a rule can be weakened without touching its text, and the policy that allows them (RFC 5.7).

An override is a change a consumer asks for. The override policy, which the consumer keeps in its own overlay, says
which overrides are permitted. The renderer refuses every override the policy does not cover; the render header only
discloses what was applied. Nothing here reads the clock: expiry is checked separately, with an explicit date.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass

from . import model as m
from .errors import Issue, PolicyViolationError
from .profile import ResolvedProfile

ROUTE_RULE = "rule"
ROUTE_PARAMETER = "parameter"
ROUTE_MODULE = "module"
ROUTE_REQUIRES = "requires"
ROUTE_CAPABILITIES = "capabilities"
ROUTE_TOPIC = "topic"
ROUTE_COMMAND = "command"
ROUTES = (ROUTE_RULE, ROUTE_PARAMETER, ROUTE_MODULE, ROUTE_REQUIRES, ROUTE_CAPABILITIES, ROUTE_TOPIC, ROUTE_COMMAND)
ROUTE_MEANING = {
    ROUTE_RULE: "replace or disable a rule",
    ROUTE_PARAMETER: "loosen a security-impacting parameter",
    ROUTE_MODULE: "deselect a module that carries a security rule",
    ROUTE_REQUIRES: "narrow a security rule's applicability",
    ROUTE_CAPABILITIES: "declare fewer capabilities than the harness has",
    ROUTE_TOPIC: "add a rule that shares a topic with a security rule without declaring that it refines it",
    ROUTE_COMMAND: "deselect a security or required command",
}


@dataclass(frozen=True, order=True)
class Override:
    """A requested weakening; `value` is the new setting (a parameter value, `replaced`, `disabled`, a list)."""

    route: str
    target: str
    value: str
    reason: str = ""
    digest: str = ""

    def key(self) -> tuple[str, str, str]:
        return (self.route, self.target, self.value)

    def label(self) -> str:
        return f"{self.route} {self.target}={self.value}"


@dataclass(frozen=True, order=True)
class PolicyEntry:
    """One permitted override, with the reason and the decision that approved it.

    `expires` (ISO 8601 with an offset) marks a temporary entry. The renderer never reads the clock; `sapho check
    --as-of DATE` compares. `notice` is the end-date phrase that must appear in the rendered text of `carrier`, so
    that sessions see the limit. `digest`, on a `replaced` entry, binds the approval to the rendered text of the
    replacement (the digest in `effective-policy.json`), so a later edit of that text needs a new approval.
    """

    route: str
    target: str
    value: str
    reason: str
    decision: str
    expires: str | None = None
    notice: str | None = None
    carrier: str | None = None
    digest: str | None = None

    def key(self) -> tuple[str, str, str]:
        return (self.route, self.target, self.value)


@dataclass(frozen=True)
class OverridePolicy:
    entries: tuple[PolicyEntry, ...] = ()
    source: str = ""
    digest: str = ""

    def covering(self, override: Override) -> PolicyEntry | None:
        for entry in self.entries:
            if entry.key() == override.key():
                return entry
        return None


@dataclass(frozen=True)
class AppliedOverride:
    """An override together with the policy entry that allowed it."""

    override: Override
    entry: PolicyEntry

    def describe(self) -> str:
        text = self.override.label()
        if self.entry.notice:
            text += f" ({self.entry.notice})"
        return text


def enforce(requested: Iterable[Override], policy: OverridePolicy) -> tuple[AppliedOverride, ...]:
    """Return the applied overrides, or raise `PolicyViolationError` naming every override the policy does not cover."""
    applied: list[AppliedOverride] = []
    issues: list[Issue] = []
    for override in sorted(set(requested)):
        entry = policy.covering(override)
        if entry is None:
            issues.append(
                Issue(
                    override.label(),
                    "override-not-in-policy",
                    f"{ROUTE_MEANING.get(override.route, override.route)}: no override-policy entry allows "
                    f"{override.route} {override.target} = {override.value}",
                )
            )
            continue
        if entry.digest is not None and entry.digest != override.digest:
            issues.append(
                Issue(
                    override.label(),
                    "override-digest-mismatch",
                    f"the policy approves a replacement whose text has digest {entry.digest[:12]}; "
                    f"the one in this render has {override.digest[:12] or 'no rendered text'}",
                )
            )
            continue
        applied.append(AppliedOverride(override, entry))
    if issues:
        raise PolicyViolationError(issues)
    return tuple(applied)


def profile_overrides(kit: m.Kit, resolved: ResolvedProfile) -> list[Override]:
    """The overrides a profile asks for by itself: a looser security parameter, a dropped security module, a security or
    required command left out of the command list, fewer capabilities than the harness has. Overlay-driven routes are
    detected where the overlay is merged."""
    found: list[Override] = []
    for name, value in sorted(resolved.params.items()):
        spec = kit.manifest.params[name]
        if spec.security_impact and spec.looser_than_default(value):
            found.append(Override(ROUTE_PARAMETER, name, value))
    for module in resolved.auto_modules:
        if module in resolved.modules:
            continue
        carries_security = any(
            rule.module == module and rule.security and frozenset(rule.requires) <= resolved.capabilities
            for rule in kit.rules.values()
        )
        if carries_security:
            found.append(Override(ROUTE_MODULE, module, "deselected"))
    if resolved.command_names is not None:
        for command in sorted(kit.commands.values(), key=lambda c: c.id):
            if not (command.security or command.required) or command.name.lstrip("!") in resolved.command_names:
                continue
            if command.form_for(resolved.capabilities) is not None:
                found.append(Override(ROUTE_COMMAND, command.id, "deselected"))
    if resolved.harness is not None and resolved.capabilities < frozenset(resolved.harness.capabilities):
        found.append(Override(ROUTE_CAPABILITIES, resolved.harness.name, ",".join(sorted(resolved.capabilities))))
    return found
