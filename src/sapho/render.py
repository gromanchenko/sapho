"""Rendering: header, packet layout, targets and the effective policy (RFC 9.1, steps 5 and 6, and 9.3).

Output is a pure function of the kit, the profile, the overlay and the override policy: no clock, no environment, no
absolute path, so repeated renders are byte-identical. The estimate in the header counts the packet including the
header itself; the number in it is one word whatever its value, so the estimate does not depend on it.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import tempfile
from collections.abc import Mapping
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any

from . import __version__
from . import model as m
from .errors import (
    Issue,
    KitError,
    LosslessViolationError,
    NoDropViolationError,
    PolicyViolationError,
    UnsupportedBandError,
)
from .estimate import ESTIMATOR_ID, ESTIMATOR_NOTE, estimate_tokens
from .loader import portable_output_filename
from .merge import overlay_overrides
from .overlay import OverlaySpec, citation_issues
from .overrides import ROUTE_RULE, AppliedOverride, OverridePolicy, enforce, profile_overrides
from .profile import ResolvedProfile, resolve_profile
from .select import (
    SECTION_ADAPTERS,
    SECTION_AUTHORITY,
    SECTION_COMMANDS,
    SECTION_PROJECT,
    SECTION_RULES,
    Item,
    select_items,
    withheld_items,
)
from .size import FORM_DROPPED, FORM_FULL, FORM_SHORT, Assembler, Plan, mandatory_size, size_packet

POLICY_FILENAME = "effective-policy.json"
POLICY_SCHEMA = 1
SECTION_TITLES = {
    SECTION_AUTHORITY: "Authority",
    SECTION_RULES: "Rules",
    SECTION_COMMANDS: "Commands",
    SECTION_ADAPTERS: "Adapters",
    SECTION_PROJECT: "Project rules",
}
DOCUMENT_TITLE = "Session rules"
# What the markers on the headings mean, in the words of the authority rule. A packet that did not say which rules are
# security or required rules could not be followed: the authority rule treats them differently from every other rule.
CLASS_LEGEND = (
    "Headings marked [security] or [required] name the security and required rules of this packet; "
    "a security rule is also required."
)
ACK_TITLE = "Acknowledgement"
ACK_INTRO = "Reply to your first message with exactly this line:"
ACK_WAIT = "Only that line, in one final message."


@dataclass(frozen=True)
class RenderContext:
    """Everything the layout needs besides the sized forms."""

    kit: m.Kit
    resolved: ResolvedProfile
    items: tuple[Item, ...]
    applied: tuple[AppliedOverride, ...] = ()
    overlay_name: str | None = None
    overlay_digest: str | None = None
    policy_digest: str | None = None
    # Replacements that take an applicable kit rule out of this render; listed as dropped, never sized.
    withheld: tuple[Item, ...] = ()


@dataclass(frozen=True)
class RenderResult:
    """A finished render: the target file, the effective policy and the sizing plan."""

    filename: str
    text: str
    policy_json: str
    plan: Plan
    resolved: ResolvedProfile
    context: RenderContext = field(repr=False)

    def files(self) -> dict[str, str]:
        _check_output_filename(self.filename)
        return {self.filename: self.text, POLICY_FILENAME: self.policy_json}


def _check_output_filename(filename: str) -> None:
    if not portable_output_filename(filename):
        raise KitError([Issue("target", "bad-filename", "filename must be a portable plain file name")])
    if filename.casefold() == POLICY_FILENAME.casefold():
        raise KitError([Issue("target", "output-collision", "target filename collides with the policy sidecar")])


def acknowledgement(context: RenderContext) -> str:
    line = context.kit.manifest.acknowledgement.format(
        version=context.kit.manifest.version, profile=context.resolved.profile.name
    )
    if not line.strip() or line.splitlines() != [line]:
        raise KitError([Issue("profile", "bad-acknowledgement", "acknowledgement must be a single line")])
    return line


class _Style:
    """Markdown or plain-text layout."""

    def __init__(self, fmt: str) -> None:
        self.markdown = fmt == "markdown"

    def document(self, title: str) -> str:
        return f"# {title}" if self.markdown else title.upper()

    def section(self, title: str) -> str:
        return f"## {title}" if self.markdown else title.upper()

    def item(self, heading: str) -> str:
        return f"### {heading}" if self.markdown else heading

    def code(self, text: str) -> str:
        return f"`{text}`" if self.markdown else text


def _label(item: Item) -> str:
    """How an item is named in a render: a legacy ID first, with the item's own ID beside it; a project rule shows the
    kit rule it refines."""
    label = f"{', '.join(item.aliases)} ({item.id})" if item.aliases else item.id
    return f"{label} (refines {', '.join(item.refines)})" if item.refines else label


def _marker(item: Item) -> str:
    """The class of an item as the heading shows it: [security], or [required] for a required item that is not security.
    The loader refuses a security item that is not required, so one word says both."""
    if item.security:
        return " [security]"
    if item.required:
        return " [required]"
    return ""


def _heading(item: Item, archive: bool) -> str:
    if item.kind == "command":
        name, _, title = item.title.partition(" ")
        return f"{_label(item)} {name}" + (f" {title}" if archive and title else "") + _marker(item)
    return (f"{_label(item)} {item.title}" if archive else _label(item)) + _marker(item)


def _body(context: RenderContext, forms: Mapping[str, str]) -> str:
    style = _Style(context.resolved.target.format)
    archive = not context.resolved.target.injectable
    chunks: list[str] = [style.document(DOCUMENT_TITLE)]
    source = "kit only" if context.overlay_name is None else f"kit and overlay {context.overlay_name}"
    manifest = context.kit.manifest
    chunks.append(f"{manifest.name} {manifest.version}. Profile: {context.resolved.profile.name}. Source: {source}.")
    if archive:
        chunks.append(_index(context, forms))
    current: str | None = None
    for item in context.items:
        form = forms.get(item.id)
        if form is None or form == FORM_DROPPED:
            continue
        if item.section != current:
            current = item.section
            chunks.append(style.section(SECTION_TITLES[item.section]))
        chunks.append(style.item(_heading(item, archive)))
        chunks.append(item.text if form == FORM_FULL or not item.short else item.short)
        if item.section == SECTION_AUTHORITY:
            chunks.append(CLASS_LEGEND)
    if not archive:
        intro, wait = ACK_INTRO, ACK_WAIT
        if context.resolved.params.get("acknowledgement_mode", "ack-only") == "ack-and-answer":
            intro = "First reply: include this exact line:"
            wait = "Also answer the user's request in that reply."
        chunks.append(style.section(ACK_TITLE))
        chunks.append(f"{intro} {style.code(acknowledgement(context))}")
        chunks.append(wait)
    return "\n\n".join(chunks) + "\n"


def _index(context: RenderContext, forms: Mapping[str, str]) -> str:
    """The generated index of the full reference: every rule by ID, so it cannot go stale."""
    lines = ["| ID | Kind | Layer | Flags | Title |", "|---|---|---|---|---|"]
    for item in sorted((i for i in context.items if forms.get(i.id)), key=lambda i: i.id):
        flags = ", ".join(flag for flag, on in (("security", item.security), ("required", item.required)) if on)
        lines.append(f"| {_label(item)} | {item.kind} | {item.layer} | {flags} | {item.title.replace('|', '/')} |")
    return "\n".join(lines)


def _header(context: RenderContext, forms: Mapping[str, str], packet_tokens: int) -> str:
    resolved = context.resolved
    manifest = context.kit.manifest
    dropped = sorted({i for i, f in forms.items() if f == FORM_DROPPED} | {item.id for item in context.withheld})
    shortened = sorted(i for i, f in forms.items() if f == FORM_SHORT)
    if resolved.band is not None and resolved.budget_tokens is not None:
        floor = manifest.floor(resolved.band)
        budget = (
            f"{resolved.budget_tokens} tokens (band {resolved.band}, floor {floor}, "
            f"fraction {manifest.band_fraction}); packet {packet_tokens} tokens"
        )
    else:
        budget = f"none (archive, not an injectable packet); packet {packet_tokens} tokens"
    profile = resolved.profile
    model_name = resolved.model.name if resolved.model else "none"
    harness_name = resolved.harness.name if resolved.harness else "none"
    lines = [
        "sapho render",
        f"kit: {manifest.name} {manifest.version}",
        f"renderer: sapho {__version__}",
        f"source: sha256:{context.kit.digest}",
        "overlay: kit-only"
        if context.overlay_digest is None
        else f"overlay: {context.overlay_name} sha256:{context.overlay_digest}",
        f"profile: {profile.name}; target {resolved.target.name}; model {model_name}; harness {harness_name}; "
        f"capabilities {','.join(sorted(resolved.capabilities))}"
        + (f"; band {resolved.band}" if resolved.band else ""),
        "capability baseline: "
        + (f"harness declares {','.join(sorted(resolved.harness.capabilities))}" if resolved.harness else "none"),
        f"estimator: {ESTIMATOR_ID} ({ESTIMATOR_NOTE})",
        f"budget: {budget}",
        *_harness_limit_line(resolved),
        "overrides: " + ("; ".join(a.describe() for a in context.applied) if context.applied else "none"),
        f"completeness: {resolved.completeness}",
        "shortened: " + (", ".join(shortened) if shortened else "none"),
        "dropped: " + (", ".join(dropped) if dropped else "none"),
    ]
    if resolved.target.header == "comment":
        metadata = "\n".join(lines).replace("--", "&#45;&#45;")
        return "<!-- " + metadata + "\n-->\n\n"
    return "\n".join(lines) + "\n\n"


def _harness_limit_line(resolved: ResolvedProfile) -> list[str]:
    """What the harness reads, and where that figure comes from. None without a harness adapter."""
    if resolved.harness is None or resolved.harness_limit is None:
        return []
    if resolved.native_max_bytes is not None:
        source = f"configured native value; adapter default {resolved.harness.max_bytes}"
    else:
        source = "adapter default"
    return [f"harness read limit: {resolved.harness_limit} bytes ({source})"]


def build_assembler(context: RenderContext) -> Assembler:
    def assemble(forms: Mapping[str, str]) -> str:
        body = _body(context, forms)
        tokens = estimate_tokens(_header(context, forms, 0) + body)
        return _header(context, forms, tokens) + body

    return assemble


def _shown_digest(item: Item, form: str) -> str | None:
    """The digest of the wording the packet shows for an item, so a policy diff sees a changed short form."""
    if form == FORM_DROPPED:
        return None
    return m.text_digest(item.text if form == FORM_FULL or not item.short else item.short)


def effective_policy(context: RenderContext, plan: Plan) -> dict[str, Any]:
    """The machine-readable record of what was rendered and under which overrides (RFC 5.7)."""
    resolved = context.resolved
    manifest = context.kit.manifest
    rules = []
    for item in sorted((*context.items, *context.withheld), key=lambda i: i.id):
        entry: dict[str, Any] = {
            "id": item.id,
            "kind": item.kind,
            "layer": item.layer,
            "source": item.source,
            "digest": item.digest,
            "security": item.security,
            "required": item.required,
            "priority": item.priority,
            "form": plan.forms.get(item.id, FORM_DROPPED),
            "shown_digest": _shown_digest(item, plan.forms.get(item.id, FORM_DROPPED)),
        }
        if item.aliases:
            entry["aliases"] = list(item.aliases)
        if item.refines:
            entry["refines"] = list(item.refines)
        rules.append(entry)
    return {
        "schema": POLICY_SCHEMA,
        "kit": {"name": manifest.name, "version": manifest.version, "digest": context.kit.digest},
        "renderer": __version__,
        "overlay": None
        if context.overlay_digest is None
        else {"name": context.overlay_name, "digest": context.overlay_digest, "policy_digest": context.policy_digest},
        "profile": {
            "name": resolved.profile.name,
            "target": resolved.target.name,
            "model": resolved.model.name if resolved.model else None,
            "harness": resolved.harness.name if resolved.harness else None,
            "capabilities": sorted(resolved.capabilities),
            "capability_baseline": sorted(resolved.harness.capabilities) if resolved.harness else None,
            "band": resolved.band,
            "budget_tokens": resolved.budget_tokens,
            "byte_limit": resolved.byte_limit,
            **({"max_bytes": resolved.profile.max_bytes} if resolved.profile.max_bytes is not None else {}),
            "harness_limit": resolved.harness_limit,
            "native_max_bytes": resolved.native_max_bytes,
            "modules": list(resolved.modules),
            "commands": sorted(item.title.split(" ", 1)[0] for item in context.items if item.kind == "command"),
            "lossless": resolved.lossless,
            "completeness": resolved.completeness,
        },
        "params": dict(sorted(resolved.params.items())),
        "overrides": [
            {
                "route": a.override.route,
                "target": a.override.target,
                "value": a.override.value,
                "digest": a.override.digest or None,
                "reason": a.entry.reason,
                "decision": a.entry.decision,
                "expires": a.entry.expires,
                "notice": a.entry.notice,
            }
            for a in sorted(context.applied, key=lambda a: a.override)
        ],
        "rules": rules,
        "packet": {
            "estimator": ESTIMATOR_ID,
            "words": plan.words,
            "tokens": plan.tokens,
            "bytes": plan.bytes,
            "digest": hashlib.sha256(plan.text.encode("utf-8")).hexdigest(),
            "acknowledgement": acknowledgement(context) if resolved.target.injectable else None,
        },
    }


def policy_json(policy: Mapping[str, Any]) -> str:
    return json.dumps(policy, indent=2, sort_keys=True, ensure_ascii=False) + "\n"


def _carrier_of(applied: AppliedOverride) -> str | None:
    """The item whose text must state the end date of an expiring override."""
    if applied.entry.expires is None:
        return None
    return applied.entry.carrier or (applied.override.target if applied.override.route == ROUTE_RULE else None)


def _pin_carriers(items: tuple[Item, ...], applied: tuple[AppliedOverride, ...]) -> tuple[Item, ...]:
    """Make the carrier of every expiring override mandatory, so the limit is always in the packet."""
    carriers = {c for c in map(_carrier_of, applied) if c is not None}
    present = {item.id for item in items}
    missing = sorted(carriers - present)
    if missing:
        raise PolicyViolationError(
            [
                Issue(c, "notice-not-rendered", "the carrier of an expiring override is not in this render")
                for c in missing
            ]
        )
    return tuple(replace(item, retain_full=True) if item.id in carriers else item for item in items)


def _check_notices(items: tuple[Item, ...], applied: tuple[AppliedOverride, ...], plan: Plan) -> None:
    """Every expiring override must show its end date in the rendered text of its carrier."""
    by_id = {item.id: item for item in items}
    issues: list[Issue] = []
    for entry in applied:
        carrier = _carrier_of(entry)
        if carrier is None or entry.entry.notice is None:
            continue
        item = by_id[carrier]
        shown = item.text if plan.forms.get(carrier) == FORM_FULL else item.short
        if entry.entry.notice not in shown:
            issues.append(
                Issue(
                    carrier,
                    "notice-not-rendered",
                    f"the rendered text of {carrier} does not contain its end-date notice {entry.entry.notice!r}",
                )
            )
    if issues:
        raise PolicyViolationError(issues)


def build_context(
    kit: m.Kit,
    profile: m.Profile,
    *,
    policy: OverridePolicy | None = None,
    overlay: OverlaySpec | None = None,
) -> RenderContext:
    """The context a packet is measured in: the resolved profile, the selected items (the carrier of an expiring
    override is made mandatory) and the overrides that apply.

    `render` sizes the packet in exactly this context, so a tool that sizes alternatives builds it too and gets the
    figures `render` would get, header lines and pinned carriers included.
    """
    policy = policy or OverridePolicy()
    resolved = resolve_profile(kit, profile)
    if resolved.params.get("acknowledgement_mode", "ack-only") not in ("ack-only", "ack-and-answer"):
        raise KitError(
            [
                Issue(
                    f"profile {profile.name}",
                    "bad-param-value",
                    "'acknowledgement_mode' must be one of ack-only, ack-and-answer",
                )
            ]
        )
    items = select_items(kit, resolved, overlay)
    if overlay and overlay.citation_pattern:
        issues = citation_issues(
            kit,
            overlay.rules,
            set(overlay.aliases),
            re.compile(overlay.citation_pattern),
            tuple(re.compile(expr) for expr in overlay.citation_allow),
            texts=(
                (item.source, label, value)
                for item in items
                for label, value in (("title", item.title), ("text", item.text), ("short", item.short))
            ),
        )
        if issues:
            raise KitError(issues)
    requested = profile_overrides(kit, resolved)
    withheld = withheld_items(kit, resolved, overlay, items)
    if overlay is not None:
        requested += overlay_overrides(kit, overlay, items, resolved, withheld)
    applied = enforce(requested, policy)
    return RenderContext(
        kit=kit,
        resolved=resolved,
        items=_pin_carriers(items, applied),
        applied=applied,
        overlay_name=overlay.name if overlay is not None else None,
        overlay_digest=overlay.digest if overlay is not None else None,
        policy_digest=policy.digest or None,
        withheld=withheld,
    )


def _with_minimum_window(kit: m.Kit, error: UnsupportedBandError, window: int | None = None) -> UnsupportedBandError:
    """The same error, naming the smallest window that holds the security and required rules (budgets in tokens)."""
    if error.unit != "tokens":
        return error
    found = kit.manifest.smallest_band_holding(error.required)
    return UnsupportedBandError(
        error.band,
        error.required,
        error.budget,
        error.unit,
        window=window,
        minimum_band=found[0] if found else None,
        minimum_window=found[1] if found else None,
        no_band_holds=found is None,
    )


def render(
    kit: m.Kit,
    profile: m.Profile,
    *,
    policy: OverridePolicy | None = None,
    overlay: OverlaySpec | None = None,
) -> RenderResult:
    """Render one target for one profile. Raises on an invalid profile, an uncovered override or an unsupported band."""
    context = build_context(kit, profile, policy=policy, overlay=overlay)
    resolved = context.resolved
    _check_output_filename(resolved.target.filename)
    assemble = build_assembler(context)
    if resolved.target.injectable and resolved.band is None:
        # A window below the smallest band: never a packet fitted to it, always the error that names the minimum.
        required, _ = mandatory_size(context.items, assemble)
        assert profile.window_tokens is not None and resolved.budget_tokens is not None
        raise _with_minimum_window(
            kit, UnsupportedBandError("below every band", required, resolved.budget_tokens), profile.window_tokens
        )
    try:
        plan = size_packet(
            context.items,
            assemble,
            band=resolved.band,
            budget_tokens=resolved.budget_tokens,
            byte_limit=resolved.byte_limit,
            lossless=resolved.lossless,
            no_drop=resolved.no_drop,
        )
    except UnsupportedBandError as exc:
        raise _with_minimum_window(kit, exc) from exc
    if context.withheld:
        withheld = ", ".join(item.id for item in context.withheld)
        # An approved narrowing takes the rule out of this render; a complete target refuses that instead of hiding it.
        if resolved.lossless:
            raise LosslessViolationError(
                f"a lossless render would drop {withheld}: its replacement needs more capabilities"
            )
        if resolved.no_drop:
            raise NoDropViolationError(
                f"a no-drop render would drop {withheld}: its replacement needs more capabilities"
            )
        plan = replace(plan, forms={**plan.forms, **{item.id: FORM_DROPPED for item in context.withheld}})
    _check_notices(context.items, context.applied, plan)
    return RenderResult(
        filename=resolved.target.filename,
        text=plan.text,
        policy_json=policy_json(effective_policy(context, plan)),
        plan=plan,
        resolved=resolved,
        context=context,
    )


def write_result(result: RenderResult, out_dir: Path) -> list[Path]:
    """Write the target file and the effective policy; returns the paths written."""
    files = result.files()
    root = out_dir.resolve()
    destinations = [(out_dir / name).resolve() for name in files]
    if any(not path.is_relative_to(root) for path in destinations) or len(set(destinations)) != len(files):
        raise KitError(
            [Issue("output", "outside-root", "render destinations escape or alias inside the output directory")]
        )
    out_dir.mkdir(parents=True, exist_ok=True)
    # Stage both writes on the destination filesystem. A handled failure during
    # replacement must leave the preceding pair intact. This is not crash atomic.
    paths = [out_dir / name for name in files]
    with tempfile.TemporaryDirectory(dir=out_dir, prefix=".sapho-") as tmp:
        staged = []
        for index, path in enumerate(paths):
            if path.is_symlink() or (path.exists() and not path.is_file()):
                raise KitError([Issue("output", "invalid-destination", f"{path} must be a regular file")])
            new = Path(tmp) / f"new-{index}"
            old = Path(tmp) / f"old-{index}"
            new.write_text(files[path.name], encoding="utf-8", newline="\n")
            if path.exists():
                shutil.copy2(path, old)
                shutil.copymode(old, new)
            staged.append((path, new, old))
        written: list[tuple[Path, Path]] = []
        try:
            for path, new, old in staged:
                os.replace(new, path)
                written.append((path, old))
        except OSError:
            for path, old in reversed(written):
                if old.exists():
                    os.replace(old, path)
                else:
                    path.unlink()
            raise
    return paths
