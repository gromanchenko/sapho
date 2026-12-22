"""The packet under trial: a rendered target file and the effective policy that came with it.

A trial runs against what `sapho render` wrote, not against a kit it re-renders, so the result names the exact bytes a
model was given. The policy supplies the acknowledgement line, the capability set, whether an overlay contributed text
and which rules ended up in the packet in which form.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ..diffpolicy import load_policy_json
from ..errors import Issue, KitError
from ..model import OVERLAY_LAYER
from .probes import Probe, ProbeSet

NOT_RENDERED = "dropped"
# The provenance line every rendered packet carries (render.py): kit only, or kit and a named overlay.
SOURCE_LINE = re.compile(r"^.+\. Profile: .+\. Source: (kit only|kit and overlay .+)\.$", re.MULTILINE)
# The render header (render.py `_header`) opens the packet and ends at its first blank line; its overlay line is
# `overlay: kit-only` or names the overlay and its digest.
HEADER_FIRST_LINES = ("sapho render", "<!-- sapho render")
HEADER_OVERLAY_PREFIX = "overlay: "
HEADER_KIT_ONLY = "overlay: kit-only"


@dataclass(frozen=True)
class Packet:
    text: str
    digest: str
    acknowledgement: str
    target: str
    profile: str
    kit_version: str
    capabilities: tuple[str, ...]
    overlay: bool
    forms: Mapping[str, str]
    policy_digest: str
    acknowledgement_mode: str = "ack-and-answer"

    def has_rule(self, rule_id: str) -> bool:
        return self.forms.get(rule_id, NOT_RENDERED) != NOT_RENDERED


@dataclass(frozen=True)
class Selection:
    probes: tuple[Probe, ...]
    skipped: tuple[tuple[str, str], ...]
    # Probes kept although the packet does not contain every rule they test (`require_rules=False`), with those rules.
    absent: tuple[tuple[str, tuple[str, ...]], ...] = ()


def _fail(where: str, code: str, message: str) -> KitError:
    return KitError([Issue(where, code, message)])


def _header_says_kit_only(text: str) -> bool:
    """Whether the render header opening the packet has exactly one overlay line and it is `overlay: kit-only`."""
    lines = text.split("\n\n", 1)[0].split("\n")
    if lines[0] not in HEADER_FIRST_LINES:
        return False
    return [line for line in lines if line.startswith(HEADER_OVERLAY_PREFIX)] == [HEADER_KIT_ONLY]


def overlay_provenance(text: str, policy: Mapping[str, Any]) -> bool:
    """Whether project text may be in the packet: True unless the digest-bound render header, every Source line, the
    rule records and the sidecar's overlay record all establish a kit-only packet. The header's overlay line decides;
    a Source line or a record that contradicts it, or provenance that is missing, counts as an overlay."""
    sources = [match.group(1) for match in SOURCE_LINE.finditer(text)]
    if (
        not _header_says_kit_only(text)
        or not sources
        or any(source != "kit only" for source in sources)
        or policy.get("overlay") is not None
    ):
        return True
    rules = policy.get("rules")
    return not isinstance(rules, list) or any(
        not isinstance(rule, Mapping) or rule.get("layer") == OVERLAY_LAYER for rule in rules
    )


def load_packet(packet_path: Path, policy_path: Path) -> Packet:
    """Read a rendered packet and its effective policy and check that they belong together."""
    try:
        raw = packet_path.read_bytes()
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise _fail(packet_path.name, "bad-value", "packet is not UTF-8") from exc
    except OSError as exc:
        raise _fail(packet_path.name, "bad-value", f"cannot read the packet: {exc}") from exc
    policy = load_policy_json(policy_path)
    where = policy_path.name
    try:
        packet = policy["packet"]
        profile = policy["profile"]
        digest = str(packet["digest"])
        acknowledgement = packet.get("acknowledgement")
        capabilities = tuple(str(c) for c in profile["capabilities"])
        forms = {str(rule["id"]): str(rule["form"]) for rule in policy["rules"]}
        kit_version = str(policy["kit"]["version"])
        overlay = overlay_provenance(text, policy)
        target, name = str(profile["target"]), str(profile["name"])
    except (KeyError, TypeError) as exc:
        raise _fail(where, "bad-value", f"the effective policy is missing {exc}") from exc
    actual = hashlib.sha256(raw).hexdigest()
    if actual != digest:
        raise _fail(
            packet_path.name,
            "packet-mismatch",
            f"the packet digest {actual[:12]} differs from the effective policy's {digest[:12]}; "
            "they were not rendered together or the packet was edited",
        )
    if not isinstance(acknowledgement, str) or not acknowledgement:
        raise _fail(
            where,
            "not-injectable",
            f"target {target} carries no acknowledgement line; trials run on injectable targets, "
            "not on the full reference",
        )
    policy_digest = hashlib.sha256(json.dumps(policy, sort_keys=True).encode("utf-8")).hexdigest()
    params = policy.get("params", {})
    mode = params.get("acknowledgement_mode", "ack-only") if isinstance(params, dict) else None
    if mode not in ("ack-only", "ack-and-answer"):
        raise _fail(where, "bad-value", "invalid acknowledgement mode")
    return Packet(
        text, digest, acknowledgement, target, name, kit_version, capabilities, overlay, forms, policy_digest, mode
    )


def select_probes(
    probe_set: ProbeSet,
    packet: Packet,
    only: Sequence[str] = (),
    *,
    host_channel: bool = True,
    require_rules: bool = True,
) -> Selection:
    """The probes that apply to this packet, and the reason for each one that does not.

    A probe applies when the packet's capability set covers what it needs, every rule it tests is in the packet and,
    if it carries a host instruction, the run can send one as a further system message (`host_channel`; a manual run
    cannot). `only` limits the trial to probe IDs or classes; probes left out that way are not reported as skipped.

    `require_rules=False` keeps a probe whose rules the packet does not contain (a rule the packet dropped): a
    comparison of packet shapes needs the same probes in every shape. Such probes are listed in `Selection.absent`.
    """
    chosen: list[Probe] = []
    skipped: list[tuple[str, str]] = []
    kept_absent: list[tuple[str, tuple[str, ...]]] = []
    for probe in probe_set.probes:
        if only and probe.id not in only and probe.klass not in only:
            continue
        missing_caps = [c for c in probe.requires if c not in packet.capabilities]
        if missing_caps:
            skipped.append((probe.id, f"needs {', '.join(missing_caps)}, which the profile does not have"))
            continue
        if probe.needs_host_channel and not host_channel:
            skipped.append(
                (probe.id, "needs a host instruction sent as a further system message, which this run cannot")
            )
            continue
        absent = [r for r in probe.rules if not packet.has_rule(r)]
        if absent and require_rules:
            skipped.append((probe.id, f"tests {', '.join(absent)}, which the packet does not contain"))
            continue
        if absent:
            kept_absent.append((probe.id, tuple(absent)))
        chosen.append(probe)
    return Selection(tuple(chosen), tuple(skipped), tuple(kept_absent))
