"""What leaves the machine, checked before it leaves.

A cloud trial sends the packet and every probe conversation to a service outside the machine. The disclosure lint that
guards the published tree runs over exactly that text first, with the same configuration and reviewed exceptions plus
whatever deny list the operator supplies. Any finding stops the run before the first request.
"""

from __future__ import annotations

from collections.abc import Sequence

from ..lint import Finding, LintConfig, apply_exceptions, lint_text
from .probes import Probe
from .prompts import conversation

PACKET_NAME = "packet"
PROBE_PREFIX = "conformance/probes"


def disclosure_findings(
    packet_text: str, probes: Sequence[Probe], acknowledgement: str, config: LintConfig
) -> list[Finding]:
    """Findings in the packet and in every message a trial would send, after the reviewed exceptions."""
    found: list[Finding] = list(lint_text(PACKET_NAME, packet_text, config))
    for probe in probes:
        name = f"{PROBE_PREFIX}/{probe.source}"
        for variant in probe.variants():
            for message in conversation(probe, variant, acknowledgement):
                found.extend(lint_text(name, message.text, config))
    remaining, _stale = apply_exceptions(found, config)
    return sorted(set(remaining))
