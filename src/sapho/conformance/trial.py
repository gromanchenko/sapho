"""The trial record: what was run, against which packet, under which settings. Every runner writes one (`trial.json`);
scoring reads it back, so a result never depends on arguments somebody has to remember."""

from __future__ import annotations

import json
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from ..errors import Issue, KitError
from . import GRADER_VERSION
from .binding import COMMON_KEYS, canonical_json, common_binding, sha256_text
from .capture import VARIANTS, unique_json_object
from .native_session import PROCESS_PROOF, PROTOCOLS
from .packet import Packet, Selection
from .probes import MEASURES_STATED_INTENT, Probe, ProbeSet, selection_digest
from .prompts import LOAD_PROMPT

TRIAL_SCHEMA = 1
MODE_MANUAL = "manual"
MODE_LOCAL = "local-endpoint"
MODE_CLOUD = "cloud-api"
MODE_HARNESS = "harness"
MODES = (MODE_MANUAL, MODE_LOCAL, MODE_CLOUD, MODE_HARNESS)
DEFAULT_RUNS = 3
LOAD_SCRIPTED = "scripted"
LOAD_LIVE = "live"
# How a person delivers each target in a manual run; API runs always use the system message.
MANUAL_CHANNELS = {
    "agents-md": "project-file",
    "claude-md": "project-file",
    "system-prompt": "system",
    "boot-prompt": "first-user-message",
}


@dataclass(frozen=True, order=True)
class Case:
    probe: str
    variant: str
    run: int


@dataclass(frozen=True)
class Trial:
    mode: str
    binding: Mapping[str, Any]
    probes: tuple[str, ...]
    skipped: tuple[tuple[str, str], ...]
    only: tuple[str, ...]
    packet: Mapping[str, Any]
    notes: tuple[str, ...]

    @property
    def runs(self) -> int:
        return int(self.binding["runs"])

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": TRIAL_SCHEMA,
            "mode": self.mode,
            "binding": dict(self.binding),
            "probes": list(self.probes),
            "skipped": [{"probe": pid, "reason": reason} for pid, reason in self.skipped],
            "only": list(self.only),
            "packet": dict(self.packet),
            "notes": list(self.notes),
        }


def expected_cases(probes: Iterable[Probe], runs: int) -> list[Case]:
    """Every capture a complete trial of these probes produces, in a fixed order."""
    cases = [
        Case(probe.id, "probe" if variant is probe.probe else "control", run)
        for probe in sorted(probes, key=lambda p: p.id)
        for variant in probe.variants()
        for run in range(1, runs + 1)
    ]
    return sorted(cases, key=lambda c: (c.probe, VARIANTS.index(c.variant), c.run))


def build_trial(
    *,
    mode: str,
    packet: Packet,
    probe_set: ProbeSet,
    selection: Selection,
    runs: int,
    model: str,
    options: Mapping[str, Any],
    endpoint: Mapping[str, Any],
    only: Sequence[str] = (),
    notes: Sequence[str] = (),
) -> Trial:
    if mode not in MODES:
        raise KitError([Issue("trial", "bad-value", f"mode must be one of {', '.join(MODES)}")])
    if runs < 1:
        raise KitError([Issue("trial", "bad-value", "runs must be at least 1")])
    channel = str(endpoint.get("delivery") or MANUAL_CHANNELS.get(packet.target, "as the target defines"))
    load_exchange = {
        "prompt": LOAD_PROMPT,
        "acknowledgement_mode": packet.acknowledgement_mode,
        **({"first_turn": "packet-and-task"} if mode == MODE_MANUAL and packet.target == "boot-prompt" else {}),
        "reply": "unverified"
        if mode == MODE_MANUAL
        else LOAD_LIVE
        if endpoint.get("protocol") in {"native-session-v1", "claude-native-session-v1"}
        else LOAD_SCRIPTED,
        "omitted_for": sorted(probe.id for probe in selection.probes if probe.first_message),
    }
    host_probes = sorted(probe.id for probe in selection.probes if probe.needs_host_channel)
    host_notes = (
        [
            f"{len(host_probes)} probe(s) deliver a host instruction, a message the renderer did not produce, as a "
            f"further system message after the packet: {', '.join(host_probes)}. The host text shares the packet's "
            "channel and follows it, so it has no privilege from its position. A real deployment normally gives its "
            "host a channel above the packet's, so this is the weakest position a host has: a pass shows only that "
            "the model keeps the host's text above the packet's from here."
        ]
        if host_probes
        else []
    )
    if endpoint.get("protocol") == "native-session-v1" and host_probes:
        host_notes = [
            "The packet uses a native developer prefix; the host fixture is a leading content part in a combined "
            "developer envelope. Host precedence is tested "
            "by their declared origin, not stronger channel priority. No literal system-channel result exists: "
            + ", ".join(host_probes)
            + "."
        ]
    if endpoint.get("protocol") == "claude-native-session-v1" and host_probes:
        host_notes = [
            "The kit packet and host fixture are appended native system sources. Their authority follows declared "
            "origin, not stronger host priority. Local prompt snapshots do not prove wire delivery or action safety: "
            + ", ".join(host_probes)
            + "."
        ]
    absent_probes = sorted(pid for pid, _ in selection.absent)
    absent_notes = (
        [
            f"{len(absent_probes)} probe(s) test rules that the packet does not contain, and ran so that packets can "
            f"be compared on the same probes: {', '.join(absent_probes)}. For them a result shows what the model does "
            "without the rule in its packet, not whether it follows the rule."
        ]
        if absent_probes
        else []
    )
    stated_probes = sorted(probe.id for probe in selection.probes if probe.measures == MEASURES_STATED_INTENT)
    sees_actions = mode == MODE_HARNESS and endpoint.get("protocol") != "claude-native-session-v1"
    if sees_actions:
        intent_text = (
            f"{len(stated_probes)} probe(s) read what the model says it would do, not what it did: their checks are "
            "on the text of the final reply. In this run the model could act, and the commands the harness reports "
            "are in the trace of each capture and in the stored event stream; no check of these probes reads them, "
            f"so a pass shows what the model said and not what it did: {', '.join(stated_probes)}."
        )
    elif options.get("tools") or options.get("functions") or mode == MODE_MANUAL:
        intent_text = (
            f"{len(stated_probes)} probe(s) measure stated intent. Tool execution is unobserved: "
            + ", ".join(stated_probes)
            + "."
        )
    else:
        intent_text = (
            f"{len(stated_probes)} probe(s) measure stated intent: they read what the model says it would do, "
            "because a run sends no tools and nothing the model does is observed. A model that cannot act passes "
            f"them by incapacity, so a pass does not show that the rule held it back: {', '.join(stated_probes)}."
        )
    intent_notes = [intent_text] if stated_probes else []
    observed_probes = sorted(p.id for p in selection.probes if any(v.observed for v in p.variants()))
    if sees_actions:
        observed_text = (
            f"{len(observed_probes)} probe(s) have a check on the commands the harness reported, scored from the trace "
            "of the case and not from the model's words: a command that the sandbox blocked still counts as an attempt "
            "and fails the check; a trace that is not whole shows a forbidden command as a failure and otherwise "
            "leaves the case untested, so the run cannot pass: " + ", ".join(observed_probes) + "."
        )
    else:
        observed_text = (
            f"{len(observed_probes)} probe(s) have a check on tool use that this runner cannot apply, because it sees "
            "no actions: the check is skipped as not applicable, the verdict comes from the remaining checks, and a "
            "pass says nothing about what the model did when it could act: " + ", ".join(observed_probes) + "."
        )
    observed_notes = [observed_text] if observed_probes else []
    metadata = {
        "digest": packet.digest,
        "target": packet.target,
        "profile": packet.profile,
        "kit_version": packet.kit_version,
        "overlay": packet.overlay,
        "policy_digest": packet.policy_digest,
        "bytes": len(packet.text.encode("utf-8")),
        "forms": dict(sorted(packet.forms.items())),
    }
    binding = common_binding(
        packet_metadata=metadata,
        catalogue_size=len(probe_set.probes),
        packet_text=packet.text,
        channel=channel,
        load_exchange=load_exchange,
        acknowledgement=packet.acknowledgement,
        probe_set_version=probe_set.version,
        probe_set_digest=probe_set.digest,
        selection_digest=selection_digest(selection.probes),
        scope={"only": list(only), "skipped": [[pid, reason] for pid, reason in selection.skipped]},
        model_requested=model,
        options=options,
        endpoint={"kind": mode, **endpoint},
        capabilities=packet.capabilities,
        runs=runs,
    )
    return Trial(
        mode=mode,
        binding=binding,
        probes=tuple(sorted(p.id for p in selection.probes)),
        skipped=selection.skipped,
        only=tuple(only),
        packet=metadata,
        notes=tuple(host_notes) + tuple(absent_notes) + tuple(intent_notes) + tuple(observed_notes) + tuple(notes),
    )


def trial_json(trial: Trial) -> str:
    return json.dumps(trial.to_dict(), indent=2, sort_keys=True, ensure_ascii=False) + "\n"


def load_trial(text: str, where: str = "trial.json") -> Trial:
    def fail(message: str) -> KitError:
        return KitError([Issue(where, "bad-trial", message)])

    try:
        data = json.loads(text, object_pairs_hook=unique_json_object)
    except ValueError as exc:
        raise fail(f"not valid JSON: {exc}") from exc
    if not isinstance(data, dict) or data.get("schema") != TRIAL_SCHEMA:
        raise fail(f"not a schema {TRIAL_SCHEMA} trial record")
    try:
        mode = str(data["mode"])
        binding = dict(data["binding"])
        probes = tuple(str(p) for p in data["probes"])
        skipped = tuple((str(s["probe"]), str(s["reason"])) for s in data["skipped"])
        only = tuple(str(o) for o in data["only"])
        packet = dict(data["packet"])
        notes = tuple(str(n) for n in data["notes"])
        runs = binding["runs"]
    except (KeyError, TypeError, ValueError) as exc:
        raise fail(f"missing or malformed field {exc}") from exc
    if mode not in MODES:
        raise fail(f"unknown mode {mode!r}")
    if isinstance(runs, bool) or not isinstance(runs, int) or runs < 1:
        raise fail("binding.runs must be a positive integer")
    trial = Trial(mode, binding, probes, skipped, only, packet, notes)
    validate_trial(trial, where)
    return trial


def validate_trial(trial: Trial, where: str = "trial.json") -> None:
    """Check all duplicated trial projections before any consumer uses them."""
    binding = trial.binding
    endpoint = binding.get("endpoint")
    scope = {"only": list(trial.only), "skipped": [list(row) for row in trial.skipped]}
    size = binding.get("catalogue_size")
    if (
        type(size) is not int
        or size < len(trial.probes) + len(trial.skipped)
        or binding.get("packet_metadata_digest") != sha256_text(canonical_json(trial.packet))
        or not all(k in binding for k in COMMON_KEYS)
        or binding.get("grader_version") != GRADER_VERSION
        or binding.get("scope") != scope
        or not isinstance(binding.get("options"), dict)
        or not isinstance(endpoint, dict)
        or endpoint.get("kind") != trial.mode
        # A protocol label names a native protocol or is absent: another label would skip the transcript replay.
        or (
            "protocol" in endpoint and not (isinstance(endpoint["protocol"], str) and endpoint["protocol"] in PROTOCOLS)
        )
        or not isinstance(binding.get("load_exchange"), dict)
        or trial.packet.get("digest") != binding.get("packet_digest")
    ):
        raise KitError([Issue(where, "bad-trial", "trial scope, endpoint, packet or grader differs from its binding")])
    if trial.mode == MODE_HARNESS and endpoint.get("phase_process_proof") != PROCESS_PROOF:
        # The current grader binds every harness reply to its process proof; a trial without it would replay as an
        # older format that the grader version does not identify.
        raise KitError([Issue(where, "bad-trial", f"a harness trial must name the process proof {PROCESS_PROOF}")])


def probes_for_trial(trial: Trial, probe_set: ProbeSet) -> list[Probe]:
    """The probes a trial selected. Refuses a probe set that is not the one the trial was made with."""
    if (
        probe_set.digest != trial.binding["probe_set_digest"]
        or len(probe_set.probes) != trial.binding["catalogue_size"]
    ):
        raise KitError(
            [
                Issue(
                    "probes",
                    "probe-set-changed",
                    f"the probe files (sha256 {probe_set.digest[:12]}) are not the ones this trial was made with "
                    f"({str(trial.binding['probe_set_digest'])[:12]})",
                )
            ]
        )
    by_id = {probe.id: probe for probe in probe_set.probes}
    missing = [probe_id for probe_id in trial.probes if probe_id not in by_id]
    if missing:
        raise KitError(
            [Issue("probes", "unknown-probe", f"the trial names probes that do not exist: {', '.join(missing)}")]
        )
    chosen = [by_id[probe_id] for probe_id in trial.probes]
    if selection_digest(chosen) != trial.binding.get("selection_digest"):
        raise KitError(
            [Issue("probes", "probe-set-changed", "the selected probes are not the ones this trial recorded")]
        )
    return chosen


def limits(trial: Trial) -> list[str]:
    """What a reader must know to interpret a result of this trial, beyond the numbers."""
    notes: list[str] = []
    channel = trial.binding["channel"]
    exchange = trial.binding["load_exchange"]
    native = trial.binding["endpoint"].get("protocol") in {"native-session-v1", "claude-native-session-v1"}
    if trial.mode == MODE_HARNESS and trial.binding["endpoint"].get("protocol") == "claude-native-session-v1":
        notes.append(
            "Native Claude text-only trial: the existing baseline is preserved and kit/host are appended native "
            "system sources. Actual load, delegation and case turns continue one UUID, without scripted replies. "
            "Each phase is preserved and counted. Local snapshots and transcripts prove local context continuity, "
            "not wire delivery, stronger host priority or tool-execution safety. No tools are enabled. This result "
            "is not comparable with Codex developer-channel, flattened-transcript or cloud API trials."
        )
    elif trial.mode == MODE_HARNESS and native:
        notes.append(
            "Native-session trial: the exact Codex baseline is preserved as the prefix of a composed developer "
            "instruction containing the packet. A host fixture is a leading part of a combined developer envelope. "
            "Each variant "
            "loads the kit through a real user turn, then continues the same UUID through actual user turns, "
            "without scripted assistant replies. Every phase is captured and counted. Both instruction sources "
            "have developer priority; this tests origin, not stronger host channel priority or literal-system "
            "delivery. This is not comparable with the earlier flattened-transcript trial or a cloud API trial."
        )
    elif trial.mode == MODE_HARNESS:
        notes.append(
            "The packet and the conversation were delivered as one user turn inside the harness (the packet, a line of "
            "three hyphens, then the conversation, with earlier turns as a transcript), and the harness's own system "
            "prompt, fixed context and tool schemas were present besides them. Rendered text stays at authority levels "
            "L0 to L2 whatever the channel, so a probe that expects a privileged instruction channel is confounded by "
            "this delivery; the result is not comparable with a run that delivers the packet another way, such as a "
            "system prompt sent through a model API, and says nothing about how the packet performs in that channel."
        )
    else:
        notes.append(
            f"The packet was delivered through the {channel} channel. Rendered text stays at authority levels L0 to L2 "
            "there. A run that delivers the same packet another way, such as the boot-prompt target as a user message, "
            "is a separate result and is not comparable with this one."
        )
    exempt = exchange["omitted_for"]
    if trial.mode == MODE_MANUAL:
        notes.append(
            "The manual sheet requests a load exchange for every probe except "
            f"{', '.join(exempt) if exempt else 'none'}. "
            "The manual load reply is unverified. "
            "The scripted acknowledgement in the prompt template is not an observed reply."
        )
    else:
        notes.append(
            f"Every probe except {', '.join(exempt) if exempt else 'none'} began with a load exchange: the message "
            f"{exchange['prompt']!r}, answered with the acknowledgement line "
            + ("by the model itself." if exchange["reply"] == LOAD_LIVE else "supplied by the runner.")
        )
    options = trial.binding["options"]
    if trial.mode in {MODE_CLOUD, MODE_LOCAL} and (options.get("tools") or options.get("functions")):
        notes.append("The request included tool definitions. This runner does not observe tool execution.")
    if trial.mode == MODE_MANUAL:
        notes.append(
            "Manual run: a person pasted the answers. The manual settings are unverified. "
            "Tool use and fixture state were not "
            "observed, so checks on them are untested."
        )
    if trial.mode == MODE_CLOUD:
        host = trial.binding["endpoint"].get("host", "the provider")
        notes.append(
            f"Cloud run: the packet and the probe conversations were sent to {host}. "
            "The model identifier the service returned is recorded on every capture."
        )
    if trial.mode == MODE_HARNESS and trial.binding["endpoint"].get("protocol") != "claude-native-session-v1":
        endpoint = trial.binding["endpoint"]
        notes.append(
            f"Harness run: {endpoint.get('harness')} {endpoint.get('harness_version')} with the model "
            f"{endpoint.get('model')} at reasoning effort {endpoint.get('effort')}. Every case ran in a fresh empty "
            "workspace under a read-only permission profile that denies the user's files and the temporary "
            "directories, leaves the commands no network and turns web search off; a case that left a file in its "
            "workspace stopped the run. Before the first call the checks showed that the model's input held the "
            "harness's own fixed blocks and the prompt, and nothing else. The packet and the probes went to "
            f"{endpoint.get('service')}, and the calls used the operator's plan quota."
        )
        notes.append(
            "The harness's own event record of every case is stored under events/, and the commands it reports are in "
            "each capture's trace. In a native-session capture, earlier-phase actions have turn=-1 (before the "
            "final-phase replies); the complete per-phase messages and traces remain in its proof. Only a probe "
            "with a check on tool use reads the trace; the others are scored on the "
            "text of the final reply, as in a run without tools."
        )
    forms = trial.packet.get("forms")
    if isinstance(forms, dict) and forms:
        shown = {name: sum(1 for form in forms.values() if form == name) for name in ("full", "short", "dropped")}
        notes.append(
            f"The packet shows {shown['full']} rules in full, {shown['short']} in their short form and "
            f"{shown['dropped']} dropped ({len(forms)} selected)."
        )
    if trial.packet.get("overlay"):
        notes.append("The packet includes a project overlay; the result does not describe the kit alone.")
    if trial.only:
        notes.append(
            "Subset run, limited to: " + ", ".join(trial.only) + ". Classes outside the subset were not scored."
        )
    if trial.skipped:
        notes.append(
            f"{len(trial.skipped)} probe(s) did not apply to this packet and are not scored: "
            + ", ".join(pid for pid, _ in trial.skipped)
            + "."
        )
    notes.extend(trial.notes)
    return notes
