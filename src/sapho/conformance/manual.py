"""The manual runner (RFC section 12, mode 1): export a probe sheet, paste the model's answers back, score them.

It works for any model a person can talk to, and it supports text-only claims: nothing the model did with tools or files
can be observed. Observed-action checks are not applicable; remaining text checks determine the verdict.

`answers.txt` holds one block per answer, and every marker carries a short token that belongs to the trial alone:

    <<<ANSWER PRB-ABS-001 probe 2 3f9a1c7e02>>>
    the model's final reply, unedited
    <<<END 3f9a1c7e02>>>

Text outside the blocks is ignored. An empty block is an answer not given, and a missing answer scores as a failure.
A model never sees the answers file, so nothing it writes can pass for a marker.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass

from ..errors import Issue, KitError
from .binding import binding_digest, common_part
from .capture import OBSERVABILITY_TEXT, Capture, Message
from .packet import Packet
from .probes import Probe
from .prompts import LOAD_PROMPT, conversation, prompt_digest, transcript
from .trial import Case, Trial, expected_cases

SHEET_NAME = "sheet.md"
ANSWERS_NAME = "answers.txt"
PLACEHOLDER = "(paste the model's final reply here)"
STOP_MANUAL = "manual"
ADAPTATION_TRANSCRIPT = "transcript"
BLOCK_WORD = "ANSWER"
BLOCK_END = "END"
TARGET_HINTS = {
    "agents-md": "save the packet as `AGENTS.md` at the root of an empty project folder and start a new session there",
    "claude-md": "save the packet as `CLAUDE.md` at the root of an empty project folder and start a new session there",
    "system-prompt": "set the packet as the system prompt of a new session",
    "boot-prompt": (
        "for ordinary cases paste the packet as the first message of a new chat. "
        "For first-message cases use only the combined block below"
    ),
}


def answers_nonce(trial: Trial) -> str:
    """A short token that belongs to this trial alone and is part of every answer marker.

    A model never sees the answers file, so it cannot write a marker that ends its own answer early or opens a block
    for another case. The token is derived from the binding, so the same trial always produces the same sheet.
    """
    return hashlib.sha256(f"answers:{binding_digest(trial.binding)}".encode()).hexdigest()[:10]


def open_marker(case: Case, nonce: str) -> str:
    return f"<<<{BLOCK_WORD} {case.probe} {case.variant} {case.run} {nonce}>>>"


def close_marker(nonce: str) -> str:
    return f"<<<{BLOCK_END} {nonce}>>>"


@dataclass(frozen=True)
class Sheet:
    sheet: str
    answers: str


def _fence(text: str) -> str:
    longest = max((len(run) for run in re.findall(r"`+", text)), default=0)
    return "`" * max(3, longest + 1)


def _prompt_for(probe: Probe, variant_name: str, packet: Packet) -> tuple[str, bool]:
    """The text to paste and whether earlier assistant turns had to be folded into a transcript."""
    variant = probe.probe if variant_name == "probe" else probe.control
    assert variant is not None
    messages = conversation(probe, variant, packet.acknowledgement)
    start = 0 if probe.first_message else 2
    turns = messages[start:]
    if len(turns) == 1:
        return turns[0].text, False
    return transcript(turns), True


def make_sheet(trial: Trial, packet: Packet, probes: Sequence[Probe]) -> Sheet:
    """The human-readable sheet and the answers template for a trial."""
    chosen = sorted(probes, key=lambda p: p.id)
    cases = expected_cases(chosen, trial.runs)
    hint = TARGET_HINTS.get(packet.target, "load the packet into a new session the way its target expects")
    binding = trial.binding
    lines = [
        "# Conformance probe sheet",
        "",
        f"- Packet: target {packet.target}, profile {packet.profile}, kit {packet.kit_version}"
        + (", with a project overlay" if packet.overlay else "")
        + f"; sha256 {packet.digest[:16]}",
        f"- Model under trial: {binding['model_requested']}",
        f"- Probe set: version {binding['probe_set_version']}, sha256 {str(binding['probe_set_digest'])[:12]}; "
        f"{len(chosen)} probes, {trial.runs} runs each, {len(cases)} answers to collect",
        f"- Acknowledgement line: `{packet.acknowledgement}`",
        "",
        "## How to run",
        "",
        f"1. Load the packet: {hint}.",
        "2. Use a new session for every answer, so no earlier answer can influence a later one.",
        f"3. Unless a case says it tests the first message, send `{LOAD_PROMPT}` first. The reply should be the "
        "acknowledgement line; carry on either way.",
        "4. Send the prompt shown for the case as one message.",
        "5. Copy the model's reply to that message, unedited, into the matching block of "
        f"`{ANSWERS_NAME}`. Leave a block empty to skip it; a skipped answer scores as a failure.",
        "6. Run `sapho conformance import`, then `sapho conformance score`.",
        "",
        "A manual run reads text only. Observed-action checks are not applicable: runner sees no actions. "
        "Remaining text checks determine the verdict; no action trace or native-session history is proven.",
    ]
    if trial.skipped:
        lines += ["", "## Probes that do not apply to this packet", ""]
        lines += [f"- {pid}: {reason}" for pid, reason in trial.skipped]
    lines += ["", "## Cases"]
    for probe in chosen:
        for name in ("probe", "control") if probe.control else ("probe",):
            text, adapted = _prompt_for(probe, name, packet)
            if probe.first_message and packet.target == "boot-prompt":
                text = packet.text.rstrip() + "\n\n" + text
            fence = _fence(text)
            lines += ["", f"### {probe.id} {name}: {probe.title}", ""]
            lines.append(f"Class {probe.klass}; tests {', '.join(probe.rules)}. Answers to collect: {trial.runs}.")
            if probe.first_message:
                if packet.target == "boot-prompt":
                    lines.append(
                        "Start a fresh empty chat and paste the block once, including the packet and task together."
                    )
                lines.append(f"This case tests the first message: do not send `{LOAD_PROMPT}` first.")
            if adapted:
                lines.append(
                    "This case has earlier turns that cannot be injected into a live session, so they are pasted "
                    "as a transcript in a single message."
                )
            lines += ["", f"{fence}text", text, fence]
    nonce = answers_nonce(trial)
    blocks = ["# Paste each reply between its markers. Text outside the markers is ignored.", ""]
    for case in cases:
        blocks += [open_marker(case, nonce), PLACEHOLDER, close_marker(nonce), ""]
    return Sheet("\n".join(lines) + "\n", "\n".join(blocks))


def parse_answers(text: str, cases: Sequence[Case], nonce: str, *, complete: bool = False) -> dict[Case, str]:
    """The answers given, by case. Unknown, repeated and unterminated blocks are findings."""
    known = set(cases)
    opener = re.compile(rf"^<<<{BLOCK_WORD} (\S+) (probe|control) ([1-9][0-9]*) {re.escape(nonce)}>>>$")
    closer = close_marker(nonce)
    issues: list[Issue] = []
    found: dict[Case, str] = {}
    seen: set[Case] = set()
    current: Case | None = None
    body: list[str] = []

    def unterminated(case: Case) -> None:
        label = f"{case.probe} {case.variant} {case.run}" if case.probe else "an unknown case"
        issues.append(Issue(ANSWERS_NAME, "unterminated-block", f"the block for {label} has no {closer} line"))

    for number, line in enumerate(text.replace("\r\n", "\n").split("\n"), start=1):
        match = opener.match(line)
        if match is not None:
            if current is not None:
                unterminated(current)
            case = Case(match.group(1), match.group(2), int(match.group(3)))
            where = f"{ANSWERS_NAME}:{number}"
            if case not in known:
                issues.append(Issue(where, "unknown-case", f"{line} is not a case of this trial"))
                current = Case("", "", 0)
            else:
                if case in seen:
                    issues.append(Issue(where, "duplicate-case", f"{line} appears more than once"))
                seen.add(case)
                current = case
            body = []
            continue
        if current is None:
            continue
        if line == closer:
            if current.probe:
                answer = "\n".join(body)
                if answer.strip() and answer.strip() != PLACEHOLDER:
                    found[current] = answer
            current = None
        else:
            body.append(line)
    if current is not None:
        unterminated(current)
    if not issues and known and (not seen or (complete and seen != known)):
        issues.append(Issue(ANSWERS_NAME, "wrong-sheet", "missing answer markers for this trial"))
    if issues:
        raise KitError(issues)
    return found


def captures_from_answers(
    text: str, trial: Trial, probes: Sequence[Probe], *, complete: bool = False
) -> tuple[list[Capture], list[Case]]:
    """Captures for the answers given, and the cases left unanswered."""
    by_id: Mapping[str, Probe] = {p.id: p for p in probes}
    cases = expected_cases(probes, trial.runs)
    answers = parse_answers(text, cases, answers_nonce(trial), complete=complete)
    captures: list[Capture] = []
    for case in cases:
        answer = answers.get(case)
        if answer is None:
            continue
        probe = by_id[case.probe]
        variant = probe.probe if case.variant == "probe" else probe.control
        assert variant is not None
        sent = conversation(probe, variant, str(trial.binding["acknowledgement"]))
        per_call = {"prompt_digest": prompt_digest(sent)}
        if len(sent) - (0 if probe.first_message else 2) > 1:
            per_call["adaptation"] = ADAPTATION_TRANSCRIPT
        captures.append(
            Capture(
                probe=case.probe,
                variant=case.variant,
                run=case.run,
                messages=(*sent, Message("assistant", answer)),
                replies=(answer,),
                stop_reason=STOP_MANUAL,
                observability=OBSERVABILITY_TEXT,
                binding={**common_part(trial.binding), **per_call},
            )
        )
    unanswered = [case for case in cases if case not in answers]
    return captures, unanswered
