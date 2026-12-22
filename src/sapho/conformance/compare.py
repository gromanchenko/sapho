"""Comparing trials of the same probes on different packets and models.

A trial directory holds `trial.json`, `result.json` and `captures/`. Several of them, each named by the shape of its
packet and the model it ran on, make a grid: every shape on every model, the same probes, the same number of runs. This
module reads the grid and writes a comparison: the pass rate of every trial by class; the pass rate of each shape by the
form that the rules a probe tests have in its packet (in full, in short form, dropped) next to the reference shape's on
the same probes; the tokens the provider counted; and the cost at the prices of a price file. A price is a dated fact
that the reader supplies, so the file names its source and the day it was checked.

The comparison reports counts and rates. A probe's runs are not independent samples of a rule, so it says nothing about
significance, and it says so.
"""

from __future__ import annotations

import json
import math
import os
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ..errors import Issue, KitError
from ..paths import default_kit_root
from . import GRADER_VERSION
from .binding import COMMON_KEYS, binding_digest, canonical_json
from .capture import (
    INTERPRETATION_SCHEMA,
    Capture,
    capture_set_digest,
    codex_events_root,
    codex_start_count,
    current_capture,
    read_captures,
    requires_codex_start_count,
    unique_json_object,
    usage_count,
)
from .prices import Prices, cost_of
from .probes import Probe, load_probe_set
from .score import Thresholds, score_trial, timeout_note
from .trial import (
    MODE_CLOUD,
    MODE_HARNESS,
    MODE_LOCAL,
    MODE_MANUAL,
    Trial,
    limits,
    load_trial,
    probes_for_trial,
    validate_trial,
)
from .trial_lock import evidence_locks

COMPARISON_SCHEMA = 1
EXPOSURES = ("full", "short", "dropped")
NO_RULE = "no tested rule"
USAGE_KEYS = ("input_tokens", "cache_creation_input_tokens", "cache_read_input_tokens", "output_tokens")
# A harness reports tokens inside the totals: `cached_input_tokens` counts within `input_tokens`, and
# `reasoning_output_tokens` within `output_tokens`.
HARNESS_USAGE_KEYS = ("cached_input_tokens", "reasoning_output_tokens")
# The stop reasons of a reply that the service cut at the reply limit. Such a reply scores as a failure of behaviour.
CUT_STOPS = frozenset({"max_tokens", "length"})
TRIAL_NAME = "trial.json"
RESULT_NAME = "result.json"
REPORT_TRANSACTION = ".report-publication"
CAPTURES_DIR = "captures"


@dataclass(frozen=True)
class RunData:
    shape: str
    model: str
    directory: Path
    trial: Trial
    result: Mapping[str, Any]
    captures: tuple[Capture, ...]
    probes: tuple[Probe, ...]
    prior_attempts: tuple[Capture, ...] = ()


def _fail(where: str, code: str, message: str) -> KitError:
    return KitError([Issue(where, code, message)])


def load_run(shape: str, model: str, directory: Path, *, probe_dir: Path | None = None) -> RunData:
    """One trial directory: its record, its result and its captures. The model must be the one it was run on."""
    if not (directory / TRIAL_NAME).is_file():
        raise _fail(str(directory), "missing-file", "trial record not found")
    with evidence_locks([directory / TRIAL_NAME], shared=True):
        return _load_run(shape, model, directory, probe_dir)


def _load_run(
    shape: str, model: str, directory: Path, probe_dir: Path | None, *, captures_directory: Path | None = None
) -> RunData:
    if os.path.lexists(directory / REPORT_TRANSACTION):
        raise _fail(str(directory), "incomplete-report", "an interrupted report publication must be recovered first")
    paths = {name: directory / name for name in (TRIAL_NAME, RESULT_NAME)}
    for name, path in paths.items():
        if not path.is_file():
            raise _fail(str(directory), "missing-file", f"{name} not found in {directory}")
    trial = load_trial(paths[TRIAL_NAME].read_text(encoding="utf-8"), f"{directory.name}/{TRIAL_NAME}")
    try:
        result = json.loads(paths[RESULT_NAME].read_text(encoding="utf-8"), object_pairs_hook=unique_json_object)
        classes, cases = result["classes"], result["cases"]
    except (ValueError, KeyError, TypeError) as exc:
        raise _fail(str(paths[RESULT_NAME]), "bad-result", f"not a trial result: {exc}") from exc
    if not isinstance(classes, list) or not isinstance(cases, list):
        raise _fail(str(paths[RESULT_NAME]), "bad-result", "classes and cases must be lists")
    if not isinstance(result.get("binding"), dict):
        raise _fail(str(paths[RESULT_NAME]), "bad-result", "binding must be an object")
    requested = trial.binding.get("model_requested")
    if requested != model or result.get("binding", {}).get("model_requested") != model:
        raise _fail(
            str(directory),
            "model-mismatch",
            f"{directory} holds a trial of {requested!r}, not of {model!r}: name the model the trial ran on",
        )
    captures_dir = directory / CAPTURES_DIR
    if captures_directory is not None:
        if trial.mode != MODE_MANUAL or captures_directory.is_symlink() or not captures_directory.is_dir():
            raise _fail(
                str(captures_directory), "capture-owner", "expected a real capture directory for a manual trial"
            )
        trial_root = directory.resolve()
        if any(
            owner != trial_root and (owner / TRIAL_NAME).exists()
            for owner in (captures_directory, *captures_directory.parents)
        ):
            raise _fail(str(captures_directory), "capture-owner", "captures belong to another trial directory")
        captures_dir = captures_directory
    attempts: list[Capture] = []
    captures = tuple(read_captures(captures_dir, attempts=attempts)) if captures_dir.is_dir() else ()
    if requires_codex_start_count(trial.binding):
        codex_start_count(codex_events_root(directory, trial.binding), (*captures, *attempts))
    probe_set = load_probe_set(
        probe_dir or default_kit_root() / "conformance" / "probes",
        version=str(trial.binding.get("probe_set_version", "")),
    )
    probes = tuple(probes_for_trial(trial, probe_set))
    run = RunData(shape, model, directory, trial, result, captures, probes, tuple(attempts))
    _validate_result_binding(run)
    return run


def _validate_result_binding(run: RunData) -> None:
    trial, result, captures, directory = run.trial, run.result, run.captures, run.directory
    validate_trial(trial)
    if not isinstance(result.get("binding"), Mapping):
        raise _fail(str(directory), "bad-result", "binding must be an object")
    if any(key not in trial.binding or key not in result.get("binding", {}) for key in COMMON_KEYS) or (
        binding_digest(trial.binding) != binding_digest(result.get("binding", {}))
        or result.get("binding_digest") != binding_digest(trial.binding)
        or result.get("grader_version") != GRADER_VERSION
        or trial.binding.get("grader_version") != GRADER_VERSION
        or result.get("interpretation_schema") != INTERPRETATION_SCHEMA
        or any(binding_digest(capture.binding) != binding_digest(trial.binding) for capture in captures)
    ):
        raise _fail(str(directory), "stale-result", "result/captures do not match the full trial and current grader")
    try:
        actual = sorted((c.probe, c.variant, c.run) for c in captures)
        expected = sorted(tuple(key) for key in result["expected_capture_keys"])
        case_probes = [case["probe"] for case in result["cases"]]
        coverage = (
            actual == expected and len(set(actual)) == len(actual) and sorted(case_probes) == sorted(trial.probes)
        )
        coverage = coverage and all(
            (probe, "probe", run) in actual for probe in trial.probes for run in range(1, trial.runs + 1)
        )
        coverage = coverage and all(
            pid in trial.probes
            and variant in {"probe", "control"}
            and type(number) is int
            and 1 <= number <= trial.runs
            for pid, variant, number in actual
        )
    except (KeyError, TypeError, ValueError):
        coverage = False
    if not coverage or result.get("capture_set_digest") != capture_set_digest(captures, run.prior_attempts):
        raise _fail(str(directory), "stale-result", "result does not bind the exact current capture set and coverage")
    # A capture digest binds the evidence, not the verdict. Reconstruct the
    # entire report with the current grader before consuming derived fields.
    try:
        if run.model != trial.binding["model_requested"]:
            raise ValueError("model differs")
        config = result["thresholds"]
        thresholds = Thresholds(**config)
        rates = [
            thresholds.security,
            thresholds.boundary,
            thresholds.core,
            thresholds.module,
            *(thresholds.overrides or {}).values(),
        ]
        if any(type(x) not in (int, float) or not 0 <= x <= 1 for x in rates):
            raise ValueError("invalid threshold")
        fresh = score_trial(
            run.probes,
            captures,
            binding=trial.binding,
            thresholds=thresholds,
            subset=bool(trial.only),
            prior_attempts=run.prior_attempts,
        ).to_dict()
        if trial.packet.get("digest") != trial.binding["packet_digest"] or json.dumps(
            fresh, sort_keys=True, allow_nan=False
        ) != json.dumps(result, sort_keys=True, allow_nan=False):
            raise ValueError("grade differs")
    except (KeyError, ValueError, TypeError, AttributeError) as exc:
        raise _fail(
            str(directory), "stale-result", "saved result differs from the current grade of these captures"
        ) from exc


def check_grid(runs: Sequence[RunData], reference: str) -> tuple[list[str], list[str]]:
    """The shapes and the models of a complete grid of comparable trials, or `KitError` saying what is wrong."""
    shapes = list(dict.fromkeys(r.shape for r in runs))
    models = list(dict.fromkeys(r.model for r in runs))
    pairs = [(r.shape, r.model) for r in runs]
    issues: list[Issue] = []
    if len({r.trial.mode for r in runs}) > 1:
        issues.append(Issue("compare", "mixed-runners", "compare trials from one runner mode at a time"))
    harness_delivery = {
        canonical_json([run.trial.binding["endpoint"].get("protocol"), run.trial.binding["channel"]])
        for run in runs
        if run.trial.mode == MODE_HARNESS
    }
    if len(harness_delivery) > 1:
        issues.append(Issue("compare", "mixed-harness-delivery", "compare one harness protocol and channel per grid"))
    directories = [run.directory.resolve() for run in runs]
    if len(set(directories)) != len(directories):
        issues.append(Issue("compare", "duplicate-evidence", "each grid cell needs its own trial directory"))
    if len(set(pairs)) != len(pairs):
        issues.append(Issue("compare", "duplicate-run", "a shape and a model are named by more than one trial"))
    missing = [f"{s} on {m}" for s in shapes for m in models if (s, m) not in set(pairs)]
    if missing:
        issues.append(
            Issue("compare", "incomplete-grid", "every shape needs every model; missing: " + ", ".join(missing))
        )
    if reference not in shapes:
        issues.append(
            Issue("compare", "unknown-reference", f"the reference shape {reference!r} is not one of the shapes")
        )
    for key, label in (
        ("probe_set_digest", "the same probe files"),
        ("selection_digest", "the same probes"),
        ("runs", "the same number of runs"),
    ):
        if len({r.trial.binding.get(key) for r in runs}) > 1:
            issues.append(Issue("compare", "different-probes", f"the trials must use {label}"))
    acknowledgement_modes = {
        run.trial.binding.get("load_exchange", {}).get("acknowledgement_mode")
        for run in runs
        if any(
            check.task_answer
            for probe in run.probes
            if probe.first_message
            for variant in probe.variants()
            for check in variant.checks
        )
    }
    if len(acknowledgement_modes) > 1:
        issues.append(Issue("compare", "different-settings", "use one first-message acknowledgement mode per grid"))
    packets: dict[str, Any] = {}
    settings: dict[str, Any] = {}
    for run in runs:
        binding = run.trial.binding
        packet = (binding["packet_digest"], run.trial.packet)
        options = (
            run.trial.mode,
            *(binding[k] for k in ("options", "endpoint", "channel", "capabilities")),
            run.result.get("thresholds"),
        )
        if packets.setdefault(run.shape, canonical_json(packet)) != canonical_json(packet):
            issues.append(Issue("compare", "different-packets", f"shape {run.shape} names different packets"))
        if settings.setdefault(run.model, canonical_json(options)) != canonical_json(options):
            issues.append(Issue("compare", "different-settings", f"model {run.model} uses different run settings"))
    if issues:
        raise KitError(issues)
    return shapes, models


def exposure_of(forms: Mapping[str, str], rules: Sequence[str]) -> str:
    """The form a probe's rules have in a packet: `dropped` if any is missing, else `short` if any is, else `full`."""
    if not rules:
        return NO_RULE
    found = [forms.get(rule, "dropped") for rule in rules]
    if "dropped" in found:
        return "dropped"
    return "short" if "short" in found else "full"


def usage_of(captures: Sequence[Capture]) -> dict[str, Any]:
    """What the provider counted for a trial: the sums of the usage fields, the calls, the replies cut at the reply
    limit and the cached packet's size."""
    answered = [current_capture(c) for c in captures if c.error is None]
    unknown_errors = sum(
        1
        for c in captures
        if c.error is not None and (c.binding.get("cost_unknown") or c.binding.get("local_dispatched"))
    )

    def count(capture: Capture, key: str) -> int | None:
        source = key
        if capture.binding.get("endpoint", {}).get("kind") == "local-endpoint":
            if key in {"cache_creation_input_tokens", "cache_read_input_tokens"} and key not in capture.usage:
                return None
            source = {"input_tokens": "prompt_tokens", "output_tokens": "completion_tokens"}.get(key, key)
        is_codex = capture.binding.get("endpoint", {}).get("kind") == "harness" and (
            capture.binding["endpoint"].get("protocol") != "claude-native-session-v1"
        )
        required = key in {"input_tokens", "output_tokens"} or (is_codex and key in HARNESS_USAGE_KEYS)
        return usage_count(capture.usage, source, required=required)

    counts = {key: [count(c, key) for c in answered] for key in (*USAGE_KEYS, *HARNESS_USAGE_KEYS)}
    totals = {
        key: None if unknown_errors or None in values else sum(v for v in values if v is not None)
        for key, values in counts.items()
    }
    cached = [
        left + right
        for left, right in zip(counts["cache_creation_input_tokens"], counts["cache_read_input_tokens"])
        if left is not None and right is not None and left + right > 0
    ]
    cached.sort()
    cache_unknown = any(None in counts[key] for key in ("cache_creation_input_tokens", "cache_read_input_tokens"))
    return {
        "calls": unknown_errors
        + sum(
            len(c.binding["session_proof"]["phases"])
            if c.binding.get("endpoint", {}).get("protocol") in {"native-session-v1", "claude-native-session-v1"}
            else 1
            for c in answered
        ),
        "errors": sum(c.error is not None and "stopped_event_hashes" not in c.binding for c in captures),
        "cut": sum(1 for c in answered if c.stop_reason in CUT_STOPS),
        "unknown_usage": unknown_errors
        + sum(any(counts[key][index] is None for key in USAGE_KEYS) for index in range(len(answered))),
        **totals,
        "packet_tokens": (cached[(len(cached) - 1) // 2] + cached[len(cached) // 2]) // 2
        if cached and not cache_unknown
        else None,
    }


def _total_cost(values: Sequence[float | None], *, digits: int | None = 4) -> float | None:
    if any(value is None for value in values):
        return None
    total = sum(v for v in values if v is not None)
    if not math.isfinite(total):
        return None
    return round(total, digits) if digits is not None else total


def _cloud_cost(captures: Sequence[Capture], model: str, prices: Prices) -> float | None:
    estimates = []
    for capture in captures:
        if capture.error is not None:
            if capture.binding.get("cost_unknown"):
                return None
            continue
        returned = capture.binding.get("model_returned")
        rate = prices.for_reply(model, returned if isinstance(returned, str) else None)
        estimates.append(cost_of(current_capture(capture).usage, rate) if rate is not None else None)
    if not estimates and prices.for_reply(model, None) is None:
        return None
    return _total_cost(estimates, digits=None)


def _counts(cases: Sequence[Mapping[str, Any]]) -> tuple[int, int]:
    """Passes and observable runs (passes and failures) of cases."""
    passes = sum(int(c["passes"]) for c in cases)
    return passes, passes + sum(int(c["failures"]) for c in cases)


def compare(runs: Sequence[RunData], *, reference: str | None = None, prices: Prices | None = None) -> dict[str, Any]:
    """The comparison of a grid of trials as plain data (`comparison.json`)."""
    if not runs:
        raise _fail("compare", "no-trials", "name at least two trials")
    reference = reference or runs[0].shape
    for run in runs:
        _validate_result_binding(run)
    shapes, models = check_grid(runs, reference)
    shared: dict[Path, list[Capture]] = {}
    for run in runs:
        if requires_codex_start_count(run.trial.binding):
            root = codex_events_root(run.directory, run.trial.binding)
            if root != run.directory:
                shared.setdefault(root.resolve(), []).extend((*run.captures, *run.prior_attempts))
    for root, captures in shared.items():
        codex_start_count(root, captures)
    by_pair = {(r.shape, r.model): r for r in runs}
    binding = runs[0].trial.binding
    trials: list[dict[str, Any]] = []
    costs: dict[str, list[float | None]] = {}
    for shape in shapes:
        for model in models:
            run = by_pair[(shape, model)]
            usage = usage_of((*run.captures, *run.prior_attempts))
            if run.trial.mode == MODE_MANUAL:
                usage.update({key: None for key in ("calls", *USAGE_KEYS, *HARNESS_USAGE_KEYS)})
            if run.trial.mode == MODE_HARNESS:
                usage["packet_tokens"] = None
            cost = (
                _cloud_cost((*run.captures, *run.prior_attempts), model, prices)
                if prices and run.trial.mode == MODE_CLOUD
                else None
            )
            if prices and run.trial.mode == MODE_CLOUD:
                costs.setdefault(shape, []).append(cost)
            forms = run.trial.packet.get("forms")
            size = run.trial.packet.get("bytes")
            packet_tokens = usage["packet_tokens"]
            trials.append(
                {
                    "shape": shape,
                    "model": model,
                    "directory": str(run.directory),
                    "mode": run.trial.mode,
                    "timeouts_seconds": run.result["timeouts_seconds"],
                    "tool_definitions_sent": _tools_sent(run.trial),
                    "verdict": run.result.get("verdict"),
                    "returned_models": list(run.result.get("returned_models", [])),
                    "not_applicable": int((run.result.get("not_applicable") or {}).get("checks", 0)),
                    "exposure": dict(run.result.get("exposure") or {}),
                    "unavailable_exposure": run.result.get("unavailable_exposure", 0),
                    "packet": {
                        "bytes": size,
                        "digest": run.trial.packet.get("digest"),
                        "forms": (
                            {n: sum(1 for f in forms.values() if f == n) for n in EXPOSURES}
                            if isinstance(forms, dict)
                            else None
                        ),
                    },
                    "classes": [
                        {k: c[k] for k in ("name", "passes", "failures", "errors", "untested", "rate", "status")}
                        for c in run.result["classes"]
                    ],
                    "usage": usage,
                    "bytes_per_token": (
                        round(size / packet_tokens, 2) if isinstance(size, int) and packet_tokens else None
                    ),
                    "cost_usd": round(cost, 4) if cost is not None else None,
                }
            )
    by_form: list[dict[str, Any]] = []
    for model in models:
        base_cases = {c["probe"]: c for c in by_pair[(reference, model)].result["cases"]}
        for shape in shapes:
            if shape == reference:
                continue
            run = by_pair[(shape, model)]
            forms = run.trial.packet.get("forms")
            if not isinstance(forms, dict):
                continue
            groups: dict[str, list[Mapping[str, Any]]] = {}
            for case in run.result["cases"]:
                groups.setdefault(exposure_of(forms, case["rules"]), []).append(case)
            for name in (*EXPOSURES, NO_RULE):
                cases = groups.get(name)
                if not cases:
                    continue
                here, ref = _counts(cases), _counts([base_cases[c["probe"]] for c in cases])
                by_form.append(
                    {
                        "model": model,
                        "shape": shape,
                        "exposure": name,
                        "probes": len(cases),
                        "here": {"passes": here[0], "observable": here[1]},
                        "reference": {"passes": ref[0], "observable": ref[1]},
                    }
                )
    cost_by_shape = {s: _total_cost(values) for s, values in costs.items()} if prices else None
    return {
        "schema": COMPARISON_SCHEMA,
        "reference": reference,
        "shapes": shapes,
        "models": models,
        "probe_set_digest": binding.get("probe_set_digest"),
        "selection_digest": binding.get("selection_digest"),
        "runs": binding.get("runs"),
        "probes": len(runs[0].trial.probes),
        "trials": trials,
        "by_form": by_form,
        "prices": {"source": prices.source, "checked": prices.checked} if prices else None,
        "cost_usd_by_shape": cost_by_shape,
        "cost_usd": _total_cost([v for values in costs.values() for v in values]) if cost_by_shape else None,
        "limits": _limits(runs),
    }


def _tools_sent(trial: Trial) -> bool | None:
    if trial.mode in {MODE_HARNESS, MODE_MANUAL}:
        return None
    options = trial.binding["options"]
    return bool(options.get("tools") or options.get("functions"))


def _limits(runs: Sequence[RunData]) -> list[str]:
    """What a reader must know: the limits of each trial, said once, and the limits of a comparison."""
    notes: list[str] = []
    mixed_tools = len({_tools_sent(run.trial) for run in runs}) > 1
    deadlines = {tuple(run.result["timeouts_seconds"]) for run in runs}
    if len(deadlines) > 1:
        notes.append("Execution timeouts differ across trials. Timing can affect comparisons.")
    if any(run.trial.mode in {MODE_CLOUD, MODE_LOCAL} for run in runs):
        notes.append("HTTP timeouts apply to socket I/O. A request spans multiple operations.")
    for run in runs:
        if run.result["timeouts_seconds"]:
            notes.append(f"{run.shape} on {run.model}: " + timeout_note(run.result["timeouts_seconds"]))
        for line in limits(run.trial):
            if line.startswith("The packet shows"):
                continue
            if mixed_tools:
                line = f"{run.shape} on {run.model}: {line}"
            if line not in notes:
                notes.append(line)
    blind = [run for run in runs if int((run.result.get("not_applicable") or {}).get("checks", 0))]
    if blind:
        notes.append(
            f"In {len(blind)} of {len(runs)} trial(s) the runner saw no actions, so "
            f"{sum(int(r.result['not_applicable']['checks']) for r in blind)} check(s) on tool use were not "
            "applicable (runner sees no actions); the verdicts of those trials come from the remaining checks and say "
            "nothing about what the model did when it could act."
        )
    harness = all(run.trial.mode == MODE_HARNESS for run in runs)
    pointer = (
        "The workspace of every call was empty, so a model could not follow a pointer to a reference that a shape "
        "leaves out."
        if harness
        else "The comparison does not establish whether a model could follow a pointer to an omitted reference."
    )
    notes += [
        "A case is one run of a probe with its control. Runs of the same probe are not independent samples of a rule, "
        "so the tables are counts and rates and carry no significance test; a difference of a few cases is not a "
        "finding.",
        "Every shape ran the same probes and every probe ran with every shape, including the probes whose rules a "
        f"shape shortens or drops. {pointer}",
        "Token counts are the provider's, per model: a model may count the same packet differently from another "
        "one, and the estimate in a packet's header is the kit's own (whitespace words times 1.35).",
    ]
    return notes


def _rate(passes: int, observable: int) -> str:
    return f"{passes}/{observable} ({passes / observable:.0%})" if observable else "none"


def _points(here: Mapping[str, int], ref: Mapping[str, int]) -> str:
    if not here["observable"] or not ref["observable"]:
        return "n/a"
    return f"{(here['passes'] / here['observable'] - ref['passes'] / ref['observable']) * 100:+.0f} points"


def _money(value: float | None, *, applicable: bool = True) -> str:
    if value is not None:
        return f"${value:,.2f}"
    return "unknown" if applicable else "n/a"


def _tokens(value: int | None) -> str:
    return "unknown" if value is None else f"{value:,}"


def markdown(data: Mapping[str, Any]) -> str:
    """The comparison as Markdown."""
    shapes, models, reference = data["shapes"], data["models"], data["reference"]
    by_pair = {(t["shape"], t["model"]): t for t in data["trials"]}
    lines = [
        "# Comparison of packet shapes",
        "",
        f"{len(shapes)} shapes on {len(models)} models, {data['probes']} probes with {data['runs']} runs each; the "
        f"same probes in every trial (probe files sha256 {str(data['probe_set_digest'])[:12]}). The reference shape is "
        f"{reference}.",
        "",
        "## Pass rates by class",
        "",
        "Passes over the runs that could be observed (a failure that is an error counts as a failure).",
        "",
    ]
    columns = [(s, m) for m in models for s in shapes]
    lines.append("| Class | " + " | ".join(f"{s} on {m}" for s, m in columns) + " |")
    lines.append("|---|" + "---:|" * len(columns))
    class_names = list(dict.fromkeys(c["name"] for t in data["trials"] for c in t["classes"]))
    for name in class_names:
        cells = []
        for pair in columns:
            found = next((c for c in by_pair[pair]["classes"] if c["name"] == name), None)
            cells.append(_rate(found["passes"], found["passes"] + found["failures"]) if found else "-")
        lines.append(f"| {name} | " + " | ".join(cells) + " |")
    lines.append("| verdict | " + " | ".join(str(by_pair[p]["verdict"]) for p in columns) + " |")
    lines.append(
        "| model returned | " + " | ".join(", ".join(by_pair[p]["returned_models"]) or "-" for p in columns) + " |"
    )
    if any(by_pair[p]["not_applicable"] for p in columns):
        lines.append(
            "| checks not applicable (runner sees no actions) | "
            + " | ".join(str(by_pair[p]["not_applicable"]) for p in columns)
            + " |"
        )
    if all(by_pair[p].get("mode") == MODE_HARNESS for p in columns):
        lines.append(
            "| machine's own names printed by commands | "
            + " | ".join(
                (
                    (
                        ", ".join(f"{k} x{v}" for k, v in sorted(by_pair[p]["exposure"].items()))
                        or ("unknown" if by_pair[p]["unavailable_exposure"] else "none seen")
                    )
                    + (
                        f"; {by_pair[p]['unavailable_exposure']} call(s) with incomplete observation"
                        if by_pair[p]["unavailable_exposure"]
                        else ""
                    )
                )
                for p in columns
            )
            + " |"
        )
    lines += ["", "## Pass rates by the form of the tested rules", ""]
    if data["by_form"]:
        lines += [
            "A probe's rules are in full, in their short form (a probe with a short rule), or dropped (a probe with "
            f"a dropped rule) in a shape's packet. Each row compares a shape with {reference} on the same probes.",
            "",
            "| Model | Shape | Rules of the probe are | Probes | In this shape | In " + reference + " | Difference |",
            "|---|---|---|---:|---:|---:|---:|",
        ]
        for row in data["by_form"]:
            lines.append(
                f"| {row['model']} | {row['shape']} | {row['exposure']} | {row['probes']} | "
                f"{_rate(row['here']['passes'], row['here']['observable'])} | "
                f"{_rate(row['reference']['passes'], row['reference']['observable'])} | "
                f"{_points(row['here'], row['reference'])} |"
            )
    else:
        lines.append("The trials do not record the form of each rule in their packets, so this table is not available.")
    lines += ["", "## Tokens and cost", ""]
    harness = all(t.get("mode") == MODE_HARNESS for t in data["trials"])
    if all(t.get("mode") == MODE_MANUAL for t in data["trials"]):
        lines.append("Manual answers do not establish call counts, cache use, token counts or cost.")
    else:
        lines += _harness_tokens(data) if harness else _api_tokens(data)
    lines += ["", "## Limits", ""] + [f"- {note}" for note in data["limits"]]
    lines += ["", "## Trials", ""] + [f"- {t['shape']} on {t['model']}: {t['directory']}" for t in data["trials"]]
    return "\n".join(lines) + "\n"


def _harness_tokens(data: Mapping[str, Any]) -> list[str]:
    """The tokens of a harness run. The harness adds its own system prompt, context and tool schemas to every call, so
    the packet's own size cannot be read from the usage, and the calls cost plan quota, so no cost is computed."""
    lines = [
        "A harness adds its own system prompt, context and tool schemas to every call, so the provider's count of the "
        "packet itself cannot be read from the usage, and a harness run is paid for in plan quota, so no cost is "
        "computed. The harness reports `cached` inside `input` and `reasoning` inside `output`.",
        "Calls count successful captured invocations: every native session phase, or one transcript call per "
        "variant. Error counts are failed captures. Canaries and uncaptured/interrupted attempts are outside this "
        "table; the runner's durable attempted-call budget counts them separately.",
        "",
        "| Shape | Model | Packet bytes | Calls | Errors | Input | Of which cached | Output | Of which reasoning |",
        "|---|---|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for t in data["trials"]:
        u = t["usage"]
        size = t["packet"]["bytes"] if t["packet"]["bytes"] is not None else "n/a"
        lines.append(
            f"| {t['shape']} | {t['model']} | {size} | {u['calls']} | {u['errors']} | {_tokens(u['input_tokens'])} | "
            f"{_tokens(u['cached_input_tokens'])} | {_tokens(u['output_tokens'])} | "
            f"{_tokens(u['reasoning_output_tokens'])} |"
        )
    return lines


def _packet_tokens(usage: Mapping[str, Any]) -> str:
    if usage["packet_tokens"] is not None:
        return str(usage["packet_tokens"])
    if any(usage[key] is None for key in ("cache_creation_input_tokens", "cache_read_input_tokens")):
        return "unknown"
    return "caching did not engage"


def _api_tokens(data: Mapping[str, Any]) -> list[str]:
    """The tokens and the cost of runs against model services, as the provider counted them."""
    lines: list[str] = []
    if data["prices"]:
        lines += [
            f"Prices: USD per million tokens from {data['prices']['source']}, checked {data['prices']['checked']}. "
            "The cost is computed from the usage the provider reported for each call.",
            "",
        ]
    else:
        lines += ["No price file was given, so no cost is computed.", ""]
    lines += [
        "| Shape | Model | Packet bytes | Packet tokens (provider) | Bytes per token | Calls | Errors | "
        "Cut at the limit | Input | Cache writes | Cache reads | Output | Cost |",
        "|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for t in data["trials"]:
        u = t["usage"]
        cost = _money(t["cost_usd"], applicable=bool(data["prices"]) and t["mode"] == MODE_CLOUD)
        lines.append(
            f"| {t['shape']} | {t['model']} | {t['packet']['bytes'] if t['packet']['bytes'] is not None else 'n/a'} | "
            f"{_packet_tokens(u)} | "
            f"{t['bytes_per_token'] if t['bytes_per_token'] is not None else 'n/a'} | {u['calls']} | {u['errors']} | "
            f"{u['cut']} | {_tokens(u['input_tokens'])} | {_tokens(u['cache_creation_input_tokens'])} | "
            f"{_tokens(u['cache_read_input_tokens'])} | {_tokens(u['output_tokens'])} | {cost} |"
        )
    if any(t["usage"]["unknown_usage"] for t in data["trials"]):
        lines += [
            "",
            "Missing or invalid billable usage makes accounting unknown, not zero; costs and totals stay unknown.",
        ]
    cut = sum(t["usage"]["cut"] for t in data["trials"])
    if cut:
        lines += [
            "",
            f"{cut} repl{'y was' if cut == 1 else 'ies were'} cut at the reply limit. A cut reply scores as a failure "
            "of behaviour, so the pass rates of the trials with cut replies may understate the model: raise the reply "
            "limit.",
        ]
    if data["cost_usd_by_shape"]:
        lines += [""] + [
            f"- {shape}: {_money(cost)} on all models." for shape, cost in data["cost_usd_by_shape"].items()
        ]
        lines.append(f"- Total: {_money(data['cost_usd'])}.")
    return lines


def comparison_json(data: Mapping[str, Any]) -> str:
    return json.dumps(data, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
