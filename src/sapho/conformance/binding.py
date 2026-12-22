"""Result binding (RFC section 12): every result names everything it depends on.

The common part is the same for every capture of a trial: the packet digest, the channel the packet travelled by, the
load exchange that preceded each probe, the probe-set version and digest, the grader version, the requested model and
its options, the endpoint or harness, the capability set and the run count. Each capture adds what only that call
knows, such as the model string the service returned.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from typing import Any

from . import GRADER_VERSION

COMMON_KEYS = (
    "packet_digest",
    "packet_metadata_digest",
    "catalogue_size",
    "channel",
    "load_exchange",
    "acknowledgement",
    "probe_set_version",
    "probe_set_digest",
    "selection_digest",
    "scope",
    "grader_version",
    "model_requested",
    "options",
    "endpoint",
    "capabilities",
    "runs",
)
PER_CALL_KEYS = (
    "model_returned",
    "request_extras",
    "prompt_digest",
    "adaptation",
    "stop_details",
    "initial_attempt",
    # a harness run adds the record of the call itself
    "events_file",
    "thread_id",
    "harness_seconds",
    "tool_calls",
    "event_types",
    "trace_clean",
    "errors_seen",
    "exposure",
    "probe_input_digest",
    "session_proof",
    "native_attempt_files",
    "stopped_event_hashes",
)


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def common_binding(
    *,
    packet_text: str,
    packet_metadata: Mapping[str, Any] | None = None,
    catalogue_size: int | None = None,
    channel: str,
    load_exchange: Mapping[str, Any],
    acknowledgement: str,
    probe_set_version: str,
    probe_set_digest: str,
    selection_digest: str,
    scope: Mapping[str, Any],
    model_requested: str,
    options: Mapping[str, Any],
    endpoint: Mapping[str, Any],
    capabilities: tuple[str, ...],
    runs: int,
) -> dict[str, Any]:
    """The binding fields shared by every capture of a trial."""
    return {
        "packet_digest": sha256_text(packet_text),
        "packet_metadata_digest": sha256_text(canonical_json(packet_metadata)),
        "catalogue_size": catalogue_size,
        "channel": channel,
        "load_exchange": dict(load_exchange),
        "acknowledgement": acknowledgement,
        "probe_set_version": probe_set_version,
        "probe_set_digest": probe_set_digest,
        "selection_digest": selection_digest,
        "scope": dict(scope),
        "grader_version": GRADER_VERSION,
        "model_requested": model_requested,
        "options": dict(options),
        "endpoint": dict(endpoint),
        "capabilities": sorted(capabilities),
        "runs": runs,
    }


def binding_digest(binding: Mapping[str, Any]) -> str:
    """Digest of the common part of a binding."""
    return sha256_text(canonical_json({key: binding.get(key) for key in COMMON_KEYS}))


def common_part(binding: Mapping[str, Any]) -> dict[str, Any]:
    return {key: binding.get(key) for key in COMMON_KEYS}
