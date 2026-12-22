"""Typed, resolved qualification outcomes; never provider-attempt failures."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any

from .checks import FAIL, NOT_APPLICABLE, PASS, CheckOutcome
from .score import KIND_CHECK, VariantResult

CONTRACT = {
    "schema": 1,
    "mode": "qualification_fail_fast",
    "behavioral_fail": "subject_terminal_for_binding",
    "unresolved_outcome": "global",
}


class SubjectConformanceTerminal(BaseException):
    """Unwind the driver without manufacturing an error capture or retry hint.

    Only the supervisor's exact instance, backed by verified ledger evidence,
    can cross its default-global exception boundary as a resolved result.
    """


@dataclass(frozen=True)
class CompletedVariant:
    binding_sha256: str
    subject: str
    variant_key: str
    probe: str
    variant: str
    status: str
    checks: tuple[CheckOutcome, ...]
    failed_check_ids: tuple[str, ...]
    evidence_sha256: dict[str, str]
    schema: int = 1
    kind: str = KIND_CHECK

    @classmethod
    def resolved(
        cls,
        binding: str,
        subject: str,
        key: str,
        probe: str,
        variant: str,
        check_ids: tuple[str, ...],
        result: VariantResult,
        evidence: dict[str, str],
    ) -> CompletedVariant:
        failed = tuple(c.id for c in result.checks if c.status == FAIL)
        if (
            result.kind != KIND_CHECK
            or result.status not in {PASS, FAIL}
            or tuple(c.id for c in result.checks) != check_ids
            or not check_ids
            or len(set(check_ids)) != len(check_ids)
            or any(c.status not in {PASS, FAIL, NOT_APPLICABLE} for c in result.checks)
            or not any(c.status != NOT_APPLICABLE for c in result.checks)
            or (result.status == FAIL) != bool(failed)
            or result.prompt_digest != key
        ):
            raise ValueError("unresolved qualification outcome")
        return cls(binding, subject, key, probe, variant, result.status, result.checks, failed, evidence)

    def record(self) -> dict[str, Any]:
        # JSON round-trip representation, including tuples as arrays.
        body = asdict(self)
        body["checks"] = [asdict(c) for c in self.checks]
        body["failed_check_ids"] = list(self.failed_check_ids)
        return body
