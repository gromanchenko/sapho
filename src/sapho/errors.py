"""Errors the kit raises on purpose, and the record a validation pass produces."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass


@dataclass(frozen=True, order=True)
class Issue:
    """One validation finding. `where` is a kit-relative path or a logical location."""

    where: str
    code: str
    message: str

    def __str__(self) -> str:
        return f"{self.where}: [{self.code}] {self.message}"


class SaphoError(Exception):
    """Base class of every error the kit raises deliberately."""


class KitError(SaphoError):
    """The kit sources, the overlay or the override policy failed validation."""

    def __init__(self, issues: Iterable[Issue]) -> None:
        self.issues: tuple[Issue, ...] = tuple(sorted(set(issues)))
        super().__init__("\n".join(str(issue) for issue in self.issues))

    def codes(self) -> frozenset[str]:
        return frozenset(issue.code for issue in self.issues)


class UnsupportedSelectionError(SaphoError):
    """The requested profile cannot be rendered without silently cutting a rule or a command."""


class UnsupportedBandError(SaphoError):
    """The security and required rules alone exceed the budget of the band, or the window is below every band.

    Nothing is truncated to make a packet fit: the render fails, and for a budget in tokens the message names the
    smallest window that holds the security and required rules (`minimum_window`, in tokens, and its band).
    """

    def __init__(
        self,
        band: str,
        required: int,
        budget: int,
        unit: str = "tokens",
        *,
        window: int | None = None,
        minimum_band: str | None = None,
        minimum_window: int | None = None,
        no_band_holds: bool = False,
    ) -> None:
        self.band = band
        self.required = required
        self.budget = budget
        self.unit = unit
        self.window = window
        self.minimum_band = minimum_band
        self.minimum_window = minimum_window
        subject = f"a window of {window} tokens" if window is not None else f"band {band}"
        message = (
            f"{subject} is unsupported: the security and required rules need {required} {unit}, the budget is {budget}"
        )
        if minimum_window is not None:
            message += f"; the minimum window is {minimum_window} tokens (band {minimum_band})"
        elif no_band_holds:
            message += "; no band of this kit holds them"
        super().__init__(message)


class NoDropViolationError(SaphoError):
    """Even with every authored short form, the rules a no-drop target must carry do not fit."""


class LosslessViolationError(SaphoError):
    """A lossless target would have to drop or shorten a rule."""


class PolicyViolationError(SaphoError):
    """An override or an overlay change is not covered by the consumer's override policy."""

    def __init__(self, issues: Iterable[Issue]) -> None:
        self.issues: tuple[Issue, ...] = tuple(sorted(set(issues)))
        super().__init__("\n".join(str(issue) for issue in self.issues))

    def codes(self) -> frozenset[str]:
        return frozenset(issue.code for issue in self.issues)
