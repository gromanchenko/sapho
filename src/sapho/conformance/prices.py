"""Prices of a hosted model and a guard that stops a run at a cost ceiling.

A price is a dated fact that the reader supplies: the price file names where the figures came from and the day they
were checked. Prices are USD per million tokens by model. Compute the reply cost from the provider's usage and returned
model, using the requested model when the response omits its identity. The kit ships no prices because they change.
"""

from __future__ import annotations

import math
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from fractions import Fraction
from pathlib import Path
from typing import Any

from ..errors import Issue, KitError
from ..tomlio import Reader, read_toml
from .capture import Message, usage_count
from .runner import BeforeDispatchError, Caller, CallError, CeilingReachedError, Reply

PRICE_SCHEMA = 1
PRICE_KEYS = ("input", "cache_write", "cache_read", "output")
DAY = re.compile(r"^\d{4}-\d{2}-\d{2}$")
PER_MILLION = 1_000_000


@dataclass(frozen=True)
class Prices:
    """USD per million tokens by model, with the source of the figures."""

    source: str
    checked: str
    models: Mapping[str, Mapping[str, float]]

    def for_reply(self, requested: str, returned: str | None) -> Mapping[str, float] | None:
        """Use an exact returned-model rate when the provider supplies an identity."""
        return self.models.get(returned or requested)

    def of(self, model: str) -> Mapping[str, float]:
        """The prices of a model, or a finding that names the models the file does price."""
        found = self.models.get(model)
        if found is None:
            known = ", ".join(sorted(self.models)) or "none"
            message = f"the price file has no price for {model}; it has: {known}"
            raise KitError([Issue("prices", "unknown-model", message)])
        return found


def load_prices(path: Path) -> Prices:
    """Read a price file or raise `KitError` with every finding."""
    issues: list[Issue] = []
    try:
        data = read_toml(path, path.parent, issues)
    except ValueError as exc:
        raise KitError(
            [Issue(path.name, "bad-value", "prices must be finite and not negative; numeric input cannot be decoded")]
        ) from exc
    if data is None:
        raise KitError(issues)
    where = path.name
    reader = Reader(data, where, issues)
    reader.unknown({"schema", "source", "checked", "currency", "model"})
    if reader.integer("schema", default=0) != PRICE_SCHEMA:
        reader.issue("bad-value", f"schema must be {PRICE_SCHEMA}")
    source = reader.string("source")
    checked = reader.string("checked")
    if checked and not DAY.match(checked):
        reader.issue("bad-value", "checked must be a day as YYYY-MM-DD")
    if reader.string("currency") not in ("", "USD"):
        reader.issue("bad-value", "currency must be USD: prices are USD per million tokens")
    models: dict[str, Mapping[str, float]] = {}
    for name, body in reader.table("model").items():
        if not isinstance(body, dict):
            reader.issue("bad-type", f"model {name!r} must be a table")
            continue
        entry = Reader(body, f"{where}.model.{name}", issues)
        entry.unknown(PRICE_KEYS)
        prices: dict[str, float] = {}
        for key in PRICE_KEYS:
            try:
                prices[key] = entry.number(key) if key in body else -1.0
            except OverflowError:
                prices[key] = math.inf  # Rejected by the same typed finite-price check below.
        for key in PRICE_KEYS:
            if key not in body:
                entry.issue("missing-key", f"missing key {key!r}")
            elif not math.isfinite(prices[key]) or prices[key] < 0:
                entry.issue("bad-value", f"{key!r} must be finite and not negative")
        models[name] = prices
    if not models:
        reader.issue("missing-key", "no [model.<name>] table")
    if issues:
        raise KitError(issues)
    return Prices(source, checked, models)


def cost_of(usage: Mapping[str, Any], price: Mapping[str, float]) -> float | None:
    """Known finite USD cost, or None when any billable count, rate or arithmetic is unverifiable."""
    exact = _cost(usage, price)
    return float(exact) if exact is not None else None


def _cost(usage: Mapping[str, Any], price: Mapping[str, float]) -> Fraction | None:
    # Preserve the configured decimal rates through accumulation. A float
    # approximation is for display only, never for authorizing another call.
    fields = (
        ("input_tokens", "input", True),
        ("cache_creation_input_tokens", "cache_write", False),
        ("cache_read_input_tokens", "cache_read", False),
        ("output_tokens", "output", True),
    )
    total = Fraction(0)
    for key, price_key, required in fields:
        count = usage_count(usage, key, required=required)
        rate = price[price_key]
        if count is None or isinstance(rate, bool) or not math.isfinite(rate) or rate < 0:
            return None
        try:
            total += count * Fraction(str(rate))
            if not math.isfinite(float(total)):
                return None
        except OverflowError:
            return None
    return total / PER_MILLION


class CostGuard:
    """A caller that adds up what its replies cost and refuses the next call once the ceiling has been passed.

    The reply that passes the ceiling is returned, because it is paid for; the call after it is not made and nothing is
    recorded for its case, so the run stops at once and the same command, run again, takes the cases that are left.
    The guard counts this run's calls only.
    """

    def __init__(
        self,
        caller: Caller,
        price: Mapping[str, float],
        ceiling: float | None,
        *,
        catalogue: Prices | None = None,
        requested: str = "",
    ) -> None:
        if ceiling is not None and (isinstance(ceiling, bool) or not math.isfinite(ceiling) or ceiling <= 0):
            raise KitError([Issue("cost", "bad-value", "the ceiling must be finite and positive")])
        if any(isinstance(price[key], bool) or not math.isfinite(price[key]) or price[key] < 0 for key in PRICE_KEYS):
            raise KitError([Issue("prices", "bad-value", "prices must be finite and not negative")])
        self._caller = caller
        self._price = price
        self._catalogue = catalogue
        self._requested = requested
        self.ceiling = ceiling
        self._spent = Fraction(0)
        self.accounting_unknown = False

    @property
    def spent(self) -> float:
        return float(self._spent)

    @property
    def request_extras(self) -> Mapping[str, Any]:
        return self._caller.request_extras

    def __call__(self, system: str, messages: Sequence[Message]) -> Reply:
        if self.ceiling is not None and self.accounting_unknown:
            raise CeilingReachedError("the cost is unknown; another bounded paid call cannot be authorized")
        if self.ceiling is not None and self._spent >= Fraction(str(self.ceiling)):
            raise CeilingReachedError(f"the cost ceiling of ${self.ceiling:.2f} was passed (${self.spent:.2f} spent)")
        try:
            reply = self._caller(system, messages)
        except BeforeDispatchError:
            raise
        except CallError:
            self.accounting_unknown = True
            raise
        rate = self._catalogue.for_reply(self._requested, reply.model) if self._catalogue else self._price
        cost = _cost(reply.usage, rate) if rate is not None else None
        if cost is None or not math.isfinite(self.spent + cost):
            self.accounting_unknown = True
        else:
            self._spent += cost
        return reply
