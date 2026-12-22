"""Complete-packet sizing (RFC 9.2).

The budget bounds everything the renderer emits: the header, the authority rule, the rules, the command forms, the
acknowledgement instruction, the overlay and the dropped-rule list. The sizer therefore measures the assembled text
itself and never a sum of parts.

Order of preference, per RFC 9.2:

1. Security and required rules go in verbatim first, with their dependencies. If they alone exceed the budget, the
   band is unsupported.
2. Optional items are then considered from the highest priority down. Each takes its full text if the packet still
   fits, else its short form, else it is dropped. An item whose dependency was dropped is dropped too.
3. Items the model adapter names in `drop_first` are considered last.

A lossless target never shortens or drops anything: it fits as it is or it is unsupported.

A no-drop target never drops anything either, but may show an optional rule in its authored short form. Security and
required rules, and the rules they depend on, stay verbatim, as they do in a best-effort packet; every other rule starts
from its short form, and full text goes back to the rules of highest priority for as long as the packet still fits. If
the security and required rules alone do not fit, the band is unsupported; if the packet with every optional rule short
does not fit, the target is unsupported; no rule is ever dropped to make it fit.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass

from .errors import Issue, KitError, LosslessViolationError, NoDropViolationError, UnsupportedBandError
from .estimate import count_words, max_words_within, tokens_for_words
from .select import Item

FORM_FULL = "full"
FORM_SHORT = "short"
FORM_DROPPED = "dropped"
Assembler = Callable[[Mapping[str, str]], str]
_MAX_PASSES = 60


@dataclass(frozen=True)
class Plan:
    """The outcome of sizing: a form for every item, and the measured packet."""

    forms: Mapping[str, str]
    text: str
    words: int
    tokens: int
    bytes: int

    def ids(self, form: str) -> tuple[str, ...]:
        return tuple(sorted(item_id for item_id, value in self.forms.items() if value == form))


def _measure(text: str) -> tuple[int, int, int]:
    words = count_words(text)
    return words, tokens_for_words(words), len(text.encode("utf-8"))


def mandatory_ids(items: tuple[Item, ...]) -> frozenset[str]:
    """Security and required items plus everything they depend on."""
    by_id = {item.id: item for item in items}
    found: set[str] = set()
    queue = [item.id for item in items if item.mandatory_by_flags]
    while queue:
        item_id = queue.pop()
        if item_id in found or item_id not in by_id:
            continue
        found.add(item_id)
        queue.extend(by_id[item_id].depends_on)
    return frozenset(found)


def _survival_order(items: tuple[Item, ...], optional: frozenset[str]) -> list[Item]:
    """Optional items from the one that survives longest to the one given up first.

    An item survives at least as long as anything that depends on it, so a dependency is always considered before its
    dependents. Items the model adapter gives up first start from the bottom.
    """
    by_id = {item.id: item for item in items}
    effective: dict[str, int] = {}

    def lift(item_id: str, value: int) -> None:
        if effective.get(item_id, -10_000) >= value:
            return
        effective[item_id] = value
        for dep in by_id[item_id].depends_on:
            if dep in optional:
                lift(dep, value)

    for item_id in optional:
        item = by_id[item_id]
        lift(item_id, -1000 + item.priority if item.drop_first else item.priority)
    pending = set(optional)
    ordered: list[Item] = []
    while pending:
        ready = [by_id[key] for key in pending if not (set(by_id[key].depends_on) & pending)]
        if not ready:
            raise KitError([Issue("sizing", "dependency-cycle", "optional items contain a dependency cycle")])
        item = min(ready, key=lambda it: (-effective[it.id], it.id))
        ordered.append(item)
        pending.remove(item.id)
    return ordered


def mandatory_size(items: tuple[Item, ...], assemble: Assembler) -> tuple[int, int]:
    """The estimated tokens and the bytes of the packet that holds the security and required rules alone, in full."""
    text = assemble({item_id: FORM_FULL for item_id in mandatory_ids(items)})
    _, tokens, size = _measure(text)
    return tokens, size


def size_packet(
    items: tuple[Item, ...],
    assemble: Assembler,
    *,
    band: str | None,
    budget_tokens: int | None,
    byte_limit: int | None,
    lossless: bool,
    no_drop: bool = False,
) -> Plan:
    """Choose a form for every item so that the assembled packet fits, or raise.

    `assemble` receives a mapping from item ID to form and returns the complete packet text. Items absent from the
    mapping are left out and not listed as dropped.
    """
    all_full = {item.id: FORM_FULL for item in items}
    if budget_tokens is None:
        text = assemble(all_full)
        words, tokens, size = _measure(text)
        if byte_limit is not None and size > byte_limit:
            raise UnsupportedBandError(band or "archive", size, byte_limit, unit="bytes")
        return Plan(all_full, text, words, tokens, size)

    word_limit = max_words_within(budget_tokens)
    label = band or "unbanded"

    def over(text: str) -> tuple[int, int]:
        words, _, size = _measure(text)
        return words - word_limit, (size - byte_limit) if byte_limit is not None else -1

    if no_drop and not lossless:
        return _size_no_drop(items, assemble, over, label, budget_tokens, byte_limit)

    must = mandatory_ids(items)
    base = {item_id: FORM_FULL for item_id in must}
    base_text = assemble(base)
    over_words, over_bytes = over(base_text)
    if over_words > 0 or over_bytes > 0:
        words, tokens, size = _measure(base_text)
        if over_words > 0:
            raise UnsupportedBandError(label, tokens, budget_tokens)
        raise UnsupportedBandError(label, size, byte_limit or 0, unit="bytes")

    if lossless:
        text = assemble(all_full)
        over_words, over_bytes = over(text)
        if over_words > 0 or over_bytes > 0:
            words, tokens, size = _measure(text)
            raise LosslessViolationError(
                f"a lossless render needs {tokens} tokens ({size} bytes); the limit is {budget_tokens} tokens"
                + (f" and {byte_limit} bytes" if byte_limit is not None else "")
            )
        words, tokens, size = _measure(text)
        return Plan(all_full, text, words, tokens, size)

    optional = frozenset(item.id for item in items) - must
    order = _survival_order(items, optional)
    short_of = {item.id: bool(item.short) for item in items}
    # The header lists every dropped item, so an item placed early must leave room for the names of items dropped
    # after it. Each pass measures its trials with the items earlier passes dropped, and have not been considered yet,
    # already named in that list: the real names, counted once, never a numeric allowance that a later trial would
    # count again for names it already shows. The expected set only grows, so the passes end.
    expected: set[str] = set()
    for _ in range(_MAX_PASSES):
        forms = dict(base)
        for index, item in enumerate(order):
            if any(forms.get(dep) in (None, FORM_DROPPED) for dep in item.depends_on):
                forms[item.id] = FORM_DROPPED
                continue
            later = {other.id: FORM_DROPPED for other in order[index + 1 :] if other.id in expected}
            placed = False
            for form in (FORM_FULL, FORM_SHORT):
                if form == FORM_SHORT and not short_of[item.id]:
                    continue
                trial_words, trial_bytes = over(assemble({**forms, **later, item.id: form}))
                if trial_words <= 0 and trial_bytes <= 0:
                    forms[item.id] = form
                    placed = True
                    break
            if not placed:
                forms[item.id] = FORM_DROPPED
        text = assemble(forms)
        over_words, over_bytes = over(text)
        if over_words <= 0 and over_bytes <= 0:
            words, tokens, size = _measure(text)
            return Plan(forms, text, words, tokens, size)
        dropped = {item_id for item_id, form in forms.items() if form == FORM_DROPPED}
        if dropped <= expected:
            break
        expected |= dropped
    # No pass settled: the last attempt still overshoots once its own dropped list is counted.
    _, tokens, size = _measure(text)
    if byte_limit is not None and size > byte_limit and tokens <= budget_tokens:
        raise UnsupportedBandError(label, size, byte_limit, unit="bytes")
    raise UnsupportedBandError(label, tokens, budget_tokens)


def _size_no_drop(
    items: tuple[Item, ...],
    assemble: Assembler,
    over: Callable[[str], tuple[int, int]],
    label: str,
    budget_tokens: int,
    byte_limit: int | None,
) -> Plan:
    """Every item stays; security and required rules verbatim, each optional rule in full or in its authored short form.

    The most important optional rules get their full text first.
    """
    full = {item.id: FORM_FULL for item in items}
    complete = assemble(full)
    if max(over(complete)) <= 0:
        return Plan(full, complete, *_measure(complete))
    must = mandatory_ids(items)
    floor_text = assemble({item_id: FORM_FULL for item_id in must})
    floor_words, floor_bytes = over(floor_text)
    if floor_words > 0 or floor_bytes > 0:
        # Security and required rules are verbatim: if they alone do not fit, no setting helps.
        _, tokens, size = _measure(floor_text)
        if floor_words > 0:
            raise UnsupportedBandError(label, tokens, budget_tokens)
        raise UnsupportedBandError(label, size, byte_limit or 0, unit="bytes")
    # Header entries can outweigh a small text saving. Measure the whole
    # candidate and skip substitutions which do not help a binding limit.
    optional = sorted((i for i in items if i.short and i.id not in must), key=lambda i: (i.priority, i.id))
    forms = full.copy()
    text = complete
    for item in optional:
        trial = {**forms, item.id: FORM_SHORT}
        candidate = assemble(trial)
        before = over(text)
        after = over(candidate)
        if max(after) <= 0 or (after[0] < before[0] and before[0] > 0) or (after[1] < before[1] and before[1] > 0):
            forms, text = trial, candidate
            if max(after) <= 0:
                break
    if max(over(text)) > 0:
        # Revisit mixed tradeoffs. Keep only the non-dominated whole-packet
        # word/byte combinations. The first header entry replaces "none", so
        # keep the no-shortening state distinct until an item is shortened.
        frontier = [full]
        for item in optional:
            choices = [{**entry, item.id: FORM_SHORT} for entry in frontier]
            candidates = sorted(
                ((over(assemble(entry)), entry) for entry in [*frontier[1:], *choices]), key=lambda pair: pair[0]
            )
            frontier = [full]
            best_bytes = None
            for (words_over, bytes_over), entry in candidates:
                if words_over <= 0 and bytes_over <= 0:
                    forms, text = entry, assemble(entry)
                    break
                if best_bytes is None or bytes_over < best_bytes:
                    frontier.append(entry)
                    best_bytes = bytes_over
            if max(over(text)) <= 0:
                break
    if max(over(text)) > 0:
        # Keep the original all-short fallback for mixed word/byte tradeoffs.
        forms = {**full, **{item.id: FORM_SHORT for item in optional}}
        text = assemble(forms)
        if max(over(text)) > 0:
            _, tokens, size = _measure(text)
            raise NoDropViolationError(
                f"a no-drop render needs {tokens} tokens ({size} bytes) even with every optional rule in its authored "
                "short form; no rule was dropped to make it fit"
            )
    for item in sorted((i for i in items if i.short and i.id not in must), key=lambda i: (-i.priority, i.id)):
        trial = dict(forms)
        trial[item.id] = FORM_FULL
        trial_text = assemble(trial)
        trial_words, trial_bytes = over(trial_text)
        if trial_words <= 0 and trial_bytes <= 0:
            forms, text = trial, trial_text
    words, tokens, size = _measure(text)
    return Plan(forms, text, words, tokens, size)
