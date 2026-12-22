"""Token estimation. A whitespace word count times 1.35, not a tokenizer.

The factor is a rule of thumb; real token counts differ by model and by content, so every packet header names this
estimator and its limits. Words are additive over text joined by whitespace, which lets the sizer work in words and
still agree exactly with `estimate_tokens` on the final text.
"""

from __future__ import annotations

import re

ESTIMATOR_ID = "words-x1.35"
ESTIMATOR_NOTE = "estimate: whitespace-separated words times 1.35, rounded up; no model tokenizer is involved"
_WORD_RE = re.compile(r"\S+")
_NUMERATOR, _DENOMINATOR = 27, 20


def count_words(text: str) -> int:
    """Number of whitespace-separated words."""
    return len(_WORD_RE.findall(text))


def tokens_for_words(words: int) -> int:
    """Estimated tokens for a word count (at least 1)."""
    return max(1, (words * _NUMERATOR + _DENOMINATOR - 1) // _DENOMINATOR)


def estimate_tokens(text: str) -> int:
    """Estimated tokens of a text (at least 1)."""
    return tokens_for_words(count_words(text))


def max_words_within(token_budget: int) -> int:
    """Largest word count whose estimate does not exceed `token_budget` (0 when even one word is too many)."""
    if token_budget < 1:
        return 0
    return token_budget * _DENOMINATOR // _NUMERATOR
