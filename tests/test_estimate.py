"""The token estimator: the formula, and the word-count inverse the sizer relies on."""

from __future__ import annotations

import unittest

from sapho.estimate import ESTIMATOR_ID, count_words, estimate_tokens, max_words_within, tokens_for_words


class Estimator(unittest.TestCase):
    def test_formula(self) -> None:
        self.assertEqual(estimate_tokens(""), 1)
        self.assertEqual(estimate_tokens("one"), 2)
        self.assertEqual(estimate_tokens("a b c"), 5)
        self.assertEqual(estimate_tokens("word " * 100), 135)
        self.assertEqual(count_words("a\tb\n c  d"), 4)
        self.assertEqual(ESTIMATOR_ID, "words-x1.35")

    def test_words_are_additive_over_joined_text(self) -> None:
        parts = ["alpha beta", "gamma", "delta epsilon zeta"]
        self.assertEqual(count_words("\n".join(parts)), sum(count_words(p) for p in parts))

    def test_inverse_is_exact_for_every_budget(self) -> None:
        for budget in range(1, 3000):
            words = max_words_within(budget)
            self.assertLessEqual(tokens_for_words(words), budget if words else 1, budget)
            self.assertGreater(tokens_for_words(words + 1), budget, budget)

    def test_no_budget_allows_no_words(self) -> None:
        self.assertEqual(max_words_within(0), 0)
        self.assertEqual(max_words_within(-5), 0)


if __name__ == "__main__":
    unittest.main()
