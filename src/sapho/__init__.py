"""sapho: a portable session-bootstrap kit for language models. Standard library only."""

import sys

# The package minimum is 3.11; this diagnostic must run on unsupported starts too.
if sys.version_info < (3, 11):  # noqa: UP036
    raise SystemExit("sapho requires Python 3.11 or later")

__version__ = "1.0.10"
