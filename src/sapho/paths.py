"""Where the kit data lives: next to the package when installed, at the repository root when run from source."""

from __future__ import annotations

from pathlib import Path

from .errors import SaphoError

MANIFEST_NAME = "sapho.toml"


def default_kit_root() -> Path:
    """The kit root: the `_kit` directory inside an installed package, else the source tree's root."""
    here = Path(__file__).resolve().parent
    for candidate in (here / "_kit", here.parents[1]):
        if (candidate / MANIFEST_NAME).is_file():
            return candidate
    raise SaphoError(f"no kit found next to the package; pass --root DIR where DIR holds {MANIFEST_NAME}")
