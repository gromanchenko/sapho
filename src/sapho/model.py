"""Immutable data model of a kit: manifest, rules, commands, adapters, profile."""

from __future__ import annotations

import hashlib
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path

PARAM_PLACEHOLDER = re.compile(r"\{\{\s*([a-z][a-z0-9_]*)\s*\}\}")
SEMVER = re.compile(r"^(\d+)\.(\d+)\.(\d+)$")
CORE_LAYER = "core"
OVERLAY_LAYER = "overlay"
HARNESS_RELOAD = ("session-start", "every-turn", "manual", "never")
HARNESS_DISCOVERY = ("global", "project-root", "nested")
TARGET_FORMATS = ("markdown", "text")
COMPLETENESS_MODES = ("best-effort", "no-drop", "lossless")
TARGET_HEADERS = ("comment", "text")
# Placeholders a harness adapter's text may use without a manifest parameter: the renderer fills them from the
# resolved profile, so the instruction states the limit the packet was actually sized for.
HARNESS_PLACEHOLDERS = ("max_bytes",)


def normalize_text(text: str) -> str:
    """Canonical form of rule text: LF line ends, no leading or trailing blank lines, one final newline."""
    return text.replace("\r\n", "\n").replace("\r", "\n").strip("\n") + "\n"


def text_digest(text: str) -> str:
    """SHA-256 of the canonical form of a text."""
    return hashlib.sha256(normalize_text(text).encode("utf-8")).hexdigest()


def parse_semver(value: str) -> tuple[int, int, int] | None:
    match = SEMVER.match(value)
    if match is None:
        return None
    return int(match.group(1)), int(match.group(2)), int(match.group(3))


def placeholders(text: str) -> tuple[str, ...]:
    """Parameter names a text uses, in order of first appearance."""
    seen: list[str] = []
    for name in PARAM_PLACEHOLDER.findall(text):
        if name not in seen:
            seen.append(name)
    return tuple(seen)


@dataclass(frozen=True)
class ParamSpec:
    """A parameter declared in the manifest. `values` run from strictest to loosest."""

    name: str
    security_impact: bool
    values: tuple[str, ...]
    default: str
    description: str = ""
    pattern: str = ""

    def accepts(self, value: str) -> bool:
        """True when `value` is one of the declared values and matches the declared pattern, where either is given."""
        if self.values and value not in self.values:
            return False
        return not self.pattern or re.fullmatch(self.pattern, value) is not None

    def looser_than_default(self, value: str) -> bool:
        """True when `value` is a looser setting than the kit default. Needs a declared value list."""
        if not self.values or value not in self.values or self.default not in self.values:
            return False
        return self.values.index(value) > self.values.index(self.default)


@dataclass(frozen=True)
class ModuleSpec:
    name: str
    title: str
    requires: tuple[str, ...]
    description: str = ""


@dataclass(frozen=True)
class TargetSpec:
    """A render target. `injectable` targets obey the band budget; the others are archives."""

    name: str
    filename: str
    format: str
    injectable: bool
    header: str
    harness: str | None = None
    description: str = ""


@dataclass(frozen=True)
class Manifest:
    name: str
    version: str
    schema: int
    authority_rule: str
    acknowledgement: str
    id_pattern: str
    short_max_tokens: int
    capabilities: tuple[str, ...]
    topics: tuple[str, ...]
    band_fraction: float
    band_floors: tuple[tuple[str, int], ...]
    modules: Mapping[str, ModuleSpec]
    params: Mapping[str, ParamSpec]
    targets: Mapping[str, TargetSpec]

    def floor(self, band: str) -> int:
        return dict(self.band_floors)[band]

    def budget(self, band: str) -> int:
        """Token budget of a band: floor times the band fraction, rounded down."""
        return int(self.floor(band) * self.band_fraction)

    def band_for_window(self, window_tokens: int) -> str | None:
        """Largest band whose floor the context window reaches."""
        chosen: str | None = None
        for name, floor in self.band_floors:
            if window_tokens >= floor:
                chosen = name
        return chosen

    def smallest_band_holding(self, tokens: int) -> tuple[str, int] | None:
        """The smallest band whose budget holds `tokens`, as (name, floor), or None when no band does.

        The floor is the minimum context window a packet of that size can be rendered for.
        """
        for name, floor in sorted(self.band_floors, key=lambda pair: pair[1]):
            if self.budget(name) >= tokens:
                return name, floor
        return None


@dataclass(frozen=True)
class Rule:
    """One rule file. `layer` is `core` or `module:<name>`."""

    id: str
    title: str
    layer: str
    security: bool
    required: bool
    requires: tuple[str, ...]
    depends_on: tuple[str, ...]
    topics: tuple[str, ...]
    refines: tuple[str, ...]
    params: tuple[str, ...]
    priority: int
    since: str
    supersedes: tuple[str, ...]
    short: str
    text: str
    source: str

    @property
    def digest(self) -> str:
        return text_digest(self.text)

    @property
    def module(self) -> str | None:
        return self.layer.split(":", 1)[1] if self.layer.startswith("module:") else None


@dataclass(frozen=True)
class Form:
    """One capability form of a command."""

    key: str
    requires: tuple[str, ...]
    short: str
    text: str


@dataclass(frozen=True)
class Command:
    """A command with one form per capability profile it supports."""

    id: str
    name: str
    title: str
    security: bool
    required: bool
    depends_on: tuple[str, ...]
    topics: tuple[str, ...]
    params: tuple[str, ...]
    priority: int
    since: str
    forms: tuple[Form, ...]
    source: str

    def form_for(self, capabilities: frozenset[str]) -> Form | None:
        """The most specific form whose requirements the capability set meets."""
        best: Form | None = None
        for form in self.forms:
            if frozenset(form.requires) <= capabilities and (best is None or len(form.requires) > len(best.requires)):
                best = form
        return best


@dataclass(frozen=True)
class ModelAdapter:
    """Per-family idiom. `drop_first` lists rule IDs to give up first on this family at low capability."""

    id: str
    name: str
    title: str
    security: bool
    required: bool
    topics: tuple[str, ...]
    params: tuple[str, ...]
    depends_on: tuple[str, ...]
    priority: int
    since: str
    drop_first: tuple[str, ...]
    short: str
    text: str
    source: str


@dataclass(frozen=True)
class HarnessAdapter:
    """What a harness reads and how (RFC 5.5)."""

    id: str
    name: str
    title: str
    file_names: tuple[str, ...]
    discovery: tuple[str, ...]
    override_files: tuple[str, ...]
    max_bytes: int
    reload: str
    memory_store: str
    memory_managed: bool
    install_path: str
    target: str
    capabilities: tuple[str, ...]
    priority: int
    since: str
    topics: tuple[str, ...]
    params: tuple[str, ...]
    short: str
    text: str
    source: str


@dataclass(frozen=True)
class Kit:
    """A validated kit tree."""

    root: Path
    manifest: Manifest
    rules: Mapping[str, Rule]
    commands: Mapping[str, Command]
    model_adapters: Mapping[str, ModelAdapter]
    harness_adapters: Mapping[str, HarnessAdapter]
    digest: str
    files: tuple[str, ...] = field(default_factory=tuple)

    def all_ids(self) -> frozenset[str]:
        return (
            frozenset(self.rules)
            | frozenset(self.commands)
            | frozenset(adapter.id for adapter in self.model_adapters.values())
            | frozenset(adapter.id for adapter in self.harness_adapters.values())
        )


@dataclass(frozen=True)
class Profile:
    """What a render is for. `modules` and `commands` of None mean "everything the capabilities allow"."""

    name: str
    capabilities: tuple[str, ...]
    target: str
    band: str | None = None
    window_tokens: int | None = None
    model: str | None = None
    harness: str | None = None
    modules: tuple[str, ...] | None = None
    commands: tuple[str, ...] | None = None
    params: Mapping[str, str] = field(default_factory=dict)
    lossless: bool = False
    no_drop: bool = False
    max_bytes: int | None = None
    native_max_bytes: int | None = None
