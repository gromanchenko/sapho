"""Profiles: what a render is for, read from TOML and resolved against a kit (RFC 9.1, step 2)."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

from . import model as m
from .errors import Issue, KitError
from .tomlio import Reader, read_toml

PROFILE_KEYS = {
    "name",
    "target",
    "capabilities",
    "band",
    "window_tokens",
    "model",
    "harness",
    "modules",
    "commands",
    "lossless",
    "completeness",
    "max_bytes",
    "native_max_bytes",
    "params",
}


@dataclass(frozen=True)
class ResolvedProfile:
    """A profile checked against a kit, with every default filled in."""

    profile: m.Profile
    target: m.TargetSpec
    capabilities: frozenset[str]
    band: str | None
    budget_tokens: int | None
    byte_limit: int | None
    model: m.ModelAdapter | None
    harness: m.HarnessAdapter | None
    params: Mapping[str, str]
    modules: tuple[str, ...]
    auto_modules: tuple[str, ...]
    command_names: tuple[str, ...] | None
    lossless: bool
    no_drop: bool = False
    harness_limit: int | None = None
    native_max_bytes: int | None = None

    @property
    def completeness(self) -> str:
        """lossless: every rule in full. no-drop: every rule present, optional ones full or short. Else best-effort."""
        return "lossless" if self.lossless else "no-drop" if self.no_drop else "best-effort"


def parse_profile(data: Mapping[str, object], where: str, issues: list[Issue]) -> m.Profile | None:
    """Build a `Profile` from a parsed TOML table; findings go to `issues`."""
    before = len(issues)
    reader = Reader(data, where, issues)
    reader.unknown(PROFILE_KEYS)
    name = reader.string("name")
    target = reader.string("target")
    capabilities = reader.strings("capabilities", required=True, minimum=1)
    band = reader.string("band", required=False) or None
    window = reader.integer("window_tokens", required=False, default=0, low=1) or None
    model = reader.string("model", required=False) or None
    harness = reader.string("harness", required=False) or None
    modules = reader.strings("modules") if "modules" in data else None
    commands = reader.strings("commands") if "commands" in data else None
    lossless = reader.boolean("lossless")
    completeness = reader.string("completeness", required=False)
    if completeness and completeness not in m.COMPLETENESS_MODES:
        reader.issue("bad-value", f"completeness must be one of {', '.join(m.COMPLETENESS_MODES)}")
    if completeness == "lossless":
        lossless = True
    elif lossless and completeness:
        reader.issue("bad-value", f"lossless = true disagrees with completeness = {completeness!r}")
    no_drop = completeness == "no-drop"
    max_bytes = reader.integer("max_bytes", required=False, default=0, low=1) or None
    native_max_bytes = reader.integer("native_max_bytes", required=False, default=0, low=1) or None
    raw_params = reader.table("params", required=False)
    params: dict[str, str] = {}
    for key, value in raw_params.items():
        if isinstance(value, str):
            params[key] = value
        else:
            reader.issue("bad-type", f"parameter {key!r} must be a string")
    if band is not None and window is not None:
        reader.issue("bad-value", "give either band or window_tokens, not both")
    if len(issues) > before:
        return None
    return m.Profile(
        name=name,
        capabilities=capabilities,
        target=target,
        band=band,
        window_tokens=window,
        model=model,
        harness=harness,
        modules=modules,
        commands=commands,
        params=params,
        lossless=lossless,
        no_drop=no_drop,
        max_bytes=max_bytes,
        native_max_bytes=native_max_bytes,
    )


def load_profile(path: Path) -> m.Profile:
    """Read a profile file or raise `KitError`."""
    issues: list[Issue] = []
    data = read_toml(path, path.parent, issues)
    profile = parse_profile(data, path.name, issues) if data is not None else None
    if profile is None:
        raise KitError(issues)
    return profile


def resolve_profile(kit: m.Kit, profile: m.Profile) -> ResolvedProfile:
    """Check a profile against a kit and fill in defaults, or raise `KitError` with every finding."""
    manifest = kit.manifest
    where = f"profile {profile.name}"
    issues: list[Issue] = []

    def problem(code: str, message: str) -> None:
        issues.append(Issue(where, code, message))

    if profile.lossless and profile.no_drop:
        problem("bad-value", "a render is lossless or no-drop, not both")
    target = manifest.targets.get(profile.target)
    if target is None:
        problem("unknown-target", f"target {profile.target!r} is not declared in the manifest")
    capabilities = frozenset(profile.capabilities)
    if "text" not in capabilities:
        problem("text-required", "every session can chat: capabilities must include 'text'")
    for cap in profile.capabilities:
        if cap not in manifest.capabilities:
            problem("unknown-capability", f"{cap!r} is not a declared capability")

    model = None
    if profile.model is not None:
        model = kit.model_adapters.get(profile.model)
        if model is None:
            problem("unknown-model", f"no model adapter named {profile.model!r}")
    harness = None
    harness_name = profile.harness or (target.harness if target is not None else None)
    if harness_name is not None:
        harness = kit.harness_adapters.get(harness_name)
        if harness is None and profile.harness is not None:
            problem("unknown-harness", f"no harness adapter named {profile.harness!r}")
    if harness is not None and target is not None and target.harness not in (None, harness.name):
        problem("harness-target-mismatch", f"target {target.name} is written for harness {target.harness!r}")
    if harness is not None and not capabilities <= frozenset(harness.capabilities):
        extra = sorted(capabilities - frozenset(harness.capabilities))
        problem("capability-exceeds-harness", f"harness {harness.name} does not have {', '.join(extra)}")

    # What the harness reads: its adapter's native default, unless the profile records the value the consumer
    # configured in the harness itself. That record is the only way to size a packet above the default.
    harness_limit = harness.max_bytes if harness is not None else None
    if profile.native_max_bytes is not None:
        if harness is None:
            problem("bad-value", "native_max_bytes records a harness setting; the profile has no harness")
        else:
            harness_limit = profile.native_max_bytes
    if target is not None and not target.injectable:
        # A reference archive is not read by the harness. A supplied archive cap still applies.
        harness_limit = None
    byte_limit = harness_limit
    if profile.max_bytes is not None:
        # A project may hold a file below what its harness reads, never above it.
        if byte_limit is not None and profile.max_bytes > byte_limit:
            source = "the configured native limit" if profile.native_max_bytes is not None else "the harness default"
            problem(
                "bad-value",
                f"max_bytes {profile.max_bytes} is above the {byte_limit} that {harness_name} reads ({source})",
            )
        else:
            byte_limit = profile.max_bytes

    band: str | None = None
    budget: int | None = None
    if target is not None and target.injectable:
        floors = dict(manifest.band_floors)
        if profile.band is not None:
            if profile.band not in floors:
                problem("unknown-band", f"band {profile.band!r} is not declared in the manifest")
            else:
                band = profile.band
        elif profile.window_tokens is not None:
            band = manifest.band_for_window(profile.window_tokens)
            if band is None:
                # Below every band: `render` rejects it, naming the minimum window, and never fits a packet to it.
                budget = int(profile.window_tokens * manifest.band_fraction)
        else:
            problem("no-band", "an injectable target needs a band or window_tokens")
        if band is not None:
            budget = manifest.budget(band)

    params = {name: spec.default for name, spec in manifest.params.items()}
    for name, value in profile.params.items():
        spec = manifest.params.get(name)
        if spec is None:
            problem("unknown-param", f"parameter {name!r} is not declared in the manifest")
        elif spec.values and value not in spec.values:
            problem("bad-param-value", f"{name!r} must be one of {', '.join(spec.values)}")
        elif not spec.accepts(value):
            problem("bad-param-value", f"{name!r} must match the declared pattern {spec.pattern!r}")
        else:
            params[name] = value

    auto_modules = tuple(name for name in manifest.modules if _module_selectable(kit, name, capabilities))
    if profile.modules is None:
        modules = auto_modules
    else:
        for name in profile.modules:
            if name not in manifest.modules:
                problem("unknown-module", f"module {name!r} is not declared in the manifest")
        modules = tuple(name for name in manifest.modules if name in profile.modules)

    command_names: tuple[str, ...] | None = None
    if profile.commands is not None:
        known = {command.name.lstrip("!") for command in kit.commands.values()}
        for name in profile.commands:
            if name.lstrip("!") not in known:
                problem("unknown-command", f"no command named {name!r}")
        command_names = tuple(sorted(name.lstrip("!") for name in profile.commands))

    if issues or target is None:
        raise KitError(issues)
    return ResolvedProfile(
        profile=profile,
        target=target,
        capabilities=capabilities,
        band=band,
        budget_tokens=budget,
        byte_limit=byte_limit,
        model=model,
        harness=harness,
        params=params,
        modules=modules,
        auto_modules=auto_modules,
        command_names=command_names,
        lossless=profile.lossless,
        no_drop=profile.no_drop,
        harness_limit=harness_limit,
        native_max_bytes=profile.native_max_bytes if harness is not None else None,
    )


def _module_selectable(kit: m.Kit, module: str, capabilities: frozenset[str]) -> bool:
    """A module is selected by capability when at least one of its rules is selectable."""
    return any(rule.module == module and frozenset(rule.requires) <= capabilities for rule in kit.rules.values())
