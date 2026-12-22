"""Loading and validation of a kit tree (RFC section 7).

`collect_kit` returns every finding at once so that a contributor fixes a tree in one pass; `load_kit` raises
`KitError` carrying all of them. Nothing here reads the clock, the environment or anything outside the kit root.
"""

from __future__ import annotations

import hashlib
import re
import string
from collections.abc import Iterable, Mapping
from pathlib import Path

from . import model as m
from .errors import Issue, KitError
from .estimate import estimate_tokens
from .paths import MANIFEST_NAME
from .tomlio import Reader, read_toml

MANIFEST_KEYS = {"schema", "kit", "capabilities", "topics", "bands", "modules", "params", "targets"}
KIT_KEYS = {"name", "version", "authority_rule", "acknowledgement", "id_pattern", "short_max_tokens"}
MODULE_KEYS = {"title", "requires", "description"}
PARAM_KEYS = {"security_impact", "values", "default", "description", "pattern"}
TARGET_KEYS = {"filename", "format", "injectable", "header", "harness", "description"}
RULE_KEYS = {
    "id",
    "title",
    "layer",
    "security",
    "required",
    "requires",
    "depends_on",
    "topics",
    "refines",
    "params",
    "priority",
    "since",
    "supersedes",
    "short",
    "text",
}
COMMAND_KEYS = {
    "id",
    "name",
    "title",
    "security",
    "required",
    "depends_on",
    "topics",
    "params",
    "priority",
    "since",
    "forms",
}
FORM_KEYS = {"requires", "short", "text"}
MODEL_ADAPTER_KEYS = {
    "id",
    "name",
    "title",
    "security",
    "required",
    "topics",
    "params",
    "depends_on",
    "priority",
    "since",
    "drop_first",
    "short",
    "text",
}
HARNESS_ADAPTER_KEYS = {
    "id",
    "name",
    "title",
    "file_names",
    "discovery",
    "override_files",
    "max_bytes",
    "reload",
    "memory_store",
    "memory_managed",
    "install_path",
    "target",
    "capabilities",
    "priority",
    "since",
    "topics",
    "params",
    "short",
    "text",
}
SCHEMA_VERSION = 1

# Explicit portable Windows device-name inventory, including console aliases.
# Kept equal to ntpath._reserved_names by regression on interpreters exposing it.
WINDOWS_RESERVED_NAMES = frozenset(
    {
        "CON",
        "PRN",
        "AUX",
        "NUL",
        "CONIN$",
        "CONOUT$",
        "COM1",
        "COM2",
        "COM3",
        "COM4",
        "COM5",
        "COM6",
        "COM7",
        "COM8",
        "COM9",
        "LPT1",
        "LPT2",
        "LPT3",
        "LPT4",
        "LPT5",
        "LPT6",
        "LPT7",
        "LPT8",
        "LPT9",
        "COM\u00b9",
        "COM\u00b2",
        "COM\u00b3",
        "LPT\u00b9",
        "LPT\u00b2",
        "LPT\u00b3",
    }
)
_DEVICE_DIGITS = str.maketrans("\u00b9\u00b2\u00b3", "123")
_RESERVED_STEMS = frozenset(name.casefold().translate(_DEVICE_DIGITS) for name in WINDOWS_RESERVED_NAMES)


def portable_output_filename(filename: str) -> bool:
    """A leaf name on POSIX and Windows, never a drive, stream, device or path."""
    return bool(filename) and not (
        filename.startswith(".")
        or filename.endswith((".", " "))
        or any(character in filename for character in '/\\:<>"|?*')
        or any(ord(character) < 32 for character in filename)
        or filename.split(".", 1)[0].rstrip(" ").upper().casefold().translate(_DEVICE_DIGITS) in _RESERVED_STEMS
    )


def _toml_files(directory: Path, root: Path, issues: list[Issue]) -> list[Path]:
    """Sorted `.toml` files directly inside a directory; any other visible file is a finding."""
    if not directory.is_dir():
        return []
    found: list[Path] = []
    for entry in sorted(directory.iterdir()):
        if entry.name.startswith("."):
            continue
        rel = entry.relative_to(root).as_posix()
        if not _inside(entry, root):
            issues.append(
                Issue(rel, "outside-root", "a link leads outside the kit tree; the kit holds its own files only")
            )
        elif entry.is_file() and entry.suffix == ".toml":
            found.append(entry)
        else:
            issues.append(Issue(rel, "stray-file", "only .toml files belong here"))
    return found


def _inside(path: Path, root: Path) -> bool:
    """Whether a path, after links are followed, still lies inside the root."""
    try:
        return path.resolve().is_relative_to(root)
    except OSError:
        return False


def _check_layout(root: Path, issues: list[Issue]) -> None:
    """Unexpected instruction directories and root TOML names are findings."""
    allowed = {
        "rules": {"core", "modules"},
        "adapters": {"models", "harnesses"},
    }
    for parent, names in allowed.items():
        directory = root / parent
        if not directory.is_dir():
            continue
        for entry in sorted(directory.iterdir()):
            if not entry.name.startswith(".") and entry.name not in names:
                issues.append(
                    Issue(
                        entry.relative_to(root).as_posix(),
                        "stray-file",
                        f"only {', '.join(sorted(names))} belong in {parent}/",
                    )
                )
    for entry in sorted(root.glob("*.toml")):
        # Release provenance is metadata, not an instruction or a loader-verified claim.
        if entry.name not in (MANIFEST_NAME, "lint.toml", "pyproject.toml", "PROVENANCE.toml"):
            issues.append(Issue(entry.name, "stray-file", "a rule, command or adapter file belongs in its directory"))


def _load_manifest(root: Path, issues: list[Issue], sources: dict[str, bytes] | None = None) -> m.Manifest | None:
    path = root / MANIFEST_NAME
    if not _inside(path, root.resolve()):
        issues.append(Issue(MANIFEST_NAME, "outside-root", "the kit manifest must stay within the kit tree"))
        return None
    if not path.is_file():
        issues.append(Issue(MANIFEST_NAME, "missing-manifest", f"{MANIFEST_NAME} not found in {root.name}"))
        return None
    before = len(issues)
    data = read_toml(path, root, issues, sources)
    if data is None:
        return None
    top = Reader(data, MANIFEST_NAME, issues)
    top.unknown(MANIFEST_KEYS)
    schema = top.integer("schema")
    if schema != SCHEMA_VERSION:
        top.issue("bad-value", f"schema {schema} is not supported (expected {SCHEMA_VERSION})")
    kit = Reader(top.table("kit"), f"{MANIFEST_NAME}[kit]", issues)
    kit.unknown(KIT_KEYS)
    name = kit.string("name")
    version = kit.string("version")
    if version and m.parse_semver(version) is None:
        kit.issue("bad-value", f"version {version!r} is not X.Y.Z")
    authority = kit.string("authority_rule")
    acknowledgement = kit.string("acknowledgement")
    try:
        for _, field_name, spec, conversion in string.Formatter().parse(acknowledgement):
            if spec or conversion:
                kit.issue("bad-value", "acknowledgement fields cannot use format specifications or conversions")
            if field_name not in (None, "version", "profile"):
                kit.issue(
                    "bad-value", f"acknowledgement may use only {{version}} and {{profile}}, not {{{field_name}}}"
                )
    except ValueError as exc:
        kit.issue("bad-value", f"acknowledgement is not a valid format string: {exc}")
    id_pattern = kit.string("id_pattern")
    try:
        re.compile(id_pattern)
    except re.error as exc:
        kit.issue("bad-value", f"id_pattern is not a regular expression: {exc}")
    short_max = kit.integer("short_max_tokens", required=False, default=60, low=5, high=400)

    capabilities_reader = Reader(top.table("capabilities"), f"{MANIFEST_NAME}[capabilities]", issues)
    capabilities_reader.unknown({"names"})
    capabilities = capabilities_reader.strings("names", required=True)
    topics_reader = Reader(top.table("topics"), f"{MANIFEST_NAME}[topics]", issues)
    topics_reader.unknown({"names"})
    topics = topics_reader.strings("names", required=True)

    bands = Reader(top.table("bands"), f"{MANIFEST_NAME}[bands]", issues)
    bands.unknown({"fraction", "floors"})
    fraction = bands.number("fraction")
    if not 0.0 < fraction <= 1.0:
        bands.issue("bad-value", "fraction must be above 0 and at most 1")
    floors_table = Reader(bands.table("floors"), f"{MANIFEST_NAME}[bands.floors]", issues)
    floors: list[tuple[str, int]] = []
    for band in floors_table.data:
        floors.append((band, floors_table.integer(band, low=1)))
    if not floors:
        bands.issue("missing-key", "at least one band floor is required")
    if [floor for _, floor in floors] != sorted({floor for _, floor in floors}):
        bands.issue("bad-value", "band floors must be strictly ascending")

    modules: dict[str, m.ModuleSpec] = {}
    for module_name, table in top.table("modules").items():
        reader = Reader(table if isinstance(table, dict) else {}, f"{MANIFEST_NAME}[modules.{module_name}]", issues)
        if not isinstance(table, dict):
            reader.issue("bad-type", "a module must be a table")
            continue
        reader.unknown(MODULE_KEYS)
        requires = reader.strings("requires", required=True, minimum=1)
        for cap in requires:
            if cap not in capabilities:
                reader.issue("unknown-capability", f"{cap!r} is not a declared capability")
        modules[module_name] = m.ModuleSpec(
            module_name, reader.string("title"), requires, reader.string("description", required=False)
        )

    params: dict[str, m.ParamSpec] = {}
    for param_name, table in top.table("params").items():
        reader = Reader(table if isinstance(table, dict) else {}, f"{MANIFEST_NAME}[params.{param_name}]", issues)
        if not isinstance(table, dict):
            reader.issue("bad-type", "a parameter must be a table")
            continue
        reader.unknown(PARAM_KEYS)
        if not re.fullmatch(r"[a-z][a-z0-9_]*", param_name):
            reader.issue("bad-value", "parameter names are lower-case letters, digits and underscores")
        if param_name in m.HARNESS_PLACEHOLDERS:
            reader.issue("reserved-param", f"{param_name!r} is filled by the renderer for harness adapters")
        security_impact = reader.boolean("security_impact")
        values = reader.strings("values")
        default = reader.string("default")
        if values and default and default not in values:
            reader.issue("bad-value", f"default {default!r} is not one of the declared values")
        if security_impact and not values:
            reader.issue("missing-key", "a security-impacting parameter must list its values, strictest first")
        pattern = reader.string("pattern", required=False)
        if pattern:
            try:
                compiled = re.compile(pattern)
            except re.error as exc:
                reader.issue("bad-value", f"pattern is not a regular expression: {exc}")
                pattern = ""
            else:
                if default and compiled.fullmatch(default) is None:
                    reader.issue("bad-value", f"default {default!r} does not match the declared pattern")
        params[param_name] = m.ParamSpec(
            param_name, security_impact, values, default, reader.string("description", required=False), pattern
        )

    targets: dict[str, m.TargetSpec] = {}
    for target_name, table in top.table("targets").items():
        reader = Reader(table if isinstance(table, dict) else {}, f"{MANIFEST_NAME}[targets.{target_name}]", issues)
        if not isinstance(table, dict):
            reader.issue("bad-type", "a target must be a table")
            continue
        reader.unknown(TARGET_KEYS)
        fmt = reader.string("format")
        if fmt and fmt not in m.TARGET_FORMATS:
            reader.issue("bad-value", f"format must be one of {', '.join(m.TARGET_FORMATS)}")
        header = reader.string("header")
        if header and header not in m.TARGET_HEADERS:
            reader.issue("bad-value", f"header must be one of {', '.join(m.TARGET_HEADERS)}")
        filename = reader.string("filename")
        if filename and not portable_output_filename(filename):
            reader.issue("bad-value", "filename must be a plain file name")
        targets[target_name] = m.TargetSpec(
            target_name,
            filename,
            fmt,
            reader.boolean("injectable", default=True),
            header,
            reader.string("harness", required=False) or None,
            reader.string("description", required=False),
        )

    if len(issues) > before:
        return None
    return m.Manifest(
        name=name,
        version=version,
        schema=schema,
        authority_rule=authority,
        acknowledgement=acknowledgement,
        id_pattern=id_pattern,
        short_max_tokens=short_max,
        capabilities=capabilities,
        topics=topics,
        band_fraction=fraction,
        band_floors=tuple(floors),
        modules=modules,
        params=params,
        targets=targets,
    )


def _check_common(
    reader: Reader,
    manifest: m.Manifest,
    item_id: str,
    topics: tuple[str, ...],
    params: tuple[str, ...],
    since: str,
    priority_ok: bool = True,
) -> None:
    """Checks every rule-like file shares: ID shape, topics, parameter names, `since`."""
    if item_id and not re.fullmatch(manifest.id_pattern, item_id):
        reader.issue("bad-id", f"id {item_id!r} does not match the manifest id_pattern")
    if not topics:
        reader.issue("no-topic", "every file declares at least one topic")
    for topic in topics:
        if topic not in manifest.topics:
            reader.issue("unknown-topic", f"topic {topic!r} is not in the controlled list")
    for param in params:
        if param not in manifest.params:
            reader.issue("unknown-param", f"parameter {param!r} is not declared in the manifest")
    if since:
        parsed, kit_version = m.parse_semver(since), m.parse_semver(manifest.version)
        if parsed is None:
            reader.issue("bad-since", f"since {since!r} is not X.Y.Z")
        elif kit_version is not None and parsed > kit_version:
            reader.issue("bad-since", f"since {since} is later than the kit version {manifest.version}")


LOOSE_PLACEHOLDER = re.compile(r"\{\{[^{}]*\}\}")


def _check_params_used(
    reader: Reader, declared: tuple[str, ...], texts: Iterable[str], reserved: tuple[str, ...] = ()
) -> None:
    used: list[str] = []
    texts = list(texts)
    for text in texts:
        for loose in LOOSE_PLACEHOLDER.findall(text):
            if not m.PARAM_PLACEHOLDER.fullmatch(loose):
                reader.issue(
                    "bad-placeholder",
                    f"{loose} looks like a placeholder but is not one (names are lower-case letters, digits and "
                    "underscores) and would stay literal in the packet",
                )
    for text in texts:
        for name in m.placeholders(text):
            if name not in used:
                used.append(name)
    for name in used:
        if name not in declared and name not in reserved:
            reader.issue("undeclared-param", f"the text uses {{{{{name}}}}} but params does not list it")
    for name in declared:
        if name not in used:
            reader.issue("unused-param", f"params lists {name!r} but no text uses it")


def load_rule_file(
    path: Path,
    root: Path,
    manifest: m.Manifest,
    expected_layer: str,
    issues: list[Issue],
    sources: dict[str, bytes] | None = None,
) -> m.Rule | None:
    data = read_toml(path, root, issues, sources)
    if data is None:
        return None
    rel = path.relative_to(root).as_posix()
    reader = Reader(data, rel, issues)
    reader.unknown(RULE_KEYS)
    rule_id = reader.string("id")
    layer = reader.string("layer")
    if layer and layer != expected_layer:
        reader.issue("layer-mismatch", f"layer {layer!r} does not match the directory ({expected_layer!r})")
    if rule_id and path.stem != rule_id:
        reader.issue("filename-id-mismatch", f"file name must be {rule_id}.toml")
    security = reader.boolean("security")
    required = reader.boolean("required")
    requires = reader.strings("requires", required=True, minimum=1)
    topics = reader.strings("topics", required=True)
    params = reader.strings("params")
    since = reader.string("since")
    short = reader.string("short", required=False).strip()
    text = reader.string("text")
    title = reader.string("title")
    priority = reader.integer("priority", low=0, high=100)
    depends_on = reader.strings("depends_on")
    refines = reader.strings("refines")
    supersedes = reader.strings("supersedes")
    _check_common(reader, manifest, rule_id, topics, params, since)
    for cap in requires:
        if cap not in manifest.capabilities:
            reader.issue("unknown-capability", f"{cap!r} is not a declared capability")
    module = layer.split(":", 1)[1] if layer.startswith("module:") else None
    if layer == m.CORE_LAYER:
        beyond = [cap for cap in requires if cap != "text"]
        if beyond:
            reader.issue("core-requires-beyond-text", f"core rules work in a text-only chat, not {beyond}")
    elif module is not None:
        spec = manifest.modules.get(module)
        if spec is None:
            reader.issue("unknown-module", f"module {module!r} is not declared in the manifest")
        else:
            for cap in requires:
                if cap not in spec.requires and cap in manifest.capabilities:
                    reader.issue("capability-not-declared", f"module {module} does not declare the capability {cap!r}")
    elif layer == m.OVERLAY_LAYER and expected_layer == m.OVERLAY_LAYER:
        pass
    elif layer:
        reader.issue("bad-value", "layer must be 'core' or 'module:<name>'")
    if security and not required:
        reader.issue("security-not-required", "a security rule must also be required")
    if security and short:
        reader.issue("security-has-short", "security rules are rendered verbatim and carry no short form")
    if not security and not required and not short:
        reader.issue("missing-short", "an optional rule needs a short form")
    if short and estimate_tokens(short) > manifest.short_max_tokens:
        reader.issue("short-too-long", f"short form is over {manifest.short_max_tokens} estimated tokens")
    _check_params_used(reader, params, [text, short])
    return m.Rule(
        id=rule_id,
        title=title,
        layer=layer,
        security=security,
        required=required,
        requires=requires,
        depends_on=depends_on,
        topics=topics,
        refines=refines,
        params=params,
        priority=priority,
        since=since,
        supersedes=supersedes,
        short=short.strip(),
        text=text,
        source=rel,
    )


def _load_command(
    path: Path, root: Path, manifest: m.Manifest, issues: list[Issue], sources: dict[str, bytes] | None = None
) -> m.Command | None:
    data = read_toml(path, root, issues, sources)
    if data is None:
        return None
    rel = path.relative_to(root).as_posix()
    reader = Reader(data, rel, issues)
    reader.unknown(COMMAND_KEYS)
    command_id = reader.string("id")
    if command_id and path.stem != command_id:
        reader.issue("filename-id-mismatch", f"file name must be {command_id}.toml")
    name = reader.string("name")
    if name and not name.startswith("!"):
        reader.issue("bad-value", "a command name starts with '!'")
    security = reader.boolean("security")
    required = reader.boolean("required")
    topics = reader.strings("topics", required=True)
    params = reader.strings("params")
    since = reader.string("since")
    priority = reader.integer("priority", low=0, high=100)
    depends_on = reader.strings("depends_on")
    _check_common(reader, manifest, command_id, topics, params, since)
    if security and not required:
        reader.issue("security-not-required", "a security command must also be required")
    forms: list[m.Form] = []
    forms_table = reader.table("forms")
    if not forms_table:
        reader.issue("no-forms", "a command defines at least one capability form")
    seen_requires: dict[frozenset[str], str] = {}
    for key, table in forms_table.items():
        form_reader = Reader(table if isinstance(table, dict) else {}, f"{rel}[forms.{key}]", issues)
        if not isinstance(table, dict):
            form_reader.issue("bad-type", "a form must be a table")
            continue
        form_reader.unknown(FORM_KEYS)
        requires = form_reader.strings("requires", required=True, minimum=1)
        for cap in requires:
            if cap not in manifest.capabilities:
                form_reader.issue("unknown-capability", f"{cap!r} is not a declared capability")
        signature = frozenset(requires)
        if signature in seen_requires:
            form_reader.issue(
                "duplicate-form", f"forms {seen_requires[signature]!r} and {key!r} have the same requirements"
            )
        seen_requires[signature] = key
        short = form_reader.string("short", required=False).strip()
        text = form_reader.string("text")
        if not (security or required) and not short:
            form_reader.issue("missing-short", "an optional command form needs a short form")
        if short and estimate_tokens(short) > manifest.short_max_tokens:
            form_reader.issue("short-too-long", f"short form is over {manifest.short_max_tokens} estimated tokens")
        forms.append(m.Form(key, requires, short.strip(), text))
    # The most specific matching form is chosen, so two forms are chosen by the order they are written in only where a
    # capability set meets both, they require equally many capabilities and no matching form requires more. If that
    # holds for any set it holds for their union, the smallest set that meets both, so the union is the one to check.
    for index, first in enumerate(forms):
        for second in forms[index + 1 :]:
            a, b = frozenset(first.requires), frozenset(second.requires)
            # Specificity is counted as `Command.form_for` counts it.
            if a == b or len(first.requires) != len(second.requires):
                continue
            widest = max(len(form.requires) for form in forms if frozenset(form.requires) <= a | b)
            if widest == len(first.requires):
                reader.issue(
                    "ambiguous-forms",
                    f"forms {first.key!r} and {second.key!r} are equally specific for {', '.join(sorted(a | b))}; "
                    "add a form that requires both sets",
                )
    _check_params_used(reader, params, [form.text for form in forms] + [form.short for form in forms])
    return m.Command(
        id=command_id,
        name=name,
        title=reader.string("title"),
        security=security,
        required=required,
        depends_on=depends_on,
        topics=topics,
        params=params,
        priority=priority,
        since=since,
        forms=tuple(forms),
        source=rel,
    )


def _load_model_adapter(
    path: Path, root: Path, manifest: m.Manifest, issues: list[Issue], sources: dict[str, bytes] | None = None
) -> m.ModelAdapter | None:
    data = read_toml(path, root, issues, sources)
    if data is None:
        return None
    rel = path.relative_to(root).as_posix()
    reader = Reader(data, rel, issues)
    reader.unknown(MODEL_ADAPTER_KEYS)
    adapter_id = reader.string("id")
    if adapter_id and path.stem != adapter_id:
        reader.issue("filename-id-mismatch", f"file name must be {adapter_id}.toml")
    security = reader.boolean("security")
    required = reader.boolean("required")
    topics = reader.strings("topics", required=True)
    params = reader.strings("params")
    since = reader.string("since")
    short = reader.string("short", required=False).strip()
    text = reader.string("text")
    _check_common(reader, manifest, adapter_id, topics, params, since)
    if security and not required:
        reader.issue("security-not-required", "a security adapter must also be required")
    if not security and not required and not short:
        reader.issue("missing-short", "an optional adapter needs a short form")
    if short and estimate_tokens(short) > manifest.short_max_tokens:
        reader.issue("short-too-long", f"short form is over {manifest.short_max_tokens} estimated tokens")
    _check_params_used(reader, params, [text, short])
    return m.ModelAdapter(
        id=adapter_id,
        name=reader.string("name"),
        title=reader.string("title"),
        security=security,
        required=required,
        topics=topics,
        params=params,
        depends_on=reader.strings("depends_on"),
        priority=reader.integer("priority", low=0, high=100),
        since=since,
        drop_first=reader.strings("drop_first"),
        short=short.strip(),
        text=text,
        source=rel,
    )


def _load_harness_adapter(
    path: Path, root: Path, manifest: m.Manifest, issues: list[Issue], sources: dict[str, bytes] | None = None
) -> m.HarnessAdapter | None:
    data = read_toml(path, root, issues, sources)
    if data is None:
        return None
    rel = path.relative_to(root).as_posix()
    reader = Reader(data, rel, issues)
    reader.unknown(HARNESS_ADAPTER_KEYS)
    adapter_id = reader.string("id")
    if adapter_id and path.stem != adapter_id:
        reader.issue("filename-id-mismatch", f"file name must be {adapter_id}.toml")
    topics = reader.strings("topics", required=True)
    params = reader.strings("params")
    since = reader.string("since")
    short = reader.string("short", required=False).strip()
    text = reader.string("text")
    file_names = reader.strings("file_names", required=True, minimum=1)
    discovery = reader.strings("discovery", required=True, minimum=1)
    for step in discovery:
        if step not in m.HARNESS_DISCOVERY:
            reader.issue("bad-value", f"discovery step {step!r} is not one of {', '.join(m.HARNESS_DISCOVERY)}")
    reload = reader.string("reload")
    if reload and reload not in m.HARNESS_RELOAD:
        reader.issue("bad-value", f"reload must be one of {', '.join(m.HARNESS_RELOAD)}")
    memory_managed = reader.boolean("memory_managed")
    if memory_managed:
        reader.issue("memory-managed-unsupported", "the kit inventories harness memory and does not manage it in v1")
    capabilities = reader.strings("capabilities", required=True, minimum=1)
    for cap in capabilities:
        if cap not in manifest.capabilities:
            reader.issue("unknown-capability", f"{cap!r} is not a declared capability")
    target = reader.string("target")
    if target and target not in manifest.targets:
        reader.issue("unknown-target", f"target {target!r} is not declared in the manifest")
    _check_common(reader, manifest, adapter_id, topics, params, since)
    if short and estimate_tokens(short) > manifest.short_max_tokens:
        reader.issue("short-too-long", f"short form is over {manifest.short_max_tokens} estimated tokens")
    for name in params:
        if name in m.HARNESS_PLACEHOLDERS:
            reader.issue("reserved-param", f"{{{{{name}}}}} is filled by the renderer; do not list it in params")
    _check_params_used(reader, params, [text, short], reserved=m.HARNESS_PLACEHOLDERS)
    return m.HarnessAdapter(
        id=adapter_id,
        name=reader.string("name"),
        title=reader.string("title"),
        file_names=file_names,
        discovery=discovery,
        override_files=reader.strings("override_files"),
        max_bytes=reader.integer("max_bytes", low=1),
        reload=reload,
        memory_store=reader.string("memory_store"),
        memory_managed=memory_managed,
        install_path=reader.string("install_path"),
        target=target,
        capabilities=capabilities,
        priority=reader.integer("priority", low=0, high=100),
        since=since,
        topics=topics,
        params=params,
        short=short.strip(),
        text=text,
        source=rel,
    )


def _find_cycle(graph: Mapping[str, tuple[str, ...]]) -> list[str] | None:
    """A dependency cycle as a list of IDs (first repeated at the end), or None."""
    state: dict[str, int] = {}
    stack: list[str] = []

    def visit(node: str) -> list[str] | None:
        state[node] = 1
        stack.append(node)
        for nxt in graph.get(node, ()):
            if nxt not in graph:
                continue
            if state.get(nxt) == 1:
                return stack[stack.index(nxt) :] + [nxt]
            if state.get(nxt) is None:
                found = visit(nxt)
                if found:
                    return found
        stack.pop()
        state[node] = 2
        return None

    for node in sorted(graph):
        if state.get(node) is None:
            found = visit(node)
            if found:
                return found
    return None


def tree_digest(sources: Mapping[str, bytes]) -> str:
    digest = hashlib.sha256()
    for rel in sorted(sources):
        digest.update(rel.encode("utf-8") + b"\0" + hashlib.sha256(sources[rel]).digest())
    return digest.hexdigest()


def unconstrained_param_issues(
    manifest: m.Manifest, security_texts: Iterable[tuple[str, tuple[str, ...]]]
) -> list[Issue]:
    """A security item may substitute only a parameter whose values or pattern constrain it: free text could add a
    heading or an instruction to the security text. `security_texts` holds (source, parameter names) per item."""
    found: list[Issue] = []
    for source, names in security_texts:
        for name in names:
            spec = manifest.params.get(name)
            if spec is not None and not spec.values and not spec.pattern:
                found.append(
                    Issue(
                        source,
                        "unconstrained-param",
                        f"a security item substitutes {name!r}, which declares neither values nor a pattern",
                    )
                )
    return found


def collect_kit(root: Path) -> tuple[m.Kit | None, list[Issue]]:
    """Load and validate a kit tree. Returns the kit (None when anything failed) and every finding."""
    root = root.resolve()
    issues: list[Issue] = []
    sources: dict[str, bytes] = {}
    manifest = _load_manifest(root, issues, sources)
    if manifest is None:
        return None, sorted(set(issues))

    rules: dict[str, m.Rule] = {}
    commands: dict[str, m.Command] = {}
    model_adapters: dict[str, m.ModelAdapter] = {}
    harness_adapters: dict[str, m.HarnessAdapter] = {}
    owner: dict[str, str] = {}

    def register(item_id: str, source: str) -> bool:
        if not item_id:
            return False
        if item_id in owner:
            issues.append(Issue(source, "duplicate-id", f"id {item_id} is already defined in {owner[item_id]}"))
            return False
        owner[item_id] = source
        return True

    for path in _toml_files(root / "rules" / "core", root, issues):
        rule = load_rule_file(path, root, manifest, m.CORE_LAYER, issues, sources)
        if rule is not None and register(rule.id, rule.source):
            rules[rule.id] = rule
    modules_dir = root / "rules" / "modules"
    if modules_dir.is_dir():
        for module_dir in sorted(modules_dir.iterdir()):
            if module_dir.name.startswith("."):
                continue
            if not _inside(module_dir, root):
                issues.append(
                    Issue(
                        module_dir.relative_to(root).as_posix(),
                        "outside-root",
                        "a link leads outside the kit tree; the kit holds its own files only",
                    )
                )
                continue
            if not module_dir.is_dir():
                issues.append(
                    Issue(module_dir.relative_to(root).as_posix(), "stray-file", "only module directories belong here")
                )
                continue
            if module_dir.name not in manifest.modules:
                issues.append(
                    Issue(
                        module_dir.relative_to(root).as_posix(),
                        "unknown-module",
                        "module is not declared in the manifest",
                    )
                )
            for path in _toml_files(module_dir, root, issues):
                rule = load_rule_file(path, root, manifest, f"module:{module_dir.name}", issues, sources)
                if rule is not None and register(rule.id, rule.source):
                    rules[rule.id] = rule
    command_names: dict[str, str] = {}
    for path in _toml_files(root / "commands", root, issues):
        command = _load_command(path, root, manifest, issues, sources)
        if command is None:
            continue
        if command.name in command_names:
            issues.append(
                Issue(
                    command.source,
                    "duplicate-name",
                    f"name {command.name} is already used by {command_names[command.name]}",
                )
            )
        elif register(command.id, command.source):
            commands[command.id] = command
            command_names[command.name] = command.source
    for path in _toml_files(root / "adapters" / "models", root, issues):
        model_adapter = _load_model_adapter(path, root, manifest, issues, sources)
        if model_adapter is None:
            continue
        if model_adapter.name in model_adapters:
            issues.append(
                Issue(
                    model_adapter.source,
                    "duplicate-name",
                    f"name {model_adapter.name} is already used by {model_adapters[model_adapter.name].source}",
                )
            )
        elif register(model_adapter.id, model_adapter.source):
            model_adapters[model_adapter.name] = model_adapter
    for path in _toml_files(root / "adapters" / "harnesses", root, issues):
        harness_adapter = _load_harness_adapter(path, root, manifest, issues, sources)
        if harness_adapter is None:
            continue
        if harness_adapter.name in harness_adapters:
            issues.append(
                Issue(
                    harness_adapter.source,
                    "duplicate-name",
                    f"name {harness_adapter.name} is already used by {harness_adapters[harness_adapter.name].source}",
                )
            )
        elif register(harness_adapter.id, harness_adapter.source):
            harness_adapters[harness_adapter.name] = harness_adapter
    _check_layout(root, issues)

    _cross_validate(manifest, rules, commands, model_adapters, harness_adapters, issues)
    if issues:
        return None, sorted(set(issues))
    kit = m.Kit(
        root=root,
        manifest=manifest,
        rules=rules,
        commands=commands,
        model_adapters=model_adapters,
        harness_adapters=harness_adapters,
        digest=tree_digest(sources),
        files=tuple(sorted(sources)),
    )
    return kit, []


def _cross_validate(
    manifest: m.Manifest,
    rules: Mapping[str, m.Rule],
    commands: Mapping[str, m.Command],
    model_adapters: Mapping[str, m.ModelAdapter],
    harness_adapters: Mapping[str, m.HarnessAdapter],
    issues: list[Issue],
) -> None:
    ids = (
        set(rules) | set(commands) | {a.id for a in model_adapters.values()} | {a.id for a in harness_adapters.values()}
    )
    graph: dict[str, tuple[str, ...]] = {}
    for rule in rules.values():
        graph[rule.id] = rule.depends_on
        for ref_field, refs in (
            ("depends_on", rule.depends_on),
            ("supersedes", rule.supersedes),
            ("refines", rule.refines),
        ):
            for ref in refs:
                if ref not in ids:
                    issues.append(
                        Issue(rule.source, "missing-reference", f"{ref_field} names {ref}, which does not exist")
                    )
                elif ref_field == "refines" and ref not in rules:
                    issues.append(
                        Issue(rule.source, "missing-reference", f"refines must name a rule, and {ref} is not one")
                    )
                elif ref == rule.id:
                    issues.append(Issue(rule.source, "self-reference", f"{ref_field} names the rule itself"))
        if rule.layer == m.CORE_LAYER:
            for dep in rule.depends_on:
                if dep in rules and rules[dep].layer != m.CORE_LAYER:
                    issues.append(Issue(rule.source, "core-depends-on-module", f"core rules cannot depend on {dep}"))
    for command in commands.values():
        graph[command.id] = command.depends_on
        for ref in command.depends_on:
            if ref not in ids:
                issues.append(
                    Issue(command.source, "missing-reference", f"depends_on names {ref}, which does not exist")
                )
    for adapter in model_adapters.values():
        graph[adapter.id] = adapter.depends_on
        for ref in adapter.depends_on:
            if ref not in ids:
                issues.append(
                    Issue(adapter.source, "missing-reference", f"depends_on names {ref}, which does not exist")
                )
        for ref in adapter.drop_first:
            if ref not in rules:
                issues.append(
                    Issue(adapter.source, "missing-reference", f"drop_first names {ref}, which is not a rule")
                )
            elif rules[ref].security or rules[ref].required:
                issues.append(
                    Issue(
                        adapter.source, "droppable-violation", f"drop_first names {ref}, which is security or required"
                    )
                )
    cycle = _find_cycle(graph)
    if cycle:
        issues.append(Issue(" -> ".join(cycle), "dependency-cycle", "depends_on forms a cycle"))
    authority = rules.get(manifest.authority_rule)
    if authority is None:
        issues.append(
            Issue(MANIFEST_NAME, "authority-rule-invalid", f"authority_rule {manifest.authority_rule} is not a rule")
        )
    else:
        if authority.layer != m.CORE_LAYER or not (authority.security and authority.required):
            issues.append(
                Issue(
                    authority.source,
                    "authority-rule-invalid",
                    "the authority rule must be a core rule that is security and required",
                )
            )
    populated = {rule.module for rule in rules.values()}
    for module in manifest.modules:
        if module not in populated:
            # A declared module without rules would be reported selected while its rules, security rules included,
            # are simply absent from every render.
            issues.append(
                Issue(
                    f"rules/modules/{module}",
                    "empty-module",
                    f"module {module} is declared in the manifest but has no rule files",
                )
            )
    security_texts: list[tuple[str, tuple[str, ...]]] = [
        (item.source, item.params) for item in (*rules.values(), *commands.values()) if item.security
    ]
    security_texts += [(a.source, a.params) for a in model_adapters.values() if a.security]
    issues += unconstrained_param_issues(manifest, security_texts)
    for target in manifest.targets.values():
        if target.harness is not None and target.harness not in harness_adapters:
            issues.append(
                Issue(
                    MANIFEST_NAME,
                    "missing-reference",
                    f"target {target.name} names the harness {target.harness!r}, which has no adapter",
                )
            )
    for harness in harness_adapters.values():
        spec = manifest.targets.get(harness.target)
        if spec is not None and spec.harness not in (None, harness.name):
            issues.append(
                Issue(
                    harness.source,
                    "target-harness-mismatch",
                    f"target {harness.target} belongs to harness {spec.harness!r}",
                )
            )


def load_kit(root: Path) -> m.Kit:
    """Load a kit tree or raise `KitError` carrying every finding."""
    kit, issues = collect_kit(root)
    if kit is None:
        raise KitError(issues)
    return kit


def load_manifest(root: Path) -> m.Manifest:
    """Load only the manifest (used where the rule files do not exist yet)."""
    issues: list[Issue] = []
    manifest = _load_manifest(root.resolve(), issues)
    if manifest is None:
        raise KitError(issues)
    return manifest
