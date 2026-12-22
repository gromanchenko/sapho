"""A minimal PEP 517 build backend for sapho: deterministic wheels and source archives.

The kit has no runtime dependency, so it also needs no build dependency: this backend lets `pip install` work
offline from a plain copy of the tree. It builds a pure-Python wheel that contains the `sapho` package and, under
`sapho/_kit/`, the kit data (manifest, rules, commands, adapters, conformance probes).
"""

from __future__ import annotations

import base64
import gzip
import hashlib
import io
import tarfile
import tomllib
import zipfile
from email.utils import formataddr
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
KIT_DATA = (
    "sapho.toml",
    "lint.toml",
    "rules",
    "commands",
    "adapters/models",
    "adapters/harnesses",
    "conformance/probes",
    "conformance/providers",
)
FIXED_TIME = (1980, 1, 1, 0, 0, 0)


def _source_member(path: Path) -> Path:
    relative = path.relative_to(ROOT)
    if path.resolve() != path or not path.is_file() or any(part.startswith(".") for part in relative.parts):
        raise ValueError(f"invalid source member {relative}")
    return path


def _project() -> dict[str, Any]:
    data = tomllib.loads(_source_member(ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    project: dict[str, Any] = data["project"]
    return project


def _files() -> list[tuple[str, Path]]:
    """(wheel path, source file) pairs in a fixed order."""
    pairs: list[tuple[str, Path]] = []
    package = ROOT / "src" / "sapho"
    for source in (package, package / "conformance"):
        for path in sorted(source.glob("*.py")):
            if path.is_file() and path.stem.isidentifier():
                pairs.append((path.relative_to(ROOT / "src").as_posix(), path))
    for entry in KIT_DATA:
        base = ROOT / entry
        if base.is_file():
            pairs.append((f"sapho/_kit/{entry}", base))
        elif base.is_dir():
            patterns = ("core/*.toml", "modules/*/*.toml") if entry == "rules" else ("*.toml",)
            for path in sorted(p for pattern in patterns for p in base.glob(pattern)):
                if path.is_file() and not any(part.startswith(".") for part in path.relative_to(base).parts):
                    pairs.append((f"sapho/_kit/{path.relative_to(ROOT).as_posix()}", path))
    return [(name, _source_member(path)) for name, path in pairs]


def _metadata(project: dict[str, Any]) -> str:
    lines = [
        "Metadata-Version: 2.4",
        f"Name: {project['name']}",
        f"Version: {project['version']}",
        f"Summary: {project['description']}",
        f"Requires-Python: {project['requires-python']}",
        f"License-Expression: {project['license']}",
        "License-File: LICENSE",
        "License-File: NOTICE",
    ]
    names = [entry["name"] for entry in project.get("authors", []) if "name" in entry and "email" not in entry]
    addresses = [
        formataddr((entry.get("name", ""), entry["email"])) for entry in project.get("authors", []) if "email" in entry
    ]
    if names:
        lines.append("Author: " + ", ".join(names))
    if addresses:
        lines.append("Author-email: " + ", ".join(addresses))
    if project.get("keywords"):
        lines.append("Keywords: " + ",".join(project["keywords"]))
    for classifier in project.get("classifiers", []):
        lines.append(f"Classifier: {classifier}")
    readme = _source_member(ROOT / str(project["readme"])).read_text(encoding="utf-8")
    lines += ["Description-Content-Type: text/markdown", "", readme]
    return "\n".join(lines)


def build_sdist(sdist_directory: str, config_settings: dict[str, Any] | None = None) -> str:
    """Archive the wheel inputs, backend and project metadata in stable PAX format."""
    project = _project()
    prefix = f"{project['name']}-{project['version']}"
    target = Path(sdist_directory) / f"{prefix}.tar.gz"
    paths = {path for _, path in _files()}
    paths.update(ROOT / name for name in ("pyproject.toml", "backend/sapho_build.py", "README.md", "LICENSE", "NOTICE"))
    members = {"PKG-INFO": _metadata(project).encode("utf-8")}
    for path in sorted(paths):
        relative = path.relative_to(ROOT)
        members[relative.as_posix()] = _source_member(path).read_bytes()
    with target.open("wb") as stream, gzip.GzipFile(filename="", mode="wb", fileobj=stream, mtime=0) as zipped:
        with tarfile.open(fileobj=zipped, mode="w", format=tarfile.PAX_FORMAT) as archive:
            for name, body in sorted(members.items()):
                entry = tarfile.TarInfo(f"{prefix}/{name}")
                entry.size = len(body)
                archive.addfile(entry, io.BytesIO(body))
    return target.name


def _record_line(path: str, data: bytes) -> str:
    digest = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode("ascii")
    return f"{path},sha256={digest},{len(data)}"


def get_requires_for_build_wheel(config_settings: dict[str, Any] | None = None) -> list[str]:
    return []


def build_wheel(
    wheel_directory: str,
    config_settings: dict[str, Any] | None = None,
    metadata_directory: str | None = None,
) -> str:
    project = _project()
    name, version = str(project["name"]), str(project["version"])
    dist_info = f"{name}-{version}.dist-info"
    wheel_name = f"{name}-{version}-py3-none-any.whl"
    contents: list[tuple[str, bytes]] = [(wheel, source.read_bytes()) for wheel, source in _files()]
    contents.append((f"{dist_info}/METADATA", _metadata(project).encode("utf-8")))
    contents.append(
        (
            f"{dist_info}/WHEEL",
            b"Wheel-Version: 1.0\nGenerator: sapho_build\nRoot-Is-Purelib: true\nTag: py3-none-any\n",
        )
    )
    scripts: dict[str, str] = project.get("scripts", {})
    entry_points = "[console_scripts]\n" + "".join(f"{key} = {value}\n" for key, value in sorted(scripts.items()))
    contents.append((f"{dist_info}/entry_points.txt", entry_points.encode("utf-8")))
    for name in ("LICENSE", "NOTICE"):
        contents.append((f"{dist_info}/licenses/{name}", _source_member(ROOT / name).read_bytes()))
    record = [_record_line(path, data) for path, data in contents]
    record.append(f"{dist_info}/RECORD,,")
    contents.append((f"{dist_info}/RECORD", ("\n".join(record) + "\n").encode("utf-8")))
    target = Path(wheel_directory) / wheel_name
    with zipfile.ZipFile(target, "w", zipfile.ZIP_DEFLATED) as archive:
        for path, data in contents:
            info = zipfile.ZipInfo(path, FIXED_TIME)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o644 << 16
            archive.writestr(info, data)
    return wheel_name
