"""Providers the cloud-API runner may call (`conformance/providers/<name>.toml`) and the credential it may use.

The host, the path and the names of the environment variables that can hold a credential are data in the kit, reviewed
like any other file. The command line can pick among them but cannot add one: a run cannot be pointed at an arbitrary
host or told to read an arbitrary variable.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

from ..errors import Issue, KitError
from ..tomlio import Reader, read_toml

PROVIDER_KEYS = {"name", "host", "path", "api_version", "credentials"}
CREDENTIAL_KEYS = {"env", "header", "scheme"}
HEADERS = {"x-api-key": "", "authorization": "Bearer"}
ENV_NAME = re.compile(r"^[A-Z][A-Z0-9_]*$")
HOST_NAME = re.compile(r"^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$")
PROVIDERS_DIR = "providers"


@dataclass(frozen=True)
class Credential:
    env: str
    header: str
    scheme: str

    def headers(self, value: str) -> dict[str, str]:
        return {self.header: f"{self.scheme} {value}" if self.scheme else value}


@dataclass(frozen=True)
class Provider:
    name: str
    host: str
    path: str
    api_version: str
    credentials: tuple[Credential, ...]
    source: str

    @property
    def url(self) -> str:
        return f"https://{self.host}{self.path}"


def load_provider(path: Path, root: Path) -> Provider:
    """Read and validate one provider file, or raise `KitError` with every finding."""
    issues: list[Issue] = []
    data = read_toml(path, root, issues)
    if data is None:
        raise KitError(issues)
    where = path.relative_to(root).as_posix()
    reader = Reader(data, where, issues)
    reader.unknown(PROVIDER_KEYS)
    name = reader.string("name")
    if name and path.stem != name:
        reader.issue("filename-id-mismatch", f"file name must be {name}.toml")
    host = reader.string("host")
    if host and not HOST_NAME.match(host):
        reader.issue("bad-value", "host must be a lower-case host name without scheme, port or path")
    route = reader.string("path")
    if route and not (route.startswith("/") and " " not in route and "?" not in route and "#" not in route):
        reader.issue("bad-value", "path must start with / and carry no query or fragment")
    version = reader.string("api_version")
    credentials: list[Credential] = []
    raw = data.get("credentials")
    if not isinstance(raw, list) or not raw:
        reader.issue("missing-key", "at least one [[credentials]] entry is required")
    else:
        for number, body in enumerate(raw, start=1):
            if not isinstance(body, dict):
                reader.issue("bad-type", f"credentials #{number} must be a table")
                continue
            entry = Reader(body, f"{where}.credentials #{number}", issues)
            entry.unknown(CREDENTIAL_KEYS)
            env = entry.string("env")
            header = entry.string("header").lower()
            scheme = entry.string("scheme", required=False)
            if env and not ENV_NAME.match(env):
                entry.issue("bad-value", "env must be an upper-case variable name")
            if header and header not in HEADERS:
                entry.issue("bad-value", f"header must be one of {', '.join(sorted(HEADERS))}")
            elif header and scheme != HEADERS[header]:
                expected = HEADERS[header] or "no scheme"
                entry.issue("bad-value", f"{header} takes {expected}")
            credentials.append(Credential(env, header, scheme))
        names = [c.env for c in credentials]
        if len(set(names)) != len(names):
            reader.issue("duplicate-id", "each environment variable may be listed once")
    if issues:
        raise KitError(issues)
    return Provider(name, host, route, version, tuple(credentials), where)


def load_provider_named(root: Path, name: str) -> Provider:
    """The provider `name` from `<root>/conformance/providers`."""
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]*", name):
        raise KitError([Issue("provider", "bad-value", f"{name!r} is not a provider name")])
    directory = root / "conformance" / PROVIDERS_DIR
    path = directory / f"{name}.toml"
    if not path.is_file():
        known = sorted(p.stem for p in directory.glob("*.toml")) if directory.is_dir() else []
        raise KitError(
            [Issue("provider", "unknown-provider", f"no provider {name!r}; the kit has: {', '.join(known) or 'none'}")]
        )
    return load_provider(path, root)


def read_credential(provider: Provider, choice: str | None, environ: Mapping[str, str]) -> tuple[Credential, str]:
    """The credential for a run, taken from the environment variable the provider file names.

    `choice` selects one of the provider's variables; without it the first one that is set is used. Any other name is
    refused, so the command line cannot be used to read an unrelated variable. The value is checked without being
    echoed: it must be visible ASCII with no spaces.
    """
    names = [c.env for c in provider.credentials]
    if choice is not None and choice not in names:
        message = f"{choice} is not one of the variables {provider.name} names: {', '.join(names)}"
        raise KitError([Issue("credential", "bad-credential-env", message)])
    for credential in provider.credentials:
        if choice not in (None, credential.env):
            continue
        value = environ.get(credential.env, "").strip()
        if not value:
            continue
        if not (value.isascii() and value.isprintable() and " " not in value):
            raise KitError(
                [Issue("credential", "bad-credential", f"the value of {credential.env} is not a plain token")]
            )
        return credential, value
    raise KitError(
        [
            Issue(
                "credential",
                "no-credential",
                f"export one of {', '.join(names if choice is None else [choice])} in the environment of this command; "
                "the kit reads no key store and no authentication profile",
            )
        ]
    )
