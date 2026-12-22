"""The HTTP side of the API runners, kept small and strict.

- Built on `http.client`, which never follows a redirect and never reads proxy environment variables, so both are
  refused by construction rather than by configuration.
- A local endpoint must be plain HTTP and its address, resolved at connect time, must be loopback or inside a configured
  network. The connection then goes to the address that was checked, not to a second lookup of the name.
- Responses are size-limited. A redirect, a timeout, an oversized body and a connection failure are errors the caller
  records; only a failed connection may try another prevalidated local address, before sending.
"""

from __future__ import annotations

import http.client
import ipaddress
import socket
import ssl
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Protocol
from urllib.parse import urlsplit

from ..errors import Issue, KitError

MAX_RESPONSE_BYTES = 8 * 1024 * 1024
FRAMING_HEADERS = frozenset({"host", "content-length", "transfer-encoding", "connection"})
Resolver = Callable[..., list[Any]]


class TransportError(Exception):
    """A request that could not be completed: connection, timeout, redirect, oversized or unreadable response."""

    def __init__(
        self,
        message: str,
        *,
        body: bytes = b"",
        retry_hints: tuple[str, ...] = (),
        detail: str = "",
        uncertain: bool = False,
        status: int | None = None,
    ) -> None:
        super().__init__(message)
        self.body = body
        self.retry_hints = retry_hints
        self.detail = detail
        self.uncertain = uncertain
        self.status = status


class UnsentError(TransportError):
    """No connection was established and no request was sent."""


@dataclass(frozen=True)
class Response:
    status: int
    headers: Mapping[str, str]
    body: bytes
    retry_hints: tuple[str, ...] = ()


@dataclass(frozen=True)
class Target:
    """A checked place to send requests to: the scheme, the address that passed the check, and the name to present."""

    scheme: str
    host: str
    address: str
    port: int
    path: str
    alternatives: tuple[str, ...] = ()

    @property
    def host_header(self) -> str:
        default = 443 if self.scheme == "https" else 80
        # urlsplit().hostname strips the brackets of an IPv6 literal; RFC 9110 needs them back.
        host = f"[{self.host}]" if ":" in self.host else self.host
        return host if self.port == default else f"{host}:{self.port}"


class Transport(Protocol):
    def post(self, target: Target, headers: Mapping[str, str], body: bytes, timeout: float) -> Response: ...


def _fail(code: str, message: str) -> KitError:
    return KitError([Issue("endpoint", code, message)])


def parse_networks(items: Sequence[str]) -> tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]:
    networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
    for item in items:
        try:
            networks.append(ipaddress.ip_network(item, strict=False))
        except ValueError as exc:
            raise _fail("bad-network", f"{item!r} is not a network: {exc}") from exc
    return tuple(networks)


def _allowed(
    address: ipaddress.IPv4Address | ipaddress.IPv6Address,
    networks: Sequence[ipaddress.IPv4Network | ipaddress.IPv6Network],
) -> bool:
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
    return address.is_loopback or any(address in network for network in networks if network.version == address.version)


def resolve_local(url: str, allow_networks: Sequence[str] = (), resolver: Resolver | None = None) -> Target:
    """Check a local endpoint URL and the addresses its host name resolves to right now."""
    parts = urlsplit(url)
    if parts.scheme != "http":
        raise _fail("not-local", "a local endpoint must use plain http; other hosts need the cloud opt-in")
    if not parts.hostname or parts.username or parts.password or parts.query or parts.fragment:
        raise _fail("bad-url", "the endpoint needs a host and no credentials, query or fragment")
    try:
        port = 80 if parts.port is None else parts.port
    except ValueError as exc:
        raise _fail("bad-url", f"bad port: {exc}") from exc
    if port == 0:
        raise _fail("bad-url", "port 0 is not a port to connect to")
    networks = parse_networks(allow_networks)
    lookup = resolver or socket.getaddrinfo
    try:
        found = lookup(parts.hostname, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise _fail("unresolved", f"cannot resolve {parts.hostname}: {exc}") from exc
    addresses: list[str] = []
    for family, _, _, _, sockaddr in found:
        text = str(sockaddr[0])
        numeric, separator, zone = text.partition("%")
        ip = ipaddress.ip_address(numeric)
        if not _allowed(ip, networks):
            raise _fail(
                "not-local",
                f"{parts.hostname} resolves to {text}, which is neither loopback nor in an allowed network; "
                "any other host needs the cloud opt-in",
            )
        scope = sockaddr[3] if family == socket.AF_INET6 and len(sockaddr) == 4 else 0
        if scope:
            if separator and zone != str(scope):
                raise _fail("unresolved", f"{parts.hostname} resolved with conflicting address scopes")
            text = f"{numeric}%{scope}"
        if text not in addresses:
            addresses.append(text)
    if not addresses:
        raise _fail("unresolved", f"{parts.hostname} resolved to no address")
    return Target("http", parts.hostname, addresses[0], port, parts.path or "/", tuple(addresses[1:]))


def resolve_remote(url: str, allowed_hosts: Sequence[str]) -> Target:
    """Check an HTTPS endpoint URL against the exact host names the operator opted in to."""
    parts = urlsplit(url)
    if parts.scheme != "https":
        raise _fail("not-https", "a remote endpoint must use https")
    if not parts.hostname or parts.username or parts.password or parts.query or parts.fragment:
        raise _fail("bad-url", "the endpoint needs a host and no credentials, query or fragment")
    if parts.hostname.lower() not in {h.lower() for h in allowed_hosts}:
        raise _fail("host-not-opted-in", f"{parts.hostname} is not among the hosts named in the opt-in")
    try:
        port = 443 if parts.port is None else parts.port
    except ValueError as exc:
        raise _fail("bad-url", f"bad port: {exc}") from exc
    if port == 0:
        raise _fail("bad-url", "port 0 is not a port to connect to")
    return Target("https", parts.hostname, parts.hostname, port, parts.path or "/")


class HttpTransport:
    """POST over `http.client`: no redirects, no proxies, verified TLS for https."""

    def __init__(self, context: ssl.SSLContext | None = None) -> None:
        self._context = context

    def post(self, target: Target, headers: Mapping[str, str], body: bytes, timeout: float) -> Response:
        connection: http.client.HTTPConnection
        clash = sorted(name for name in headers if name.lower() in FRAMING_HEADERS)
        if clash:
            raise TransportError(f"the caller may not set the framing header(s) {', '.join(clash)}")
        request_headers = {"Host": target.host_header, "Content-Length": str(len(body)), **headers}
        retry_hints: tuple[str, ...] = ()
        sending = False
        status = None
        endpoints = (target.host,) if target.scheme == "https" else (target.address, *target.alternatives)
        for index, address in enumerate(endpoints):
            if target.scheme == "https":
                context = self._context or ssl.create_default_context()
                connection = http.client.HTTPSConnection(address, target.port, timeout=timeout, context=context)
            else:
                connection = http.client.HTTPConnection(address, target.port, timeout=timeout)
            # Wire debugging prints request headers and provider response lines.
            connection.debuglevel = 0
            try:
                connection.connect()
            except OSError as exc:
                connection.close()
                if index + 1 == len(endpoints):
                    raise UnsentError(f"{type(exc).__name__}: {exc}") from exc
            else:
                break
        try:
            sending = True
            connection.request("POST", target.path, body=body, headers=request_headers)
            reply = connection.getresponse()
            sending = False
            status = reply.status
            header_pairs = reply.getheaders()
            retry_hints = tuple(value for key, value in header_pairs if key.lower() == "retry-after")
            expected_length = reply.length
            data = reply.read(MAX_RESPONSE_BYTES + 1)
            if expected_length is not None and len(data) < expected_length and len(data) <= MAX_RESPONSE_BYTES:
                raise http.client.IncompleteRead(data, expected_length - len(data))
            received = {key.lower(): value for key, value in header_pairs}
        except http.client.IncompleteRead as exc:
            raise TransportError(
                f"{type(exc).__name__}: {exc}",
                body=exc.partial,
                retry_hints=retry_hints,
                status=status,
            ) from exc
        except (OSError, http.client.HTTPException) as exc:
            raise TransportError(
                f"{type(exc).__name__}: {exc}", retry_hints=retry_hints, uncertain=sending, status=status
            ) from exc
        except ValueError as exc:
            # http.client quotes the offending header value in this message, which may be a credential.
            raise TransportError(
                "the request could not be formed (an invalid header or URL)",
                detail=str(exc),
                retry_hints=retry_hints,
                status=status,
            ) from exc
        finally:
            connection.close()
        if len(data) > MAX_RESPONSE_BYTES:
            raise TransportError(
                f"the response is larger than {MAX_RESPONSE_BYTES} bytes",
                body=data,
                retry_hints=retry_hints,
                status=status,
            )
        if 300 <= status < 400:
            raise TransportError(
                f"redirect refused (status {status})", body=data, retry_hints=retry_hints, status=status
            )
        return Response(status, received, data, retry_hints)
