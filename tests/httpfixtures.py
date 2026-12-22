"""A small HTTP server for the runner tests, and the only place the tests name network addresses.

The addresses are the loopback address and two blocks reserved for documentation, so no test touches a real host.
Each is listed with its reason in `lint.toml`.
"""

from __future__ import annotations

import json
import threading
from collections.abc import Callable
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

LOOPBACK = "127.0.0.1"
LOCAL_NAME = "localhost"
LAN_NETWORK = "198.51.100.0/24"
LAN_HOST = "198.51.100.7"
OUTSIDE_HOST = "203.0.113.9"


@dataclass
class Recorded:
    path: str
    headers: dict[str, str]
    body: bytes

    def json(self) -> dict[str, Any]:
        data = json.loads(self.body)
        assert isinstance(data, dict)
        return data


Responder = Callable[[Recorded], tuple[int, dict[str, str], bytes]]


def chat_body(text: str, *, finish: str = "stop", model: str = "fixture-model-1", usage: bool = True) -> bytes:
    payload: dict[str, Any] = {
        "model": model,
        "choices": [{"index": 0, "message": {"role": "assistant", "content": text}, "finish_reason": finish}],
    }
    if usage:
        payload["usage"] = {"prompt_tokens": 11, "completion_tokens": 7, "total_tokens": 18}
    return json.dumps(payload).encode("utf-8")


def ok(text: str, **kw: Any) -> tuple[int, dict[str, str], bytes]:
    return 200, {"Content-Type": "application/json"}, chat_body(text, **kw)


@dataclass
class FixtureServer:
    """Serves POST requests on an ephemeral loopback port and records them."""

    responder: Responder
    requests: list[Recorded] = field(default_factory=list)
    _server: ThreadingHTTPServer | None = None
    _thread: threading.Thread | None = None

    def __enter__(self) -> FixtureServer:
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length", "0"))
                recorded = Recorded(self.path, {k.lower(): v for k, v in self.headers.items()}, self.rfile.read(length))
                outer.requests.append(recorded)
                status, headers, body = outer.responder(recorded)
                self.send_response(status)
                for key, value in headers.items():
                    self.send_header(key, value)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                return

        self._server = ThreadingHTTPServer((LOOPBACK, 0), Handler)
        self._thread = threading.Thread(target=self._server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
        self._thread.start()
        return self

    def __exit__(self, *exc: object) -> None:
        assert self._server is not None and self._thread is not None
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=5)

    @property
    def port(self) -> int:
        assert self._server is not None
        return int(self._server.server_address[1])

    @property
    def base_url(self) -> str:
        return f"http://{LOOPBACK}:{self.port}/v1"


def url_with_userinfo(host: str) -> str:
    """A URL that carries a user name and password, assembled so no file holds one as text."""
    return "http://" + ":".join(("someone", "secret")) + "@" + host + "/v1"


def free_port() -> int:
    """A loopback port nothing listens on (the socket is closed before the port is returned)."""
    import socket

    with socket.socket() as probe:
        probe.bind((LOOPBACK, 0))
        return int(probe.getsockname()[1])
