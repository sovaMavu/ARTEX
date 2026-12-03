"""Shared fixtures for the runner test suite."""

from __future__ import annotations

import json
import socket
import threading
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

from runner.config import Config
from runner.scope import Scope, load_scope_payload, sign_scope
from runner.tools.web import HostGate, WebRunner

SCOPE_KEY = b"k" * 32
TASK_ID = 42
SITE_ID = "0b6f0c1e-1c2d-4e5f-8a9b-0c1d2e3f4a5b"
SITE_SCOPE = "site-" + SITE_ID
PUBLIC_IP = "93.184.215.14"


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def scope_payload(**overrides: Any) -> dict[str, Any]:
    now = utc_now()
    payload: dict[str, Any] = {
        "schema": "artex.scope.v1",
        "task_id": TASK_ID,
        "company_id": 7,
        "engagement": "test-engagement",
        "domains": ["example.com", "*.example.com"],
        "ips": ["203.0.113.10"],
        "cidrs": ["10.10.0.0/16"],
        "excludes": ["10.10.5.0/24", "admin.example.com"],
        "exclude_ports": [22, 3389],
        "policy": {
            "max_rate": 500,
            "max_hosts": 4096,
            "allow_syn": False,
            "allow_os_detect": False,
            "allow_axfr": False,
        },
        "issued_at": iso(now),
        "expires_at": iso(now + timedelta(days=30)),
        "nonce": "0123456789abcdef",
    }
    payload.update(overrides)
    return payload


def signed_scope(**overrides: Any) -> dict[str, Any]:
    payload = scope_payload(**overrides)
    payload["signature"] = sign_scope(payload, SCOPE_KEY)
    return payload


def load_scope(**overrides: Any) -> Scope:
    return load_scope_payload(signed_scope(**overrides), SCOPE_KEY, TASK_ID)


def write_scope(
    directory: Path,
    *,
    task_id: int = TASK_ID,
    payload: dict[str, Any] | None = None,
) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / f"{task_id}.json"
    path.write_text(json.dumps(payload or signed_scope()), encoding="utf-8")
    return path


@pytest.fixture
def key() -> bytes:
    return SCOPE_KEY


@pytest.fixture
def config(tmp_path: Path) -> Config:
    return Config(
        token="t" * 32,
        scope_key=SCOPE_KEY,
        scope_dir=tmp_path / "scopes",
        artifact_root=tmp_path / "artifacts",
    )


@pytest.fixture
def scope() -> Scope:
    return load_scope()


@pytest.fixture
def scope_file(tmp_path: Path) -> Path:
    return write_scope(tmp_path / "scopes")


# ---------------------------------------------------------------------------
# Web runner
# ---------------------------------------------------------------------------


def site_scope_payload(**overrides: Any) -> dict[str, Any]:
    """A signed vakt site scope: the verified host and its www name."""

    payload = scope_payload(
        domains=["site.example", "www.site.example"], ips=[], cidrs=[], excludes=[], exclude_ports=[]
    )
    del payload["task_id"]
    payload["site_id"] = SITE_ID
    payload.update(overrides)
    payload["signature"] = sign_scope(payload, SCOPE_KEY)
    return payload


def write_site_scope(directory: Path, payload: dict[str, Any] | None = None, name: str = SITE_SCOPE) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / f"{name}.json"
    path.write_text(json.dumps(payload or site_scope_payload()), encoding="utf-8")
    return path


class SiteHandler(BaseHTTPRequestHandler):
    """Serves ``server.routes[path]`` = (status, headers, body) or "reset"."""

    def do_GET(self) -> None:
        self._serve(b"")

    def do_POST(self) -> None:
        self._serve(self.rfile.read(int(self.headers.get("Content-Length") or 0)))

    def _serve(self, body: bytes) -> None:
        path = self.path.split("?", 1)[0]
        self.server.hits.append((self.command, path, self.headers.get("User-Agent", ""), body))
        route = self.server.routes.get(path, (404, {"Content-Type": "text/html"}, "<h1>Ikke funnet</h1>"))
        if route == "reset":
            self.close_connection = True
            return
        status, headers, content = route
        data = content.encode("utf-8") if isinstance(content, str) else content
        self.send_response(status)
        for key, value in headers.items():
            self.send_header(key, value)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *_args: Any) -> None:
        pass


@pytest.fixture
def web_site():
    server = ThreadingHTTPServer(("127.0.0.1", 0), SiteHandler)
    server.routes = {}
    server.hits = []
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield server
    server.shutdown()
    server.server_close()


@pytest.fixture
def web_config(tmp_path: Path) -> Config:
    return Config(
        token="t" * 32,
        scope_key=SCOPE_KEY,
        scope_dir=tmp_path / "scopes",
        artifact_root=tmp_path / "artifacts",
        toolset="web",
    )


@pytest.fixture
def web_runner(web_config: Config, web_site, monkeypatch) -> WebRunner:
    """Every name resolves to a public address; every connection lands on the local site."""

    write_site_scope(web_config.scope_dir)
    monkeypatch.setattr("runner.scope._system_resolve", lambda _host: [PUBLIC_IP])
    monkeypatch.setattr(
        "runner.tools.web._connect",
        lambda _ip, _port, timeout: socket.create_connection(("127.0.0.1", web_site.server_port), timeout=timeout),
    )
    runner = WebRunner(web_config)
    runner.gate = HostGate(interval=0)
    return runner
