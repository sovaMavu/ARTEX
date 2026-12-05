"""Scope enforcement of the web tool set, site scope files, the HTTP route and the MCP surface."""

from __future__ import annotations

import asyncio
import json
import time

import httpx
import pytest
from fastmcp import Client

from runner.errors import SCOPE_DENIED, SCOPE_MISSING, RunnerError
from runner.scope import ScopeAuthorizer, ScopeStore
from runner.server import build_app, build_server
from runner.tools import web

from .conftest import (
    PUBLIC_IP,
    SCOPE_KEY,
    SITE_ID,
    SITE_SCOPE,
    TASK_ID,
    site_scope_payload,
    write_scope,
    write_site_scope,
)

HTML = {"Content-Type": "text/html; charset=utf-8"}
IDENTITY = {"name": "Webtoget Nettsidevakt", "email": "vakt+test@webtoget.no", "message": "Automatisk test."}

# One call per tool, each aimed at a host outside the site's scope.
OFF_SCOPE = {
    "http_get": {"url": "http://evil.example/"},
    "tls_info": {"host": "evil.example"},
    "dns_lookup": {"name": "evil.example"},
    "rdap_domain": {"domain": "evil.example"},
    "page_snapshot": {"url": "http://evil.example/", "as": "crawler"},
    "crawl_links": {"startUrl": "http://evil.example/"},
    "form_submit": {"page": "http://evil.example/kontakt", "formIndex": 0, "identity": IDENTITY},
    "software_versions": {"url": "http://evil.example/"},
}


# ---------------------------------------------------------------------------
# Site scope files
# ---------------------------------------------------------------------------


def test_site_scope_file_is_verified_and_loaded(tmp_path):
    write_site_scope(tmp_path)
    scope = ScopeStore(tmp_path, SCOPE_KEY).load(SITE_SCOPE)
    assert scope.site_id == SITE_ID
    assert scope.task_id == 0
    assert scope.domains == ("site.example", "www.site.example")


@pytest.mark.parametrize(
    "payload",
    [
        site_scope_payload(site_id="11111111-2222-3333-4444-555555555555"),  # another site's file
        {**site_scope_payload(), "domains": ["evil.example"]},  # tampered after signing
        site_scope_payload(task_id=TASK_ID),  # a task scope under a site name
    ],
)
def test_site_scope_file_mismatch_is_denied(tmp_path, payload):
    write_site_scope(tmp_path, payload)
    with pytest.raises(RunnerError) as exc:
        ScopeStore(tmp_path, SCOPE_KEY).load(SITE_SCOPE)
    assert exc.value.code == SCOPE_DENIED


def test_site_scope_names_are_strict(tmp_path):
    for name in ("site-../../etc/passwd", "site-XYZ", "site-0B6F0C1E-1C2D-4E5F-8A9B-0C1D2E3F4A5B"):
        with pytest.raises(RunnerError) as exc:
            ScopeStore(tmp_path, SCOPE_KEY).load(name)
        assert exc.value.code == SCOPE_MISSING


def test_scope_reference_is_validated(web_runner):
    for ref in ("", "abc", "0", "-1", "site-xyz", "../42"):
        out = web_runner.call("http_get", {"scope": ref, "url": "http://site.example/"})
        assert out["ok"] is False and out["error"]["code"] == "invalid_argument"
    missing = web_runner.call("http_get", {"scope": "7", "url": "http://site.example/"})
    assert missing["error"]["code"] == "scope_missing"


def test_task_scope_by_decimal_id(web_runner, web_site, web_config):
    write_scope(web_config.scope_dir)  # task 42: example.com and *.example.com
    web_site.routes["/"] = (200, HTML, "ok")
    out = web_runner.call("http_get", {"scope": str(TASK_ID), "url": "http://www.example.com/"})
    assert out["ok"] is True and out["result"]["status"] == 200
    denied = web_runner.call("http_get", {"scope": str(TASK_ID), "url": "http://site.example/"})
    assert denied["error"]["code"] == "out_of_scope"


# ---------------------------------------------------------------------------
# Every tool refuses what is outside the scope
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("tool", sorted(OFF_SCOPE))
def test_every_tool_refuses_an_out_of_scope_host(web_runner, web_site, tool):
    out = web_runner.call(tool, {"scope": SITE_SCOPE, **OFF_SCOPE[tool]})
    assert out["ok"] is False
    assert out["result"] is None
    assert out["error"]["code"] == "out_of_scope"
    assert web_site.hits == []


@pytest.mark.parametrize("address", ["127.0.0.1", "169.254.169.254", "10.0.0.5", "192.168.1.1", "::1", "fd00::1"])
@pytest.mark.parametrize("tool", ["http_get", "tls_info", "page_snapshot", "crawl_links", "form_submit", "software_versions"])
def test_blocked_and_private_addresses_are_refused(web_runner, web_site, monkeypatch, tool, address):
    monkeypatch.setattr("runner.scope._system_resolve", lambda _host: [PUBLIC_IP, address])
    args = {k: (v.replace("evil.example", "site.example") if isinstance(v, str) else v) for k, v in OFF_SCOPE[tool].items()}
    out = web_runner.call(tool, {"scope": SITE_SCOPE, **args})
    assert out["ok"] is False
    assert out["error"]["code"] == "out_of_scope"
    assert web_site.hits == []


def test_private_address_is_allowed_when_the_task_scope_lists_it(web_runner, web_site, web_config, monkeypatch):
    write_scope(web_config.scope_dir)  # cidrs 10.10.0.0/16
    monkeypatch.setattr("runner.scope._system_resolve", lambda _host: ["10.10.0.5"])
    web_site.routes["/"] = (200, HTML, "ok")
    out = web_runner.call("http_get", {"scope": str(TASK_ID), "url": "http://intranet.example.com/"})
    assert out["ok"] is True and out["result"]["status"] == 200
    excluded = web_runner.call("http_get", {"scope": str(TASK_ID), "url": "http://admin.example.com/"})
    assert excluded["error"]["code"] == "out_of_scope"


def use_site_scope(runner, web_config, **overrides):
    write_site_scope(web_config.scope_dir, site_scope_payload(**overrides))
    runner.scopes.invalidate()
    return ScopeAuthorizer(runner.scopes.load(SITE_SCOPE), resolver=web._resolve)


def refused(runner, authz, url: str, host: str) -> bool:
    """Refused on the plain HTTP path and on the browser proxy path."""

    out = runner.call("http_get", {"scope": SITE_SCOPE, "url": url})
    with pytest.raises(RunnerError) as exc:
        runner._browser_allow(authz, set(), host, 80)
    return out["error"] is not None and out["error"]["code"] == "out_of_scope" and exc.value.code == SCOPE_DENIED


@pytest.mark.parametrize("address", ["172.16.5.5", "172.31.255.1", "10.1.2.3"])
def test_site_scope_without_cidrs_refuses_private_addresses(web_runner, web_site, web_config, monkeypatch, address):
    authz = use_site_scope(web_runner, web_config)
    monkeypatch.setattr("runner.scope._system_resolve", lambda _host: [address])
    assert refused(web_runner, authz, "http://site.example/", "site.example")
    assert web_site.hits == []


def test_site_scope_cidr_allows_a_private_address(web_runner, web_site, web_config, monkeypatch):
    authz = use_site_scope(web_runner, web_config, cidrs=["172.16.0.0/12"])
    monkeypatch.setattr("runner.scope._system_resolve", lambda _host: ["172.18.0.3"])
    web_site.routes["/"] = (200, HTML, "testside")
    out = web_runner.call("http_get", {"scope": SITE_SCOPE, "url": "http://www.site.example/"})
    assert out["ok"] is True and out["result"]["status"] == 200
    assert web_runner._browser_allow(authz, set(), "www.site.example", 80) == ["172.18.0.3"]
    # The cidr opens the site's own hosts only; a third-party host on it stays refused.
    with pytest.raises(RunnerError):
        web_runner._browser_allow(authz, {"cdn.example.net"}, "cdn.example.net", 443)


def test_cidr_never_unblocks_metadata_or_the_runners_own_address(web_runner, web_site, web_config, monkeypatch):
    authz = use_site_scope(web_runner, web_config, cidrs=["169.254.0.0/16", "10.20.0.0/24"], ips=["10.20.0.2"])
    monkeypatch.setattr("runner.scope._system_resolve", lambda _host: ["169.254.169.254"])
    assert refused(web_runner, authz, "http://site.example/", "site.example")

    monkeypatch.setattr("runner.scope.local_interface_ips", lambda: {"10.20.0.2"})
    monkeypatch.setattr("runner.scope._system_resolve", lambda _host: ["10.20.0.2"])
    authz = ScopeAuthorizer(web_runner.scopes.load(SITE_SCOPE), resolver=web._resolve)
    assert refused(web_runner, authz, "http://site.example/", "site.example")
    assert web_site.hits == []


def test_ip_literals_and_excluded_ports(web_runner, web_config):
    out = web_runner.call("http_get", {"scope": SITE_SCOPE, "url": f"http://{PUBLIC_IP}/"})
    assert out["error"]["code"] == "out_of_scope"
    write_site_scope(web_config.scope_dir, site_scope_payload(exclude_ports=[8080]))
    web_runner.scopes.invalidate()
    out = web_runner.call("http_get", {"scope": SITE_SCOPE, "url": "http://site.example:8080/"})
    assert out["error"]["code"] == "out_of_scope"


def test_redirect_off_scope_stops(web_runner, web_site):
    web_site.routes["/go"] = (302, {"Location": "http://evil.example/steal"}, "")
    out = web_runner.call("http_get", {"scope": SITE_SCOPE, "url": "http://site.example/go"})
    assert out["ok"] is True
    result = out["result"]
    assert result["stoppedOutOfScope"] is True
    assert result["status"] == 302
    assert result["finalUrl"] == "http://site.example/go"
    assert [hit[1] for hit in web_site.hits] == ["/go"]


def test_redirect_to_a_blocked_address_stops(web_runner, web_site, monkeypatch):
    monkeypatch.setattr(
        "runner.scope._system_resolve", lambda host: ["127.0.0.1"] if host.startswith("www.") else [PUBLIC_IP]
    )
    web_site.routes["/go"] = (301, {"Location": "http://www.site.example/"}, "")
    result = web_runner.call("http_get", {"scope": SITE_SCOPE, "url": "http://site.example/go"})["result"]
    assert result["stoppedOutOfScope"] is True
    assert len(web_site.hits) == 1


def test_crawler_snapshot_redirect_off_scope(web_runner, web_site):
    web_site.routes["/"] = (301, {"Location": "https://evil.example/"}, "")
    result = web_runner.call("page_snapshot", {"scope": SITE_SCOPE, "url": "http://site.example/", "as": "crawler"})["result"]
    assert result["stoppedOutOfScope"] is True
    assert result["hiddenLinks"] == [] and result["screenshotPng"] is None


def test_crawler_snapshot_parses_the_page(web_runner, web_site):
    web_site.routes["/"] = (200, HTML, '<title>Hei</title><a href="https://x.example/" style="display:none">casino</a>')
    out = web_runner.call("page_snapshot", {"scope": SITE_SCOPE, "url": "http://site.example/", "as": "crawler"})
    result = out["result"]
    assert result["title"] == "Hei"
    assert result["hiddenLinks"] == [{"href": "https://x.example/", "text": "casino", "why": "display"}]
    assert result["spamWords"] == ["casino"]
    assert web_site.hits[-1][2] == web.CRAWLER_UA
    for key in ("url", "finalUrl", "status", "title", "metaRobots", "canonical", "scriptHosts", "iframeHosts",
                "outboundLinks", "hiddenLinks", "spamWords", "textFingerprint", "textSample", "quotables",
                "forms", "screenshotPng"):
        assert key in result


# ---------------------------------------------------------------------------
# HTTP route
# ---------------------------------------------------------------------------


def post(app, path: str, *, token: str | None = None, body=None, content: bytes | None = None) -> httpx.Response:
    async def run() -> httpx.Response:
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://runner") as client:
            headers = {"Authorization": f"Bearer {token}"} if token else {}
            if content is not None:
                return await client.post(path, content=content, headers=headers)
            return await client.post(path, json=body, headers=headers)

    return asyncio.run(run())


def test_http_route_requires_the_bearer_token(web_config, web_runner):
    app = build_app(web_config)
    body = {"scope": SITE_SCOPE, "name": "site.example"}
    assert post(app, "/tools/dns_lookup", body=body).status_code == 401
    assert post(app, "/tools/dns_lookup", body=body, token="wrong" * 8).status_code == 401
    assert post(app, "/tools/", body=body).status_code == 401


def test_http_route_runs_tools(web_config, web_runner, web_site):
    app = build_app(web_config)
    token = web_config.token
    web_site.routes["/"] = (200, HTML, "ok")
    ok = post(app, "/tools/http_get", token=token, body={"scope": SITE_SCOPE, "url": "http://site.example/"})
    assert ok.status_code == 200
    assert ok.json()["ok"] is True and ok.json()["result"]["status"] == 200

    denied = post(app, "/tools/http_get", token=token, body={"scope": SITE_SCOPE, "url": "http://evil.example/"})
    assert denied.status_code == 200 and denied.json()["error"]["code"] == "out_of_scope"

    unknown = post(app, "/tools/shell", token=token, body={"scope": SITE_SCOPE})
    assert unknown.status_code == 404 and unknown.json()["error"]["code"] == "unknown_tool"

    bad = post(app, "/tools/http_get", token=token, content=b"not json")
    assert bad.json()["error"]["code"] == "invalid_argument"
    extra = post(app, "/tools/http_get", token=token, body={"scope": SITE_SCOPE, "url": "http://site.example/", "x": 1})
    assert extra.json()["error"]["code"] == "invalid_argument"


def test_http_route_exists_only_for_the_web_toolset(config):
    app = build_app(config)  # default toolset: net
    paths = {getattr(route, "path", None) for route in app.router.routes}
    assert "/tools/{tool}" not in paths
    assert "/mcp" in paths


# ---------------------------------------------------------------------------
# MCP surface
# ---------------------------------------------------------------------------


def test_mcp_tool_surface(web_config):
    mcp, _runner = build_server(web_config)

    async def run():
        async with Client(mcp) as client:
            return await client.list_tools()

    tools = {tool.name: tool.input_schema for tool in asyncio.run(run())}
    assert list(tools) == [
        "http_get", "tls_info", "dns_lookup", "rdap_domain",
        "page_snapshot", "crawl_links", "form_submit", "software_versions",
    ]
    assert tools["http_get"]["properties"]["as"]["enum"] == ["vakt", "crawler"]
    assert tools["page_snapshot"]["properties"]["as"]["enum"] == ["browser", "crawler"]
    assert "screenshot" not in tools["page_snapshot"]["properties"]
    assert "as_" not in json.dumps(tools)


def test_mcp_call_uses_the_same_checks(web_config, web_runner):
    mcp, _runner = build_server(web_config)

    async def run():
        async with Client(mcp) as client:
            denied = await client.call_tool("dns_lookup", {"scope": SITE_SCOPE, "name": "evil.example"})
            crawler = await client.call_tool(
                "page_snapshot", {"scope": SITE_SCOPE, "url": "http://evil.example/", "as": "crawler"}
            )
            return denied.data, crawler.data

    denied, crawler = asyncio.run(run())
    assert denied["schema"] == "artex.webrunner.v1"
    assert denied["error"]["code"] == "out_of_scope"
    assert crawler["error"]["code"] == "out_of_scope"


def test_a_slow_mcp_tool_leaves_the_event_loop_free(web_config, monkeypatch):
    mcp, runner = build_server(web_config)
    monkeypatch.setattr(runner, "call", lambda tool, args, **_k: time.sleep(1.0) or {"tool": tool})

    async def run():
        async with Client(mcp) as client:
            slow = asyncio.create_task(client.call_tool("crawl_links", {"scope": SITE_SCOPE, "startUrl": "http://site.example/"}))
            await asyncio.sleep(0.2)
            started = time.monotonic()
            await asyncio.sleep(0.05)  # needs the loop while the tool's thread sleeps
            loop_free = time.monotonic() - started < 0.5
            await slow
            return loop_free

    assert asyncio.run(run())


def test_screenshots_only_on_the_http_route(web_runner, monkeypatch):
    monkeypatch.setattr(web_runner, "_render", lambda _scope, _authz, _url, _work: {"screenshotPng": None})
    asked = []
    original = web.WebRunner.page_snapshot

    def spy(self, req, authz):
        asked.append(req.screenshot)
        return original(self, req, authz)

    monkeypatch.setattr(web.WebRunner, "page_snapshot", spy)
    args = {"scope": SITE_SCOPE, "url": "http://site.example/", "screenshot": True}
    web_runner.call("page_snapshot", args)
    web_runner.call("page_snapshot", args, screenshot_ok=True)
    assert asked == [False, True]


def test_web_config_from_env():
    from runner.config import Config, ConfigError

    env = {"RUNNER_TOKEN": "t" * 32, "RUNNER_SCOPE_KEY": "a2tra2tra2tra2tra2tra2tra2tra2tra2tra2tra2s="}
    assert Config.from_env(env).toolset == "net"
    web_env = Config.from_env({**env, "RUNNER_TOOLSET": "web", "RUNNER_USER_AGENT": "TestAgent/1.0"})
    assert web_env.toolset == "web" and web_env.user_agent == "TestAgent/1.0"
    with pytest.raises(ConfigError):
        Config.from_env({**env, "RUNNER_TOOLSET": "browser"})
    with pytest.raises(ConfigError):
        Config.from_env({**env, "RUNNER_USER_AGENT": "a\r\nX-Evil: 1"})
