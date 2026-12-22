"""Web tools against a local HTTP/TLS server: fetches, errors, TLS, DNS, RDAP,
software, crawling, manners (rate limit, host slots) and the request log."""

from __future__ import annotations

import json
import socket
import ssl
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlsplit

import dns.rdata
import dns.rdataclass
import dns.rdatatype
import dns.resolver
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from runner.config import DEFAULT_USER_AGENT
from runner.errors import SCOPE_DENIED, RunnerError
from runner.tools import web

from .conftest import SITE_SCOPE

HTML = {"Content-Type": "text/html; charset=utf-8"}
DATA = Path(__file__).parent / "testdata" / "web"


def call(runner, tool, **args):
    out = runner.call(tool, {"scope": SITE_SCOPE, **args})
    assert out["schema"] == "artex.webrunner.v1"
    assert out["tool"] == tool and out["scope"] == SITE_SCOPE
    return out


# ---------------------------------------------------------------------------
# http_get
# ---------------------------------------------------------------------------


def test_http_get_returns_the_contract_shape(web_runner, web_site):
    web_site.routes["/"] = (200, {**HTML, "X-Frame-Options": "DENY"}, "<h1>Hei</h1>")
    out = call(web_runner, "http_get", url="http://site.example/")
    assert out["ok"] is True and out["error"] is None
    result = out["result"]
    assert set(result) == {
        "url", "finalUrl", "status", "headers", "timingMs", "body", "bodyTruncated",
        "redirects", "stoppedOutOfScope", "error",
    }
    assert result["status"] == 200
    assert result["finalUrl"] == "http://site.example/"
    assert result["headers"]["x-frame-options"] == "DENY"
    assert result["headers"]["content-type"].startswith("text/html")
    assert result["body"] == "<h1>Hei</h1>"
    assert result["bodyTruncated"] is False
    assert result["redirects"] == [] and result["stoppedOutOfScope"] is False and result["error"] is None
    assert isinstance(result["timingMs"], int)
    assert web_site.hits[-1][2] == DEFAULT_USER_AGENT


def test_http_get_as_crawler_uses_the_crawler_agent(web_runner, web_site):
    web_site.routes["/"] = (200, HTML, "ok")
    call(web_runner, "http_get", url="http://site.example/", **{"as": "crawler"})
    assert web_site.hits[-1][2] == web.CRAWLER_UA
    assert "Googlebot" in web.CRAWLER_UA and "WebtogetVakt" in web.CRAWLER_UA


def test_http_get_follows_redirects_in_scope(web_runner, web_site):
    web_site.routes["/old"] = (301, {"Location": "http://www.site.example/new"}, "")
    web_site.routes["/new"] = (200, HTML, "ny")
    result = call(web_runner, "http_get", url="http://site.example/old")["result"]
    assert result["status"] == 200
    assert result["finalUrl"] == "http://www.site.example/new"
    assert result["redirects"] == [
        {"url": "http://site.example/old", "status": 301, "location": "http://www.site.example/new"}
    ]
    assert result["body"] == "ny"


def test_http_get_stops_at_max_redirects(web_runner, web_site):
    web_site.routes["/loop"] = (302, {"Location": "/loop"}, "")
    result = call(web_runner, "http_get", url="http://site.example/loop", maxRedirects=2)["result"]
    assert result["status"] == 302
    assert len(result["redirects"]) == 2
    assert len(web_site.hits) == 3


def test_http_get_truncates_the_body_at_64_kb(web_runner, web_site):
    web_site.routes["/big"] = (200, HTML, "x" * 70_000)
    result = call(web_runner, "http_get", url="http://site.example/big")["result"]
    assert len(result["body"]) == 64 * 1024
    assert result["bodyTruncated"] is True


def test_http_get_decodes_the_declared_charset(web_runner, web_site):
    web_site.routes["/latin"] = (200, {"Content-Type": "text/html; charset=iso-8859-1"}, "Rørlegger".encode("latin-1"))
    assert call(web_runner, "http_get", url="http://site.example/latin")["result"]["body"] == "Rørlegger"


@pytest.mark.parametrize(
    ("failure", "code"),
    [
        (TimeoutError("timed out"), "timeout"),
        (ConnectionRefusedError("refused"), "connect"),
    ],
)
def test_http_get_network_failures_are_results(web_runner, monkeypatch, failure, code):
    def broken(_ip, _port, timeout):
        raise failure

    monkeypatch.setattr(web, "_connect", broken)
    out = call(web_runner, "http_get", url="http://site.example/")
    assert out["ok"] is True
    assert out["result"]["status"] is None
    assert out["result"]["error"]["code"] == code


def test_http_get_dns_failure_is_a_result(web_runner, monkeypatch):
    def no_name(_host):
        raise socket.gaierror(socket.EAI_NONAME, "Name or service not known")

    monkeypatch.setattr("runner.scope._system_resolve", no_name)
    out = call(web_runner, "http_get", url="http://site.example/")
    assert out["ok"] is True
    assert out["result"]["error"]["code"] == "dns"


def test_http_get_reset_and_tls_failures(web_runner, web_site):
    web_site.routes["/reset"] = "reset"
    assert call(web_runner, "http_get", url="http://site.example/reset")["result"]["error"]["code"] == "reset"
    # https against the plain HTTP test server fails the handshake
    assert call(web_runner, "http_get", url="https://site.example/")["result"]["error"]["code"] == "tls"


def test_http_get_rejects_bad_urls(web_runner):
    for url in ("ftp://site.example/", "site.example", "http://user:pw@site.example/"):
        out = call(web_runner, "http_get", url=url)
        assert out["ok"] is False
        assert out["error"]["code"] == "invalid_argument"


# ---------------------------------------------------------------------------
# Request log and manners
# ---------------------------------------------------------------------------


def test_every_request_is_logged_daily_and_old_logs_are_pruned(web_runner, web_site, web_config):
    log_dir = web_config.artifact_root / "requests"
    log_dir.mkdir(parents=True)
    old = log_dir / "2020-01-01.jsonl"
    old.write_text("{}\n", encoding="utf-8")
    recent = log_dir / (datetime.now(timezone.utc) - timedelta(days=3)).strftime("%Y-%m-%d.jsonl")
    recent.write_text("{}\n", encoding="utf-8")
    web_site.routes["/"] = (200, HTML, "ok")

    call(web_runner, "http_get", url="http://site.example/")

    today = log_dir / datetime.now(timezone.utc).strftime("%Y-%m-%d.jsonl")
    entry = json.loads(today.read_text(encoding="utf-8").splitlines()[-1])
    assert entry["scope"] == SITE_SCOPE
    assert entry["method"] == "GET"
    assert entry["url"] == "http://site.example/"
    assert entry["status"] == 200
    assert entry["ts"].endswith("Z")
    assert not old.exists()
    assert recent.exists()


class FakeClock:
    def __init__(self) -> None:
        self.now = 100.0
        self.sleeps: list[float] = []

    def monotonic(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self.now += seconds


def test_gate_paces_one_request_a_second_per_host(monkeypatch):
    clock = FakeClock()
    monkeypatch.setattr(web, "time", clock)
    gate = web.HostGate()
    for host in ("a.example", "a.example", "b.example", "a.example"):
        gate.pace(host)
    assert clock.sleeps == [1.0, 1.0]


def test_gate_holds_back_a_site_too_many():
    gate = web.HostGate(max_hosts=2)
    entered = threading.Event()

    def third() -> None:
        with gate.slot("c.example"):
            entered.set()

    with gate.slot("a.example"):
        with gate.slot("b.example"):
            with gate.slot("a.example"):
                pass  # the same site may take its slot again
            thread = threading.Thread(target=third)
            thread.start()
            assert not entered.wait(0.2)
        assert entered.wait(2)
    thread.join(2)


def test_fetches_are_paced(web_runner, web_site, monkeypatch):
    clock = FakeClock()
    monkeypatch.setattr(web, "time", clock)
    web_runner.gate = web.HostGate()
    web_site.routes["/"] = (200, HTML, "ok")
    call(web_runner, "http_get", url="http://site.example/")
    call(web_runner, "http_get", url="http://site.example/")
    assert clock.sleeps == [1.0]


# ---------------------------------------------------------------------------
# The browser's proxy (tested over raw sockets; no browser needed)
# ---------------------------------------------------------------------------


@pytest.fixture
def proxy(web_site, monkeypatch):
    monkeypatch.setattr(
        web, "_connect", lambda _ip, _port, timeout: socket.create_connection(("127.0.0.1", web_site.server_port), timeout=timeout)
    )
    asked = []

    def allow(host, port):
        asked.append((host, port))
        if host != "site.example":
            raise RunnerError(SCOPE_DENIED, "no")
        return ["93.184.215.14"]

    server = web._Proxy(allow)
    server.asked = asked
    yield server
    server.close()


def through(proxy, raw: bytes) -> bytes:
    with socket.create_connection(("127.0.0.1", proxy.port), timeout=5) as sock:
        sock.sendall(raw)
        data = b""
        while chunk := sock.recv(65536):
            data += chunk
    return data


def test_proxy_forwards_checked_plain_requests(proxy, web_site):
    web_site.routes["/side"] = (200, HTML, "hei")
    answer = through(proxy, b"GET http://site.example/side?a=1 HTTP/1.1\r\nHost: site.example\r\nProxy-Connection: keep-alive\r\n\r\n")
    assert answer.startswith(b"HTTP/1.0 200") and answer.endswith(b"hei")
    assert proxy.asked == [("site.example", 80)]
    assert web_site.hits[-1][:2] == ("GET", "/side")


def test_proxy_forwards_post_bodies_once(proxy, web_site):
    web_site.routes["/send"] = (200, HTML, "takk")
    body = b"navn=Webtoget+Nettsidevakt"
    raw = (
        b"POST http://site.example/send HTTP/1.1\r\nHost: site.example\r\nContent-Length: "
        + str(len(body)).encode()
        + b"\r\n\r\n"
        + body
        + b"GET http://evil.example/ HTTP/1.1\r\nHost: evil.example\r\n\r\n"
    )
    assert through(proxy, raw).endswith(b"takk")
    assert web_site.hits == [("POST", "/send", "", body)]
    assert proxy.asked == [("site.example", 80)]  # the second request on the connection was never read


def test_proxy_refuses_unchecked_hosts(proxy, web_site):
    assert through(proxy, b"GET http://evil.example/ HTTP/1.1\r\nHost: evil.example\r\n\r\n").startswith(b"HTTP/1.1 403")
    assert through(proxy, b"CONNECT 10.0.0.5:443 HTTP/1.1\r\nHost: 10.0.0.5:443\r\n\r\n").startswith(b"HTTP/1.1 403")
    assert through(proxy, b"GET ftp://site.example/ HTTP/1.1\r\n\r\n").startswith(b"HTTP/1.1 403")
    assert web_site.hits == []


def test_proxy_tunnels_checked_connects(proxy, web_site):
    web_site.routes["/"] = (200, HTML, "tunnel")
    answer = through(proxy, b"CONNECT site.example:443 HTTP/1.1\r\n\r\nGET / HTTP/1.1\r\nHost: site.example\r\nConnection: close\r\n\r\n")
    assert answer.startswith(b"HTTP/1.1 200 Connection Established\r\n\r\nHTTP/1.0 200")
    assert answer.endswith(b"tunnel")
    assert proxy.asked == [("site.example", 443)]


# ---------------------------------------------------------------------------
# tls_info
# ---------------------------------------------------------------------------


@pytest.fixture
def tls_server(tmp_path, monkeypatch):
    """A TLS listener with a self-signed certificate for site.example, valid 30 days."""

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "site.example")])
    now = datetime.now(timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=30))
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName("site.example"), x509.DNSName("www.site.example")]),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    cert_path, key_path = tmp_path / "cert.pem", tmp_path / "key.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    )
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert_path, key_path)
    listener = socket.create_server(("127.0.0.1", 0))
    listener.settimeout(0.2)
    stop = threading.Event()

    def serve() -> None:
        while not stop.is_set():
            try:
                conn, _addr = listener.accept()
            except OSError:
                continue
            try:
                with context.wrap_socket(conn, server_side=True):
                    pass
            except (OSError, ssl.SSLError):
                pass

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    port = listener.getsockname()[1]
    monkeypatch.setattr(
        web, "_connect", lambda _ip, _port, timeout: socket.create_connection(("127.0.0.1", port), timeout=timeout)
    )
    yield
    stop.set()
    thread.join(2)
    listener.close()


def test_tls_info_reads_the_certificate(web_runner, tls_server, web_config):
    out = call(web_runner, "tls_info", host="www.site.example")
    assert out["ok"] is True
    result = out["result"]
    assert result["error"] is None
    assert result["subject"] == "CN=site.example"
    assert result["issuer"] == "CN=site.example"
    assert result["names"] == ["site.example", "www.site.example"]
    assert result["nameMatches"] is True
    assert result["chainValid"] is False  # self-signed
    assert result["daysLeft"] in (29, 30)
    assert result["notAfter"].endswith("Z") and result["notBefore"].endswith("Z")
    log = (web_config.artifact_root / "requests").glob("*.jsonl")
    methods = [json.loads(line)["method"] for path in log for line in path.read_text(encoding="utf-8").splitlines()]
    assert methods == ["TLS", "TLS"]


def test_tls_info_connection_failure_is_a_result(web_runner, monkeypatch):
    def refused(_ip, _port, timeout):
        raise ConnectionRefusedError("refused")

    monkeypatch.setattr(web, "_connect", refused)
    result = call(web_runner, "tls_info", host="site.example")["result"]
    assert result["error"]["code"] == "connect"
    assert result["names"] == [] and result["subject"] is None


def test_name_matching():
    assert web._name_matches("*.site.example", "www.site.example")
    assert not web._name_matches("*.site.example", "site.example")
    assert not web._name_matches("*.site.example", "a.b.site.example")
    assert web._name_matches("Site.Example.", "site.example")


# ---------------------------------------------------------------------------
# dns_lookup
# ---------------------------------------------------------------------------


def test_dns_lookup_formats_records(web_runner, monkeypatch):
    records = {
        "A": ["93.184.215.14"],
        "AAAA": [],
        "CNAME": [],
        "MX": ["10 mx.site.example."],
        "NS": ["ns1.dns.example."],
        "TXT": ['"v=spf1 " "-all"'],
    }

    def fake(name, rtype):
        assert name == "site.example"
        if not records[rtype]:
            raise dns.resolver.NoAnswer()
        return [dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.from_text(rtype), t) for t in records[rtype]]

    monkeypatch.setattr(web, "_dns_query", fake)
    result = call(web_runner, "dns_lookup", name="Site.Example.")["result"]
    assert result == {
        "A": ["93.184.215.14"],
        "AAAA": [],
        "CNAME": [],
        "MX": ["10 mx.site.example"],
        "NS": ["ns1.dns.example"],
        "TXT": ["v=spf1 -all"],
        "error": None,
    }


def test_dns_lookup_nxdomain(web_runner, monkeypatch):
    asked = []

    def missing(name, rtype):
        asked.append(rtype)
        raise dns.resolver.NXDOMAIN()

    monkeypatch.setattr(web, "_dns_query", missing)
    result = call(web_runner, "dns_lookup", name="www.site.example")["result"]
    assert result["error"]["code"] == "dns"
    assert asked == ["A"]


# ---------------------------------------------------------------------------
# rdap_domain
# ---------------------------------------------------------------------------


def test_rdap_domain_uses_the_iana_bootstrap(web_runner, monkeypatch):
    bootstrap = {"services": [[["example", "test"], ["http://insecure.example/", "https://rdap.registry.test/"]]]}
    answer = {
        "entities": [{"roles": ["registrar"], "vcardArray": ["vcard", [["fn", {}, "text", "Registrar AS"]]]}],
        "events": [{"eventAction": "expiration", "eventDate": "2027-03-01T12:00:00Z"}],
    }
    fetched = []

    def fake_fetch(scope, authz, url, **_kwargs):
        assert authz is None
        host = urlsplit(url).hostname
        web_runner._pin(None, host, 443)  # only IANA and the servers it names are allowed
        fetched.append(url)
        body = bootstrap if url == web.IANA_BOOTSTRAP else answer
        return {"status": 200, "body": json.dumps(body), "error": None}

    monkeypatch.setattr(web_runner, "_fetch", fake_fetch)
    result = call(web_runner, "rdap_domain", domain="site.example")["result"]
    assert result == {
        "registrar": "Registrar AS",
        "expires": "2027-03-01T12:00:00Z",
        "source": "https://rdap.registry.test/domain/site.example",
        "error": None,
    }
    call(web_runner, "rdap_domain", domain="site.example")
    assert fetched.count(web.IANA_BOOTSTRAP) == 1  # cached

    with pytest.raises(RunnerError) as denied:
        web_runner._pin(None, "rdap.elsewhere.test", 443)
    assert denied.value.code == SCOPE_DENIED


def test_rdap_domain_allows_the_registrable_parent_of_a_scoped_host(web_runner, web_config, monkeypatch):
    from .conftest import site_scope_payload, write_site_scope

    write_site_scope(web_config.scope_dir, site_scope_payload(domains=["shop.site.example", "www.shop.site.example"]))
    monkeypatch.setattr(web_runner, "_bootstrap", lambda _scope: {"example": "https://rdap.registry.test/"})
    monkeypatch.setattr(web_runner, "_fetch", lambda *_a, **_k: {"status": 404, "body": "", "error": None})
    assert call(web_runner, "rdap_domain", domain="site.example")["ok"] is True
    for outside in ("other.example", "example", "evil-shop.site.example"):
        out = call(web_runner, "rdap_domain", domain=outside)
        assert out["ok"] is False and out["error"]["code"] == "out_of_scope", outside


def test_lookup_hosts_are_https_only_and_fixed(web_runner):
    with pytest.raises(RunnerError):
        web_runner._fetch(SITE_SCOPE, None, "https://evil.example/", ua="x")
    with pytest.raises(RunnerError):
        web_runner._fetch(SITE_SCOPE, None, "http://api.wordpress.org/core/version-check/1.7/", ua="x")


# ---------------------------------------------------------------------------
# software_versions
# ---------------------------------------------------------------------------


def test_software_versions_with_latest(web_runner, web_site, monkeypatch):
    web_site.routes["/"] = (200, HTML, (DATA / "hidden.html").read_text(encoding="utf-8"))
    asked = []

    def latest(_scope, url):
        asked.append(url)
        return "6.7.1" if "core" in url else "9.9.9"

    monkeypatch.setattr(web_runner, "_wp_version", latest)
    items = call(web_runner, "software_versions", url="http://site.example/")["result"]["items"]
    assert [(i["kind"], i["name"], i["version"], i["latest"]) for i in items] == [
        ("cms", "WordPress", "6.4.2", "6.7.1"),
        ("plugin", "contact-form-7", "5.8.4", "9.9.9"),
        ("theme", "astra", "4.5.2", "9.9.9"),
    ]
    assert all(url.startswith("https://api.wordpress.org/") for url in asked)
    assert any("request%5Bslug%5D=contact-form-7" in url and "plugin_information" in url for url in asked)
    assert any("request%5Bslug%5D=astra" in url and "theme_information" in url for url in asked)
    assert [hit[1] for hit in web_site.hits] == ["/"]  # no feed fetch when the generator shows the version


def test_software_versions_reads_the_feed_when_the_page_hides_the_version(web_runner, web_site, monkeypatch):
    web_site.routes["/"] = (
        200,
        HTML,
        '<link rel="alternate" type="application/rss+xml" href="/feed/">'
        '<script src="/wp-content/plugins/akismet/a.js?ver=5.3"></script>',
    )
    web_site.routes["/feed/"] = (200, {"Content-Type": "application/rss+xml"}, "<rss><channel><generator>https://wordpress.org/?v=6.3.1</generator></channel></rss>")
    monkeypatch.setattr(web_runner, "_wp_version", lambda _scope, _url: None)
    items = call(web_runner, "software_versions", url="http://site.example/")["result"]["items"]
    assert {(i["kind"], i["name"], i["version"]) for i in items} == {
        ("plugin", "akismet", "5.3"),
        ("cms", "WordPress", "6.3.1"),
    }
    assert next(i for i in items if i["kind"] == "cms")["where"] == "feed http://site.example/feed/"


def test_wordpress_api_answers(web_runner, monkeypatch):
    answers = {
        "core": {"status": 200, "body": json.dumps({"offers": [{"current": "6.7.1"}]}), "error": None},
        "plugin": {"status": 200, "body": json.dumps({"version": "5.9.0"}), "error": None},
        "missing": {"status": 404, "body": json.dumps({"error": "Plugin not found."}), "error": None},
    }
    monkeypatch.setattr(web_runner, "_fetch", lambda _s, _a, url, **_k: answers[url])
    assert web_runner._wp_version(SITE_SCOPE, "core") == "6.7.1"
    assert web_runner._wp_version(SITE_SCOPE, "plugin") == "5.9.0"
    assert web_runner._wp_version(SITE_SCOPE, "missing") is None


# ---------------------------------------------------------------------------
# crawl_links
# ---------------------------------------------------------------------------


def crawl_site(web_site) -> None:
    web_site.routes.update({
        "/robots.txt": (200, {"Content-Type": "text/plain"}, "User-agent: *\nDisallow: /private\n"),
        "/": (200, HTML, '<a href="/a">A</a><a href="/b">B</a><a href="/missing">x</a><a href="/private/x">p</a>'
                         '<a href="https://elsewhere.example/">ute</a><a href="mailto:post@site.example">m</a>'
                         '<a href="/a#del">A igjen</a>'),
        "/a": (200, HTML, '<a href="/err">feil</a><a href="/">hjem</a>'),
        "/b": (200, HTML, '<a href="http://www.site.example/c">c</a>'),
        "/c": (200, HTML, "slutt"),
        "/err": (500, HTML, "boom"),
    })


def test_crawl_links_finds_broken_links_and_honours_robots(web_runner, web_site):
    crawl_site(web_site)
    result = call(web_runner, "crawl_links", startUrl="http://site.example/")["result"]
    assert result == {
        "pages": 6,
        "broken": [
            {"from": "http://site.example/", "to": "http://site.example/missing", "status": 404},
            {"from": "http://site.example/a", "to": "http://site.example/err", "status": 500},
        ],
        "skippedByRobots": 1,
        "truncated": False,
        "error": None,
    }
    fetched = [hit[1] for hit in web_site.hits]
    assert "/private/x" not in fetched
    assert fetched.count("/robots.txt") == 2  # site.example and www.site.example
    assert all(hit[2] == DEFAULT_USER_AGENT for hit in web_site.hits)


def test_crawl_links_stops_at_max_pages(web_runner, web_site):
    crawl_site(web_site)
    result = call(web_runner, "crawl_links", startUrl="http://site.example/", maxPages=2)["result"]
    assert result["pages"] == 2
    assert result["truncated"] is True


def test_crawl_links_refused_robots_means_no_pages(web_runner, web_site):
    web_site.routes["/robots.txt"] = (403, HTML, "nei")
    web_site.routes["/"] = (200, HTML, "hei")
    result = call(web_runner, "crawl_links", startUrl="http://site.example/")["result"]
    assert result["pages"] == 0 and result["skippedByRobots"] == 1
    assert [hit[1] for hit in web_site.hits] == ["/robots.txt"]


def test_crawl_input_limits(web_runner):
    out = call(web_runner, "crawl_links", startUrl="http://site.example/", maxPages=500)
    assert out["ok"] is False and out["error"]["code"] == "invalid_argument"
