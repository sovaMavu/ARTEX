"""Typed web tools for the vakt engine and its triage agent (RUNNER_TOOLSET=web).

The tools look at a customer's website from outside, as a visitor would. Every
host a tool touches is checked against the signed scope, resolved once and
pinned, so DNS rebinding cannot move a request to another address. There is no
generic fetch: the only hosts outside a scope are IANA's RDAP bootstrap, the
RDAP servers it names, and api.wordpress.org.
"""

from __future__ import annotations

import base64
import hashlib
import http.client
import inspect
import ipaddress
import json
import re
import socket
import ssl
import threading
import time
from collections import deque
from contextlib import contextmanager
from datetime import datetime, timezone
from html.parser import HTMLParser
from typing import Any, Callable, Iterator, Literal
from urllib.parse import parse_qs, quote, urljoin, urlsplit, urlunsplit
from urllib.robotparser import RobotFileParser

import dns.exception
import dns.resolver
from cryptography import x509
from cryptography.x509.oid import NameOID
from fastmcp.tools import Tool
from fastmcp.tools.tool_transform import ArgTransform
from pydantic import BaseModel, ConfigDict, Field, ValidationError
from starlette.concurrency import run_in_threadpool
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

from .. import audit
from .. import scope as scope_mod
from ..config import Config
from ..errors import SCOPE_DENIED, RunnerError, invalid
from ..sanitize import cap_json, clean_text
from ..scope import ScopeAuthorizer, ScopeStore

SCHEMA = "artex.webrunner.v1"
CRAWLER_UA = "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html) WebtogetVakt/1.0"
ROBOTS_AGENT = "WebtogetVakt"
TIMEOUT_S = 10
BODY_LIMIT = 64 * 1024
PARSE_LIMIT = 2 * 1024 * 1024
RENDER_CAP_S = 20
CACHE_S = 6 * 3600
IANA_BOOTSTRAP = "https://data.iana.org/rdap/dns.json"
WP_API = "https://api.wordpress.org"
FIXED_HOSTS = frozenset({"data.iana.org", "api.wordpress.org"})
HTML_ACCEPT = "text/html,application/xhtml+xml,*/*;q=0.8"
JSON_ACCEPT = "application/rdap+json, application/json"
_REDIRECTS = frozenset({301, 302, 303, 307, 308})
_DNS_TYPES = ("A", "AAAA", "CNAME", "MX", "NS", "TXT")

# ---------------------------------------------------------------------------
# Inputs
# ---------------------------------------------------------------------------

_SCOPE_REF = (
    r"^(?:[1-9][0-9]{0,17}"
    r"|site-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$"
)


class _In(BaseModel):
    model_config = ConfigDict(extra="forbid")
    scope: str = Field(pattern=_SCOPE_REF)


class HttpGetIn(_In):
    url: str = Field(max_length=2048)
    as_: Literal["vakt", "crawler"] = Field("vakt", alias="as")
    maxRedirects: int = Field(5, ge=0, le=10)


class TlsIn(_In):
    host: str = Field(max_length=253)
    port: int = Field(443, ge=1, le=65535)


class DnsIn(_In):
    name: str = Field(max_length=253)


class RdapIn(_In):
    domain: str = Field(max_length=253)


class SnapshotIn(_In):
    url: str = Field(max_length=2048)
    screenshot: bool = False
    as_: Literal["browser", "crawler"] = Field("browser", alias="as")


class CrawlIn(_In):
    startUrl: str = Field(max_length=2048)
    maxPages: int = Field(200, ge=1, le=200)


class Identity(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(min_length=1, max_length=100)
    email: str = Field(max_length=254, pattern=r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
    message: str = Field(min_length=1, max_length=2000)


class FormIn(_In):
    page: str = Field(max_length=2048)
    formIndex: int = Field(ge=0, le=20)
    identity: Identity


class SoftwareIn(_In):
    url: str = Field(max_length=2048)


_INPUTS: dict[str, type[_In]] = {
    "http_get": HttpGetIn,
    "tls_info": TlsIn,
    "dns_lookup": DnsIn,
    "rdap_domain": RdapIn,
    "page_snapshot": SnapshotIn,
    "crawl_links": CrawlIn,
    "form_submit": FormIn,
    "software_versions": SoftwareIn,
}


def answer(
    tool: str,
    scope: str,
    *,
    result: dict[str, Any] | None = None,
    error: tuple[str, str] | None = None,
) -> dict[str, Any]:
    """The ``artex.webrunner.v1`` wrapper around every tool result."""

    if result is not None:
        # The screenshot is base64, not page text: keep it out of the text caps.
        shot = {k: result.pop(k) for k in ("screenshotPng",) if k in result}
        result = {**cap_json(result, text_limit=BODY_LIMIT, list_limit=500), **shot}
    return {
        "schema": SCHEMA,
        "ok": error is None,
        "tool": tool[:64],
        "scope": scope,
        "result": result,
        "error": None if error is None else {"code": error[0], "message": clean_text(error[1])[:500]},
    }


# ---------------------------------------------------------------------------
# Network
# ---------------------------------------------------------------------------


class _NetError(Exception):
    """A failure of the target's network; it goes inside the result, not the error."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message

    def as_dict(self) -> dict[str, str]:
        return {"code": self.code, "message": self.message}


def _resolve(host: str) -> list[str]:
    # Not an OSError, so ScopeAuthorizer passes it through instead of calling it a scope denial.
    try:
        return scope_mod._system_resolve(host)
    except OSError as exc:
        raise _NetError("dns", f"{host} did not resolve") from exc


def _public(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return ip.is_global


def _public_ips(host: str) -> list[str]:
    """Addresses of a host that is not a target; every one must be public."""

    ips = _resolve(host)
    for raw in ips:
        if not _public(ipaddress.ip_address(raw)):
            raise RunnerError(SCOPE_DENIED, f"{host} resolves to {raw}, which is not a public address")
    return ips


def _connect(ip: str, port: int, timeout: float) -> socket.socket:
    return socket.create_connection((ip, port), timeout=timeout)


def _connect_any(ips: list[str], port: int) -> socket.socket:
    last: OSError = OSError("no address to connect to")
    for ip in ips[:2]:
        try:
            return _connect(ip, port, TIMEOUT_S)
        except OSError as exc:
            last = exc
    raise last


class _PinnedHTTP(http.client.HTTPConnection):
    def __init__(self, host: str, port: int, ips: list[str]) -> None:
        super().__init__(host, port, timeout=TIMEOUT_S)
        self._ips = ips

    def connect(self) -> None:
        self.sock = _connect_any(self._ips, self.port)


class _PinnedHTTPS(http.client.HTTPSConnection):
    def __init__(self, host: str, port: int, ips: list[str]) -> None:
        super().__init__(host, port, timeout=TIMEOUT_S, context=ssl.create_default_context())
        self._ips = ips

    def connect(self) -> None:
        sock = _connect_any(self._ips, self.port)
        try:
            self.sock = self._context.wrap_socket(sock, server_hostname=self.host)
        except BaseException:
            sock.close()
            raise


def _classify(exc: BaseException) -> _NetError:
    if isinstance(exc, TimeoutError):
        return _NetError("timeout", "the request timed out")
    if isinstance(exc, ssl.SSLError):
        return _NetError("tls", clean_text(str(exc))[:200])
    if isinstance(exc, (ConnectionResetError, ConnectionAbortedError, BrokenPipeError, http.client.HTTPException)):
        return _NetError("reset", f"the connection broke ({exc.__class__.__name__})")
    if isinstance(exc, OSError):
        return _NetError("connect", clean_text(str(exc))[:200] or "the connection failed")
    raise exc


def _split_url(url: str) -> tuple[str, str, int, str]:
    """(scheme, IDNA host, port, request target) of an absolute http(s) URL."""

    try:
        parts = urlsplit(url.strip())
        if parts.scheme not in ("http", "https") or not parts.hostname:
            raise invalid("url must be an absolute http or https URL")
        if parts.username is not None or parts.password is not None:
            raise invalid("url must not carry credentials")
        port = parts.port or (443 if parts.scheme == "https" else 80)
        host = parts.hostname.rstrip(".").encode("idna").decode("ascii")
    except (ValueError, UnicodeError) as exc:
        raise invalid("url has an invalid host or port") from exc
    safe = "/%:@!$&'()*+,;=~-._"
    target = quote(parts.path or "/", safe=safe)
    if parts.query:
        target += "?" + quote(parts.query, safe=safe + "?")
    return parts.scheme, host, port, target


def _join(base: str, href: str) -> str:
    try:
        return urljoin(base, href.strip())
    except ValueError:
        return ""


def _no_fragment(url: str) -> str:
    return urlunsplit(urlsplit(url)._replace(fragment=""))


def _site_hosts(host: str) -> set[str]:
    host = host.lower()
    return {host, host[4:] if host.startswith("www.") else "www." + host}


def _site_key(host: str) -> str:
    return host[4:] if host.startswith("www.") else host


def _decode(raw: bytes, content_type: str) -> str:
    found = re.search(r"charset=[\"']?([\w.:-]+)", content_type, re.I)
    charset = found.group(1) if found else None
    if charset is None:
        meta = re.search(rb"<meta[^>]+charset=[\"']?([\w.:-]+)", raw[:2048], re.I)
        charset = meta.group(1).decode("ascii") if meta else "utf-8"
    try:
        return raw.decode(charset, errors="replace")
    except LookupError:
        return raw.decode("utf-8", errors="replace")


def _json(text: str) -> Any:
    try:
        return json.loads(text)
    except ValueError:
        return None


class HostGate:
    """At most ``max_hosts`` sites at a time, and one request a second per host.

    Six: the engine's four workers, a reference address and an agent.
    """

    def __init__(self, max_hosts: int = 6, interval: float = 1.0) -> None:
        self.max_hosts = max_hosts
        self.interval = interval
        self._cond = threading.Condition()
        self._active: dict[str, int] = {}
        self._next: dict[str, float] = {}

    @contextmanager
    def slot(self, key: str | None) -> Iterator[None]:
        if key is None:
            yield
            return
        with self._cond:
            self._cond.wait_for(lambda: key in self._active or len(self._active) < self.max_hosts)
            self._active[key] = self._active.get(key, 0) + 1
        try:
            yield
        finally:
            with self._cond:
                self._active[key] -= 1
                if not self._active[key]:
                    del self._active[key]
                self._cond.notify_all()

    def pace(self, host: str) -> None:
        with self._cond:
            now = time.monotonic()
            at = max(now, self._next.get(host, now))
            self._next[host] = at + self.interval
        if at > now:
            time.sleep(at - now)


# ---------------------------------------------------------------------------
# HTML
# ---------------------------------------------------------------------------

_HIDE_STYLE = (
    (re.compile(r"display\s*:\s*none"), "display"),
    (re.compile(r"visibility\s*:\s*(?:hidden|collapse)"), "visibility"),
    (re.compile(r"(?<![-\w])opacity\s*:\s*0*(?:\.0*)?\s*(?:;|!|$)"), "opacity"),
    (re.compile(r"(?<![-\w])(?:left|top|right|bottom|text-indent|margin-left|margin-top)\s*:\s*-\d{3,}"), "off-screen"),
    (re.compile(r"(?<![-\w])font-size\s*:\s*0(?:px|em|rem|pt|%)?\s*(?:;|!|$)"), "zero-size"),
)
_ZERO_BOX = re.compile(r"(?<![-\w])(?:max-)?(?:width|height)\s*:\s*0(?:px|em|rem|%)?\s*(?:;|!|$)")
_OVERFLOW_HIDDEN = re.compile(r"overflow\s*:\s*hidden")
_COLOR = re.compile(r"(?<![-\w])color\s*:\s*([^;!]+)")
_BACKGROUND = re.compile(r"(?<![-\w])background(?:-color)?\s*:\s*([^;!\s]+)")
_VOID = frozenset("area base br col embed hr img input link meta param source track wbr".split())
_NO_TEXT = frozenset({"script", "style", "noscript", "template", "title", "head"})
_SKIP_FIELD = frozenset({"hidden", "submit", "button", "reset", "image"})
_CAPTCHA_SRC = re.compile(r"recaptcha|hcaptcha\.com|challenges\.cloudflare\.com/turnstile|friendlycaptcha", re.I)
_CAPTCHA_CLASS = re.compile(r"\b(?:g-recaptcha|h-captcha|cf-turnstile|frc-captcha)\b")


def _hidden_by(style: str) -> str | None:
    style = style.lower()
    for pattern, why in _HIDE_STYLE:
        if pattern.search(style):
            return why
    if _ZERO_BOX.search(style) and _OVERFLOW_HIDDEN.search(style):
        return "zero-size"
    return None


def _hidden_selectors(css: str) -> dict[str, str]:
    """Simple top-level ``.class``/``#id`` rules that hide; @media blocks are skipped."""

    css = re.sub(r"/\*.*?\*/", "", css, flags=re.S)
    out: dict[str, str] = {}
    depth, start, body = 0, 0, 0
    selector = ""
    for i, ch in enumerate(css):
        if ch == "{":
            if depth == 0:
                selector, body = css[start:i], i + 1
            depth += 1
        elif ch == "}" and depth:
            depth -= 1
            if depth == 0:
                why = None if "@" in selector else _hidden_by(css[body:i])
                for part in selector.split(",") if why else ():
                    simple = re.fullmatch(r"\s*([.#][\w-]+)\s*", part)
                    if simple:
                        out[simple.group(1)] = why
                start = i + 1
    return out


def _colour(value: str) -> str:
    value = value.strip().lower().replace(" ", "")
    if re.fullmatch(r"#[0-9a-f]{3}", value):
        value = "#" + "".join(ch * 2 for ch in value[1:])
    return {"white": "#ffffff", "black": "#000000"}.get(value, value)


class Page(HTMLParser):
    """One pass over a page's HTML: the facts the vakt compares, with source
    offsets so quotes are exact substrings of what was parsed."""

    def __init__(self, html: str, url: str) -> None:
        super().__init__(convert_charrefs=True)
        self.src = html
        self.base = url
        self.title: str | None = None
        self.meta_robots: str | None = None
        self.canonical: str | None = None
        self.generators: list[str] = []
        self.feeds: list[str] = []
        self.assets: list[tuple[str, str]] = []
        self.scripts: list[str] = []
        self.iframes: list[str] = []
        self.links: list[dict[str, Any]] = []
        self.forms: list[dict[str, Any]] = []
        self.text: list[str] = []
        self.hidden_text: list[str] = []
        self.spans: list[tuple[int, int]] = []
        self.page_captcha = False
        self._lines = [0] + [m.end() for m in re.finditer("\n", html)]
        self._stack: list[dict[str, Any]] = []
        self._hidden_sel: dict[str, str] = {}
        self._base_set = False
        self._title: list[str] | None = None
        self._title_at = 0
        self._style: list[str] | None = None
        self._script: int | None = None
        self._link: dict[str, Any] | None = None
        self._form: dict[str, Any] | None = None
        self._select: dict[str, Any] | None = None
        self._labels: list[dict[str, Any]] = []
        self._label_for: list[tuple[str, str]] = []
        self.feed(html)
        self.close()
        for field_id, text in self._label_for:
            for form in self.forms:
                for field in form["fields"]:
                    if field["id"] == field_id:
                        field["hint"] += " " + text

    def _pos(self) -> int:
        line, col = self.getpos()
        return self._lines[line - 1] + col

    def _abs(self, value: str | None) -> str | None:
        if value is None:
            return None
        url = _join(self.base, value)
        return url if url.lower().startswith(("http://", "https://")) else None

    def _rule_hidden(self, attrs: dict[str, str]) -> str | None:
        keys = ["." + c for c in attrs.get("class", "").split()]
        if attrs.get("id"):
            keys.append("#" + attrs["id"])
        return next((self._hidden_sel[k] for k in keys if k in self._hidden_sel), None)

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        a: dict[str, str] = {}
        for key, value in attrs:
            a.setdefault(key, value or "")
        start = self._pos()
        raw = self.get_starttag_text() or ""
        parent = self._stack[-1] if self._stack else {"why": None, "color": None, "bg": None}
        style = a.get("style", "").lower()
        fg_match, bg_match = _COLOR.search(style), _BACKGROUND.search(style)
        fg = _colour(fg_match.group(1)) if fg_match else parent["color"]
        bg = _colour(bg_match.group(1)) if bg_match else parent["bg"]
        why = (
            parent["why"]
            or ("display" if "hidden" in a else None)
            or _hidden_by(style)
            or self._rule_hidden(a)
            or ("same-colour" if fg and fg == bg else None)
        )
        if tag not in _VOID:
            self._stack.append({"tag": tag, "why": why, "color": fg, "bg": bg})

        src = a.get("src", "")
        if (
            (tag in ("script", "iframe") and _CAPTCHA_SRC.search(src))
            or "data-sitekey" in a
            or _CAPTCHA_CLASS.search(a.get("class", ""))
        ):
            if self._form is not None:
                self._form["captcha"] = True
            elif tag in ("script", "iframe"):
                self.page_captcha = True

        if tag == "base" and a.get("href") and not self._base_set:
            self.base = _join(self.base, a["href"]) or self.base
            self._base_set = True
        elif tag == "title" and self.title is None:
            self._title, self._title_at = [], start
        elif tag == "style":
            self._style = []
        elif tag == "script":
            url = self._abs(a.get("src"))
            if url:
                self.scripts.append(url)
                self.assets.append(("script src", url))
            self._script = start
        elif tag == "iframe":
            url = self._abs(a.get("src"))
            if url:
                self.iframes.append(url)
            self.spans.append((start, start + len(raw)))
        elif tag == "meta":
            name = a.get("name", "").lower()
            if name == "robots" and self.meta_robots is None:
                self.meta_robots = a.get("content", "")
                self.spans.append((start, start + len(raw)))
            elif name == "generator":
                self.generators.append(a.get("content", ""))
                self.spans.append((start, start + len(raw)))
        elif tag == "link":
            rel = a.get("rel", "").lower().split()
            url = self._abs(a.get("href"))
            if url and "canonical" in rel and self.canonical is None:
                self.canonical = url
                self.spans.append((start, start + len(raw)))
            if url and "alternate" in rel and a.get("type", "").lower() in (
                "application/rss+xml",
                "application/atom+xml",
            ):
                self.feeds.append(url)
            if url and "stylesheet" in rel:
                self.assets.append(("link href", url))
        elif tag == "a":
            url = self._abs(a.get("href"))
            self._link = None
            if url:
                self._link = {"href": url, "text": [], "why": why, "start": start, "end": start + len(raw)}
                self.links.append(self._link)
        elif tag == "form":
            self._form = {
                "index": len(self.forms),
                "action": self._abs(a.get("action", "")) or self.base,
                "method": (a.get("method") or "get").upper(),
                "fields": [],
                "captcha": False,
            }
            self.forms.append(self._form)
        elif tag in ("input", "textarea", "select") and self._form is not None:
            field = {
                "name": a.get("name", ""),
                "id": a.get("id", ""),
                "type": (a.get("type") or "text").lower() if tag == "input" else tag,
                "required": "required" in a or a.get("aria-required", "").lower() == "true",
                "hidden": bool(why),
                "options": 0,
                "hint": " ".join(
                    a.get(k, "") for k in ("name", "id", "placeholder", "autocomplete", "aria-label", "title")
                ).lower(),
            }
            self._form["fields"].append(field)
            for label in self._labels:
                label["fields"].append(field)
            if tag == "select":
                self._select = field
        elif tag == "option" and self._select is not None:
            self._select["options"] += 1
        elif tag == "label":
            self._labels.append({"for": a.get("for", ""), "text": [], "fields": []})

    def handle_endtag(self, tag: str) -> None:
        end = self.src.find(">", self._pos())
        end = len(self.src) if end < 0 else end + 1
        if tag == "a" and self._link is not None:
            self._link["end"] = end
            self._link = None
        elif tag == "script" and self._script is not None:
            self.spans.append((self._script, end))
            self._script = None
        elif tag == "title" and self._title is not None:
            self.title = " ".join("".join(self._title).split())
            self.spans.append((self._title_at, end))
            self._title = None
        elif tag == "style" and self._style is not None:
            self._hidden_sel.update(_hidden_selectors("".join(self._style)))
            self._style = None
        elif tag == "form":
            self._form = None
        elif tag == "select":
            self._select = None
        elif tag == "label" and self._labels:
            label = self._labels.pop()
            text = " ".join("".join(label["text"]).split()).lower()
            for field in label["fields"]:
                field["hint"] += " " + text
            if label["for"]:
                self._label_for.append((label["for"], text))
        for i in range(len(self._stack) - 1, -1, -1):
            if self._stack[i]["tag"] == tag:
                del self._stack[i:]
                break

    def handle_data(self, data: str) -> None:
        if self._style is not None:
            self._style.append(data)
            return
        if self._title is not None:
            self._title.append(data)
        if self._link is not None:
            self._link["text"].append(data)
        for label in self._labels:
            label["text"].append(data)
        if any(e["tag"] in _NO_TEXT for e in self._stack):
            return
        (self.hidden_text if self._stack and self._stack[-1]["why"] else self.text).append(data)


_SPAM_TERMS = (
    "viagra", "cialis", "levitra", "online pharmacy", "casino", "poker", "sportsbook",
    "free spins", "payday loan", "porn", "xxx", "escort", "adult dating", "replica watches",
    "nettcasino", "kasino", "gratisspinn", "spilleautomat", "forbrukslån", "smålån",
    "lån uten sikkerhet", "potensmiddel", "reseptfri", "porno", "eskorte",
)
_SPAM = [
    (term, re.compile(r"(?<!\w)" + re.escape(term) + r"(?:s|e|er|ene|tt)?(?!\w)", re.I))
    for term in _SPAM_TERMS
]


def spam_words(text: str) -> list[str]:
    return sorted(term for term, pattern in _SPAM if pattern.search(text))


def simhash(text: str) -> str:
    """64-bit simhash over word pairs; near-identical texts differ in few bits."""

    words = re.findall(r"\w+", text.lower())
    weights = [0] * 64
    for i in range(max(len(words) - 1, 1 if words else 0)):
        digest = hashlib.blake2b(" ".join(words[i : i + 2]).encode("utf-8"), digest_size=8).digest()
        value = int.from_bytes(digest, "big")
        for bit in range(64):
            weights[bit] += 1 if value >> bit & 1 else -1
    return f"{sum(1 << bit for bit in range(64) if weights[bit] > 0):016x}"


def _hosts(urls: list[str]) -> list[str]:
    return sorted({h for h in (urlsplit(u).hostname for u in urls) if h})


def page_facts(page: Page, url: str, hidden: list[dict[str, str]] | None = None) -> dict[str, Any]:
    """The snapshot fields of one parsed page. ``hidden`` replaces the
    parser's inline-style guess with the browser's computed one."""

    own = _site_hosts(urlsplit(url).hostname or "")
    outbound: list[dict[str, str]] = []
    internal: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()
    parsed_hidden: list[dict[str, str]] = []
    for link in page.links:
        text = " ".join("".join(link["text"]).split())[:200]
        if urlsplit(link["href"]).hostname in own:
            if len(internal) < 200 and (link["href"], text) not in seen:
                seen.add((link["href"], text))
                internal.append({"href": link["href"], "text": text})
            continue
        if (link["href"], text) not in seen:
            seen.add((link["href"], text))
            outbound.append({"href": link["href"], "text": text})
        if link["why"]:
            html = page.src[link["start"] : link["end"]][:300]
            parsed_hidden.append({"href": link["href"], "text": text, "why": link["why"], "html": html})
    hidden = parsed_hidden if hidden is None else hidden
    quotes: list[str] = []
    for start, end in sorted(page.spans):
        quotes.append(page.src[start:end][:300])
    quotes.extend(h["html"] for h in hidden)
    text = " ".join(" ".join(page.text).split())
    every_text = " ".join([text, " ".join(page.hidden_text), *(h["text"] for h in hidden)])
    return {
        "title": page.title,
        "metaRobots": page.meta_robots,
        "canonical": page.canonical,
        "scriptHosts": _hosts(page.scripts),
        "iframeHosts": _hosts(page.iframes),
        "outboundLinks": outbound,
        "internalLinks": internal,
        "hiddenLinks": [{"href": h["href"], "text": h["text"], "why": h["why"]} for h in hidden],
        "spamWords": spam_words(every_text),
        "textFingerprint": simhash(text),
        "textSample": text[:2000],
        "quotables": list(dict.fromkeys(q for q in quotes if q))[:200],
        "forms": [
            {
                "index": form["index"],
                "action": form["action"],
                "method": form["method"],
                "fields": [
                    {"name": f["name"] or f["id"], "type": f["type"], "required": f["required"]}
                    for f in form["fields"]
                    if f["type"] not in _SKIP_FIELD
                ],
                "captcha": form["captcha"] or page.page_captcha,
            }
            for form in page.forms
        ],
    }


def _snapshot_base(url: str, final: str, status: int | None, stopped: bool, error: Any) -> dict[str, Any]:
    return {
        "url": url,
        "finalUrl": final,
        "status": status,
        **page_facts(Page("", final), final),
        "screenshotPng": None,
        "stoppedOutOfScope": stopped,
        "error": error,
    }


# ---------------------------------------------------------------------------
# Software, RDAP and certificates
# ---------------------------------------------------------------------------

_GENERATOR = re.compile(r"^\s*(.+?)\s+(?:v(?:er(?:sion)?)?[\s:.]*)?(\d+(?:\.\d+)*)")
_WP_ASSET = re.compile(r"/wp-content/(plugins|themes)/([A-Za-z0-9_-]+)/")
_VERSION = re.compile(r"\d+(?:\.\d+)+")
_CMS = {"wordpress": "WordPress", "joomla!": "Joomla", "joomla": "Joomla", "drupal": "Drupal", "typo3": "TYPO3", "ghost": "Ghost"}
_FEED_GENERATOR = re.compile(
    r"<generator[^>]*>\s*https?://wordpress\.org/\?v=(\d+(?:\.\d+)+)\s*</generator>"
    r"|<generator[^>]*\bversion=\"(\d+(?:\.\d+)+)\"[^>]*>\s*WordPress\s*</generator>",
    re.I,
)


def software_from_page(page: Page) -> list[dict[str, Any]]:
    """CMS, plugin and theme versions the page itself shows."""

    items: list[dict[str, Any]] = []
    for content in page.generators:
        found = _GENERATOR.match(content)
        if found:
            name = found.group(1).strip()
            cms = _CMS.get(name.lower())
            items.append({
                "kind": "cms" if cms else "plugin",
                "name": cms or name[:100],
                "version": found.group(2),
                "where": f"meta generator: {content}"[:300],
            })
    for where, url in page.assets:
        parts = urlsplit(url)
        asset = _WP_ASSET.search(parts.path)
        version = parse_qs(parts.query).get("ver", [""])[0]
        if asset and _VERSION.fullmatch(version):
            items.append({
                "kind": "plugin" if asset.group(1).lower() == "plugins" else "theme",
                "name": asset.group(2).lower(),
                "version": version,
                "where": f"{where} {url}"[:300],
            })
    unique: dict[tuple[str, str, str], dict[str, Any]] = {}
    for item in items:
        unique.setdefault((item["kind"], item["name"], item["version"]), item)
    return list(unique.values())


def wordpress_from_feed(body: str) -> str | None:
    found = _FEED_GENERATOR.search(body or "")
    return (found.group(1) or found.group(2)) if found else None


def _zulu(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _iso(value: Any) -> str | None:
    try:
        dt = datetime.fromisoformat(str(value).strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    return _zulu(dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc))


def rdap_facts(doc: Any) -> tuple[str | None, str | None]:
    """Registrar name and expiry (ISO, UTC) from an RDAP domain answer."""

    if not isinstance(doc, dict):
        return None, None
    registrar = expires = None
    for entity in doc.get("entities") or []:
        if isinstance(entity, dict) and "registrar" in (entity.get("roles") or []):
            vcard = entity.get("vcardArray")
            props = vcard[1] if isinstance(vcard, list) and len(vcard) > 1 and isinstance(vcard[1], list) else []
            names = [p[3] for p in props if isinstance(p, list) and len(p) > 3 and p[0] == "fn" and isinstance(p[3], str)]
            registrar = (names[0].strip() if names and names[0].strip() else None) or entity.get("handle")
            break
    for event in doc.get("events") or []:
        if isinstance(event, dict) and event.get("eventAction") == "expiration":
            expires = _iso(event.get("eventDate"))
    return (str(registrar)[:200] if registrar else None), expires


def _name_matches(pattern: str, host: str) -> bool:
    pattern, host = pattern.lower().rstrip("."), host.lower()
    if pattern.startswith("*."):
        return host.count(".") == pattern.count(".") and host.endswith(pattern[1:])
    return pattern == host


def cert_facts(der: bytes, host: str, now: datetime | None = None) -> dict[str, Any]:
    cert = x509.load_der_x509_certificate(der)
    try:
        names = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(
            x509.DNSName
        )
    except x509.ExtensionNotFound:
        names = [str(a.value) for a in cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)]
    not_after = cert.not_valid_after_utc
    return {
        "subject": cert.subject.rfc4514_string(),
        "names": list(names),
        "issuer": cert.issuer.rfc4514_string(),
        "notBefore": _zulu(cert.not_valid_before_utc),
        "notAfter": _zulu(not_after),
        "daysLeft": (not_after - (now or datetime.now(timezone.utc))).days,
        "nameMatches": any(_name_matches(n, host) for n in names),
    }


# ---------------------------------------------------------------------------
# Forms
# ---------------------------------------------------------------------------

_ROLES = (
    ("payment", re.compile(r"\bcc-|card|kredittkort|kortnummer|cvc|cvv|iban|kontonummer|expir")),
    ("email", re.compile(r"e-?mail|e-?post")),
    ("phone", re.compile(r"phone|tele|tlf|mobil|\btel\b")),
    ("first", re.compile(r"first|fornavn|given")),
    ("last", re.compile(r"last|etternavn|family|surname")),
    ("name", re.compile(r"name|navn")),
    ("subject", re.compile(r"subject|emne|tittel|topic")),
    ("message", re.compile(r"message|melding|kommentar|comment|beskjed|henvendelse|sp[øo]rsm[åa]l|question|inquiry|enquiry")),
)
_TYPE_ROLES = {"email": "email", "tel": "phone", "password": "password", "textarea": "message"}
_TEXTLIKE = frozenset({"text", "email", "textarea", "search"})
_ERROR_TEXT = re.compile(
    r"\b(?:feil|error|ugyldig|invalid|påkrevd|required|mislyktes|failed|kunne ikke|could not"
    r"|ikke sendt|not sent|prøv igjen|try again)\b",
    re.I,
)
_SUCCESS_TEXT = re.compile(r"\b(?:takk|thank|thanks|sendt|sent|mottatt|received|success|vellykket)\b", re.I)


def _label(field: dict[str, Any]) -> str:
    return field["name"] or field["id"] or field["type"]


def plan_form(form: dict[str, Any], identity: dict[str, str]) -> tuple[str | None, str, list[tuple[dict[str, Any], str, str]]]:
    """What to put in each field, or why the form must not be sent.

    Returns (outcome, reason, steps); outcome is None when the steps are safe.
    """

    first, _, last = identity["name"].partition(" ")
    values = {
        "email": identity["email"],
        "first": first,
        "last": last or first,
        "name": identity["name"],
        "subject": identity["message"][:60],
        "message": identity["message"],
    }
    steps: list[tuple[dict[str, Any], str, str]] = []
    checked: set[str] = set()
    for field in form["fields"]:
        kind = field["type"]
        if kind in _SKIP_FIELD:
            continue
        role = _TYPE_ROLES.get(kind) or next((r for r, rx in _ROLES if rx.search(field["hint"])), None)
        if role in ("password", "payment"):
            return "unsafe_fields", f"the form has a {role} field ({_label(field)})", []
        if kind == "file" or role == "phone":
            if field["required"]:
                what = "file upload" if kind == "file" else "phone"
                return "unsafe_fields", f"required {what} field ({_label(field)})", []
            continue
        if field["hidden"] and not field["required"]:
            continue  # honeypots
        if kind in ("checkbox", "radio"):
            if field["required"] and _label(field) not in checked:
                checked.add(_label(field))
                steps.append((field, "check", ""))
            continue
        if kind == "select":
            if field["required"]:
                steps.append((field, "select", ""))
            continue
        value = values.get(role or "") if kind in _TEXTLIKE else None
        if value is None:
            if field["required"]:
                return "unsafe_fields", f"required field ({_label(field)}) has no safe test value", []
            continue
        steps.append((field, "fill", value))
    return None, "", steps


def judge_submit(
    before_url: str,
    after_url: str,
    before_text: str,
    after_text: str,
    form_visible: bool,
    invalid_fields: int,
) -> tuple[str, str, str | None]:
    """The form's own success state: (outcome, reason, successSignal)."""

    seen = {line.strip() for line in before_text.splitlines()}
    new = [line.strip() for line in after_text.splitlines() if line.strip() and line.strip() not in seen]
    error = next((line for line in new if _ERROR_TEXT.search(line)), None)
    if error or invalid_fields:
        return "failed", f"error after sending: {error[:150]}" if error else "fields marked invalid after sending", None
    if _no_fragment(after_url) != _no_fragment(before_url):
        return "ok", "redirected after sending", "redirect"
    if not form_visible:
        return "ok", "the form was replaced after sending", "replaced"
    done = next((line for line in new if _SUCCESS_TEXT.search(line)), None)
    if done:
        return "ok", f"success text: {done[:150]}", "text"
    return "failed", "no success state after sending", None


def _field_selector(field: dict[str, Any]) -> str:
    attr, value = ("name", field["name"]) if field["name"] else ("id", field["id"])
    return f'[{attr}="' + value.replace("\\", "\\\\").replace('"', '\\"') + '"]'


# ---------------------------------------------------------------------------
# Browser
# ---------------------------------------------------------------------------

_HIDDEN_LINKS_JS = """
(own) => {
  const site = new Set(own);
  const background = (el) => {
    for (; el; el = el.parentElement) {
      const c = getComputedStyle(el).backgroundColor;
      if (c && c !== 'transparent' && !/rgba\\(.*,\\s*0\\)$/.test(c)) return c;
    }
    return 'rgb(255, 255, 255)';
  };
  const sized = (el) => {
    const r = el.getBoundingClientRect();
    return r.width >= 1 && r.height >= 1;
  };
  const out = [];
  for (const a of document.querySelectorAll('a[href]')) {
    let u;
    try { u = new URL(a.href); } catch (e) { continue; }
    if (!/^https?:$/.test(u.protocol) || site.has(u.hostname)) continue;
    let why = null;
    for (let el = a; el && !why; el = el.parentElement) {
      const s = getComputedStyle(el);
      if (s.display === 'none') why = 'display';
      else if (s.visibility === 'hidden' || s.visibility === 'collapse') why = 'visibility';
      else if (parseFloat(s.opacity) === 0) why = 'opacity';
    }
    const r = a.getBoundingClientRect();
    if (!why && !sized(a) && ![...a.querySelectorAll('*')].some(sized)) why = 'zero-size';
    if (!why && (r.right <= 0 || r.bottom <= 0)) why = 'off-screen';
    if (!why && getComputedStyle(a).color === background(a)) why = 'same-colour';
    if (why) out.push({href: a.href, text: (a.textContent || '').trim().replace(/\\s+/g, ' ').slice(0, 200),
                       why, html: a.outerHTML.slice(0, 300)});
  }
  return out;
}
"""
_CHECK_JS = "el => { if (!el.checked) el.click(); }"
_CLICK_JS = "el => el.click()"
_BROWSER_ERRORS = (
    ("ERR_NAME_NOT_RESOLVED", "dns"),
    ("ERR_NAME_RESOLUTION_FAILED", "dns"),
    ("ERR_CERT", "tls"),
    ("ERR_SSL", "tls"),
    ("Timeout", "timeout"),
    ("ERR_TIMED_OUT", "timeout"),
    ("ERR_CONNECTION_RESET", "reset"),
    ("ERR_CONNECTION_CLOSED", "reset"),
    ("ERR_EMPTY_RESPONSE", "reset"),
)


def _browser_error(message: str) -> dict[str, str]:
    code = next((c for key, c in _BROWSER_ERRORS if key in message), "connect")
    return {"code": code, "message": (message.splitlines() or ["navigation failed"])[0][:200]}


def _inner_text(page: Any) -> str:
    from playwright.sync_api import Error as BrowserError

    try:
        return page.evaluate("() => document.body ? document.body.innerText : ''")
    except BrowserError:
        return ""


def _copy(src: socket.socket, dst: socket.socket) -> None:
    try:
        while data := src.recv(65536):
            dst.sendall(data)
    except OSError:
        pass
    finally:
        for sock in (src, dst):  # wakes the other direction
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass


class _Proxy:
    """Forward proxy for one browser run.

    Playwright's routing never sees redirect hops, so Chromium sends all its
    traffic here: each request, redirect hops included, is checked by
    ``allow`` and connected to the address that check resolved.
    """

    def __init__(self, allow: Callable[[str, int], list[str]]) -> None:
        self._allow = allow
        self._server = socket.create_server(("127.0.0.1", 0))
        self.port = self._server.getsockname()[1]
        threading.Thread(target=self._serve, daemon=True).start()

    def close(self) -> None:
        self._server.close()

    def _serve(self) -> None:
        while True:
            try:
                client, _addr = self._server.accept()
            except OSError:
                return
            threading.Thread(target=self._handle, args=(client,), daemon=True).start()

    def _handle(self, client: socket.socket) -> None:
        upstream: socket.socket | None = None
        try:
            client.settimeout(RENDER_CAP_S)
            data = b""
            while b"\r\n\r\n" not in data:
                chunk = client.recv(65536)
                if not chunk or len(data) > 65536:
                    return
                data += chunk
            head, _, rest = data.partition(b"\r\n\r\n")
            lines = head.decode("latin-1").split("\r\n")
            method, target, version = lines[0].split(" ", 2)
            if method == "CONNECT":
                host, _, port_text = target.rpartition(":")
                host, port = host.strip("[]").lower(), int(port_text)
            else:
                scheme, host, port, path = _split_url(target)
                if scheme != "http":
                    raise invalid("a proxied plain request must be http")
            upstream = _connect_any(self._allow(host, port), port)
            if method == "CONNECT":
                client.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                upstream.sendall(rest)
                other = threading.Thread(target=_copy, args=(client, upstream), daemon=True)
                other.start()
                _copy(upstream, client)
                other.join(RENDER_CAP_S)
                return
            # One request per connection, so a reused browser connection cannot reach an unchecked host.
            # shortcut: chunked request bodies are not forwarded; browsers send form posts with a length.
            hop = {"connection", "proxy-connection", "keep-alive", "proxy-authorization"}
            headers = [line for line in lines[1:] if line.split(":", 1)[0].strip().lower() not in hop]
            length = next((int(line.split(":", 1)[1]) for line in headers if line.lower().startswith("content-length:")), 0)
            body = rest
            while len(body) < length and (chunk := client.recv(65536)):
                body += chunk
            upstream.sendall(
                f"{method} {path} {version}\r\n".encode("latin-1")
                + "\r\n".join([*headers, "Connection: close"]).encode("latin-1")
                + b"\r\n\r\n"
                + body[:length]
            )
            _copy(upstream, client)
        except (RunnerError, _NetError):
            try:
                client.sendall(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            except OSError:
                pass
        except (OSError, ValueError):
            pass
        finally:
            client.close()
            if upstream is not None:
                upstream.close()


# ---------------------------------------------------------------------------
# Runner
# ---------------------------------------------------------------------------


class WebRunner:
    def __init__(self, config: Config) -> None:
        self.config = config
        self.scopes = ScopeStore(config.scope_dir, config.scope_key)
        self.gate = HostGate()
        self._browsers = threading.Semaphore(2)  # each Chromium takes hundreds of MB
        self._log_dir = config.artifact_root / "requests"
        self._cache: dict[str, tuple[float, Any]] = {}
        self._rdap_hosts: set[str] = set()

    # -- entry point ---------------------------------------------------------

    def call(self, tool: str, args: Any, *, screenshot_ok: bool = False) -> dict[str, Any]:
        """Validate, check the scope, run one tool, and wrap the answer."""

        ref = str(args.get("scope", ""))[:64] if isinstance(args, dict) else ""
        model = _INPUTS.get(tool)
        if model is None:
            return answer(tool, ref, error=("unknown_tool", f"no tool named {tool[:64]}"))
        try:
            req = model.model_validate(args)
        except ValidationError as exc:
            fields = sorted({str((e.get("loc") or ("argument",))[0]) for e in exc.errors()})
            return answer(tool, ref, error=("invalid_argument", "invalid tool arguments: " + ", ".join(fields)))
        if isinstance(req, SnapshotIn) and not screenshot_ok:
            req.screenshot = False
        try:
            authz = ScopeAuthorizer(
                self.scopes.load(int(req.scope) if req.scope.isdigit() else req.scope),
                resolver=_resolve,
            )
            result = getattr(self, tool)(req, authz)
        except RunnerError as exc:
            audit.audit("warn", scope=req.scope, tool=tool, decision="deny", code=exc.code, message=exc.message[:500])
            code = "out_of_scope" if exc.code == SCOPE_DENIED else exc.code.lower()
            return answer(tool, req.scope, error=(code, exc.message))
        except Exception as exc:  # noqa: BLE001
            audit.audit("error", scope=req.scope, tool=tool, decision="error", error=exc.__class__.__name__)
            return answer(tool, req.scope, error=("internal", "unexpected runner error"))
        return answer(tool, req.scope, result=result)

    # -- scope and transport -------------------------------------------------

    def _pin(self, authz: ScopeAuthorizer | None, host: str, port: int) -> list[str]:
        """Authorize host:port and return the addresses to connect to.

        ``authz`` None means one of the fixed lookup hosts, never a target.
        """

        if authz is None:
            if host not in FIXED_HOSTS and host not in self._rdap_hosts:
                raise RunnerError(SCOPE_DENIED, f"{host} is neither in scope nor a fixed lookup host")
            return _public_ips(host)
        ips = list(authz.authorize_target(host).resolved_ips)
        authz.check_port(port)
        scope = authz.scope
        for raw in ips:
            ip = ipaddress.ip_address(raw)
            if scope.site_id and ip in authz.protected_ips:
                # A task scope may list these exactly (net runner rule); a site scope never reaches them.
                raise RunnerError(SCOPE_DENIED, f"{host} resolves to the runner's own address or gateway")
            listed = ip in scope.ips_set or any(ip.version == n.version and ip in n for n in scope.nets)
            if not (_public(ip) or listed):
                raise RunnerError(SCOPE_DENIED, f"{host} resolves to {ip}, which is not a public address")
        return ips

    @staticmethod
    def _in_scope(authz: ScopeAuthorizer, host: str) -> bool:
        """Scope membership by name (no DNS), or of an IP literal."""

        try:
            try:
                ipaddress.ip_address(host)
            except ValueError:
                authz.check_domain(host)
            else:
                authz.authorize_ip(host)
            return True
        except RunnerError:
            return False

    def _browser_allow(self, authz: ScopeAuthorizer, asked_for: set[str], host: str, port: int) -> list[str]:
        """Where the browser's proxy may connect: scoped hosts by the scope's
        rules, other hosts only if the page asked for them and they are public."""

        if self._in_scope(authz, host):
            return self._pin(authz, host, port)
        if host in asked_for:
            return _public_ips(host)
        raise RunnerError(SCOPE_DENIED, f"{host} is outside the scope and was not requested by the page")

    def _log(self, scope: str, method: str, url: str, status: int | None, error: str | None) -> None:
        audit.request(self._log_dir, scope=scope, method=method, url=url[:2000], status=status, error=error)

    def _send(
        self,
        scope: str,
        url: str,
        parts: tuple[str, str, int, str],
        ips: list[str],
        ua: str,
        accept: str,
        max_body: int,
        hold: bool,
    ) -> tuple[int, dict[str, str], bytes, bool]:
        scheme, host, port, target = parts
        status: int | None = None
        code: str | None = None
        with self.gate.slot(_site_key(host) if hold else None):
            self.gate.pace(host)
            conn = (_PinnedHTTPS if scheme == "https" else _PinnedHTTP)(host, port, ips)
            try:
                conn.request(
                    "GET",
                    target,
                    headers={
                        "User-Agent": ua,
                        "Accept": accept,
                        "Accept-Encoding": "identity",
                        "Accept-Language": "nb-NO,nb;q=0.9,no;q=0.8,en;q=0.7",
                        "Connection": "close",
                    },
                )
                resp = conn.getresponse()
                status = resp.status
                headers: dict[str, str] = {}
                for name, value in resp.getheaders():
                    key = name.lower()
                    headers[key] = f"{headers[key]}, {value}" if key in headers else value
                raw = resp.read(max_body + 1)
            except Exception as exc:  # noqa: BLE001
                err = _classify(exc)
                code = err.code
                raise err from exc
            finally:
                conn.close()
                self._log(scope, "GET", url, status, code)
        return resp.status, headers, raw[:max_body], len(raw) > max_body

    def _fetch(
        self,
        scope: str,
        authz: ScopeAuthorizer | None,
        url: str,
        *,
        ua: str,
        max_redirects: int = 5,
        max_body: int = BODY_LIMIT,
        accept: str = HTML_ACCEPT,
    ) -> dict[str, Any]:
        """GET url and follow redirects while they stay in scope.

        ``authz`` None: a fixed lookup host over https, redirects not followed.
        """

        started = time.monotonic()
        out: dict[str, Any] = {
            "url": url,
            "finalUrl": url,
            "status": None,
            "headers": {},
            "timingMs": 0,
            "body": "",
            "bodyTruncated": False,
            "redirects": [],
            "stoppedOutOfScope": False,
            "error": None,
        }
        current = url
        try:
            while True:
                try:
                    parts = _split_url(current)
                    if authz is None and parts[0] != "https":
                        raise RunnerError(SCOPE_DENIED, "lookup hosts are reached over https only")
                    ips = self._pin(authz, parts[1], parts[2])
                except RunnerError:
                    if not out["redirects"]:
                        raise
                    out["stoppedOutOfScope"] = True
                    break
                out["finalUrl"] = current
                status, headers, raw, truncated = self._send(
                    scope, current, parts, ips, ua, accept, max_body, hold=authz is not None
                )
                out["status"], out["headers"] = status, headers
                location = headers.get("location", "").strip()
                if status in _REDIRECTS and location and authz is not None and len(out["redirects"]) < max_redirects:
                    nxt = _join(current, location)
                    out["redirects"].append({"url": current, "status": status, "location": nxt})
                    current = nxt
                    continue
                out["body"] = _decode(raw, headers.get("content-type", ""))
                out["bodyTruncated"] = truncated
                break
        except _NetError as exc:
            out["finalUrl"] = current
            out["error"] = exc.as_dict()
        out["timingMs"] = round((time.monotonic() - started) * 1000)
        return out

    def _cached(self, key: str, load: Callable[[], Any]) -> Any:
        hit = self._cache.get(key)
        if hit and hit[0] > time.monotonic():
            return hit[1]
        value = load()
        self._cache[key] = (time.monotonic() + CACHE_S, value)
        return value

    def _render(
        self,
        scope: str,
        authz: ScopeAuthorizer,
        url: str,
        work: Callable[[Any, dict[str, Any], dict[str, str] | None], dict[str, Any]],
    ) -> dict[str, Any]:
        """Open url in headless Chromium and hand the page to ``work``.

        Top-level navigation must stay in scope. Other requests may go to a
        public host the page itself asked for, as a visitor's browser would.
        Every connection goes through ``_Proxy``, which resolves, checks and
        pins it, so redirect hops and DNS rebinding cannot reach other addresses.
        """

        from playwright.sync_api import Error as BrowserError
        from playwright.sync_api import TimeoutError as BrowserTimeout
        from playwright.sync_api import sync_playwright

        _scheme, host, port, _target = _split_url(url)
        state: dict[str, Any] = {
            "status": None, "stopped": None, "failed": False, "last": url,
            "scripts": set(), "frames": set(), "blocked": [],
        }
        try:
            self._pin(authz, host, port)
        except _NetError as exc:
            state["failed"] = True
            return work(None, state, exc.as_dict())
        asked_for: set[str] = set()

        def allow(h: str, p: int) -> list[str]:
            try:
                return self._browser_allow(authz, asked_for, h, p)
            except (RunnerError, _NetError):
                port_part = "" if p in (80, 443) else f":{p}"
                state["blocked"].append(f"{'https' if p == 443 else 'http'}://{h}{port_part}/")
                raise

        def route(handle: Any) -> None:
            request = handle.request
            try:
                _s, h, _p, _t = _split_url(request.url)
            except RunnerError:
                handle.continue_()  # data:, blob: and the like never leave the browser
                return
            if request.is_navigation_request() and request.frame.parent_frame is None:
                if not self._in_scope(authz, h):
                    state["stopped"] = request.url
                    handle.abort("blockedbyclient")
                    return
                state["last"] = request.url
                self.gate.pace(h)
            else:
                asked_for.add(h)
                if request.resource_type == "script":
                    state["scripts"].add(h)
                elif request.resource_type == "document":
                    state["frames"].add(h)
            handle.continue_()

        proxy = _Proxy(allow)
        with self._browsers, self.gate.slot(_site_key(host)), sync_playwright() as pw:
            browser = pw.chromium.launch(
                # <-loopback>: Chromium would otherwise send loopback addresses around the proxy.
                proxy={"server": f"http://127.0.0.1:{proxy.port}", "bypass": "<-loopback>"},
                args=[
                    "--disable-dev-shm-usage",
                    "--disable-quic",
                    "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
                ],
            )
            try:
                context = browser.new_context(
                    user_agent=self.config.user_agent,
                    service_workers="block",
                    viewport={"width": 1366, "height": 900},
                    accept_downloads=False,
                )
                context.route("**/*", route)
                context.on("response", lambda r: self._log(scope, r.request.method, r.url, r.status, None))
                context.on("requestfailed", lambda r: self._log(scope, r.method, r.url, None, (r.failure or "failed")[:80]))
                page = context.new_page()
                deadline = time.monotonic() + RENDER_CAP_S
                error = None
                try:
                    response = page.goto(url, wait_until="domcontentloaded", timeout=RENDER_CAP_S * 1000)
                    state["status"] = response.status if response else None
                    try:
                        page.wait_for_load_state("networkidle", timeout=max(1.0, deadline - time.monotonic()) * 1000)
                    except BrowserTimeout:
                        pass
                    if not self._in_scope(authz, urlsplit(page.url).hostname or ""):
                        state["stopped"], state["failed"] = page.url, True  # a redirect hop left the scope
                except BrowserError as exc:
                    state["failed"] = True
                    state["stopped"] = state["stopped"] or (state["blocked"] or [None])[-1]
                    error = None if state["stopped"] else _browser_error(str(exc))
                return work(page, state, error)
            finally:
                browser.close()
                proxy.close()

    # -- tools ---------------------------------------------------------------

    def http_get(self, req: HttpGetIn, authz: ScopeAuthorizer) -> dict[str, Any]:
        ua = CRAWLER_UA if req.as_ == "crawler" else self.config.user_agent
        return self._fetch(req.scope, authz, req.url, ua=ua, max_redirects=req.maxRedirects)

    def tls_info(self, req: TlsIn, authz: ScopeAuthorizer) -> dict[str, Any]:
        try:
            host = req.host.strip().rstrip(".").lower().encode("idna").decode("ascii")
        except UnicodeError as exc:
            raise invalid("host is not a valid host name") from exc
        out: dict[str, Any] = dict.fromkeys(
            ("subject", "names", "issuer", "notBefore", "notAfter", "daysLeft", "chainValid", "nameMatches", "error")
        )
        out["names"] = []
        try:
            ips = self._pin(authz, host, req.port)
            der, chain_valid = self._handshake(req.scope, host, req.port, ips)
        except _NetError as exc:
            out["error"] = exc.as_dict()
            return out
        out.update(cert_facts(der, host), chainValid=chain_valid)
        return out

    def _handshake(self, scope: str, host: str, port: int, ips: list[str]) -> tuple[bytes, bool]:
        """The server's certificate, and whether its chain verifies."""

        with self.gate.slot(_site_key(host)):
            for verify in (True, False):
                self.gate.pace(host)
                ctx = ssl.create_default_context()
                ctx.check_hostname = False  # the name is checked against the certificate's names below
                if not verify:
                    # Only to read a certificate whose chain failed, so it can be reported; nothing is sent.
                    ctx.verify_mode = ssl.CERT_NONE
                code = None
                try:
                    with _connect_any(ips, port) as raw, ctx.wrap_socket(raw, server_hostname=host) as tls:
                        der = tls.getpeercert(binary_form=True)
                    if not der:
                        code = "tls"
                        raise _NetError("tls", "the server sent no certificate")
                    return der, verify
                except ssl.SSLCertVerificationError:
                    code = "unverified"
                except _NetError:
                    raise
                except Exception as exc:  # noqa: BLE001
                    err = _classify(exc)
                    code = err.code
                    raise err from exc
                finally:
                    self._log(scope, "TLS", f"tls://{host}:{port}", None, code)
        raise _NetError("tls", "no certificate could be read")

    def dns_lookup(self, req: DnsIn, authz: ScopeAuthorizer) -> dict[str, Any]:
        name = authz.check_domain(req.name)
        out: dict[str, Any] = {rtype: [] for rtype in _DNS_TYPES}
        out["error"] = None
        for rtype in _DNS_TYPES:
            code = None
            missing = False
            try:
                out[rtype] = [_rdata_text(rtype, r) for r in _dns_query(name, rtype)]
            except dns.resolver.NoAnswer:
                pass
            except dns.resolver.NXDOMAIN:
                code, missing = "dns", True
                out["error"] = {"code": "dns", "message": f"{name} does not exist"}
            except dns.exception.Timeout:
                code = "timeout"
                out["error"] = {"code": "timeout", "message": f"the {rtype} lookup timed out"}
            except dns.exception.DNSException as exc:
                code = "dns"
                out["error"] = {"code": "dns", "message": f"the {rtype} lookup failed ({exc.__class__.__name__})"}
            finally:
                self._log(req.scope, "DNS", f"dns:{name}?type={rtype}", None, code)
            if missing:
                break
        return out

    def rdap_domain(self, req: RdapIn, authz: ScopeAuthorizer) -> dict[str, Any]:
        # The lookup goes to the registry, never to the site, so the registrable parent of a scoped host is allowed.
        domain = scope_mod.normalize_domain(req.domain)
        parent = "." in domain and any(h.endswith("." + domain) for h in authz.scope.domains if not h.startswith("*."))
        if not parent:
            domain = authz.check_domain(req.domain)
        out: dict[str, Any] = {"registrar": None, "expires": None, "source": None, "error": None}
        try:
            services = self._cached(IANA_BOOTSTRAP, lambda: self._bootstrap(req.scope))
        except _NetError as exc:
            out["error"] = exc.as_dict()
            return out
        labels = domain.split(".")
        base = next((services[s] for s in (".".join(labels[i:]) for i in range(len(labels))) if s in services), None)
        if base is None:
            return out  # the registry has no RDAP service
        out["source"] = base.rstrip("/") + "/domain/" + domain
        r = self._fetch(req.scope, None, out["source"], ua=self.config.user_agent, max_redirects=0,
                        max_body=PARSE_LIMIT, accept=JSON_ACCEPT)
        out["error"] = r["error"]
        if r["status"] == 200:
            out["registrar"], out["expires"] = rdap_facts(_json(r["body"]))
        return out

    def _bootstrap(self, scope: str) -> dict[str, str]:
        r = self._fetch(scope, None, IANA_BOOTSTRAP, ua=self.config.user_agent, max_redirects=0,
                        max_body=PARSE_LIMIT, accept=JSON_ACCEPT)
        if r["error"]:
            raise _NetError(r["error"]["code"], "RDAP bootstrap: " + r["error"]["message"])
        doc = _json(r["body"]) if r["status"] == 200 else None
        services: dict[str, str] = {}
        for entry in doc.get("services", []) if isinstance(doc, dict) else []:
            if not (isinstance(entry, list) and len(entry) == 2 and isinstance(entry[1], list)):
                continue
            urls = [u for u in entry[1] if isinstance(u, str) and u.startswith("https://")]
            if urls and isinstance(entry[0], list):
                self._rdap_hosts.add((urlsplit(urls[0]).hostname or "").lower())
                services.update({tld.lower(): urls[0] for tld in entry[0] if isinstance(tld, str)})
        if not services:
            raise _NetError("connect", f"RDAP bootstrap answered {r['status']} without services")
        return services

    def page_snapshot(self, req: SnapshotIn, authz: ScopeAuthorizer) -> dict[str, Any]:
        if req.as_ == "crawler":
            r = self._fetch(req.scope, authz, req.url, ua=CRAWLER_UA, max_body=PARSE_LIMIT)
            out = _snapshot_base(req.url, r["finalUrl"], r["status"], r["stoppedOutOfScope"], r["error"])
            if r["body"] and "html" in r["headers"].get("content-type", "html"):
                out.update(page_facts(Page(r["body"], r["finalUrl"]), r["finalUrl"]))
            return out

        def work(page: Any, state: dict[str, Any], error: dict[str, str] | None) -> dict[str, Any]:
            if state["failed"]:
                return _snapshot_base(req.url, state["last"], None, bool(state["stopped"]), error)
            final = page.url
            hidden = page.evaluate(_HIDDEN_LINKS_JS, sorted(_site_hosts(urlsplit(final).hostname or "")))
            out = _snapshot_base(req.url, final, state["status"], bool(state["stopped"]), None)
            out.update(page_facts(Page(page.content()[:PARSE_LIMIT], final), final, hidden=hidden))
            out["scriptHosts"] = sorted(set(out["scriptHosts"]) | state["scripts"])
            out["iframeHosts"] = sorted(set(out["iframeHosts"]) | state["frames"])
            if req.screenshot:
                out["screenshotPng"] = base64.b64encode(page.screenshot(type="png")).decode("ascii")
            return out

        return self._render(req.scope, authz, req.url, work)

    def crawl_links(self, req: CrawlIn, authz: ScopeAuthorizer) -> dict[str, Any]:
        start = _no_fragment(req.startUrl.strip())
        own = {h for h in _site_hosts(_split_url(start)[1]) if self._in_scope(authz, h)}
        robots: dict[tuple[str, str, int], RobotFileParser] = {}
        queue: deque[tuple[str, str | None]] = deque([(start, None)])
        seen = {start}
        pages = skipped = 0
        broken: list[dict[str, Any]] = []
        error = None
        while queue and pages < req.maxPages:
            url, origin = queue.popleft()
            try:
                scheme, host, port, _target = _split_url(url)
                key = (scheme, host, port)
                if key not in robots:
                    robots[key], robots_error = self._robots(req.scope, authz, f"{scheme}://{host}:{port}/robots.txt")
                    error = error or robots_error
                if not robots[key].can_fetch(ROBOTS_AGENT, url):
                    skipped += 1
                    continue
                r = self._fetch(req.scope, authz, url, ua=self.config.user_agent, max_body=PARSE_LIMIT)
            except RunnerError:
                if origin is None:
                    raise
                continue
            pages += 1
            status = r["status"]
            if status is not None and (status in (404, 410) or status >= 500):
                broken.append({"from": origin, "to": url, "status": status})
            seen.add(r["finalUrl"])
            if r["error"] or r["stoppedOutOfScope"] or status is None or status >= 400:
                continue
            if "html" not in r["headers"].get("content-type", "html") or urlsplit(r["finalUrl"]).hostname not in own:
                continue
            for link in Page(r["body"], r["finalUrl"]).links:
                nxt = _no_fragment(link["href"])
                if urlsplit(nxt).hostname in own and nxt not in seen:
                    seen.add(nxt)
                    queue.append((nxt, r["finalUrl"]))
        return {"pages": pages, "broken": broken, "skippedByRobots": skipped, "truncated": bool(queue), "error": error}

    def _robots(self, scope: str, authz: ScopeAuthorizer, url: str) -> tuple[RobotFileParser, dict[str, str] | None]:
        parser = RobotFileParser(url)
        r = self._fetch(scope, authz, url, ua=self.config.user_agent, max_body=512 * 1024)
        status = r["status"]
        if status is not None and 200 <= status < 300:
            parser.parse(r["body"].splitlines())
        elif status is not None and 400 <= status < 500 and status not in (401, 403):
            parser.allow_all = True
        else:
            parser.disallow_all = True  # RFC 9309: unreachable or refused means stay out
        return parser, r["error"]

    def form_submit(self, req: FormIn, authz: ScopeAuthorizer) -> dict[str, Any]:
        identity = req.identity.model_dump()
        out: dict[str, Any] = {"outcome": "failed", "reason": "", "successSignal": None, "finalUrl": req.page}

        def work(page: Any, state: dict[str, Any], error: dict[str, str] | None) -> dict[str, Any]:
            from playwright.sync_api import Error as BrowserError

            if state["failed"]:
                out["reason"] = (
                    "the page redirects outside the site's scope"
                    if state["stopped"]
                    else f"the page did not load ({error['code'] if error else 'error'})"
                )
                return out
            out["finalUrl"] = page.url
            parsed = Page(page.content()[:PARSE_LIMIT], page.url)
            if req.formIndex >= len(parsed.forms):
                out.update(outcome="not_found", reason=f"the page has {len(parsed.forms)} form(s)")
                return out
            form = parsed.forms[req.formIndex]
            action_host = urlsplit(form["action"]).hostname or ""
            if form["captcha"] or parsed.page_captcha:
                outcome, reason, steps = "captcha", "the form is protected by a captcha", []
            elif not self._in_scope(authz, action_host):
                outcome, reason, steps = "unsafe_fields", f"the form sends to {action_host}, outside the site's scope", []
            else:
                outcome, reason, steps = plan_form(form, identity)
            if outcome:
                out.update(outcome=outcome, reason=reason)
                return out
            element = page.locator("form").nth(req.formIndex)
            try:
                for field, action, value in steps:
                    target = element.locator(_field_selector(field)).first
                    if not target.is_visible():
                        if field["required"]:
                            out.update(outcome="unsafe_fields", reason=f"required field ({_label(field)}) is not visible")
                            return out
                        continue
                    if action == "fill":
                        target.fill(value, timeout=5000)
                    elif action == "check":
                        target.evaluate(_CHECK_JS)
                    else:
                        target.select_option(index=1 if field["options"] > 1 else 0, timeout=5000)
            except BrowserError as exc:
                out.update(outcome="unsafe_fields", reason="could not fill the form: " + str(exc).splitlines()[0][:150])
                return out
            before_url, before_text = page.url, _inner_text(page)
            state["stopped"] = None
            blocked_before = len(state["blocked"])
            submit = element.locator("button[type=submit], input[type=submit], button:not([type])")
            try:
                # A script click, so a cookie banner over the button cannot swallow it.
                if submit.count():
                    submit.first.evaluate(_CLICK_JS)
                else:
                    element.evaluate("f => f.requestSubmit ? f.requestSubmit() : f.submit()")
            except BrowserError:
                pass  # a navigation can tear down the click's context; the page state decides
            try:
                page.wait_for_load_state("networkidle", timeout=15000)
            except BrowserError:
                pass
            page.wait_for_timeout(1500)
            left = len(state["blocked"]) > blocked_before and _no_fragment(page.url) != _no_fragment(before_url)
            if state["stopped"] or left:
                # The site sent the visitor elsewhere after the post; that redirect is its success state.
                out.update(outcome="ok", reason="redirected outside the site after sending", successSignal="redirect",
                           finalUrl=state["stopped"] or state["blocked"][-1])
                return out
            try:
                visible = element.is_visible()
                invalid_fields = element.locator('[aria-invalid="true"]').count() if visible else 0
            except BrowserError:
                visible, invalid_fields = False, 0
            outcome, reason, signal = judge_submit(
                before_url, page.url, before_text, _inner_text(page), visible, invalid_fields
            )
            out.update(outcome=outcome, reason=reason, successSignal=signal, finalUrl=page.url)
            return out

        return self._render(req.scope, authz, req.page, work)

    def software_versions(self, req: SoftwareIn, authz: ScopeAuthorizer) -> dict[str, Any]:
        r = self._fetch(req.scope, authz, req.url, ua=self.config.user_agent, max_body=PARSE_LIMIT)
        if r["error"] or not r["status"] or r["status"] >= 400:
            return {"items": [], "error": r["error"]}
        page = Page(r["body"], r["finalUrl"])
        items = software_from_page(page)
        if page.feeds and not any(i["kind"] == "cms" for i in items):
            try:
                feed = self._fetch(req.scope, authz, page.feeds[0], ua=self.config.user_agent, max_body=PARSE_LIMIT,
                                   accept="application/rss+xml, application/atom+xml, */*;q=0.5")
            except RunnerError:
                feed = None
            version = wordpress_from_feed(feed["body"]) if feed and feed["status"] == 200 else None
            if version:
                items.append({"kind": "cms", "name": "WordPress", "version": version, "where": f"feed {page.feeds[0]}"[:300]})
        for item in items:
            item["latest"] = self._latest(req.scope, item)
        return {"items": items, "error": None}

    def _latest(self, scope: str, item: dict[str, Any]) -> str | None:
        name = item["name"]
        if item["kind"] == "cms":
            if name != "WordPress":
                return None
            url = f"{WP_API}/core/version-check/1.7/"
        elif re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,99}", name):
            kind = item["kind"]
            url = (
                f"{WP_API}/{kind}s/info/1.2/?action={kind}_information"
                f"&request%5Bslug%5D={name}&request%5Bfields%5D%5Bsections%5D=0"
            )
        else:
            return None
        try:
            return self._cached(url, lambda: self._wp_version(scope, url))
        except _NetError:
            return None

    def _wp_version(self, scope: str, url: str) -> str | None:
        r = self._fetch(scope, None, url, ua=self.config.user_agent, max_redirects=0, max_body=PARSE_LIMIT,
                        accept="application/json")
        if r["error"]:
            raise _NetError(r["error"]["code"], r["error"]["message"])  # not cached
        doc = _json(r["body"]) if r["status"] == 200 else None
        if not isinstance(doc, dict):
            return None
        offers = doc.get("offers")
        if isinstance(offers, list):
            return str(offers[0].get("current"))[:40] if offers and isinstance(offers[0], dict) else None
        return str(doc["version"])[:40] if doc.get("version") else None


def _dns_query(name: str, rtype: str) -> Any:
    return dns.resolver.resolve(name, rtype, lifetime=5, search=False)


def _rdata_text(rtype: str, rdata: Any) -> str:
    if rtype in ("A", "AAAA"):
        return rdata.address
    if rtype == "MX":
        return f"{rdata.preference} {rdata.exchange.to_text().rstrip('.')}"
    if rtype == "TXT":
        return b"".join(rdata.strings).decode("utf-8", errors="replace")
    return rdata.target.to_text().rstrip(".")


# ---------------------------------------------------------------------------
# MCP and HTTP surfaces
# ---------------------------------------------------------------------------

_DESCRIPTIONS = {
    "http_get": "GET one URL in scope as a visitor (or as=crawler): status, headers, timing, redirects, first 64 kB of the body.",
    "tls_info": "Certificate of a host in scope: subject, names, issuer, validity, days left, chain and name checks.",
    "dns_lookup": "A, AAAA, CNAME, MX, NS and TXT records of a name in scope.",
    "rdap_domain": "Registrar and expiry of a registered domain in scope, from RDAP.",
    "page_snapshot": (
        "Facts of a rendered page in scope: title, meta robots, canonical, script/iframe/link hosts, hidden links, "
        "spam words, text fingerprint, quotable source lines, forms. as=crawler fetches without JS as a search crawler."
    ),
    "crawl_links": "Crawl the site's own pages (robots.txt honoured, one request a second) and list broken internal links.",
    "form_submit": "Fill and send one form with the given marked test identity and report the form's own success state.",
    "software_versions": "CMS, plugin and theme versions the page shows, with the latest versions from WordPress.org.",
}


def register_tools(mcp: Any, runner: WebRunner) -> None:
    """Register the fixed web tool surface. Screenshots are never offered over MCP."""

    def http_get(scope: str, url: str, as_: Literal["vakt", "crawler"] = "vakt", maxRedirects: int = 5) -> dict[str, Any]:
        return runner.call("http_get", {"scope": scope, "url": url, "as": as_, "maxRedirects": maxRedirects})

    def tls_info(scope: str, host: str, port: int = 443) -> dict[str, Any]:
        return runner.call("tls_info", {"scope": scope, "host": host, "port": port})

    def dns_lookup(scope: str, name: str) -> dict[str, Any]:
        return runner.call("dns_lookup", {"scope": scope, "name": name})

    def rdap_domain(scope: str, domain: str) -> dict[str, Any]:
        return runner.call("rdap_domain", {"scope": scope, "domain": domain})

    def page_snapshot(scope: str, url: str, as_: Literal["browser", "crawler"] = "browser") -> dict[str, Any]:
        return runner.call("page_snapshot", {"scope": scope, "url": url, "as": as_})

    def crawl_links(scope: str, startUrl: str, maxPages: int = 200) -> dict[str, Any]:
        return runner.call("crawl_links", {"scope": scope, "startUrl": startUrl, "maxPages": maxPages})

    def form_submit(scope: str, page: str, formIndex: int, identity: dict[str, str]) -> dict[str, Any]:
        return runner.call("form_submit", {"scope": scope, "page": page, "formIndex": formIndex, "identity": identity})

    def software_versions(scope: str, url: str) -> dict[str, Any]:
        return runner.call("software_versions", {"scope": scope, "url": url})

    for fn in (http_get, tls_info, dns_lookup, rdap_domain, page_snapshot, crawl_links, form_submit, software_versions):
        tool = Tool.from_function(fn, name=fn.__name__, description=_DESCRIPTIONS[fn.__name__])
        if "as_" in inspect.signature(fn).parameters:
            tool = Tool.from_tool(tool, transform_args={"as_": ArgTransform(name="as")})
        mcp.add_tool(tool)


def http_route(runner: WebRunner) -> Route:
    """``POST /tools/{tool}`` for the engine's probes: tool input in, the same answer out."""

    async def endpoint(request: Request) -> JSONResponse:
        tool = request.path_params["tool"]
        try:
            body = await request.json()
        except ValueError:
            body = None
        if isinstance(body, dict):
            result = await run_in_threadpool(runner.call, tool, body, screenshot_ok=True)
        else:
            result = answer(tool, "", error=("invalid_argument", "the body must be a JSON object"))
        status = 404 if (result["error"] or {}).get("code") == "unknown_tool" else 200
        return JSONResponse(result, status_code=status)

    return Route("/tools/{tool}", endpoint, methods=["POST"])
