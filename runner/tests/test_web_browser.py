"""page_snapshot and form_submit in headless Chromium.

These start a browser, so they run only where WEBRUNNER_BROWSER_TESTS=1 is set
after `playwright install chromium` (the CI job); everywhere else they skip.
"""

from __future__ import annotations

import base64
import os

import pytest

from runner.config import DEFAULT_USER_AGENT
from runner.tools import web

from .conftest import SITE_SCOPE, write_site_scope

pytestmark = pytest.mark.skipif(
    os.environ.get("WEBRUNNER_BROWSER_TESTS") != "1",
    reason="needs headless Chromium; runs in CI with WEBRUNNER_BROWSER_TESTS=1",
)

HTML = {"Content-Type": "text/html; charset=utf-8"}
IDENTITY = {
    "name": "Webtoget Nettsidevakt",
    "email": "vakt+test@webtoget.no",
    "message": "Automatisk test fra Nettsidevakt. Denne meldingen kan slettes.",
}


@pytest.fixture
def browser_runner(web_config, web_site, monkeypatch):
    """Chromium reaches the local site through the runner's proxy, so the
    site's names resolve to loopback and the loopback block is lifted here."""

    write_site_scope(web_config.scope_dir)
    monkeypatch.setattr("runner.scope._system_resolve", lambda _host: ["127.0.0.1"])
    monkeypatch.setattr("runner.scope._is_blocked_ip", lambda _ip: False)
    monkeypatch.setattr("runner.scope.local_interface_ips", lambda: set())
    monkeypatch.setattr("runner.scope.default_gateways", lambda: set())
    monkeypatch.setattr(web, "_public", lambda _ip: True)
    runner = web.WebRunner(web_config)
    runner.gate = web.HostGate(interval=0)
    return runner


def base(web_site) -> str:
    return f"http://site.example:{web_site.server_port}"


def posts(web_site) -> list[tuple[str, bytes]]:
    return [(hit[1], hit[3]) for hit in web_site.hits if hit[0] == "POST"]


SNAPSHOT_PAGE = """<!doctype html><html><head><title>Hjem</title></head><body>
<p>Velkommen til oss</p>
<a href="https://partner.example.org/">Partner</a>
<div id="slot"></div>
<style>.gone{display:none}</style><div class="gone"><a href="https://pills.example.com/">viagra</a></div>
<script>
  const s = document.createElement('script');
  s.src = 'https://evil-cdn.example.net/x.js';
  document.head.appendChild(s);
  document.getElementById('slot').innerHTML =
    '<a href="https://casino.example.com/" style="position:absolute;left:-5000px">casino bonus</a>';
</script>
</body></html>"""


def test_snapshot_renders_the_page(browser_runner, web_site):
    web_site.routes["/"] = (200, HTML, SNAPSHOT_PAGE)
    out = browser_runner.call("page_snapshot", {"scope": SITE_SCOPE, "url": base(web_site) + "/"})
    assert out["ok"] is True, out
    result = out["result"]
    assert result["error"] is None and result["stoppedOutOfScope"] is False
    assert result["status"] == 200
    assert result["title"] == "Hjem"
    assert "evil-cdn.example.net" in result["scriptHosts"]
    hidden = {h["href"]: h["why"] for h in result["hiddenLinks"]}
    assert hidden == {"https://casino.example.com/": "off-screen", "https://pills.example.com/": "display"}
    assert result["spamWords"] == ["casino", "viagra"]
    assert any("casino.example.com" in q for q in result["quotables"])
    assert result["screenshotPng"] is None
    assert web_site.hits[0][2] == DEFAULT_USER_AGENT


def test_snapshot_screenshot_only_when_asked_on_the_http_route(browser_runner, web_site):
    web_site.routes["/"] = (200, HTML, "<p>Hei</p>")
    args = {"scope": SITE_SCOPE, "url": base(web_site) + "/", "screenshot": True}
    shot = browser_runner.call("page_snapshot", args, screenshot_ok=True)["result"]["screenshotPng"]
    assert base64.b64decode(shot).startswith(b"\x89PNG")
    assert browser_runner.call("page_snapshot", args)["result"]["screenshotPng"] is None


def test_snapshot_stops_at_an_off_scope_redirect(browser_runner, web_site):
    web_site.routes["/away"] = (302, {"Location": "http://evil.example/"}, "")
    result = browser_runner.call("page_snapshot", {"scope": SITE_SCOPE, "url": base(web_site) + "/away"})["result"]
    assert result["stoppedOutOfScope"] is True
    assert result["status"] is None and result["error"] is None
    assert result["outboundLinks"] == []


def test_snapshot_blocks_script_navigation_off_scope(browser_runner, web_site):
    web_site.routes["/"] = (200, HTML, '<p>Hei</p><script>location.href = "http://evil.example/";</script>')
    result = browser_runner.call("page_snapshot", {"scope": SITE_SCOPE, "url": base(web_site) + "/"})["result"]
    assert result["stoppedOutOfScope"] is True


AJAX_FORM = """<!doctype html><html><body>
<form id="f" action="/submit" method="post">
  <label>Navn <input name="navn" required></label>
  <label>E-post <input type="email" name="epost" required></label>
  <label>Melding <textarea name="melding" required></textarea></label>
  <button type="submit">Send</button>
</form>
<p id="msg"></p>
<script>
document.getElementById('f').addEventListener('submit', async (e) => {
  e.preventDefault();
  const r = await fetch(e.target.dataset.to || '/submit', {method: 'POST', body: new FormData(e.target)});
  document.getElementById('msg').textContent = r.ok ? 'Takk for meldingen!' : 'Feil: meldingen ble ikke sendt';
});
</script>
</body></html>"""


def submit(runner, web_site, path: str, index: int = 0) -> dict:
    out = runner.call(
        "form_submit",
        {"scope": SITE_SCOPE, "page": base(web_site) + path, "formIndex": index, "identity": IDENTITY},
    )
    assert out["ok"] is True, out
    return out["result"]


def test_ajax_form_success_text(browser_runner, web_site):
    web_site.routes["/kontakt"] = (200, HTML, AJAX_FORM)
    web_site.routes["/submit"] = (200, {"Content-Type": "text/plain"}, "ok")
    result = submit(browser_runner, web_site, "/kontakt")
    assert result["outcome"] == "ok", result
    assert result["successSignal"] == "text"
    [(path, body)] = posts(web_site)
    assert path == "/submit" and b"Webtoget Nettsidevakt" in body and b"vakt+test@webtoget.no" in body


def test_ajax_form_error_message_fails(browser_runner, web_site):
    web_site.routes["/kontakt"] = (200, HTML, AJAX_FORM)
    web_site.routes["/submit"] = (500, {"Content-Type": "text/plain"}, "nei")
    result = submit(browser_runner, web_site, "/kontakt")
    assert result["outcome"] == "failed" and result["successSignal"] is None
    assert "Feil" in result["reason"]


def test_native_post_with_redirect(browser_runner, web_site):
    web_site.routes["/kontakt"] = (
        200,
        HTML,
        '<form action="/send" method="post"><input name="name" required><input type="email" name="email" required>'
        '<textarea name="message" required></textarea><input type="submit" value="Send"></form>',
    )
    web_site.routes["/send"] = (303, {"Location": "/takk"}, "")
    web_site.routes["/takk"] = (200, HTML, "<h1>Takk!</h1>")
    result = submit(browser_runner, web_site, "/kontakt")
    assert result["outcome"] == "ok" and result["successSignal"] == "redirect"
    assert result["finalUrl"].endswith("/takk")


def test_redirect_off_site_after_post_counts_as_redirect(browser_runner, web_site):
    web_site.routes["/kontakt"] = (
        200, HTML, '<form action="/send" method="post"><input type="email" name="email" required><button>Send</button></form>'
    )
    web_site.routes["/send"] = (303, {"Location": "http://thanks.example/"}, "")
    result = submit(browser_runner, web_site, "/kontakt")
    assert result["outcome"] == "ok" and result["successSignal"] == "redirect"
    assert result["finalUrl"] == "http://thanks.example/"


def test_replaced_form(browser_runner, web_site):
    web_site.routes["/kontakt"] = (
        200,
        HTML,
        '<div id="box"><form id="f"><input type="email" name="email" required><button>Send</button></form></div>'
        '<script>document.getElementById("f").addEventListener("submit", (e) => { e.preventDefault();'
        ' document.getElementById("box").innerHTML = "<p>Mottatt</p>"; });</script>',
    )
    result = submit(browser_runner, web_site, "/kontakt")
    assert result["outcome"] == "ok" and result["successSignal"] == "replaced"


@pytest.mark.parametrize(
    ("form", "outcome"),
    [
        ('<form action="/send" method="post"><input type="email" name="e" required>'
         '<div class="g-recaptcha" data-sitekey="k"></div><button>Send</button></form>', "captcha"),
        ('<form action="/send" method="post"><input type="tel" name="telefon" required><button>Send</button></form>',
         "unsafe_fields"),
        ('<form action="https://forms.example.org/f" method="post"><input type="email" name="e"><button>Send</button></form>',
         "unsafe_fields"),
    ],
)
def test_unsafe_forms_are_not_sent(browser_runner, web_site, form, outcome):
    web_site.routes["/kontakt"] = (200, HTML, form)
    result = submit(browser_runner, web_site, "/kontakt")
    assert result["outcome"] == outcome
    assert posts(web_site) == []


def test_missing_form(browser_runner, web_site):
    web_site.routes["/kontakt"] = (200, HTML, AJAX_FORM)
    result = submit(browser_runner, web_site, "/kontakt", index=3)
    assert result["outcome"] == "not_found"
    assert posts(web_site) == []
