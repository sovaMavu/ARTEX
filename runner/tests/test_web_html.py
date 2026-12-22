"""Page parsing, hidden links, spam words, fingerprints, forms and software, on fixture HTML."""

from __future__ import annotations

from pathlib import Path
from urllib.parse import urlsplit

from runner.tools.web import (
    Page,
    judge_submit,
    page_facts,
    plan_form,
    rdap_facts,
    simhash,
    software_from_page,
    spam_words,
    wordpress_from_feed,
)

DATA = Path(__file__).parent / "testdata" / "web"
URL = "https://site.example/side"
IDENTITY = {
    "name": "Webtoget Nettsidevakt",
    "email": "vakt+0b6f0c1e@webtoget.no",
    "message": "Automatisk test fra Nettsidevakt. Denne meldingen kan slettes.",
}


def hidden_page() -> tuple[str, Page]:
    html = (DATA / "hidden.html").read_text(encoding="utf-8")
    return html, Page(html, URL)


def test_page_facts_basics():
    _html, page = hidden_page()
    facts = page_facts(page, URL)
    assert facts["title"] == "Rørlegger Hansen"
    assert facts["metaRobots"] == "index, follow"
    assert facts["canonical"] == "https://site.example/"
    assert facts["scriptHosts"] == ["cdn.example.net"]
    assert facts["iframeHosts"] == ["maps.example.com"]
    hrefs = [link["href"] for link in facts["outboundLinks"]]
    assert hrefs == [
        "https://partner.example.org/",
        "https://casino.example.com/",
        "https://loans.example.com/",
        "https://pills.example.com/",
        "https://white.example.com/",
        "https://facebook.example.com/hansen",
    ]
    assert facts["outboundLinks"][1]["text"] == "best online casino"
    internal = [link["href"] for link in facts["internalLinks"]]
    assert internal and all(urlsplit(href).hostname in {"site.example", "www.site.example"} for href in internal)
    assert "Rørlegger i Hønefoss" in facts["textSample"]
    assert "svarer raskt" in facts["textSample"]
    assert "casino" not in facts["textSample"]
    assert "dataLayer" not in facts["textSample"]


def test_hidden_links_and_why():
    _html, page = hidden_page()
    hidden = {h["href"]: h["why"] for h in page_facts(page, URL)["hiddenLinks"]}
    assert hidden == {
        "https://casino.example.com/": "display",
        "https://loans.example.com/": "off-screen",
        "https://pills.example.com/": "opacity",
        "https://white.example.com/": "same-colour",
    }


def test_spam_words_include_hidden_text():
    _html, page = hidden_page()
    assert page_facts(page, URL)["spamWords"] == ["casino", "forbrukslån", "viagra"]
    assert spam_words("Spill på nettcasinoer og få gratisspinn") == ["gratisspinn", "nettcasino"]
    assert spam_words("Vi selger kassaapparater") == []


def test_quotables_are_exact_source_substrings():
    html, page = hidden_page()
    quotes = page_facts(page, URL)["quotables"]
    assert quotes
    for quote in quotes:
        assert quote in html
        assert len(quote) <= 300
    assert '<meta name="robots" content="index, follow">' in quotes
    assert '<meta name="generator" content="WordPress 6.4.2">' in quotes
    assert '<link rel="canonical" href="/">' in quotes
    assert '<script src="https://cdn.example.net/lib.js?ver=1.2"></script>' in quotes
    assert "<script>window.dataLayer = window.dataLayer || [];</script>" in quotes
    assert '<iframe src="https://maps.example.com/embed?q=1" width="300">' in quotes
    assert '<a href="https://casino.example.com/">best online casino</a>' in quotes
    # A verdict on a page that was replaced has to quote its new title.
    replaced = page_facts(Page("<title>Hacked by\n X</title><p>hei</p>", URL), URL)["quotables"]
    assert [" ".join(q.split()) for q in replaced] == ["<title>Hacked by X</title>"]


def test_simhash_is_stable_and_near_for_small_changes():
    words = (
        "Vi er et lite firma i Hønefoss som lager nettsider for bedrifter i hele landet og hjelper med drift "
        "sikkerhet og synlighet i søk vi svarer raskt og holder det vi lover hver eneste dag året rundt "
    )
    text = words * 4
    base = simhash(text)
    assert len(base) == 16 and int(base, 16) >= 0
    assert simhash(text) == base
    assert simhash("  ".join(text.split()).upper()) == base
    changed = simhash(text.replace("Hønefoss", "Drammen", 1))
    other = simhash("Kjøp billige klokker og vesker her med fri frakt over hele verden i dag " * 4)
    distance = lambda a, b: bin(int(a, 16) ^ int(b, 16)).count("1")  # noqa: E731
    assert distance(base, changed) <= 8
    assert distance(base, other) >= 16
    assert simhash("") == "0000000000000000"


def test_forms_fields_labels_and_captcha():
    page = Page((DATA / "forms.html").read_text(encoding="utf-8"), "https://site.example/kontakt")
    forms = page_facts(page, "https://site.example/kontakt")["forms"]
    assert [f["index"] for f in forms] == [0, 1, 2]
    assert forms[0]["action"] == "https://site.example/kontakt/send"
    assert forms[0]["method"] == "POST"
    assert forms[0]["fields"] == [
        {"name": "your-name", "type": "text", "required": True},
        {"name": "your-email", "type": "email", "required": True},
        {"name": "your-phone", "type": "tel", "required": False},
        {"name": "your-message", "type": "textarea", "required": True},
        {"name": "your-website", "type": "text", "required": False},
        {"name": "consent", "type": "checkbox", "required": True},
    ]
    assert forms[0]["captcha"] is False
    assert forms[1]["captcha"] is True
    assert "navn" in page.forms[0]["fields"][0]["hint"]
    assert "e-post" in page.forms[0]["fields"][1]["hint"]


def test_page_level_captcha_script_marks_every_form():
    html = (DATA / "forms.html").read_text(encoding="utf-8").replace(
        "<head>", '<head><script src="https://www.google.com/recaptcha/api.js?render=k"></script>'
    )
    forms = page_facts(Page(html, URL), URL)["forms"]
    assert all(f["captcha"] for f in forms)


def test_plan_form_fills_identity_and_skips_optional_phone():
    page = Page((DATA / "forms.html").read_text(encoding="utf-8"), URL)
    outcome, _reason, steps = plan_form(page.forms[0], IDENTITY)
    assert outcome is None
    assert [(f["name"], action, value) for f, action, value in steps] == [
        ("your-name", "fill", "Webtoget Nettsidevakt"),
        ("your-email", "fill", IDENTITY["email"]),
        ("your-message", "fill", IDENTITY["message"]),
        ("consent", "check", ""),
    ]


def _form(*fields: dict) -> dict:
    base = {"name": "", "id": "", "type": "text", "required": False, "hidden": False, "options": 0, "hint": ""}
    return {"fields": [{**base, **f} for f in fields], "captcha": False}


def test_plan_form_refuses_unsafe_fields():
    cases = [
        (_form({"name": "tlf", "type": "tel", "required": True, "hint": "tlf"}), "phone"),
        (_form({"name": "cv", "type": "file", "required": True, "hint": "cv"}), "file upload"),
        (_form({"name": "pw", "type": "password", "hint": "pw"}), "password"),
        (_form({"name": "card", "hint": "cc-number card"}), "payment"),
        (_form({"name": "orgnr", "required": True, "hint": "orgnr organisasjonsnummer"}), "no safe test value"),
        (_form({"name": "age", "type": "number", "required": True, "hint": "alder"}), "no safe test value"),
    ]
    for form, words in cases:
        outcome, reason, steps = plan_form(form, IDENTITY)
        assert outcome == "unsafe_fields", form
        assert words in reason
        assert steps == []


def test_plan_form_names_selects_and_honeypots():
    form = _form(
        {"name": "fornavn", "required": True, "hint": "fornavn"},
        {"name": "etternavn", "required": True, "hint": "etternavn"},
        {"name": "emne", "hint": "emne"},
        {"name": "hp", "hidden": True, "hint": "email"},
        {"name": "fil", "type": "file", "hint": "vedlegg"},
        {"name": "tjeneste", "type": "select", "required": True, "options": 3, "hint": "tjeneste"},
        {"name": "valg", "type": "radio", "required": True, "hint": "valg"},
        {"name": "valg", "type": "radio", "required": True, "hint": "valg"},
    )
    outcome, _reason, steps = plan_form(form, IDENTITY)
    assert outcome is None
    assert [(f["name"], action, value) for f, action, value in steps] == [
        ("fornavn", "fill", "Webtoget"),
        ("etternavn", "fill", "Nettsidevakt"),
        ("emne", "fill", IDENTITY["message"][:60]),
        ("tjeneste", "select", ""),
        ("valg", "check", ""),
    ]


def test_judge_submit():
    before = "Kontakt oss\nNavn\nE-post\nSend"
    assert judge_submit("https://s/k", "https://s/k", before, before + "\nTakk for meldingen!", True, 0) == (
        "ok", "success text: Takk for meldingen!", "text"
    )
    assert judge_submit("https://s/k", "https://s/takk", before, "Takk!", True, 0)[2] == "redirect"
    assert judge_submit("https://s/k", "https://s/k#sendt", before, "Kontakt oss", False, 0)[2] == "replaced"
    failed = judge_submit("https://s/k", "https://s/k", before, before + "\nFeil: meldingen ble ikke sendt", True, 0)
    assert failed[0] == "failed" and failed[2] is None and "Feil" in failed[1]
    assert judge_submit("https://s/k", "https://s/k", before, before, True, 2)[0] == "failed"
    assert judge_submit("https://s/k", "https://s/k", before, before, True, 0) == (
        "failed", "no success state after sending", None
    )


def test_software_from_page_and_feed():
    _html, page = hidden_page()
    items = software_from_page(page)
    assert items == [
        {"kind": "cms", "name": "WordPress", "version": "6.4.2", "where": "meta generator: WordPress 6.4.2"},
        {
            "kind": "plugin",
            "name": "contact-form-7",
            "version": "5.8.4",
            "where": "link href https://site.example/wp-content/plugins/contact-form-7/includes/css/styles.css?ver=5.8.4",
        },
        {
            "kind": "theme",
            "name": "astra",
            "version": "4.5.2",
            "where": "link href https://site.example/wp-content/themes/astra/style.min.css?ver=4.5.2",
        },
    ]
    assert page.feeds == ["https://site.example/feed/"]
    assert wordpress_from_feed("<rss><channel><generator>https://wordpress.org/?v=6.3.1</generator>") == "6.3.1"
    assert wordpress_from_feed('<feed><generator uri="https://wordpress.org/" version="6.2">WordPress</generator>') == "6.2"
    assert wordpress_from_feed("<rss></rss>") is None
    generators = Page(
        '<meta name="generator" content="WPML ver:4.6.8 stt:1,40;"><meta name="generator" content="Joomla! - CMS">',
        URL,
    )
    assert software_from_page(generators) == [
        {"kind": "plugin", "name": "WPML", "version": "4.6.8", "where": "meta generator: WPML ver:4.6.8 stt:1,40;"}
    ]


def test_rdap_facts():
    norid_like = {
        "entities": [{"roles": ["registrar"], "handle": "REG42-NORID", "vcardArray": ["vcard", [["version", {}, "text", "4.0"]]]}],
        "events": [{"eventAction": "registration", "eventDate": "2014-05-01T10:00:00Z"}],
    }
    assert rdap_facts(norid_like) == ("REG42-NORID", None)
    verisign_like = {
        "entities": [
            {"roles": ["registrant"], "vcardArray": ["vcard", [["fn", {}, "text", "Kari"]]]},
            {"roles": ["registrar"], "vcardArray": ["vcard", [["fn", {}, "text", "Domene AS"]]]},
        ],
        "events": [{"eventAction": "expiration", "eventDate": "2027-03-01T12:00:00.000+01:00"}],
    }
    assert rdap_facts(verisign_like) == ("Domene AS", "2027-03-01T11:00:00Z")
    assert rdap_facts(None) == (None, None)
