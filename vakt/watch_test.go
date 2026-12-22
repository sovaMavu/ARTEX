package vakt

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"
)

// at sets the clock and looks at the site.
func (h *harness) look(t *testing.T, id string, after time.Duration) {
	t.Helper()
	h.clock = h.clock.Add(after)
	h.runCheck(t, id, "up")
	h.s.evaluate(context.Background(), h.clock.Add(time.Minute).Truncate(time.Minute))
}

// results are the check.result events of one check, as code/status pairs.
func (h *harness) results(t *testing.T, check string) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, e := range h.events(t, "check.result") {
		if d := data(t, e); d["check"] == check {
			out = append(out, d)
		}
	}
	return out
}

func last(t *testing.T, list []map[string]any, want int, code string) map[string]any {
	t.Helper()
	if len(list) != want || (want > 0 && list[want-1]["code"] != code) {
		t.Fatalf("%d results %v, want %d ending in %s", len(list), list, want, code)
	}
	if want == 0 {
		return nil
	}
	return list[want-1]["params"].(map[string]any)
}

func TestDueNightsAndSecondAttempts(t *testing.T) {
	st := &site{ID: "11111111-1111-4111-8111-111111111130", OnSince: time.Date(2026, 6, 3, 10, 0, 0, 0, time.UTC)}
	links, _ := specFor("links")
	up, _ := specFor("up")
	ran := time.Date(2026, 6, 3, 10, 30, 0, 0, time.UTC)
	for _, day := range []time.Time{ran, time.Date(2026, 3, 22, 0, 30, 0, 0, time.UTC), time.Date(2026, 10, 18, 0, 30, 0, 0, time.UTC)} {
		due := dueAt(st, links, &lastRun{at: day}, false) // a plain week, and the weeks the clocks change
		if !isNight(due) || !osloDay(due).Equal(osloDay(day.Add(7*24*time.Hour))) {
			t.Errorf("links after %v due %v, want the night a week later", day, due.In(oslo))
		}
	}
	if due := dueAt(st, links, &lastRun{at: ran, attempt: 1}, false); !due.Equal(ran.Add(time.Hour)) {
		t.Errorf("second attempt due %v, want an hour later", due)
	}
	if due := dueAt(st, up, &lastRun{at: ran, attempt: 1}, false); !due.Equal(ran.Add(time.Minute)) {
		t.Errorf("second look due %v, want a minute later", due)
	}
	if isNight(time.Date(2026, 12, 3, 4, 0, 0, 0, time.UTC)) || !isNight(time.Date(2026, 12, 3, 3, 59, 0, 0, time.UTC)) {
		t.Error("the night does not end at 05 in Oslo")
	}
}

// An overdue crawl waits for the night, while a site's first one runs at once.
func TestScheduleKeepsRepeatedCrawlsToTheNight(t *testing.T) {
	h := newHarness(t, Config{})
	id := "11111111-1111-4111-8111-111111111131"
	h.put(t, id, "eksempel.no", "on")
	h.clock = h.clock.Add(2 * time.Hour)
	queued := func() bool {
		if err := h.s.schedule(h.clock); err != nil {
			t.Fatal(err)
		}
		found := false
		for _, j := range h.s.queue {
			found = found || j.check == "links"
		}
		h.s.queue, h.s.pending = nil, map[string]bool{}
		return found
	}
	if !queued() {
		t.Fatal("the first crawl did not run at once")
	}
	h.runCheck(t, id, "links")
	h.clock = h.clock.Add(10 * 24 * time.Hour) // noon, three days late
	if queued() {
		t.Fatal("a late crawl ran in the daytime")
	}
	if h.clock = osloDay(h.clock).Add(26 * time.Hour); !queued() {
		t.Fatal("a late crawl did not run at night")
	}
}

func TestUpHasItsOwnLane(t *testing.T) {
	h := newHarness(t, Config{})
	st := &site{ID: "11111111-1111-4111-8111-111111111132", Host: "eksempel.no"}
	for _, j := range []*job{{site: st, check: "links"}, {site: st, check: "headers"}, {site: st, check: "up"}, {site: &site{ID: "x", Host: "b.no"}, check: "tls", asked: 1}} {
		h.s.enqueue(j)
	}
	if j := h.s.take(false); j == nil || j.check != "tls" {
		t.Fatalf("first job = %+v, want the one somebody asked for", j)
	}
	if j := h.s.take(false); j == nil || j.check != "links" {
		t.Fatalf("job = %+v, want the crawl", j)
	}
	if j := h.s.take(true); j == nil || j.check != "up" {
		t.Fatalf("job = %+v: the crawl holds back the up check of its host", j)
	}
	if j := h.s.take(false); j != nil {
		t.Fatalf("%s runs beside the crawl of the same host", j.check)
	}
}

func TestSiteThatRefusesTheEngineIsNotDown(t *testing.T) {
	h := newHarness(t, Config{})
	id := "11111111-1111-4111-8111-111111111133"
	h.put(t, id, "eksempel.no", "on")
	h.look(t, id, 0)
	h.run.upStatus = 403
	h.look(t, id, 5*time.Minute)
	last(t, h.results(t, "up"), 1, "site_up") // one refusal is not reported
	h.look(t, id, time.Minute)
	if p := last(t, h.results(t, "up"), 2, "site_blocked"); p["wasOk"] != true || p["challenge"] != false || p["status"] != float64(403) {
		t.Fatalf("site_blocked params = %v", p)
	}
	h.look(t, id, 5*time.Minute)
	last(t, h.results(t, "up"), 2, "site_blocked")
	h.run.upStatus = 200
	h.look(t, id, 5*time.Minute)
	last(t, h.results(t, "up"), 3, "site_up")

	// Down, then a challenge page: the site answers, so it is up again.
	h.run.upStatus = 500
	h.look(t, id, 5*time.Minute)
	h.look(t, id, time.Minute)
	h.run.gets[page] = map[string]any{"status": 503, "headers": map[string]string{"cf-mitigated": "challenge"}}
	h.look(t, id, 5*time.Minute)
	if down, up := len(h.events(t, "site.suspect_down")), len(h.events(t, "site.up_again")); down != 1 || up != 1 {
		t.Fatalf("suspect_down = %d, up_again = %d, want 1 and 1", down, up)
	}
	if p := last(t, h.results(t, "up"), 5, "site_blocked"); p["challenge"] != true || p["wasOk"] != false {
		t.Fatalf("challenge params = %v", p)
	}
	h.run.gets[page] = map[string]any{"status": 401}
	h.look(t, id, 5*time.Minute)
	h.look(t, id, time.Minute)
	last(t, h.results(t, "up"), 6, "site_locked")
}

func htmlPage(title, body string) map[string]any {
	return map[string]any{"headers": map[string]string{"content-type": "text/html"}, "body": "<html><head><title>" + title +
		"</title><script>var x='Rørlegger'</script></head><body>" + body + "</body></html>"}
}

func TestWrongPageNeedsTheWordGoneAndAReasonTwice(t *testing.T) {
	h := newHarness(t, Config{})
	id := "11111111-1111-4111-8111-111111111134"
	h.put(t, id, "eksempel.no", "on")
	long := strings.Repeat("Vi reparerer bad og kjøkken i Oslo. ", 20)
	set := func(p map[string]any) { h.run.gets[page] = p }

	set(htmlPage("Coming soon", "x")) // nothing to recognise the site by yet
	h.look(t, id, 0)
	if st, _ := h.s.loadSite(id); st.Front != nil {
		t.Fatalf("a placeholder page became the front page: %+v", st.Front)
	}
	set(htmlPage("Rørlegger Hansen", long))
	h.look(t, id, 5*time.Minute)
	if st, _ := h.s.loadSite(id); st.Front == nil || st.Front.Word != "Rørlegger" || st.Front.TextLen < 600 {
		t.Fatalf("front = %+v, want the longest word of the title and the text's length", st.Front)
	}
	set(htmlPage("Vi fikser det meste", long)) // a new slogan
	h.look(t, id, 5*time.Minute)
	h.look(t, id, time.Minute)
	if n := len(h.events(t, "site.suspect_down")); n != 0 {
		t.Fatal("a new slogan raised an alarm")
	}
	set(htmlPage("Hello", "It works"))
	h.look(t, id, 5*time.Minute)
	if n := len(h.events(t, "site.suspect_down")); n != 0 {
		t.Fatal("one look was enough")
	}
	h.look(t, id, time.Minute)
	down := h.events(t, "site.suspect_down")
	if len(down) != 1 {
		t.Fatalf("suspect_down = %d, want 1", len(down))
	}
	if d := data(t, down[0]); d["cause"] != "wrong_page" || d["reason"] != "short_text" || d["word"] != "Rørlegger" {
		t.Fatalf("suspect_down = %v", d)
	}
	last(t, h.results(t, "up"), 2, "wrong_page")
	set(htmlPage("Rørlegger Hansen", long))
	h.look(t, id, 5*time.Minute)
	if n := len(h.events(t, "site.up_again")); n != 1 {
		t.Fatalf("up_again = %d, want 1", n)
	}
	// A 503 and then a placeholder are two kinds of trouble: a third look decides.
	set(map[string]any{"status": 503})
	h.look(t, id, 5*time.Minute)
	set(htmlPage("Index of /", "a b c"))
	h.look(t, id, time.Minute)
	if n := len(h.events(t, "site.suspect_down")); n != 1 {
		t.Fatal("one look at a wrong page was enough after a failure of another kind")
	}
	h.look(t, id, time.Minute)
	if d := data(t, h.events(t, "site.suspect_down")[1]); d["reason"] != "error_title" {
		t.Fatalf("suspect_down = %v", d)
	}
}

// Shopify's password page usually shows the shop's name, so the word is no proof
// that the shop is open.
func TestLockedShopIsAWrongPageThatShowsItsName(t *testing.T) {
	h := newHarness(t, Config{})
	id := "11111111-1111-4111-8111-111111111199"
	h.put(t, id, "eksempel.no", "on")
	h.run.gets[page] = htmlPage("Garnbutikken", "Garn og pinner")
	h.look(t, id, 0)
	locked := htmlPage("Garnbutikken", "Skriv inn passordet")
	locked["finalUrl"] = strings.TrimRight(page, "/") + "/password"
	h.run.gets[page] = locked
	h.look(t, id, 5*time.Minute)
	h.look(t, id, time.Minute)
	down := h.events(t, "site.suspect_down")
	if len(down) != 1 {
		t.Fatalf("suspect_down = %d, want 1", len(down))
	}
	if d := data(t, down[0]); d["cause"] != "wrong_page" || d["reason"] != "shop_locked" {
		t.Fatalf("suspect_down = %v", d)
	}
}

func TestFrontPageRules(t *testing.T) {
	p := readFront(`<title>Hansen &amp; Sønn</title><style>.a{}</style><noscript>Slå på JavaScript</noscript><h1>Velkommen <b>inn</b></h1><svg><title>Logo</title></svg><p>Rør</p><!-- skjult -->`)
	if want := (frontPage{Title: "Hansen & Sønn", Heading: "Velkommen inn", Text: "Velkommen inn Rør"}); p != want {
		t.Fatalf("read %+v, want %+v", p, want)
	}
	for _, c := range []struct {
		words []string
		want  string
	}{{[]string{"Hansen AS", "velkommen  INN"}, "velkommen INN"}, {nil, "Hansen"}} {
		if got := pickWord(c.words, p); got != c.want {
			t.Errorf("pickWord(%q) = %q, want %q", c.words, got, c.want)
		}
	}
	for title, want := range map[string]bool{"Database Error": true, "Account Suspended": true, "Index of /": true, "This domain is parked": true,
		"Opening soon": true, "Eksempel åpner snart": true, "Rørlegger i Oslo": false, "Stikkordregister": false} {
		if wrongTitle.MatchString(title) != want {
			t.Errorf("wrongTitle(%q) = %v", title, !want)
		}
	}
	if !lockedShop("https://a.no/password", "https://a.no/") || lockedShop("https://a.no/", "https://a.no/") || lockedShop("https://a.no/password", "https://a.no/password") {
		t.Error("lockedShop")
	}
}

// New words, or a new start page, make the engine learn the front page again; a
// settings body without words keeps the hash it had.
func TestFrontWordsPickAgain(t *testing.T) {
	h := newHarness(t, Config{})
	id := "11111111-1111-4111-8111-111111111135"
	in := SiteInput{OrgID: org, Host: "eksempel.no", StartURL: page, State: "on", ScopeVersion: 1}
	put := func(words ...string) error {
		in.Config.FrontWords = words
		_, err := h.s.PutSite(context.Background(), id, in)
		return err
	}
	if raw, _ := json.Marshal(in.Config); strings.Contains(string(raw), "frontWords") {
		t.Fatalf("config without words = %s", raw)
	}
	if err := put(); err != nil {
		t.Fatal(err)
	}
	h.run.gets[page] = htmlPage("Rørlegger Hansen", "Bad og kjøkken")
	h.look(t, id, 0)
	h.runCheck(t, id, "content") // the baseline: from here on a PUT keeps what was learned
	if err := put("kjøkken"); err != nil {
		t.Fatal(err)
	}
	h.look(t, id, 5*time.Minute)
	if st, _ := h.s.loadSite(id); st.Front == nil || st.Front.Word != "kjøkken" {
		t.Fatalf("front = %+v, want the new word", st.Front)
	}
	if err := put("kjøkken"); err != nil {
		t.Fatal(err)
	}
	if st, _ := h.s.loadSite(id); st.Front == nil {
		t.Fatal("the same settings forgot the front page")
	}
	for _, bad := range [][]string{{"x"}, {strings.Repeat("a", 81)}, {"aa", "bb", "cc", "dd", "ee", "ff"}} {
		if err := put(bad...); !errors.Is(err, ErrInvalid) {
			t.Errorf("words %q: %v, want ErrInvalid", bad, err)
		}
	}
}

// Many sites down while the reference addresses answer is a real outage: the
// sites are told of, with the hosting they share.
func TestRealOutageNamesTheProvider(t *testing.T) {
	const ref = "https://reference.example/"
	h := newHarness(t, Config{ReferenceURLs: []string{ref, "https://other.example/"}})
	ids := map[string]string{"a.no": "11111111-1111-4111-8111-111111111141", "b.no": "11111111-1111-4111-8111-111111111142",
		"c.no": "11111111-1111-4111-8111-111111111143", "d.no": "11111111-1111-4111-8111-111111111144"}
	for host, a := range map[string]string{"a.no": "75.2.60.5", "b.no": "75.2.1.1", "c.no": "75.2.9.9", "d.no": "9.9.9.9"} {
		h.put(t, ids[host], host, "on")
		h.run.tools["dns_lookup"] = map[string]any{"A": []string{a}}
		h.runCheck(t, ids[host], "dns")
	}
	h.run.upError = "timeout"
	h.run.gets[ref] = map[string]any{"error": nil, "status": 204}
	for range 2 {
		for _, id := range ids {
			h.runCheck(t, id, "up")
		}
		h.clock = h.clock.Add(time.Minute)
		h.s.evaluate(context.Background(), h.clock)
	}
	if n := len(h.events(t, "engine.degraded")); n != 0 {
		t.Fatalf("a real outage sent %d engine.degraded", n)
	}
	down := h.events(t, "site.suspect_down")
	if len(down) != 4 {
		t.Fatalf("suspect_down = %d, want 4", len(down))
	}
	for _, e := range down {
		d := data(t, e)
		if e.SiteID == ids["d.no"] {
			if d["cause"] != "timeout" || d["provider"] != nil {
				t.Errorf("the site alone at its hosting: %v", d)
			}
		} else if d["cause"] != "provider" || d["provider"] != "75.2.0.0/16" || d["providerSites"] != float64(3) || d["siteCause"] != "timeout" {
			t.Errorf("a site of the outage: %v", d)
		}
	}
	if got := h.tasks.scopes[referenceSite]; !reflect.DeepEqual(got, []string{"reference.example", "other.example"}) {
		t.Fatalf("reference scope = %v", got)
	}
}

func TestProviderOf(t *testing.T) {
	for _, c := range []struct {
		cname, a, want string
	}{{"eksempel.netlify.app", "75.2.60.5", "netlify.app"}, {"lb.hosting.no", "75.2.60.5", "hosting.no"}, {"www.eksempel.no", "75.2.60.5", "75.2.0.0/16"},
		{"", "75.2.60.5", "75.2.0.0/16"}, {"", "", ""}} {
		if got := providerOf("eksempel.no", c.cname, []string{c.a}); got != c.want {
			t.Errorf("providerOf(%q, %q) = %q, want %q", c.cname, c.a, got, c.want)
		}
	}
}

func TestErrorsAreReportedTheSecondTime(t *testing.T) {
	h := newHarness(t, Config{})
	id := "11111111-1111-4111-8111-111111111150"
	h.put(t, id, "eksempel.no", "on")
	h.run.tools["rdap_domain"] = map[string]any{"expires": "2027-06-01T00:00:00Z"}
	h.runCheck(t, id, "domain")
	h.runCheck(t, id, "domain")
	last(t, h.results(t, "domain"), 1, "domain_ok")
	h.clock = h.clock.Add(24 * time.Hour) // a day less: the params changed
	h.runCheck(t, id, "domain")
	last(t, h.results(t, "domain"), 2, "domain_ok")
	h.run.tools["rdap_domain"] = map[string]any{"error": map[string]string{"code": "timeout"}}
	h.runCheck(t, id, "domain")
	last(t, h.results(t, "domain"), 2, "domain_ok")
	for range 2 { // the second error in a row is told, the third adds nothing
		h.runCheck(t, id, "domain")
		if p := last(t, h.results(t, "domain"), 3, "check_error"); p["attempt"] != float64(2) || p["reason"] != "timeout" {
			t.Fatalf("error params = %v", p)
		}
	}
}

func TestIndexPagesAndReplaced(t *testing.T) {
	h := newHarness(t, Config{})
	id := "11111111-1111-4111-8111-111111111151"
	h.baselined(t, id)
	last(t, h.results(t, "index"), 1, "index_ok")
	last(t, h.results(t, "pages"), 1, "pages_ok")
	show := func(p map[string]any) {
		h.run.pages[page+"|browser"], h.run.pages[page+"|crawler"] = p, p
		h.clock = h.clock.Add(24 * time.Hour)
		h.runCheck(t, id, "content")
	}
	show(map[string]any{"status": 200, "title": "Eksempel", "metaRobots": "NOINDEX, nofollow", "scriptHosts": []string{"eksempel.no", "stats.example"}})
	if p := last(t, h.results(t, "index"), 2, "noindex_added"); !reflect.DeepEqual(p["pages"], []any{page}) {
		t.Fatalf("noindex_added params = %v", p)
	}
	h.finding(t, lastTask(t, h), "content_unclear", "")
	h.s.pollTasks(context.Background())
	if err := h.s.Answer(context.Background(), id, data(t, h.events(t, "finding.opened")[0])["findingId"].(string), "accept"); err != nil {
		t.Fatal(err)
	}
	show(map[string]any{"status": 200, "title": "Eksempel", "metaRobots": "noindex", "scriptHosts": []string{"eksempel.no", "stats.example"}})
	last(t, h.results(t, "index"), 2, "noindex_added") // accepting the script did not accept the noindex
	show(map[string]any{"status": 404, "title": "Ikke funnet", "metaRobots": "noindex"})
	last(t, h.results(t, "index"), 3, "index_ok")
	if p := last(t, h.results(t, "pages"), 2, "page_missing"); !reflect.DeepEqual(p["pages"], []any{map[string]any{"page": page, "status": float64(404)}}) {
		t.Fatalf("page_missing params = %v", p)
	}
	if len(h.tasks.started) != 1 {
		t.Fatal("a missing page was compared with its baseline")
	}
	show(map[string]any{"status": 403, "title": "Just a moment...", "metaRobots": "noindex", "scriptHosts": []string{"challenges.example"}})
	if len(h.tasks.started) != 1 || len(h.results(t, "index")) != 3 {
		t.Fatal("a refusal was read as the page")
	}
	show(map[string]any{"status": 200, "title": "Hacked by X", "textFingerprint": "00000000000fffff", "scriptHosts": []string{"eksempel.no"}})
	if len(h.tasks.started) != 1 {
		t.Fatal("a title without a stored fingerprint opened a triage")
	}
}

func TestReplacedPage(t *testing.T) {
	base := facts{Title: "Eksempel", TextFingerprint: "0000000000000000"}
	for _, c := range []struct {
		title, print string
		want         int
	}{{"Kasino", "00000000000fffff", 1}, {"Eksempel", "00000000000fffff", 0}, {"Kasino", "000000000007ffff", 0}, {"Kasino", "", 0}} {
		cur := facts{Title: c.title, TextFingerprint: c.print}
		a := diff(base, cur)
		if len(a.Replaced) != c.want || a.empty() != (c.want == 0) {
			t.Errorf("%+v: replaced = %q", c, a.Replaced)
		}
		if c.want == 1 && (!stillThere(a, cur) || stillThere(a, base)) {
			t.Errorf("%+v: stillThere is wrong", c)
		}
	}
}

func TestFailedFormIsTriedAgainAlone(t *testing.T) {
	h := newHarness(t, Config{})
	id := "11111111-1111-4111-8111-111111111152"
	contact, order := page+"kontakt", page+"bestill"
	if _, err := h.s.PutSite(context.Background(), id, SiteInput{OrgID: org, Host: "eksempel.no", StartURL: page, State: "on", ScopeVersion: 1,
		Config: SiteConfig{Forms: []FormRef{{Page: contact}, {Page: order, FormIndex: 1}}, Checks: Checks{Forms: true}}}); err != nil {
		t.Fatal(err)
	}
	h.run.forms[order] = "failed"
	h.runCheck(t, id, "forms")
	last(t, h.results(t, "forms"), 0, "")
	h.clock = h.clock.Add(time.Hour)
	h.runCheck(t, id, "forms")
	if n := h.run.count("form_submit"); n != 3 {
		t.Fatalf("%d forms sent, want 3: the one that worked is not sent twice", n)
	}
	p := last(t, h.results(t, "forms"), 1, "form_failed")
	want := []any{map[string]any{"page": contact, "formIndex": float64(0), "status": "ok", "code": "form_ok", "reason": ""},
		map[string]any{"page": order, "formIndex": float64(1), "status": "fail", "code": "form_failed", "reason": ""}}
	if !reflect.DeepEqual(p["forms"], want) || p["attempt"] != float64(2) || p["page"] != order {
		t.Fatalf("form_failed params = %v", p)
	}
	h.run.forms[order] = ""
	h.runCheck(t, id, "forms")
	last(t, h.results(t, "forms"), 2, "form_ok")
	if n := h.run.count("form_submit"); n != 5 {
		t.Fatalf("%d forms sent, want 5: a new round sends every form", n)
	}
}

func TestDNSCheck(t *testing.T) {
	h := newHarness(t, Config{})
	id := "11111111-1111-4111-8111-111111111153"
	h.put(t, id, "eksempel.no", "on")
	look := func(ns string, mx []string, txt string) {
		h.run.tools["dns_lookup"] = map[string]any{"A": []string{"75.2.60.5"}, "NS": []string{"ns2." + ns, "NS1." + ns}, "MX": mx, "TXT": []string{txt}, "error": nil}
		h.clock = h.clock.Add(24 * time.Hour)
		h.runCheck(t, id, "dns")
	}
	mail := []string{"10 mx.eksempel.no"}
	look("old.no", mail, "v=spf1 -all")
	last(t, h.results(t, "dns"), 1, "dns_ok")
	look("old.no", []string{"0 "}, "v=spf1 -all") // "no mail here", not a mail server
	if p := last(t, h.results(t, "dns"), 2, "mail_dns_missing"); !reflect.DeepEqual(p["missing"], []any{"mx"}) || h.results(t, "dns")[1]["status"] != "fail" {
		t.Fatalf("mail_dns_missing = %v", h.results(t, "dns")[1])
	}
	look("old.no", mail, "annet")
	if p := last(t, h.results(t, "dns"), 3, "mail_dns_missing"); !reflect.DeepEqual(p["missing"], []any{"spf"}) || h.results(t, "dns")[2]["status"] != "warn" {
		t.Fatalf("mail_dns_missing = %v", h.results(t, "dns")[2])
	}
	look("new.no", mail, "v=spf1 -all")
	if p := last(t, h.results(t, "dns"), 4, "nameservers_changed"); !reflect.DeepEqual(p["before"], []any{"ns1.old.no", "ns2.old.no"}) || !reflect.DeepEqual(p["after"], []any{"ns1.new.no", "ns2.new.no"}) {
		t.Fatalf("nameservers_changed params = %v", p)
	}
	h.clock = h.clock.Add(13 * 24 * time.Hour)
	look("new.no", mail, "v=spf1 -all")
	last(t, h.results(t, "dns"), 5, "dns_ok") // the site's own after two weeks
}

func TestCertificateShares(t *testing.T) {
	h := newHarness(t, Config{})
	st := &site{ID: "11111111-1111-4111-8111-111111111154", Host: "eksempel.no", StartURL: page}
	for _, c := range []struct {
		lifetime, left int // days
		status, code   string
	}{{90, 19, "ok", "tls_ok"}, {90, 17, "warn", "tls_expires_soon"}, {90, 8, "fail", "tls_expires_soon"}, {6, 2, "ok", "tls_ok"}, {6, 1, "warn", "tls_expires_soon"},
		{45, 8, "warn", "tls_expires_soon"}, {90, -1, "fail", "tls_invalid"}} {
		end := h.clock.AddDate(0, 0, c.left)
		h.run.tools["tls_info"] = map[string]any{"notBefore": end.AddDate(0, 0, -c.lifetime), "notAfter": end, "daysLeft": c.left, "chainValid": c.left > 0, "nameMatches": true}
		r := h.s.runTLS(context.Background(), &job{site: st})
		if r.Status != c.status || r.Code != c.code || (c.left > 0 && r.Params["lifetimeDays"] != c.lifetime) || (c.left < 0 && r.Params["reason"] != "expired") {
			t.Errorf("%d of %d days left: %+v", c.left, c.lifetime, r)
		}
	}
}

func TestRunCheckNow(t *testing.T) {
	h := newHarness(t, Config{})
	id := "11111111-1111-4111-8111-111111111155"
	ask := func(check string) error { return h.s.RunCheck(context.Background(), id, check) }
	if err := ask("tls"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown site: %v", err)
	}
	h.put(t, id, "eksempel.no", "off")
	if err := ask("tls"); !errors.Is(err, ErrSiteOff) {
		t.Fatalf("site off: %v", err)
	}
	h.put(t, id, "eksempel.no", "on")
	for _, check := range []string{"nope", "forms"} { // forms is off for this site
		if err := ask(check); !errors.Is(err, ErrNotFound) {
			t.Fatalf("%s: %v", check, err)
		}
	}
	h.runCheck(t, id, "tls")
	if ask("tls") != nil || ask("tls") != nil { // the second one joins the first
		t.Fatal("tls was refused")
	}
	h.s.drain(context.Background())
	last(t, h.results(t, "tls"), 2, "tls_ok") // reported although nothing changed

	// A failed up check is answered by its second look, whichever run that is.
	h.look(t, id, 0)
	h.run.upStatus = 500
	h.clock = h.clock.Add(5 * time.Minute)
	if err := ask("up"); err != nil {
		t.Fatal(err)
	}
	h.look(t, id, 0)
	last(t, h.results(t, "up"), 1, "site_up")
	if err := h.s.schedule(h.clock.Add(30 * time.Second)); err != nil {
		t.Fatal(err)
	}
	for _, j := range h.s.queue {
		if j.check == "up" {
			t.Fatal("the second look did not wait a minute")
		}
	}
	h.look(t, id, time.Minute)
	last(t, h.results(t, "up"), 2, "site_down")
	var open int
	if err := h.s.db.QueryRow(`SELECT count(*) FROM vakt_runs WHERE done_at IS NULL`).Scan(&open); err != nil || open != 0 {
		t.Fatalf("%d runs are still open, %v", open, err)
	}
	if err := ask("up"); err != nil { // while it is down the answer comes at once
		t.Fatal(err)
	}
	h.s.drain(context.Background())
	last(t, h.results(t, "up"), 3, "site_down")
	for i, check := range []string{"tls", "dns", "headers"} {
		if err := ask(check); err != nil {
			t.Fatalf("run %d: %v", i+4, err)
		}
		h.s.drain(context.Background())
	}
	if err := ask("content"); !errors.Is(err, ErrRunLimit) {
		t.Fatalf("seventh run: %v, want ErrRunLimit", err)
	}
	h.clock = osloDay(h.clock).AddDate(0, 0, 1)
	if err := ask("content"); err != nil {
		t.Fatalf("the next day: %v", err)
	}

	sent, err := h.s.Requests(context.Background(), id, 2)
	if err != nil || len(sent) != 2 || sent[0].Tool != "http_get" || sent[0].Check != "headers" || sent[0].Target != page {
		t.Fatalf("requests = %+v, %v", sent, err)
	}
	looks, err := h.s.Looks(context.Background())
	if err != nil || len(looks) != 1 || *looks[0].Status != "fail" || looks[0].At == nil {
		t.Fatalf("looks = %+v, %v", looks, err)
	}
}

func TestSiteDay(t *testing.T) {
	h := newHarness(t, Config{})
	id := "11111111-1111-4111-8111-111111111156"
	h.clock = time.Date(2026, 12, 3, 23, 50, 0, 0, oslo)
	h.put(t, id, "eksempel.no", "on")
	add := func(at time.Time, check, status, measured string) {
		t.Helper()
		if _, err := h.s.db.Exec(`INSERT INTO vakt_results(site_id, check_name, status, code, measured, at) VALUES ($1,$2,$3,'x',$4,$5)`, id, check, status, measured, at.UTC()); err != nil {
			t.Fatal(err)
		}
	}
	day := time.Date(2026, 12, 4, 0, 0, 0, 0, oslo)
	add(day.Add(-5*time.Minute), "up", "ok", `{"timingMs": 100}`) // speaks for the first five minutes of the day
	add(day.Add(5*time.Minute), "up", "ok", `{"timingMs": 200}`)  // for ten
	add(day.Add(15*time.Minute), "up", "error", `{}`)             // measured nothing
	add(day.Add(15*time.Minute), "up", "fail", `{}`)              // for fifteen, then nobody looked
	add(day.Add(10*time.Hour), "up", "ok", `{"timingMs": 400}`)   // for fifteen
	add(day.Add(24*time.Hour-2*time.Minute), "up", "warn", `{}`)  // for the last two
	add(day.Add(24*time.Hour+3*time.Minute), "up", "ok", `{}`)
	add(day.Add(3*time.Hour), "tls", "ok", `{}`)
	h.clock = day.Add(24*time.Hour + 10*time.Minute)
	h.s.sendDays(context.Background())
	if days := h.events(t, "site.day"); len(days) != 1 || data(t, days[0])["day"] != "2026-12-03" {
		t.Fatalf("days before the last look stopped counting: %d", len(days))
	}
	h.clock = day.Add(24*time.Hour + 16*time.Minute)
	h.s.sendDays(context.Background())
	h.s.sendDays(context.Background())
	days := h.events(t, "site.day")
	if len(days) != 2 {
		t.Fatalf("site.day = %d, want 2", len(days))
	}
	want := map[string]any{"day": "2026-12-04", "watchedMinutes": float64(5 + 10 + 15 + 15 + 2), "upRuns": float64(4), "upFailed": float64(1),
		"p50Ms": float64(300), "runs": map[string]any{"up": float64(4), "tls": float64(1)}}
	if d := data(t, days[1]); !reflect.DeepEqual(d, want) {
		t.Fatalf("site.day = %v, want %v", d, want)
	}
	h.clock = h.clock.AddDate(0, 0, 3) // two days nobody watched, and one with a look
	add(h.clock.AddDate(0, 0, -1), "up", "ok", `{}`)
	h.s.sendDays(context.Background())
	if n := len(h.events(t, "site.day")); n != 4 { // the look at 00:03 above has its day too
		t.Fatalf("site.day = %d, want 4", n)
	}
}

func TestCallsOut(t *testing.T) {
	type sent struct{ method, path, sig, auth, body string }
	got := make(chan sent, 10)
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		got <- sent{r.Method, r.URL.Path, r.Header.Get("X-Webtoget-Signature"), r.Header.Get("Authorization"), string(body)}
	}))
	defer srv.Close()
	next := func() (s sent) {
		select {
		case s = <-got:
		default:
		}
		return s
	}
	h := newHarness(t, Config{PokeURL: srv.URL + "/poke", HeartbeatURL: srv.URL + "/beat", ResendKey: "not-a-real-key", AlertTo: []string{"vakt@eksempel.no"},
		AlertFrom: "vakt@eksempel.no", Sign: func(method, path string) string { return method + " " + path }})
	h.s.resendURL = srv.URL + "/mail"
	h.s.lastRead = h.clock
	ctx := context.Background()
	id := "11111111-1111-4111-8111-111111111157"
	h.s.heartbeat(ctx)
	if s := next(); s.method != "GET" || s.path != "/beat" {
		t.Fatalf("heartbeat with nothing to watch = %+v", s)
	}
	h.put(t, id, "eksempel.no", "on")
	h.clock = h.clock.Add(16 * time.Minute)
	h.s.heartbeat(ctx)
	if s := next(); s.path != "" {
		t.Fatalf("a heartbeat although nobody looked: %+v", s)
	}
	poked := func() bool { return len(h.s.news) == 1 }
	h.look(t, id, 0)
	if poked() {
		t.Fatal("a site that is up cannot wait")
	}
	h.s.heartbeat(ctx)
	if s := next(); s.path != "/beat" {
		t.Fatal("no heartbeat after a look")
	}

	h.s.watchReader(ctx)
	if s := next(); s.path != "/mail" || s.auth != "Bearer not-a-real-key" || !strings.Contains(s.body, "Ingen av nettstedene er nede") {
		t.Fatalf("silence e-mail = %+v", s)
	}
	h.s.watchReader(ctx)
	if s := next(); s.path != "" {
		t.Fatalf("a second e-mail about the same: %+v", s)
	}
	h.run.upStatus = 500
	h.look(t, id, 5*time.Minute)
	h.look(t, id, time.Minute)
	if !poked() {
		t.Fatal("suspect_down did not poke")
	}
	<-h.s.news
	h.s.poked(ctx)
	if s := next(); s.method != "POST" || s.sig != "POST /poke" || s.body != "" {
		t.Fatalf("poke = %+v", s)
	}
	h.s.watchReader(ctx)
	if s := next(); !strings.Contains(s.body, "eksempel.no: nede siden kl. ") {
		t.Fatalf("e-mail about a site that went down = %+v", s)
	}
	h.s.FeedRead()
	h.s.watchReader(ctx)
	if s := next(); s.path != "" {
		t.Fatalf("an e-mail although the feed is read: %+v", s)
	}
}

// The real loops and both lanes together (CI runs this with the race detector).
func TestRunLoops(t *testing.T) {
	h := newHarness(t, Config{})
	id := "11111111-1111-4111-8111-111111111158"
	h.put(t, id, "eksempel.no", "on")
	ctx, stop := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		h.s.Run(ctx)
		close(done)
	}()
	for _, check := range []string{"up", "tls", "dns", "headers"} {
		if err := h.s.RunCheck(ctx, id, check); err != nil {
			t.Fatal(err)
		}
	}
	h.s.FeedRead()
	for until := time.Now().Add(20 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		var open int
		if err := h.s.db.QueryRow(`SELECT count(*) FROM vakt_runs WHERE done_at IS NULL`).Scan(&open); err != nil {
			t.Fatal(err)
		}
		if open == 0 && len(h.events(t, "baseline.ready")) == 1 {
			break
		}
		if time.Now().After(until) {
			t.Fatalf("%d runs still open", open)
		}
	}
	stop()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("the loops did not stop")
	}
}

func TestConfigOfTheCallsOut(t *testing.T) {
	set := func(env map[string]string) (Config, error) {
		for _, name := range []string{"ARTEX_VAKT_REFERENCE_URLS", "ARTEX_ENGINE_POKE_URL", "ARTEX_ENGINE_HEARTBEAT_URL", "ARTEX_ENGINE_RESEND_API_KEY",
			"ARTEX_ENGINE_ALERT_TO", "ARTEX_ENGINE_ALERT_FROM", "ARTEX_VAKT_SCOPE_TEST_CIDRS"} {
			t.Setenv(name, env[name])
		}
		t.Setenv("ARTEX_WEB_RUNNER_URL", "http://runner")
		t.Setenv("ARTEX_WEB_RUNNER_TOKEN", "x")
		return ConfigFromEnv()
	}
	if c, err := set(nil); err != nil || len(c.ReferenceURLs) != 2 || c.PokeURL+c.HeartbeatURL+c.ResendKey != "" {
		t.Fatalf("empty settings: %+v, %v", c, err)
	}
	if c, err := set(map[string]string{"ARTEX_VAKT_REFERENCE_URLS": "https://a.example/, https://b.example/", "ARTEX_ENGINE_RESEND_API_KEY": "k",
		"ARTEX_ENGINE_ALERT_TO": "a@a.example,b@a.example", "ARTEX_ENGINE_ALERT_FROM": "c@a.example"}); err != nil || c.ReferenceURLs[1] != "https://b.example/" || len(c.AlertTo) != 2 {
		t.Fatalf("filled in: %+v, %v", c, err)
	}
	for _, bad := range []map[string]string{{"ARTEX_ENGINE_POKE_URL": "app.webtoget.no"}, {"ARTEX_ENGINE_RESEND_API_KEY": "k", "ARTEX_ENGINE_ALERT_TO": "a@a.example"}} {
		if _, err := set(bad); err == nil {
			t.Errorf("%v was accepted", bad)
		}
	}
}
