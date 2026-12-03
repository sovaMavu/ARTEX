package vakt

import (
	"context"
	"encoding/json"
	"log"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// snapshot is the part of page_snapshot's result the engine reads.
type snapshot struct {
	URL           string   `json:"url"`
	FinalURL      string   `json:"finalUrl"`
	Status        int      `json:"status"`
	Title         string   `json:"title"`
	MetaRobots    string   `json:"metaRobots"`
	Canonical     string   `json:"canonical"`
	ScriptHosts   []string `json:"scriptHosts"`
	IframeHosts   []string `json:"iframeHosts"`
	OutboundLinks []struct {
		Href string `json:"href"`
		Text string `json:"text"`
	} `json:"outboundLinks"`
	// InternalLinks are the page's in-scope links.
	InternalLinks []struct {
		Href string `json:"href"`
		Text string `json:"text"`
	} `json:"internalLinks"`
	HiddenLinks []struct {
		Href string `json:"href"`
	} `json:"hiddenLinks"`
	SpamWords       []string `json:"spamWords"`
	TextFingerprint string   `json:"textFingerprint"`
	Quotables       []string `json:"quotables"`
	Forms           []struct {
		Index  int `json:"index"`
		Fields []struct {
			Name string `json:"name"`
		} `json:"fields"`
		Captcha bool `json:"captcha"`
	} `json:"forms"`
	Error *netError `json:"error"`
}

// facts is what a baseline keeps of a page: what the diff needs and the lines a
// verdict may quote. No page text.
type facts struct {
	Status          int      `json:"status"`
	Title           string   `json:"title"`
	MetaRobots      string   `json:"metaRobots"`
	Canonical       string   `json:"canonical"`
	ScriptHosts     []string `json:"scriptHosts"`
	IframeHosts     []string `json:"iframeHosts"`
	LinkHosts       []string `json:"linkHosts"`
	HiddenLinks     []string `json:"hiddenLinks"`
	SpamWords       []string `json:"spamWords"`
	TextFingerprint string   `json:"textFingerprint"`
	// Cloaked lists what only the search crawler is shown.
	Cloaked   []string `json:"cloaked"`
	Quotables []string `json:"quotables"`
}

// added is the params.added of content_changed: what is new against the baseline.
type added struct {
	ScriptHosts []string `json:"scriptHosts"`
	IframeHosts []string `json:"iframeHosts"`
	HiddenLinks []string `json:"hiddenLinks"`
	SpamWords   []string `json:"spamWords"`
	Cloaked     []string `json:"cloaked"`
}

func (a added) empty() bool {
	return len(a.ScriptHosts)+len(a.IframeHosts)+len(a.HiddenLinks)+len(a.SpamWords)+len(a.Cloaked) == 0
}

// items flattens the added lists into tagged items, for "is it still there".
func (a added) items() []string {
	var out []string
	for _, l := range []struct {
		tag  string
		list []string
	}{{"script:", a.ScriptHosts}, {"iframe:", a.IframeHosts}, {"hidden:", a.HiddenLinks}, {"spam:", a.SpamWords}, {"cloaked:", a.Cloaked}} {
		for _, v := range l.list {
			out = append(out, l.tag+v)
		}
	}
	return out
}

func set(in []string) []string {
	m := map[string]bool{}
	for _, v := range in {
		if v = strings.TrimSpace(v); v != "" {
			m[v] = true
		}
	}
	out := make([]string, 0, len(m))
	for v := range m {
		out = append(out, v)
	}
	sort.Strings(out)
	return out
}

// minus is what is in a and not in b.
func minus(a, b []string) []string {
	in := map[string]bool{}
	for _, v := range b {
		in[v] = true
	}
	out := []string{}
	for _, v := range a {
		if !in[v] {
			out = append(out, v)
		}
	}
	return out
}

func lower(in []string) []string {
	out := make([]string, len(in))
	for i, v := range in {
		out[i] = strings.ToLower(v)
	}
	return out
}

func linkHosts(sn snapshot) []string {
	var out []string
	for _, l := range sn.OutboundLinks {
		if u, err := url.Parse(l.Href); err == nil && u.Hostname() != "" {
			out = append(out, strings.ToLower(u.Hostname()))
		}
	}
	return out
}

func hiddenHrefs(sn snapshot) []string {
	out := make([]string, 0, len(sn.HiddenLinks))
	for _, l := range sn.HiddenLinks {
		out = append(out, l.Href)
	}
	return out
}

// pageFacts merges the browser's and the crawler's view of one page.
func pageFacts(browser, crawler snapshot) facts {
	f := facts{Status: browser.Status, Title: browser.Title, MetaRobots: browser.MetaRobots, Canonical: browser.Canonical,
		ScriptHosts: set(lower(browser.ScriptHosts)), IframeHosts: set(lower(browser.IframeHosts)), LinkHosts: set(linkHosts(browser)),
		HiddenLinks: set(hiddenHrefs(browser)), SpamWords: set(lower(browser.SpamWords)), TextFingerprint: browser.TextFingerprint}
	var cloaked []string
	tag := func(prefix string, crawl, browse []string) {
		for _, v := range minus(set(crawl), set(browse)) {
			cloaked = append(cloaked, prefix+v)
		}
	}
	tag("script:", lower(crawler.ScriptHosts), lower(browser.ScriptHosts))
	tag("iframe:", lower(crawler.IframeHosts), lower(browser.IframeHosts))
	tag("link:", linkHosts(crawler), linkHosts(browser))
	tag("hidden:", hiddenHrefs(crawler), hiddenHrefs(browser))
	tag("spam:", lower(crawler.SpamWords), lower(browser.SpamWords))
	f.Cloaked = set(cloaked)
	q := set(append(append([]string{}, browser.Quotables...), crawler.Quotables...))
	if len(q) > 400 {
		q = q[:400]
	}
	f.Quotables = q
	return f
}

// diff lists what the current facts have that the baseline does not.
func diff(base, cur facts) added {
	return added{
		ScriptHosts: minus(cur.ScriptHosts, base.ScriptHosts),
		IframeHosts: minus(cur.IframeHosts, base.IframeHosts),
		HiddenLinks: minus(cur.HiddenLinks, base.HiddenLinks),
		SpamWords:   minus(cur.SpamWords, base.SpamWords),
		Cloaked:     minus(cur.Cloaked, base.Cloaked),
	}
}

// stillThere reports whether any item the finding was about is in the facts.
func stillThere(a added, f facts) bool {
	now := added{ScriptHosts: f.ScriptHosts, IframeHosts: f.IframeHosts, HiddenLinks: f.HiddenLinks, SpamWords: f.SpamWords, Cloaked: f.Cloaked}
	have := map[string]bool{}
	for _, it := range now.items() {
		have[it] = true
	}
	for _, it := range a.items() {
		if have[it] {
			return true
		}
	}
	return false
}

// pageChange is one watched page that differs from its baseline.
type pageChange struct {
	Page       string
	Facts      facts
	Added      added
	covered    bool   // an open or rejected finding already has it
	screenshot []byte // PNG for the new finding
}

// snapshotPage reads a page as a browser and as a crawler.
func (s *Service) snapshotPage(ctx context.Context, j *job, page string) (snapshot, snapshot, error) {
	var b, c snapshot
	if err := s.call(ctx, j, "page_snapshot", map[string]any{"url": page, "screenshot": false, "as": "browser"}, &b); err != nil {
		return b, c, err
	}
	if b.Error != nil {
		return b, c, &runnerError{Code: b.Error.Code, Message: "page " + page}
	}
	if err := s.call(ctx, j, "page_snapshot", map[string]any{"url": page, "screenshot": false, "as": "crawler"}, &c); err != nil {
		return b, c, err
	}
	if c.Error != nil {
		return b, c, &runnerError{Code: c.Error.Code, Message: "page " + page}
	}
	return b, c, nil
}

var contactLink = regexp.MustCompile(`(?i)kontakt|contact`)

// contactPage is the first internal link of the start page that looks like
// the contact page.
func contactPage(sn snapshot, st *site) string {
	for _, l := range sn.InternalLinks {
		u, err := url.Parse(l.Href)
		if err != nil || inScope(l.Href, st.Host) != nil || u.Path == "" || u.Path == "/" {
			continue
		}
		if contactLink.MatchString(u.Path) || contactLink.MatchString(l.Text) {
			u.Fragment = ""
			return u.String()
		}
	}
	return ""
}

// runContent snapshots the watched pages. A page without a baseline (or every
// page, when the site needs a new baseline) becomes its own baseline; the
// others are compared with theirs.
func (s *Service) runContent(ctx context.Context, j *job) result {
	st := j.site
	pages := st.Pages
	picking := len(pages) == 0
	if picking {
		pages = []string{st.StartURL}
	}
	type baseRow struct {
		facts facts
		ok    bool
	}
	var forms []map[string]any
	var baselined []string
	for i := 0; i < len(pages); i++ {
		page := pages[i]
		b, c, err := s.snapshotPage(ctx, j, page)
		if err != nil {
			return errResult(err, page)
		}
		if picking && i == 0 {
			if p := contactPage(b, st); p != "" && p != page {
				pages = append(pages, p)
			}
		}
		for _, f := range b.Forms {
			names := []string{}
			for _, fl := range f.Fields {
				names = append(names, fl.Name)
			}
			forms = append(forms, map[string]any{"page": page, "formIndex": f.Index, "fields": names, "captcha": f.Captcha})
		}
		cur := pageFacts(b, c)
		var base baseRow
		var raw []byte
		if err := s.db.QueryRow(`SELECT facts FROM vakt_baselines WHERE site_id=$1 AND page=$2`, st.ID, page).Scan(&raw); err == nil {
			base.ok = json.Unmarshal(raw, &base.facts) == nil
		} else if !noRows(err) {
			return errResult(err, page)
		}
		if !base.ok || st.Rebaseline {
			if err := s.setBaseline(st.ID, page, cur); err != nil {
				return errResult(err, page)
			}
			baselined = append(baselined, page)
			continue
		}
		if a := diff(base.facts, cur); !a.empty() {
			j.changes = append(j.changes, pageChange{Page: page, Facts: cur, Added: a})
		}
	}
	if st.Rebaseline || picking {
		pagesRaw, _ := json.Marshal(pages)
		if forms == nil {
			forms = []map[string]any{}
		}
		tx, err := s.db.Begin()
		if err != nil {
			return errResult(err, st.StartURL)
		}
		defer tx.Rollback()
		if _, err := tx.Exec(`UPDATE vakt_sites SET rebaseline=false, pages=$2 WHERE site_id=$1`, st.ID, pagesRaw); err != nil {
			return errResult(err, st.StartURL)
		}
		if err := db.EmitEngineEvent(tx, "baseline.ready", st.ids(), map[string]any{"watchedPages": pages, "forms": forms}); err != nil {
			return errResult(err, st.StartURL)
		}
		if err := tx.Commit(); err != nil {
			return errResult(err, st.StartURL)
		}
		log.Printf("[vakt] site %s: baseline of %d page(s)", st.ID, len(baselined))
	}
	for i := range j.changes {
		ch := &j.changes[i]
		covered, err := s.covered(st.ID, ch.Page, ch.Added)
		if err != nil {
			return errResult(err, ch.Page)
		}
		if ch.covered = covered; !covered {
			ch.screenshot = s.screenshot(ctx, j, ch.Page)
		}
	}
	if len(j.changes) == 0 {
		return result{Status: "ok", Code: "content_same", URL: st.StartURL}
	}
	first := j.changes[0]
	return result{Status: "warn", Code: "content_changed", Params: map[string]any{"page": first.Page, "added": first.Added}, URL: first.Page}
}

func (s *Service) setBaseline(siteID, page string, f facts) error {
	raw, err := json.Marshal(f)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(`INSERT INTO vakt_baselines(site_id, page, facts) VALUES ($1,$2,$3)
ON CONFLICT (site_id, page) DO UPDATE SET facts=EXCLUDED.facts, created_at=now()`, siteID, page, raw)
	return err
}
