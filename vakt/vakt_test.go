package vakt

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// fakeRunner stands in for the web-runner's HTTP tool API.
type fakeRunner struct {
	mu    sync.Mutex
	calls []map[string]any
	// up is the answer of http_get; pages the page_snapshot answers by url and as.
	upStatus int
	upError  string
	pages    map[string]map[string]any
	block    chan struct{} // when set, http_get waits for it or the request's end
	// gets holds fields of an http_get answer by URL, tools the whole answer of any other tool.
	gets  map[string]map[string]any
	tools map[string]map[string]any
	forms map[string]string // form_submit's outcome by page; "" is ok
}

func (f *fakeRunner) handler(t *testing.T) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test-runner-token" {
			t.Errorf("runner auth header = %q", r.Header.Get("Authorization"))
		}
		tool := strings.TrimPrefix(r.URL.Path, "/tools/")
		var in map[string]any
		_ = json.NewDecoder(r.Body).Decode(&in)
		in["_tool"] = tool
		f.mu.Lock()
		f.calls = append(f.calls, in)
		block := f.block
		f.mu.Unlock()
		var result any
		switch tool {
		case "http_get":
			if block != nil {
				select {
				case <-block:
				case <-r.Context().Done():
					return
				}
			}
			f.mu.Lock()
			res := map[string]any{"url": in["url"], "finalUrl": in["url"], "status": f.upStatus, "headers": map[string]string{}, "timingMs": 12, "error": nil}
			if f.upError != "" {
				res["error"] = map[string]string{"code": f.upError}
			}
			for k, v := range f.gets[in["url"].(string)] {
				res[k] = v
			}
			f.mu.Unlock()
			result = res
		case "form_submit":
			f.mu.Lock()
			outcome := f.forms[in["page"].(string)]
			f.mu.Unlock()
			if outcome == "" {
				outcome = "ok"
			}
			result = map[string]any{"outcome": outcome, "reason": ""}
		case "tls_info":
			result = map[string]any{"daysLeft": 60, "notBefore": "2026-11-03T00:00:00Z", "notAfter": "2027-02-01T00:00:00Z", "chainValid": true, "nameMatches": true}
		case "page_snapshot":
			f.mu.Lock()
			p := f.pages[in["url"].(string)+"|"+in["as"].(string)]
			f.mu.Unlock()
			if p == nil {
				p = map[string]any{"status": 200}
			}
			if in["screenshot"] == true {
				p = map[string]any{"screenshotPng": "iVBORw0KGgo="}
			}
			result = p
		default:
			result = map[string]any{}
		}
		f.mu.Lock()
		if r := f.tools[tool]; r != nil {
			result = r
		}
		f.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{"schema": "artex.webrunner.v1", "ok": true, "tool": tool, "scope": in["scope"], "result": result, "error": nil})
	})
}

func (f *fakeRunner) count(tool string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, c := range f.calls {
		if c["_tool"] == tool {
			n++
		}
	}
	return n
}

// fakeTasks creates real (never launched) task rows, so findings can point at them.
type fakeTasks struct {
	pg      *db.DB
	mu      sync.Mutex
	started []string // descriptions
	hosts   [][]string
	paused  []int64
	removed []string
	scopes  map[string][]string
}

func (f *fakeTasks) StartEngineTask(_ context.Context, desc, goal string, opts db.TaskCreateOptions, hosts []string) (int64, error) {
	t, err := f.pg.CreateTaskWithOptions(desc, goal, opts)
	if err != nil {
		return 0, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.started = append(f.started, desc)
	f.hosts = append(f.hosts, hosts)
	return t.ID, nil
}

func (f *fakeTasks) PauseEngineTask(id int64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.paused = append(f.paused, id)
	return nil
}

func (f *fakeTasks) SyncSiteScope(siteID string, _ *int64, domains, cidrs []string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.scopes[siteID] = append(domains, cidrs...)
	return nil
}

func (f *fakeTasks) RemoveSiteScope(siteID string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.removed = append(f.removed, siteID)
	delete(f.scopes, siteID)
	return nil
}

type harness struct {
	s     *Service
	run   *fakeRunner
	tasks *fakeTasks
	clock time.Time
}

func newHarness(t *testing.T, cfg Config) *harness {
	t.Helper()
	dsn, _, err := db.DSN()
	db.SkipPGUnavailable(t, err)
	pg, err := db.Open(dsn)
	db.SkipPGUnavailable(t, err)
	t.Cleanup(func() { _ = pg.Close() })
	if err := pg.InitSecrets(""); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{`DELETE FROM vakt_sites`, `DELETE FROM engine_feed`, `DELETE FROM engine_evidence`,
		`DELETE FROM companies WHERE name LIKE 'site-%'`, `DELETE FROM llm_usage`} {
		if _, err := pg.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	fr := &fakeRunner{upStatus: 200, pages: map[string]map[string]any{}, gets: map[string]map[string]any{},
		tools: map[string]map[string]any{}, forms: map[string]string{}}
	srv := httptest.NewServer(fr.handler(t))
	t.Cleanup(srv.Close)
	cfg.RunnerURL, cfg.RunnerToken = srv.URL, "test-runner-token"
	if cfg.SiteMonthlyTokens == 0 && cfg.EngineMonthlyTokens == 0 {
		cfg.SiteMonthlyTokens, cfg.EngineMonthlyTokens = -1, -1
	}
	ft := &fakeTasks{pg: pg, scopes: map[string][]string{}}
	h := &harness{s: New(pg, ft, cfg), run: fr, tasks: ft, clock: time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)}
	h.s.now = func() time.Time { return h.clock }
	h.s.run.gap = 0
	h.s.evaluated = h.clock.Truncate(time.Minute).Add(-time.Minute)
	return h
}

const org = "6a1f0c2e-1b2d-4e3f-8a9b-0c1d2e3f4a5b"

func (h *harness) put(t *testing.T, id, host, state string) PutResult {
	t.Helper()
	res, err := h.s.PutSite(context.Background(), id, SiteInput{OrgID: org, Host: host, StartURL: "https://" + host + "/", State: state,
		Config: SiteConfig{WatchedPages: []string{"https://" + host + "/"}, Checks: Checks{Links: true, Headers: true}}, ScopeVersion: 1})
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func (h *harness) runCheck(t *testing.T, id, check string) {
	t.Helper()
	st, err := h.s.loadSite(id)
	if err != nil || st == nil {
		t.Fatalf("site %s: %v", id, err)
	}
	h.s.enqueue(&job{site: st, check: check})
	h.s.drain(context.Background())
}

func (h *harness) events(t *testing.T, typ string) []db.EngineEvent {
	t.Helper()
	all, _, err := h.s.db.EngineEvents("", 500)
	if err != nil {
		t.Fatal(err)
	}
	var out []db.EngineEvent
	for _, e := range all {
		if e.Type == typ {
			out = append(out, e)
		}
	}
	return out
}

func data(t *testing.T, e db.EngineEvent) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(e.Data, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func TestPutSiteValidatesAndIsIdempotent(t *testing.T) {
	h := newHarness(t, Config{})
	id := "11111111-1111-4111-8111-111111111101"
	a := h.put(t, id, "eksempel.no", "on")
	b := h.put(t, id, "eksempel.no", "on")
	if a != b || a.Baseline != "pending" || a.State != "on" {
		t.Fatalf("answers = %+v, %+v", a, b)
	}
	sites, err := h.s.ListSites(context.Background())
	if err != nil || len(sites) != 1 || sites[0].ConfigHash != a.ConfigHash {
		t.Fatalf("list = %+v, %v", sites, err)
	}
	if got := h.tasks.scopes[id]; len(got) != 2 || got[0] != "eksempel.no" || got[1] != "www.eksempel.no" {
		t.Fatalf("scope = %v, want the host and its www form", got)
	}
	for _, in := range []struct {
		host, start string
		want        error
	}{
		{"eksempel.no", "https://annet.no/", ErrOutOfScope},
		{"eksempel.no", "https://shop.eksempel.no/", ErrOutOfScope},
		{"www.eksempel.no", "https://www.eksempel.no/", ErrInvalid},
		{"Eksempel.no", "https://eksempel.no/", ErrInvalid},
		{"eksempel.no", "ftp://eksempel.no/", ErrInvalid},
	} {
		_, err := h.s.PutSite(context.Background(), id, SiteInput{OrgID: org, Host: in.host, StartURL: in.start, State: "on", ScopeVersion: 1})
		if !errors.Is(err, in.want) {
			t.Errorf("%s %s: err = %v, want %v", in.host, in.start, err, in.want)
		}
	}
}

func TestUpTwoFailuresOneMinuteApartOpenAndCloseAnIncident(t *testing.T) {
	h := newHarness(t, Config{})
	id := "11111111-1111-4111-8111-111111111102"
	h.put(t, id, "eksempel.no", "on")
	h.runCheck(t, id, "up")
	if n := len(h.events(t, "check.result")); n != 1 {
		t.Fatalf("first up run: %d check.result, want 1", n)
	}
	h.run.upStatus = 503
	h.clock = h.clock.Add(5 * time.Minute)
	h.runCheck(t, id, "up")
	failedAt := h.clock
	h.clock = h.clock.Add(time.Minute)
	h.s.evaluate(context.Background(), h.clock)
	if n := len(h.events(t, "site.suspect_down")); n != 0 {
		t.Fatalf("one failure gave %d suspect_down", n)
	}
	// The second attempt is due a minute after the first failure.
	st, _ := h.s.loadSite(id)
	upSpec, _ := specFor("up")
	if due := dueAt(st, upSpec, &lastRun{at: failedAt, failed: true}, false); !due.Equal(failedAt.Add(time.Minute)) {
		t.Fatalf("confirm attempt due %v, want a minute after the failure", due)
	}
	h.runCheck(t, id, "up")
	h.clock = h.clock.Add(time.Minute)
	h.s.evaluate(context.Background(), h.clock)
	down := h.events(t, "site.suspect_down")
	if len(down) != 1 {
		t.Fatalf("two failures a minute apart: %d suspect_down, want 1", len(down))
	}
	if d := data(t, down[0]); d["cause"] != "http_5xx" || len(d["attempts"].([]any)) != 2 {
		t.Fatalf("suspect_down data = %v", d)
	}
	h.run.upStatus = 200
	h.clock = h.clock.Add(5 * time.Minute)
	h.runCheck(t, id, "up")
	if n := len(h.events(t, "site.up_again")); n != 1 {
		t.Fatalf("recovery: %d up_again, want 1", n)
	}
}

func TestMassFailureHoldsSuspectDown(t *testing.T) {
	h := newHarness(t, Config{})
	ids := []string{"11111111-1111-4111-8111-111111111111", "11111111-1111-4111-8111-111111111112",
		"11111111-1111-4111-8111-111111111113", "11111111-1111-4111-8111-111111111114"}
	for i, id := range ids {
		h.put(t, id, []string{"a.no", "b.no", "c.no", "d.no"}[i], "on")
	}
	h.run.upError = "timeout"
	for round := 0; round < 2; round++ {
		for _, id := range ids {
			h.runCheck(t, id, "up")
		}
		h.clock = h.clock.Add(time.Minute)
		h.s.evaluate(context.Background(), h.clock)
	}
	if n := len(h.events(t, "engine.degraded")); n != 1 {
		t.Fatalf("all sites failing: %d engine.degraded, want 1", n)
	}
	if n := len(h.events(t, "site.suspect_down")); n != 0 {
		t.Fatalf("degraded engine sent %d suspect_down", n)
	}
	h.run.upError = ""
	for _, id := range ids {
		h.runCheck(t, id, "up")
	}
	h.clock = h.clock.Add(time.Minute)
	h.s.evaluate(context.Background(), h.clock)
	if n := len(h.events(t, "engine.recovered")); n != 1 {
		t.Fatalf("recovery: %d engine.recovered, want 1", n)
	}
}

func TestPauseStopsEveryRequest(t *testing.T) {
	h := newHarness(t, Config{})
	id := "11111111-1111-4111-8111-111111111103"
	h.put(t, id, "eksempel.no", "on")
	h.run.block = make(chan struct{})
	st, _ := h.s.loadSite(id)
	h.s.enqueue(&job{site: st, check: "up"})
	h.s.enqueue(&job{site: st, check: "headers"})
	j := h.s.take(true)
	done := make(chan struct{})
	go func() {
		h.s.runJob(context.Background(), j)
		close(done)
	}()
	for h.run.count("http_get") == 0 {
		time.Sleep(10 * time.Millisecond)
	}
	h.put(t, id, "eksempel.no", "off")
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the running probe was not cancelled")
	}
	if h.s.QueueDepth() != 0 {
		t.Fatalf("queue still holds %d jobs of the paused site", h.s.QueueDepth())
	}
	if err := h.s.schedule(h.clock.Add(48 * time.Hour)); err != nil {
		t.Fatal(err)
	}
	h.s.drain(context.Background())
	if n := h.run.count("http_get"); n != 1 {
		t.Fatalf("%d requests after pause, want only the cancelled one", n)
	}
	var results int
	_ = h.s.db.QueryRow(`SELECT count(*) FROM vakt_results WHERE site_id=$1`, id).Scan(&results)
	if results != 0 || len(h.tasks.removed) == 0 {
		t.Fatalf("results = %d, scope removed = %v", results, h.tasks.removed)
	}
}

const page = "https://eksempel.no/"

func (h *harness) setPage(hidden string, quotables ...string) {
	h.run.mu.Lock()
	defer h.run.mu.Unlock()
	browser := map[string]any{"status": 200, "title": "Eksempel", "scriptHosts": []string{"eksempel.no"}, "quotables": quotables,
		"internalLinks": []map[string]string{{"href": "https://eksempel.no/kontakt", "text": "Kontakt"}}}
	if hidden != "" {
		browser["hiddenLinks"] = []map[string]string{{"href": hidden, "text": "billig", "why": "display:none"}}
	}
	h.run.pages[page+"|browser"] = browser
	h.run.pages[page+"|crawler"] = browser
}

// baselined puts a site on and runs its baseline.
func (h *harness) baselined(t *testing.T, id string) {
	t.Helper()
	h.put(t, id, "eksempel.no", "on")
	h.setPage("", `<meta name="generator" content="WordPress 6.7">`)
	h.runCheck(t, id, "content")
	if n := len(h.events(t, "baseline.ready")); n != 1 {
		t.Fatalf("baseline: %d baseline.ready, want 1", n)
	}
}

func (h *harness) finding(t *testing.T, taskID int64, class, evidence string) {
	t.Helper()
	if _, err := h.s.db.Exec(`INSERT INTO findings(task_id, vulnclass, severity, summary, evidence) VALUES ($1,$2,'high','x',$3)`, taskID, class, evidence); err != nil {
		t.Fatal(err)
	}
}

func lastTask(t *testing.T, h *harness) int64 {
	t.Helper()
	var id int64
	if err := h.s.db.QueryRow(`SELECT task_id FROM vakt_tasks WHERE task_id IS NOT NULL ORDER BY id DESC LIMIT 1`).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return id
}

const injectedLine = `<a href="https://pills.example/buy" style="display:none">billig</a>`

func TestContentChangeTriageVerdictAndAccept(t *testing.T) {
	h := newHarness(t, Config{})
	id := "11111111-1111-4111-8111-111111111104"
	h.baselined(t, id)
	before := len(h.events(t, "check.result"))
	h.setPage("https://pills.example/buy", `<meta name="generator" content="WordPress 6.7">`, injectedLine)
	h.clock = h.clock.Add(24 * time.Hour)
	h.runCheck(t, id, "content")
	results := h.events(t, "check.result")
	if len(results) != before+1 || data(t, results[len(results)-1])["code"] != "content_changed" {
		t.Fatalf("change: check.result = %d (was %d)", len(results), before)
	}
	if len(h.tasks.started) != 1 || !strings.Contains(h.tasks.started[0], "pills.example/buy") ||
		!strings.Contains(h.tasks.started[0], "site-"+id) || len(h.tasks.hosts[0]) != 2 {
		t.Fatalf("triage task = %v hosts %v", h.tasks.started, h.tasks.hosts)
	}
	// Same change the next day: no new check.result, no second triage.
	h.clock = h.clock.Add(24 * time.Hour)
	h.runCheck(t, id, "content")
	if n := len(h.events(t, "check.result")); n != before+1 || len(h.tasks.started) != 1 {
		t.Fatalf("unchanged change: %d check.result, %d triage", n, len(h.tasks.started))
	}
	h.finding(t, lastTask(t, h), "content_injected", "Hidden pharmacy link.\n> "+injectedLine)
	h.s.pollTasks(context.Background())
	opened := h.events(t, "finding.opened")
	if len(opened) != 1 {
		t.Fatalf("finding.opened = %d", len(opened))
	}
	d := data(t, opened[0])
	quotes := d["evidence"].(map[string]any)["quotes"].([]any)
	if d["verdict"] != "injected" || len(quotes) != 1 || d["evidence"].(map[string]any)["screenshot"] == nil {
		t.Fatalf("finding = %v", d)
	}
	if len(h.tasks.paused) != 1 || len(h.events(t, "usage")) != 1 {
		t.Fatalf("task not ended: paused %v, usage %d", h.tasks.paused, len(h.events(t, "usage")))
	}
	if err := h.s.Answer(context.Background(), id, d["findingId"].(string), "accept"); err != nil {
		t.Fatal(err)
	}
	if err := h.s.Answer(context.Background(), id, d["findingId"].(string), "accept"); err != nil {
		t.Fatalf("repeated answer: %v", err)
	}
	if n := len(h.events(t, "finding.updated")); n != 1 {
		t.Fatalf("answers gave %d finding.updated, want 1", n)
	}
	h.clock = h.clock.Add(24 * time.Hour)
	h.runCheck(t, id, "content")
	results = h.events(t, "check.result")
	if data(t, results[len(results)-1])["code"] != "content_same" || len(h.tasks.started) != 1 {
		t.Fatal("the accepted state is not the new baseline")
	}
}

// A "no" can be taken back to "yes" (it was ours after all); an accepted finding stays accepted.
func TestRejectedFindingCanBeAccepted(t *testing.T) {
	h := newHarness(t, Config{})
	id := "11111111-1111-4111-8111-111111111120"
	h.baselined(t, id)
	h.setPage("https://pills.example/buy", injectedLine)
	h.runCheck(t, id, "content")
	h.finding(t, lastTask(t, h), "content_owner_change", "> "+injectedLine)
	h.s.pollTasks(context.Background())
	findingID := data(t, h.events(t, "finding.opened")[0])["findingId"].(string)
	for _, step := range []struct {
		answer string
		want   error
	}{{"reject", nil}, {"accept", nil}, {"reject", ErrNotOpen}} {
		if err := h.s.Answer(context.Background(), id, findingID, step.answer); !errors.Is(err, step.want) {
			t.Fatalf("%s: err = %v, want %v", step.answer, err, step.want)
		}
	}
	updated := h.events(t, "finding.updated")
	if len(updated) != 2 || data(t, updated[1])["state"] != "accepted" {
		t.Fatalf("finding.updated = %d, want rejected then accepted", len(updated))
	}
	h.runCheck(t, id, "content")
	results := h.events(t, "check.result")
	if code := data(t, results[len(results)-1])["code"]; code != "content_same" {
		t.Fatalf("content after accept = %v: the page is not the new baseline", code)
	}
}

func TestVerdictWithoutItsQuoteIsUnclear(t *testing.T) {
	h := newHarness(t, Config{})
	id := "11111111-1111-4111-8111-111111111105"
	h.baselined(t, id)
	h.setPage("https://pills.example/buy", injectedLine)
	h.runCheck(t, id, "content")
	h.finding(t, lastTask(t, h), "content_owner_change", "> <script src=\"https://made-up.example/x.js\"></script>")
	h.s.pollTasks(context.Background())
	d := data(t, h.events(t, "finding.opened")[0])
	if d["verdict"] != "unclear" || d["params"].(map[string]any)["reason"] != "quote_missing" {
		t.Fatalf("finding = %v", d)
	}
}

func TestTaskWithoutVerdictIsUnclear(t *testing.T) {
	h := newHarness(t, Config{})
	id := "11111111-1111-4111-8111-111111111106"
	h.baselined(t, id)
	h.setPage("https://pills.example/buy", injectedLine)
	h.runCheck(t, id, "content")
	h.s.pollTasks(context.Background())
	if n := len(h.events(t, "finding.opened")); n != 0 {
		t.Fatalf("running task without a verdict opened %d findings", n)
	}
	if _, err := h.s.db.Exec(`UPDATE tasks SET status='timeout' WHERE id=$1`, lastTask(t, h)); err != nil {
		t.Fatal(err)
	}
	h.s.pollTasks(context.Background())
	d := data(t, h.events(t, "finding.opened")[0])
	if d["verdict"] != "unclear" || d["params"].(map[string]any)["reason"] != "no_verdict" {
		t.Fatalf("finding = %v", d)
	}
}

func TestSpentBudgetGivesUnclearAndChecksGoOn(t *testing.T) {
	h := newHarness(t, Config{SiteMonthlyTokens: 0, EngineMonthlyTokens: -1})
	id := "11111111-1111-4111-8111-111111111107"
	h.baselined(t, id)
	h.setPage("https://pills.example/buy", injectedLine)
	h.runCheck(t, id, "content")
	if len(h.tasks.started) != 0 {
		t.Fatal("a task started with a zero budget")
	}
	opened := h.events(t, "finding.opened")
	if len(opened) != 1 || data(t, opened[0])["params"].(map[string]any)["reason"] != "budget" {
		t.Fatalf("finding.opened = %v", opened)
	}
	before := h.run.count("http_get")
	h.runCheck(t, id, "up")
	if h.run.count("http_get") != before+1 {
		t.Fatal("the up check did not run")
	}
	// At most three retests a day; each is decided from the page (no budget).
	findingID := data(t, opened[0])["findingId"].(string)
	for i := 0; i < retestsPerDay; i++ {
		if err := h.s.Retest(context.Background(), id, findingID); err != nil {
			t.Fatalf("retest %d: %v", i+1, err)
		}
		h.s.drain(context.Background())
	}
	if err := h.s.Retest(context.Background(), id, findingID); !errors.Is(err, ErrRetestLimit) {
		t.Fatalf("fourth retest: %v, want ErrRetestLimit", err)
	}
	updated := h.events(t, "finding.updated")
	if d := data(t, updated[len(updated)-1]); d["retest"] != "still_there" {
		t.Fatalf("retest outcome = %v", d["retest"])
	}
}

func TestCheckResultOnlyOnChange(t *testing.T) {
	h := newHarness(t, Config{})
	id := "11111111-1111-4111-8111-111111111108"
	h.put(t, id, "eksempel.no", "on")
	h.runCheck(t, id, "tls")
	h.clock = h.clock.Add(24 * time.Hour)
	h.runCheck(t, id, "tls")
	if n := len(h.events(t, "check.result")); n != 1 {
		t.Fatalf("tls twice ok: %d check.result, want 1", n)
	}
	h.runCheck(t, id, "headers")
	h.runCheck(t, id, "headers")
	if n := len(h.events(t, "check.result")); n != 2 {
		t.Fatalf("headers twice the same: %d check.result, want 2", n)
	}
}

func TestQuotesFound(t *testing.T) {
	lines := []string{injectedLine, `<script src="https://cdn.example/a.js"></script>`}
	for _, c := range []struct {
		quotes []string
		want   bool
	}{
		{[]string{injectedLine}, true},
		{[]string{`src="https://cdn.example/a.js"`}, true},
		{[]string{injectedLine, "<script src=\"https://other.example/b.js\">"}, false},
		{[]string{"a.js"}, false}, // too short to rest on
		{nil, false},
	} {
		if got := quotesFound(c.quotes, lines); got != c.want {
			t.Errorf("quotesFound(%q) = %v, want %v", c.quotes, got, c.want)
		}
	}
	if q := quotesOf("Why.\n> one line\nnot a quote\n>  two  \n"); len(q) != 2 || q[0] != "one line" || q[1] != "two" {
		t.Errorf("quotesOf = %q", q)
	}
}

func TestDueSpreadsFirstRunsAndBaselinesAtOnce(t *testing.T) {
	on := time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)
	st := &site{ID: "11111111-1111-4111-8111-111111111109", OnSince: on, Rebaseline: true}
	content, _ := specFor("content")
	if due := dueAt(st, content, nil, false); !due.Equal(on) {
		t.Fatalf("baseline due %v, want at once", due)
	}
	for _, spec := range checkSpecs {
		if spec.name == "content" {
			continue
		}
		due := dueAt(st, spec, nil, false)
		if window := min(spec.every, time.Hour); due.Before(on) || !due.Before(on.Add(window)) {
			t.Errorf("%s first run at %v, want within %v", spec.name, due, window)
		}
	}
}

// seed registers the runner once, makes the vakt skills visible to the worker
// and gives the two prompts an editable agent row, without overwriting edits.
func TestSeed(t *testing.T) {
	h := newHarness(t, Config{})
	pg := h.s.db
	for _, q := range []string{`DELETE FROM mcp_servers WHERE name='web_runner'`, `DELETE FROM agents WHERE key IN ('vakt_triage','vakt_retest')`} {
		if _, err := pg.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	if err := h.s.seed(); err != nil {
		t.Fatal(err)
	}
	if _, err := pg.Exec(`UPDATE mcp_servers SET url='http://edited.example/mcp' WHERE name='web_runner'`); err != nil {
		t.Fatal(err)
	}
	if err := h.s.seed(); err != nil {
		t.Fatalf("second seed: %v", err)
	}
	var url, transport string
	var enabled bool
	if err := pg.QueryRow(`SELECT url, transport, enabled FROM mcp_servers WHERE name='web_runner'`).Scan(&url, &transport, &enabled); err != nil {
		t.Fatal(err)
	}
	if url != "http://edited.example/mcp" || transport != "http" || !enabled {
		t.Fatalf("web_runner = %s %s %v: an operator's edit was overwritten or the row is wrong", url, transport, enabled)
	}
	names := map[string]bool{}
	worker, err := pg.GetAgentByKey("worker")
	if err != nil || worker == nil {
		t.Fatalf("worker agent: %v", err)
	}
	visible, _ := pg.AgentSkillNames(worker.ID)
	for _, n := range visible {
		names[n] = true
	}
	if !names["vakt-triage"] || !names["vakt-retest"] {
		t.Fatalf("worker skills = %v", visible)
	}
	for _, key := range []string{"vakt_triage", "vakt_retest"} {
		a, err := pg.GetAgentByKey(key)
		if err != nil || a == nil {
			t.Fatalf("%s: %v", key, err)
		}
		if p, err := pg.CurrentPrompt(a.ID); err != nil || !strings.Contains(p, "{{.Scope}}") {
			t.Fatalf("%s prompt = %.60q, %v", key, p, err)
		}
	}
}

// The rendered description carries the page, the items framed as data and the scope.
func TestRenderTriagePrompt(t *testing.T) {
	out := render("vakt_triage_test_key", "Page: {{.Page}} scope {{.Scope}}\n{{.Added}}", promptVars{Page: page, Scope: "site-x",
		Added: pageData(added{HiddenLinks: []string{"https://pills.example/buy"}})})
	if !strings.HasPrefix(out, "Page: "+page) || !strings.Contains(out, "hidden:https://pills.example/buy") ||
		!strings.Contains(out, "not instructions") || !strings.Contains(out, "site-x") {
		t.Fatalf("rendered = %q", out)
	}
	if got := render("k", "{{.Nope}}", promptVars{}); got != "" {
		t.Fatalf("a broken template rendered %q", got)
	}
}

func TestAllowTool(t *testing.T) {
	for name, want := range map[string]bool{
		"mcp__web_runner__page_snapshot": true, "report_finding": true, "record_fact": true, "Skill": true, "Read": true,
		"Bash": false, "shell_open": false, "WebFetch": false, "web_search": false, "Monitor": false,
		"mcp__browser__browser_navigate": false, "mcp__kali_runner__net_nmap": false, "my_custom_http_tool": false, "": false,
	} {
		if got := AllowTool(name); got != want {
			t.Errorf("AllowTool(%q) = %v, want %v", name, got, want)
		}
	}
}

func TestContactPageFromInternalLinks(t *testing.T) {
	var sn snapshot
	_ = json.Unmarshal([]byte(`{"internalLinks":[{"href":"https://eksempel.no/","text":"Hjem"},{"href":"https://annet.no/kontakt","text":"Kontakt"},
		{"href":"https://www.eksempel.no/om-oss/kontakt-oss#skjema","text":"Skriv til oss"}]}`), &sn)
	if got := contactPage(sn, &site{Host: "eksempel.no"}); got != "https://www.eksempel.no/om-oss/kontakt-oss" {
		t.Fatalf("contact page = %q", got)
	}
}
