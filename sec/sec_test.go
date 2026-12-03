package sec

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// fakeTasks stands in for the ARTEX server: StartEngineTask creates a real task
// row (so findings and status reads work), without the target gate or pins the
// real server adds. Those are covered by the server package's end-to-end test.
type fakeTasks struct {
	pg *db.DB
	mu sync.Mutex

	desc, goal []string
	opts       []db.TaskCreateOptions
	hosts      [][]string
	stopped    []int64
	retested   []int64
	reloads    int
	nextRetest int64
}

func (f *fakeTasks) StartEngineTask(_ context.Context, desc, goal string, opts db.TaskCreateOptions, hosts []string) (int64, error) {
	t, err := f.pg.CreateTaskWithOptions(desc, goal, opts)
	if err != nil {
		return 0, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.desc = append(f.desc, desc)
	f.goal = append(f.goal, goal)
	f.opts = append(f.opts, opts)
	f.hosts = append(f.hosts, hosts)
	return t.ID, nil
}

func (f *fakeTasks) StopEngineTask(id int64) error {
	f.mu.Lock()
	f.stopped = append(f.stopped, id)
	f.mu.Unlock()
	_, err := f.pg.Exec(`UPDATE tasks SET status='failed', end_reason=$2 WHERE id=$1`, id, db.EndReasonStopped)
	return err
}

func (f *fakeTasks) StartEngineRetest(_ context.Context, findingID int64, _ []string) (int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.retested = append(f.retested, findingID)
	f.nextRetest++
	return f.nextRetest, nil
}

func (f *fakeTasks) ReloadInterceptRules() {
	f.mu.Lock()
	f.reloads++
	f.mu.Unlock()
}

type harness struct {
	s     *Service
	tasks *fakeTasks
	clock time.Time
}

const org = "6a1f0c2e-1b2d-4e3f-8a9b-0c1d2e3f4a5b"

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
	for _, q := range []string{`DELETE FROM sec_orders`, `DELETE FROM engine_feed`, `DELETE FROM findings`,
		`DELETE FROM companies WHERE name LIKE 'order-%'`, `DELETE FROM llm_usage`,
		`DELETE FROM task_templates WHERE name LIKE 'sikkerhetssjekk-%'`} {
		if _, err := pg.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	ft := &fakeTasks{pg: pg}
	h := &harness{s: New(pg, ft, cfg), tasks: ft, clock: time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)}
	h.s.now = func() time.Time { return h.clock }
	if err := h.s.Seed(); err != nil {
		t.Fatal(err)
	}
	return h
}

func (h *harness) order(id, profile string, start, end time.Time) CheckInput {
	return CheckInput{OrderID: id, OrgID: org, Hosts: []string{"eksempel.no", "www.eksempel.no"}, Profile: profile,
		Window: Window{Start: start, End: end}, AuthorisationHash: "abc123", Contact: Contact{Name: "Kari", Phone: "+4799999999"}}
}

func (h *harness) window() (time.Time, time.Time) {
	return h.clock.Add(-time.Hour), h.clock.Add(48 * time.Hour)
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

func eventData(t *testing.T, e db.EngineEvent) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(e.Data, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

const orderID = "11111111-2222-3333-4444-555555555555"

func TestStartWindowRefusals(t *testing.T) {
	h := newHarness(t, Config{StandardEnabled: true, EngineMonthlyTokens: -1})
	start, end := h.window()
	for name, in := range map[string]CheckInput{
		"before start": h.order(orderID, "passive", h.clock.Add(time.Hour), h.clock.Add(2*time.Hour)),
		"after end":    h.order(orderID, "passive", h.clock.Add(-48*time.Hour), h.clock.Add(-time.Hour)),
		"too long":     h.order(orderID, "passive", start, start.Add(15*24*time.Hour)),
	} {
		if _, err := h.s.Start(context.Background(), in); err != ErrOutsideWindow {
			t.Errorf("%s: err=%v, want outside_window", name, err)
		}
	}
	if n := len(h.tasks.desc); n != 0 {
		t.Fatalf("a refused order started %d tasks", n)
	}
	_ = end
}

func TestStandardRefusedWhileDisabled(t *testing.T) {
	h := newHarness(t, Config{StandardEnabled: false, EngineMonthlyTokens: -1})
	start, end := h.window()
	if _, err := h.s.Start(context.Background(), h.order(orderID, "standard", start, end)); err != ErrProfileDisabled {
		t.Fatalf("standard while disabled: err=%v, want profile_disabled", err)
	}
	// Passive is always allowed.
	if state, err := h.s.Start(context.Background(), h.order(orderID, "passive", start, end)); err != nil || state != "started" {
		t.Fatalf("passive: %q %v", state, err)
	}
}

func TestBudgetCeilingRefusesNewOrder(t *testing.T) {
	h := newHarness(t, Config{StandardEnabled: true, EngineMonthlyTokens: 100})
	if _, err := h.s.db.Exec(`INSERT INTO llm_usage(ts, task_id, input_tokens, output_tokens) VALUES (now(), '999', 80, 40)`); err != nil {
		t.Fatal(err)
	}
	start, end := h.window()
	if _, err := h.s.Start(context.Background(), h.order(orderID, "passive", start, end)); err != ErrBudgetExhausted {
		t.Fatalf("over ceiling: err=%v, want budget_exhausted", err)
	}
}

func TestIdempotentStartAndTemplateApplication(t *testing.T) {
	h := newHarness(t, Config{StandardEnabled: true, EngineMonthlyTokens: -1})
	start, end := h.window()
	state, err := h.s.Start(context.Background(), h.order(orderID, "standard", start, end))
	if err != nil || state != "started" {
		t.Fatalf("start: %q %v", state, err)
	}
	again, err := h.s.Start(context.Background(), h.order(orderID, "standard", start, end))
	if err != nil || again != "started" {
		t.Fatalf("repeat: %q %v", again, err)
	}
	if n := len(h.tasks.desc); n != 1 {
		t.Fatalf("repeat started %d tasks, want one", n)
	}
	// The template's goal, description and intercept rules fill the task.
	if h.tasks.desc[0] != standardDesc || h.tasks.goal[0] != standardGoal {
		t.Fatal("task goal/description not from the template")
	}
	opts := h.tasks.opts[0]
	// Scope is the target gate's job; the template carries no task-level asset
	// rules (a blanket CIDR rule would block the authorised hosts by their IP).
	if len(opts.InterceptRules) != 0 {
		t.Fatalf("intercept rules = %+v, want none", opts.InterceptRules)
	}
	if opts.CoverageEnabled == nil || *opts.CoverageEnabled {
		t.Fatal("coverage should be off")
	}
	// timeout_seconds = seconds to window.end (48h here, minus one hour already
	// elapsed in the clock vs window start is irrelevant — it counts from now).
	wantTimeout := int(end.Sub(h.clock).Seconds())
	if opts.TimeoutSeconds < wantTimeout-2 || opts.TimeoutSeconds > wantTimeout {
		t.Fatalf("timeout = %d, want ~%d", opts.TimeoutSeconds, wantTimeout)
	}
	if len(h.tasks.hosts[0]) != 2 || h.tasks.hosts[0][0] != "eksempel.no" {
		t.Fatalf("hosts passed = %v", h.tasks.hosts[0])
	}
	// The company order-<id> exists with the order's hosts as its scope.
	c, err := h.s.db.Companies().GetCompanyByName("order-" + orderID)
	if err != nil || c == nil {
		t.Fatalf("company: %v %v", c, err)
	}
	// Exactly one security.status started event.
	st := h.events(t, "security.status")
	if len(st) != 1 || eventData(t, st[0])["state"] != "started" || st[0].OrderID != orderID {
		t.Fatalf("status events = %+v", st)
	}
}

func TestFeedFindingsAndFinish(t *testing.T) {
	h := newHarness(t, Config{StandardEnabled: true, EngineMonthlyTokens: -1, PriceInPerMTok: 3, PriceOutPerMTok: 15})
	start, end := h.window()
	if _, err := h.s.Start(context.Background(), h.order(orderID, "passive", start, end)); err != nil {
		t.Fatal(err)
	}
	taskID := *mustOrder(t, h).TaskID
	fid, err := h.s.db.AddFinding(taskID, 0, "missing_headers", "No HSTS", "low",
		"The site sends no Strict-Transport-Security header.", "see https://eksempel.no/ response; contact kari@eksempel.no", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	h.s.tick(context.Background())
	fe := h.events(t, "security.finding")
	if len(fe) != 1 {
		t.Fatalf("finding events = %d, want 1", len(fe))
	}
	d := eventData(t, fe[0])
	if d["vulnclass"] != "missing_headers" || d["severity"] != "low" || d["url"] != "https://eksempel.no/" {
		t.Fatalf("finding data = %+v", d)
	}
	if ev, _ := d["evidence"].(string); ev == "" || contains(ev, "kari@eksempel.no") {
		t.Fatalf("evidence not masked: %q", ev)
	}
	// Unchanged → no new event; a severity change → a second event.
	h.s.tick(context.Background())
	if len(h.events(t, "security.finding")) != 1 {
		t.Fatal("unchanged finding re-emitted")
	}
	if _, err := h.s.db.Exec(`UPDATE findings SET severity='high' WHERE id=$1`, fid); err != nil {
		t.Fatal(err)
	}
	h.s.tick(context.Background())
	if len(h.events(t, "security.finding")) != 2 {
		t.Fatal("changed finding not re-emitted")
	}
	// The task ends done → the order finishes, with a usage event.
	if _, err := h.s.db.Exec(`INSERT INTO llm_usage(ts, task_id, input_tokens, output_tokens) VALUES (now(), $1, 1000000, 100000)`, itoa(taskID)); err != nil {
		t.Fatal(err)
	}
	if _, err := h.s.db.Exec(`UPDATE tasks SET status='done' WHERE id=$1`, taskID); err != nil {
		t.Fatal(err)
	}
	h.s.tick(context.Background())
	st := h.events(t, "security.status")
	if len(st) != 2 || eventData(t, st[1])["state"] != "finished" {
		t.Fatalf("status events = %+v", st)
	}
	use := h.events(t, "usage")
	if len(use) != 1 || eventData(t, use[0])["kind"] != "security" {
		t.Fatalf("usage events = %+v", use)
	}
	if cost, _ := eventData(t, use[0])["costUsd"].(float64); cost < 4.49 || cost > 4.51 {
		t.Fatalf("cost = %v, want ~4.50", cost)
	}
}

func TestStopMarksOrderStoppedAndFinal(t *testing.T) {
	h := newHarness(t, Config{StandardEnabled: true, EngineMonthlyTokens: -1})
	start, end := h.window()
	if _, err := h.s.Start(context.Background(), h.order(orderID, "passive", start, end)); err != nil {
		t.Fatal(err)
	}
	taskID := *mustOrder(t, h).TaskID
	if err := h.s.Stop(context.Background(), orderID, "customer"); err != nil {
		t.Fatal(err)
	}
	o := mustOrder(t, h)
	if o.State != "stopped" {
		t.Fatalf("state = %s, want stopped", o.State)
	}
	if len(h.tasks.stopped) != 1 || h.tasks.stopped[0] != taskID {
		t.Fatalf("stopped tasks = %v", h.tasks.stopped)
	}
	// Idempotent, and the feed never re-finishes a stopped order.
	if err := h.s.Stop(context.Background(), orderID, "staff"); err != nil {
		t.Fatal(err)
	}
	h.s.tick(context.Background())
	st := h.events(t, "security.status")
	if len(st) != 2 || eventData(t, st[1])["state"] != "stopped" {
		t.Fatalf("status events = %+v", st)
	}
	if err := h.s.Stop(context.Background(), "99999999-0000-0000-0000-000000000000", "staff"); err != ErrNotFound {
		t.Fatalf("stop unknown order: %v", err)
	}
}

// The window ends the run even when the task's own timeout has not fired
// (its deadline counts from its first run, and a pause adds time to it).
func TestWindowEndStopsTheTask(t *testing.T) {
	h := newHarness(t, Config{StandardEnabled: true, EngineMonthlyTokens: -1})
	start, end := h.window()
	if _, err := h.s.Start(context.Background(), h.order(orderID, "passive", start, end)); err != nil {
		t.Fatal(err)
	}
	taskID := *mustOrder(t, h).TaskID
	h.s.tick(context.Background())
	if len(h.tasks.stopped) != 0 {
		t.Fatal("stopped inside the window")
	}
	h.clock = end
	h.s.tick(context.Background())
	if len(h.tasks.stopped) != 1 || h.tasks.stopped[0] != taskID {
		t.Fatalf("stopped = %v, want the order's task at window end", h.tasks.stopped)
	}
	st := h.events(t, "security.status")
	if len(st) != 2 || eventData(t, st[1])["state"] != "finished" || eventData(t, st[1])["reason"] != "window_end" {
		t.Fatalf("status events = %+v", st)
	}
}

// A finding written just before a stop, and staff's later re-triage of it, still
// reach the feed after the order ended.
func TestFindingsFollowedAfterStop(t *testing.T) {
	h := newHarness(t, Config{StandardEnabled: true, EngineMonthlyTokens: -1})
	start, end := h.window()
	if _, err := h.s.Start(context.Background(), h.order(orderID, "passive", start, end)); err != nil {
		t.Fatal(err)
	}
	taskID := *mustOrder(t, h).TaskID
	fid, err := h.s.db.AddFinding(taskID, 0, "missing_headers", "No CSP", "low", "s", "e", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := h.s.Stop(context.Background(), orderID, "customer"); err != nil {
		t.Fatal(err)
	}
	h.s.tick(context.Background())
	if n := len(h.events(t, "security.finding")); n != 1 {
		t.Fatalf("finding events after stop = %d, want 1", n)
	}
	if _, err := h.s.db.Exec(`UPDATE findings SET status='false_positive' WHERE id=$1`, fid); err != nil {
		t.Fatal(err)
	}
	h.s.tick(context.Background())
	if n := len(h.events(t, "security.finding")); n != 2 {
		t.Fatalf("finding events after re-triage = %d, want 2", n)
	}
	if st := h.events(t, "security.status"); len(st) != 2 {
		t.Fatalf("an ended order was finalised again: %+v", st)
	}
}

func TestRetestWindow(t *testing.T) {
	h := newHarness(t, Config{StandardEnabled: true, EngineMonthlyTokens: -1})
	start, end := h.window()
	if _, err := h.s.Start(context.Background(), h.order(orderID, "standard", start, end)); err != nil {
		t.Fatal(err)
	}
	taskID := *mustOrder(t, h).TaskID
	fid, err := h.s.db.AddFinding(taskID, 0, "xss", "Reflected XSS", "high", "s", "e", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	findingID := itoa(fid)
	// After retestUntil.
	if err := h.s.Retest(context.Background(), orderID, findingID, h.clock.Add(-time.Hour)); err != ErrRetestOver {
		t.Fatalf("past retestUntil: %v", err)
	}
	// retestUntil more than 60 days after the window end.
	if err := h.s.Retest(context.Background(), orderID, findingID, end.Add(61*24*time.Hour)); err != ErrRetestOver {
		t.Fatalf("beyond 60 days: %v", err)
	}
	// A finding that is not the order's.
	other, _ := h.s.db.AddFinding(0, 0, "x", "x", "low", "s", "e", "w", nil)
	if err := h.s.Retest(context.Background(), orderID, itoa(other), end.Add(10*24*time.Hour)); err != ErrNotFound {
		t.Fatalf("foreign finding: %v", err)
	}
	// Inside the window.
	if err := h.s.Retest(context.Background(), orderID, findingID, end.Add(10*24*time.Hour)); err != nil {
		t.Fatalf("valid retest: %v", err)
	}
	if len(h.tasks.retested) != 1 || h.tasks.retested[0] != fid {
		t.Fatalf("retested = %v", h.tasks.retested)
	}
}

func mustOrder(t *testing.T, h *harness) *order {
	t.Helper()
	o, err := h.s.loadOrder(h.s.db, orderID, false)
	if err != nil {
		t.Fatal(err)
	}
	return o
}

func contains(s, sub string) bool { return strings.Contains(s, sub) }

func itoa(n int64) string { return strconv.FormatInt(n, 10) }
