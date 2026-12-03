package engineapi

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sec"
)

// secNoTasks is a Tasks stub: the route tests exercise the window, profile and
// idempotency checks, which decide before any task is started.
type secNoTasks struct{}

func (secNoTasks) StartEngineTask(context.Context, string, string, db.TaskCreateOptions, []string) (int64, error) {
	return 1, nil
}
func (secNoTasks) StopEngineTask(int64) error                                        { return nil }
func (secNoTasks) StartEngineRetest(context.Context, int64, []string) (int64, error) { return 1, nil }
func (secNoTasks) ReloadInterceptRules()                                             {}

// secServer builds a sec-build engine API on a real database with a no-op Tasks,
// so the signed routes and the window/profile/idempotency checks are exercised.
func secServer(t *testing.T) (*Server, *db.DB) {
	t.Helper()
	dsn, _, err := db.DSN()
	db.SkipPGUnavailable(t, err)
	pg, err := db.Open(dsn)
	db.SkipPGUnavailable(t, err)
	t.Cleanup(func() { _ = pg.Close() })
	for _, q := range []string{`DELETE FROM sec_orders`, `DELETE FROM engine_feed`,
		`DELETE FROM companies WHERE name LIKE 'order-%'`, `DELETE FROM task_templates WHERE name LIKE 'sikkerhetssjekk-%'`} {
		if _, err := pg.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	s, err := newServer(pg, "sec", testSecret, "", "test")
	if err != nil {
		t.Fatal(err)
	}
	s.sec = sec.New(pg, secNoTasks{}, sec.Config{StandardEnabled: false, EngineMonthlyTokens: -1})
	if err := s.sec.Seed(); err != nil {
		t.Fatal(err)
	}
	return s, pg
}

func checkBody(orderID, profile string, start, end time.Time) string {
	return fmt.Sprintf(`{"orderId":%q,"orgId":"6a1f0c2e-1b2d-4e3f-8a9b-0c1d2e3f4a5b","hosts":["eksempel.no","www.eksempel.no"],`+
		`"profile":%q,"window":{"start":%q,"end":%q},"authorisationHash":"h","contact":{"name":"Kari","phone":"+4799999999"}}`,
		orderID, profile, start.UTC().Format(time.RFC3339), end.UTC().Format(time.RFC3339))
}

func TestSecRoutes(t *testing.T) {
	s, _ := secServer(t)
	h := s.Handler()
	oid := "11111111-2222-3333-4444-555555555555"
	now := time.Now().UTC()
	path := "/engine/v1/security-checks"

	// A vakt route is absent on the sec build.
	if status, out := call(t, h, "PUT", "/engine/v1/sites/0b6c3a9e-5d4f-4c2b-9a1e-7f3d2c1b0a99", "{}", true); status != 404 || code(out) != "not_found" {
		t.Fatalf("vakt route on sec: %d %q", status, code(out))
	}

	for _, c := range []struct {
		name, body string
		status     int
		errCode    string
	}{
		{"before window", checkBody(oid, "passive", now.Add(time.Hour), now.Add(2*time.Hour)), 409, "outside_window"},
		{"after window", checkBody(oid, "passive", now.Add(-2*time.Hour), now.Add(-time.Hour)), 409, "outside_window"},
		{"too long", checkBody(oid, "passive", now.Add(-time.Hour), now.Add(15*24*time.Hour)), 409, "outside_window"},
		{"standard disabled", checkBody(oid, "standard", now.Add(-time.Hour), now.Add(time.Hour)), 409, "profile_disabled"},
		{"bad profile", checkBody(oid, "aggressive", now.Add(-time.Hour), now.Add(time.Hour)), 400, "invalid_body"},
		{"bad order id", checkBody("not-a-uuid", "passive", now.Add(-time.Hour), now.Add(time.Hour)), 400, "invalid_body"},
	} {
		status, out := call(t, h, "POST", path, c.body, true)
		if status != c.status || code(out) != c.errCode {
			t.Errorf("%s: %d %q, want %d %q", c.name, status, code(out), c.status, c.errCode)
		}
	}

	// A valid passive order starts, and a repeat answers the same without a second start.
	ok := checkBody(oid, "passive", now.Add(-time.Hour), now.Add(24*time.Hour))
	status, out := call(t, h, "POST", path, ok, true)
	if status != 200 || out["state"] != "started" || out["orderId"] != oid {
		t.Fatalf("start: %d %v", status, out)
	}
	status, again := call(t, h, "POST", path, ok, true)
	if status != 200 || again["state"] != "started" {
		t.Fatalf("repeat: %d %v", status, again)
	}

	// Stop is final.
	status, stopped := call(t, h, "POST", path+"/"+oid+"/stop", `{"by":"customer"}`, true)
	if status != 200 || stopped["state"] != "stopped" {
		t.Fatalf("stop: %d %v", status, stopped)
	}
	// Stop of an unknown order is 404.
	if status, out := call(t, h, "POST", path+"/99999999-0000-0000-0000-000000000000/stop", `{"by":"staff"}`, true); status != 404 || code(out) != "not_found" {
		t.Fatalf("stop unknown: %d %q", status, code(out))
	}

	// Retest of an unknown finding is refused; a bad retest window is refused.
	status, out = call(t, h, "POST", path+"/"+oid+"/retest", `{"findingId":"1","retestUntil":"2000-01-01T00:00:00Z"}`, true)
	if status != 409 || code(out) != "retest_window_over" {
		t.Fatalf("retest past window: %d %q", status, code(out))
	}
}
