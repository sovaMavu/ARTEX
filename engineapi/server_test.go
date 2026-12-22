package engineapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/vakt"
)

func TestMain(m *testing.M) {
	db.SuffixTestDatabase("engineapi")
	os.Exit(m.Run())
}

const testSecret = "test-engine-secret-not-a-real-key"

var signClock = time.Now().Add(-100 * time.Second)

func call(t *testing.T, h http.Handler, method, path, body string, signed bool) (int, map[string]any) {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	if signed {
		// A new second per request: the same header twice is a replay.
		signClock = signClock.Add(time.Second)
		req.Header.Set(signatureHeader, sign(testSecret, method, path, body, signClock))
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out
}

func code(out map[string]any) string {
	e, _ := out["error"].(map[string]any)
	c, _ := e["code"].(string)
	return c
}

// The signature is checked before any body is parsed, on every path.
func TestAuthBeforeParse(t *testing.T) {
	s, err := newServer(nil, "sec", testSecret, "", "test")
	if err != nil {
		t.Fatal(err)
	}
	h := s.Handler()
	for _, c := range []struct {
		method, path, body string
		signed             bool
		status             int
		code               string
	}{
		{"POST", "/engine/v1/changes", "not json", false, 401, "bad_signature"},
		{"POST", "/engine/v1/nowhere", "{}", false, 401, "bad_signature"},
		{"POST", "/engine/v1/changes", strings.Repeat("x", maxBody+1), true, 413, "body_too_large"},
		{"POST", "/engine/v1/changes", `{"cursor":null,"limit":10,"extra":1}`, true, 400, "invalid_body"},
		{"POST", "/engine/v1/changes", `{"cursor":null,"limit":0}`, true, 400, "invalid_body"},
		{"POST", "/engine/v1/changes", `{"cursor":null,"limit":501}`, true, 400, "invalid_body"},
		{"POST", "/engine/v1/changes", `{"cursor":"x1","limit":5} {}`, true, 400, "invalid_body"},
		{"POST", "/engine/v1/nowhere", "{}", true, 404, "not_found"},
		{"PUT", "/engine/v1/sites/0b6c3a9e-5d4f-4c2b-9a1e-7f3d2c1b0a99", "{}", true, 404, "not_found"}, // a vakt route on the sec build
	} {
		status, out := call(t, h, c.method, c.path, c.body, c.signed)
		if status != c.status || code(out) != c.code {
			t.Errorf("%s %s %.30q: %d %q, want %d %q", c.method, c.path, c.body, status, code(out), c.status, c.code)
		}
	}
	if _, err := newServer(nil, "other", testSecret, "", "test"); err == nil {
		t.Error("an unknown build was accepted")
	}
	if _, err := newServer(nil, "vakt", "", "", "test"); err == nil {
		t.Error("an empty secret was accepted")
	}
}

type noTasks struct{}

func (noTasks) StartEngineTask(context.Context, string, string, db.TaskCreateOptions, []string) (int64, error) {
	return 0, nil
}
func (noTasks) PauseEngineTask(int64) error                            { return nil }
func (noTasks) SyncSiteScope(string, *int64, []string, []string) error { return nil }
func (noTasks) RemoveSiteScope(string) error                           { return nil }

func vaktServer(t *testing.T) (*Server, *db.DB) {
	t.Helper()
	dsn, _, err := db.DSN()
	db.SkipPGUnavailable(t, err)
	pg, err := db.Open(dsn)
	db.SkipPGUnavailable(t, err)
	t.Cleanup(func() { _ = pg.Close() })
	for _, q := range []string{`DELETE FROM vakt_sites`, `DELETE FROM engine_feed`} {
		if _, err := pg.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	s, err := newServer(pg, "vakt", testSecret, "", "test")
	if err != nil {
		t.Fatal(err)
	}
	s.vakt = vakt.New(pg, noTasks{}, vakt.Config{RunnerURL: "http://127.0.0.1:9", RunnerToken: "test-runner-token", SiteMonthlyTokens: -1, EngineMonthlyTokens: -1})
	return s, pg
}

const siteBody = `{"orgId":"6a1f0c2e-1b2d-4e3f-8a9b-0c1d2e3f4a5b","host":"eksempel.no","startUrl":"https://eksempel.no/","state":"on",` +
	`"config":{"watchedPages":["https://eksempel.no/"],"forms":[],"checks":{"links":true,"forms":false,"software":true,"headers":true}},"scopeVersion":1}`

func TestVaktRoutes(t *testing.T) {
	s, _ := vaktServer(t)
	h := s.Handler()
	site := "/engine/v1/sites/0b6c3a9e-5d4f-4c2b-9a1e-7f3d2c1b0a99"
	status, first := call(t, h, "PUT", site, siteBody, true)
	if status != 200 || first["state"] != "on" || first["baseline"] != "pending" || first["configHash"] == "" {
		t.Fatalf("PUT: %d %v", status, first)
	}
	status, again := call(t, h, "PUT", site, siteBody, true)
	if status != 200 || again["configHash"] != first["configHash"] {
		t.Fatalf("repeated PUT: %d %v", status, again)
	}
	_, list := call(t, h, "POST", "/engine/v1/sites/list", "{}", true)
	if sites := list["sites"].([]any); len(sites) != 1 {
		t.Fatalf("list = %v", list)
	}
	for _, c := range []struct {
		method, path, body string
		status             int
		code               string
	}{
		{"PUT", site, strings.Replace(siteBody, `"forms":[]`, `"forms":[],"alertEmails":["a@b.no"]`, 1), 400, "invalid_body"},
		{"PUT", "/engine/v1/sites/not-a-uuid", siteBody, 400, "invalid_body"},
		{"PUT", site, strings.Replace(siteBody, "6a1f0c2e-1b2d", "6a1f0c2e-1b2x", 1), 400, "invalid_body"},
		{"PUT", site, strings.Replace(siteBody, `"startUrl":"https://eksempel.no/"`, `"startUrl":"https://annet.no/"`, 1), 400, "out_of_scope"},
		{"POST", site + "/findings/42/answer", `{"answer":"accept"}`, 404, "not_found"},
		{"POST", site + "/findings/42/answer", `{"answer":"maybe"}`, 400, "invalid_body"},
		{"POST", site + "/findings/42/retest", `{}`, 404, "not_found"},
		{"POST", "/engine/v1/sites/list", `{"all":true}`, 400, "invalid_body"},
		{"POST", site + "/checks/tls/run", `{}`, 200, ""},
		{"POST", site + "/checks/nope/run", `{}`, 404, "not_found"},
		{"POST", site + "/checks/tls/run", `{"force":true}`, 400, "invalid_body"},
		{"POST", site + "/requests", `{"limit":10}`, 200, ""},
		{"POST", site + "/requests", `{"limit":201}`, 400, "invalid_body"},
		{"POST", "/engine/v1/sites/0b6c3a9e-5d4f-4c2b-9a1e-7f3d2c1b0a98/requests", `{"limit":10}`, 404, "not_found"},
		{"PUT", site, strings.Replace(siteBody, `"forms":[]`, `"forms":[],"frontWords":["x"]`, 1), 400, "invalid_body"},
	} {
		status, out := call(t, h, c.method, c.path, c.body, true)
		if status != c.status || code(out) != c.code {
			t.Errorf("%s %s: %d %q, want %d %q", c.method, c.path, status, code(out), c.status, c.code)
		}
	}
	status, del := call(t, h, "DELETE", site, "{}", true)
	if status != 200 || del["state"] != "deleted" {
		t.Fatalf("DELETE: %d %v", status, del)
	}
	_, list = call(t, h, "POST", "/engine/v1/sites/list", "{}", true)
	if st := list["sites"].([]any)[0].(map[string]any)["state"]; st != "deleted" {
		t.Fatalf("after DELETE state = %v", st)
	}
	_, health := call(t, h, "GET", "/engine/v1/health", "", true)
	if health["ok"] != true || health["build"] != "vakt" || health["sites"] != float64(0) {
		t.Fatalf("health = %v", health)
	}
}

// The poke is signed the way the platform signs its own requests.
func TestSignedPoke(t *testing.T) {
	const path = "/api/v1/internal/engine-poke"
	header := sign(testSecret, "POST", path, "", time.Now())
	if !newVerifier([][]byte{[]byte(testSecret)}).verify("POST", path, header, nil) {
		t.Fatal("the signature of an empty body does not verify")
	}
}

func TestChangesPaging(t *testing.T) {
	s, pg := vaktServer(t)
	h := s.Handler()
	const siteID = "0b6c3a9e-5d4f-4c2b-9a1e-7f3d2c1b0a99"
	if status, out := call(t, h, "PUT", "/engine/v1/sites/"+siteID, siteBody, true); status != 200 {
		t.Fatalf("PUT: %d %v", status, out)
	}
	for i := 0; i < 3; i++ {
		tx, err := pg.Begin()
		if err != nil {
			t.Fatal(err)
		}
		if err := db.EmitEngineEvent(tx, "engine.degraded", db.EngineIDs{}, map[string]any{"failing": i}); err != nil {
			t.Fatal(err)
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
	}
	_, page := call(t, h, "POST", "/engine/v1/changes", `{"cursor":null,"limit":2}`, true)
	events := page["events"].([]any)
	if len(events) != 2 || page["more"] != true || page["cursor"] != events[1].(map[string]any)["id"] || page["sites"] != nil {
		t.Fatalf("first page = %v", page)
	}
	if e := events[0].(map[string]any); e["version"] != float64(1) || e["siteId"] != nil || e["at"] == "" {
		t.Fatalf("event = %v", e)
	}
	cursor := page["cursor"].(string)
	_, page = call(t, h, "POST", "/engine/v1/changes", `{"cursor":"`+cursor+`","limit":2}`, true)
	if len(page["events"].([]any)) != 1 || page["more"] != false {
		t.Fatalf("second page = %v", page)
	}
	sites, _ := page["sites"].([]any)
	if want := map[string]any{"siteId": siteID, "lastUpAt": nil, "lastUpStatus": nil}; len(sites) != 1 || !reflect.DeepEqual(sites[0], want) {
		t.Fatalf("sites on the last page = %v", page["sites"])
	}
	cursor = page["cursor"].(string)
	_, page = call(t, h, "POST", "/engine/v1/changes", `{"cursor":"`+cursor+`","limit":2}`, true)
	if len(page["events"].([]any)) != 0 || page["cursor"] != cursor {
		t.Fatalf("empty page = %v", page)
	}
}
