package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/guard"
	"github.com/Autumn-27/artex/vakt"
)

type fixedResolver map[string]string

func (fixedResolver) Name() string { return "fixed" }

func (r fixedResolver) LookupIPs(_ context.Context, host string) ([]netip.Addr, error) {
	if ip, ok := r[host]; ok {
		return []netip.Addr{netip.MustParseAddr(ip)}, nil
	}
	return nil, errors.New("no such host")
}

// An engine task starts with the target gate on and each site host that
// resolves pinned on every port, through an approved request row.
func TestStartEngineTaskPinsTheSiteHosts(t *testing.T) {
	g := newGateServer(t)
	g.m.interceptor.SetResolver(fixedResolver{"eksempel.no": "192.0.2.10", "www.eksempel.no": "192.0.2.11"})
	id, err := g.s.StartEngineTask(context.Background(), "Page: https://eksempel.no/ vakt triage",
		"Record one Nettsidevakt verdict (content_injected, content_owner_change or content_unclear) for the page https://eksempel.no/",
		db.TaskCreateOptions{Name: "vakt-triage eksempel.no"}, []string{"eksempel.no", "www.eksempel.no", "gone.eksempel.no"})
	if err != nil {
		t.Fatal(err)
	}
	g.cleanupTask(t, strconv.FormatInt(id, 10))
	task, ok := g.m.Task(strconv.FormatInt(id, 10))
	if !ok || !task.targetGate.Load() {
		t.Fatal("the task's target gate is off")
	}
	pins, err := g.m.pg.ListTargetPins(db.TargetScopeRef{TaskID: id})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, p := range pins {
		if p.Status != db.TargetPinActive || p.Port != 0 || p.InterceptID == nil || len(p.PinnedIPs) != 1 || !p.NameOnlyEffective {
			t.Fatalf("pin = %+v", p)
		}
		got[p.Host] = p.PinnedIPs[0]
	}
	if len(got) != 2 || got["eksempel.no"] != "192.0.2.10" || got["www.eksempel.no"] != "192.0.2.11" {
		t.Fatalf("pins = %v, want the two hosts that resolve", got)
	}

	// A rotating CDN answer is covered: the pin holds the name, not the address.
	g.m.interceptor.SetResolver(fixedResolver{"eksempel.no": "198.51.100.7"})
	ref := task.targetScope(time.Second)
	if reqs, res := g.m.interceptor.CheckTargets(context.Background(), ref, "mcp__web_runner__page_snapshot",
		[]byte(`{"scope":"site-x","url":"https://eksempel.no/","as":"browser"}`)); len(reqs) != 0 || res.Code != "" {
		t.Fatalf("a new address of a pinned host raised %v %+v", reqs, res)
	}

	// On the vakt build the task's agents reach websites only through the web-runner.
	guard.RestrictTools(vakt.AllowTool)
	t.Cleanup(func() { guard.RestrictTools(nil) })
	for _, c := range []struct {
		tool, input string
		blocked     bool
	}{
		{"Bash", `{"command":"echo hi"}`, true},
		{"WebFetch", `{"url":"https://eksempel.no/"}`, true},
		{"mcp__browser__browser_navigate", `{"url":"https://eksempel.no/"}`, true},
		{"ExecuteExtraTool", `{"tool_name":"mcp__kali_runner__net_nmap","params":{}}`, true},
		{"mcp__web_runner__page_snapshot", `{"scope":"site-x","url":"https://eksempel.no/","as":"browser"}`, false},
		{"ExecuteExtraTool", `{"tool_name":"mcp__web_runner__http_get","params":{"scope":"site-x","url":"https://eksempel.no/"}}`, false},
		{"record_fact", `{"summary":"x"}`, false},
	} {
		blocked, msg, _ := task.Guard.Hooks().PreToolUse(context.Background(), c.tool, []byte(c.input))
		if blocked != c.blocked || (blocked && !strings.Contains(msg, "web_runner")) {
			t.Errorf("worker %s: blocked=%v %q, want blocked=%v", c.tool, blocked, msg, c.blocked)
		}
	}
	if blocked, _, _ := task.TargetGuard.Hooks().PreToolUse(context.Background(), "Bash", []byte(`{"command":"echo hi"}`)); !blocked {
		t.Error("planner Bash was not blocked")
	}
}

func TestSyncSiteWritesASignedScope(t *testing.T) {
	key := make([]byte, 32)
	e := &ScopeExporter{Dir: t.TempDir(), Key: key, TTL: 720 * time.Hour, Policy: ScopePolicy{MaxRate: 500, MaxHosts: 4096}}
	company := int64(7)
	site := "0b6c3a9e-5d4f-4c2b-9a1e-7f3d2c1b0a99"
	if err := e.SyncSite(site, &company, []string{"eksempel.no", "www.eksempel.no"}, []string{"172.30.0.0/16"}); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(e.Dir, "site-"+site+".json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var p map[string]any
	if err := json.Unmarshal(raw, &p); err != nil {
		t.Fatal(err)
	}
	if !verifyScopeSignature(p, key) || p["site_id"] != site || p["task_id"] != nil || p["engagement"] != "site-"+site ||
		len(p["domains"].([]any)) != 2 || p["cidrs"].([]any)[0] != "172.30.0.0/16" {
		t.Fatalf("scope = %s", raw)
	}
	// The engine's reference addresses belong to no company.
	const reference = "00000000-0000-0000-0000-000000000000"
	if err := e.SyncSite(reference, nil, []string{"one.one.one.one"}, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(e.Dir, "site-"+reference+".json")); err != nil {
		t.Fatal(err)
	}
	if err := e.SyncSite("../x", nil, nil, nil); err == nil {
		t.Fatal("a site id with a path was accepted")
	}
	if err := e.RemoveSite(site); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("scope file still there: %v", err)
	}
}
