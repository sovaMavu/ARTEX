package server

import (
	"context"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/sec"
)

const secOrderID = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
const secOrgID = "6a1f0c2e-1b2d-4e3f-8a9b-0c1d2e3f4a5b"

// The sec engine, driven by the real server, starts an order's task with the
// target gate on and exactly the order's hosts pinned; a tool call to any other
// host is held by the gate and a timeout never approves it; and a stop is final.
func TestSecEngineStartGatePinsHeldHostAndStop(t *testing.T) {
	g := newGateServer(t)
	g.m.interceptor.SetResolver(fixedResolver{"eksempel.no": "192.0.2.10", "www.eksempel.no": "192.0.2.11", "annen.no": "203.0.113.9"})
	t.Cleanup(func() {
		_, _ = g.m.pg.Exec(`DELETE FROM sec_orders`)
		_, _ = g.m.pg.Exec(`DELETE FROM companies WHERE name LIKE 'order-%'`)
	})
	// Seed-if-absent: start from a clean template so this run's definition applies.
	if _, err := g.m.pg.Exec(`DELETE FROM task_templates WHERE name LIKE 'sikkerhetssjekk-%'`); err != nil {
		t.Fatal(err)
	}

	svc := sec.New(g.m.pg, g.s, sec.Config{StandardEnabled: true, EngineMonthlyTokens: -1})
	if err := svc.Seed(); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	in := sec.CheckInput{OrderID: secOrderID, OrgID: secOrgID, Hosts: []string{"eksempel.no", "www.eksempel.no"},
		Profile: "standard", Window: sec.Window{Start: now.Add(-time.Hour), End: now.Add(48 * time.Hour)},
		AuthorisationHash: "h", Contact: sec.Contact{Name: "Kari", Phone: "+4799999999"}}
	state, err := svc.Start(context.Background(), in)
	if err != nil || state != "started" {
		t.Fatalf("start: %q %v", state, err)
	}
	var taskID int64
	if err := g.m.pg.QueryRow(`SELECT task_id FROM sec_orders WHERE order_id=$1`, secOrderID).Scan(&taskID); err != nil {
		t.Fatal(err)
	}
	g.cleanupTask(t, strconv.FormatInt(taskID, 10))
	task, ok := g.m.Task(strconv.FormatInt(taskID, 10))
	if !ok || !task.targetGate.Load() {
		t.Fatal("the order's task does not have the target gate on")
	}

	// Exactly the order's hosts, pinned name-only (the recording proxy connects).
	pins, err := g.m.pg.ListTargetPins(db.TargetScopeRef{TaskID: taskID})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, p := range pins {
		if p.Status != db.TargetPinActive || !p.NameOnlyEffective {
			t.Fatalf("pin = %+v", p)
		}
		got[p.Host] = true
	}
	if len(got) != 2 || !got["eksempel.no"] || !got["www.eksempel.no"] {
		t.Fatalf("pins = %v, want the two order hosts", got)
	}

	// A call to another host is held; the wait bound elapses and nothing approved
	// it (a timeout never pins).
	ctx := intercept.WithTargetScope(intercept.WithTaskContext(context.Background(), task.ID, "work", nil), task.targetScope(300*time.Millisecond))
	block, msg, _ := task.Guard.Hooks().PreToolUse(ctx, "WebFetch", []byte(`{"url":"https://annen.no/"}`))
	if !block || !strings.Contains(msg, intercept.TargetApprovalPending) {
		t.Fatalf("other host: block=%v msg=%q, want held", block, msg)
	}
	var decided string
	if err := g.m.pg.QueryRow(`SELECT status FROM intercept_pending WHERE task_id=$1 AND target_key LIKE 'annen.no:%'`, task.ID).Scan(&decided); err != nil {
		t.Fatal(err)
	}
	if decided != "pending" {
		t.Fatalf("the held request was %q, want still pending (a timeout never approves)", decided)
	}

	// A pinned host passes.
	if block, msg, _ := task.Guard.Hooks().PreToolUse(ctx, "WebFetch", []byte(`{"url":"https://eksempel.no/"}`)); block {
		t.Fatalf("pinned host blocked: %s", msg)
	}

	// Stop: the task becomes failed/stopped and cannot be resumed.
	if err := svc.Stop(context.Background(), secOrderID, "staff"); err != nil {
		t.Fatal(err)
	}
	var status, reason string
	if err := g.m.pg.QueryRow(`SELECT status, COALESCE(end_reason,'') FROM tasks WHERE id=$1`, taskID).Scan(&status, &reason); err != nil {
		t.Fatal(err)
	}
	if status != "failed" || reason != db.EndReasonStopped {
		t.Fatalf("after stop: status=%q end_reason=%q, want failed/stopped", status, reason)
	}
	if _, err := g.s.applyTaskControl(task, "resume"); err == nil {
		t.Fatal("a stopped task was resumed via control")
	}
	if _, err := g.s.admitTask(task, "resume"); err == nil || !strings.Contains(err.Error(), "stopped") {
		t.Fatalf("admit of a stopped task: %v, want a 'stopped is final' refusal", err)
	}
}

// The seeded state-change rule holds a non-GET request for a person (ask) and a
// timeout denies it; a read-only GET is not held.
func TestSecStateChangeRuleAsksWithDenyTimeout(t *testing.T) {
	g := newGateServer(t)
	svc := sec.New(g.m.pg, g.s, sec.Config{StandardEnabled: true, EngineMonthlyTokens: -1})
	if err := svc.Seed(); err != nil {
		t.Fatal(err)
	}
	dec, matched := g.m.interceptor.Match("Bash", []byte(`{"command":"curl -X POST https://eksempel.no/orders -d x=1"}`))
	if !matched || dec.Action != "ask" || !dec.TimeoutEnabled || dec.TimeoutAction != "deny" {
		t.Fatalf("POST: matched=%v dec=%+v, want ask with timeout deny", matched, dec)
	}
	if _, matched := g.m.interceptor.Match("Bash", []byte(`{"command":"curl https://eksempel.no/"}`)); matched {
		t.Fatal("a read-only GET was matched by the state-change rule")
	}
}
