package sec

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/vakt"
)

// Errors the engine API maps to its codes (docs/engine-api.md §6).
var (
	ErrInvalid         = errors.New("invalid_body")
	ErrNotFound        = errors.New("not_found")
	ErrOutsideWindow   = errors.New("outside_window")
	ErrProfileDisabled = errors.New("profile_disabled")
	ErrBudgetExhausted = errors.New("budget_exhausted")
	ErrRetestOver      = errors.New("retest_window_over")
)

// maxWindow is the longest a security-check window may be (SPEC 5.3).
const maxWindow = 14 * 24 * time.Hour

// retestMaxAfterWindow caps how long after the window a retest may run
// (docs/engine-api.md §6): 60 days.
const retestMaxAfterWindow = 60 * 24 * time.Hour

// Tasks is the part of the ARTEX server the sec engine drives (*server.Server),
// in the process. It never calls the console API.
type Tasks interface {
	StartEngineTask(ctx context.Context, description, goal string, opts db.TaskCreateOptions, hosts []string) (int64, error)
	StopEngineTask(taskID int64) error
	StartEngineRetest(ctx context.Context, findingID int64, hosts []string) (int64, error)
	ReloadInterceptRules()
}

// Service is the sec engine. One per process.
type Service struct {
	db    *db.DB
	tasks Tasks
	cfg   Config
	now   func() time.Time
}

// New builds the service. Run starts its feed loop.
func New(pg *db.DB, tasks Tasks, cfg Config) *Service {
	return &Service{db: pg, tasks: tasks, cfg: cfg, now: time.Now}
}

// Seed registers what the sec build needs without overwriting an operator's
// edits: the two task templates and the state-changing-request intercept rules.
func (s *Service) Seed() error {
	if err := s.seedTemplates(); err != nil {
		return err
	}
	if err := s.seedStateChangeRules(); err != nil {
		return err
	}
	s.tasks.ReloadInterceptRules()
	return nil
}

// CheckInput is the body of POST /engine/v1/security-checks.
type CheckInput struct {
	OrderID           string   `json:"orderId"`
	OrgID             string   `json:"orgId"`
	Hosts             []string `json:"hosts"`
	Profile           string   `json:"profile"`
	Window            Window   `json:"window"`
	AuthorisationHash string   `json:"authorisationHash"`
	Contact           Contact  `json:"contact"`
}

// Window is the order's time window.
type Window struct {
	Start time.Time `json:"start"`
	End   time.Time `json:"end"`
}

// Contact is who staff calls about the order; never put into a task prompt.
type Contact struct {
	Name  string `json:"name"`
	Phone string `json:"phone"`
}

func (in *CheckInput) ids() db.EngineIDs { return db.EngineIDs{OrderID: in.OrderID, OrgID: in.OrgID} }

func (s *Service) validate(in *CheckInput) error {
	if in.Profile != "passive" && in.Profile != "standard" {
		return ErrInvalid
	}
	if len(in.Hosts) == 0 || len(in.Hosts) > 8 || strings.TrimSpace(in.AuthorisationHash) == "" {
		return ErrInvalid
	}
	for _, h := range in.Hosts {
		r, err := db.ParseScopeLine(h)
		if err != nil || (r.Kind != "domain" && r.Kind != "ip") {
			return ErrInvalid
		}
	}
	if in.Window.End.Before(in.Window.Start) || in.Window.End.Equal(in.Window.Start) {
		return ErrInvalid
	}
	return nil
}

// Start creates the ARTEX company, scope and task of one order and starts it
// (idempotent on orderId). It returns the order's state on the engine.
func (s *Service) Start(ctx context.Context, in CheckInput) (string, error) {
	if err := s.validate(&in); err != nil {
		return "", err
	}
	if in.Profile == "standard" && !s.cfg.StandardEnabled {
		return "", ErrProfileDisabled
	}
	now := s.now().UTC()
	if now.Before(in.Window.Start) || now.After(in.Window.End) {
		return "", ErrOutsideWindow
	}
	if in.Window.End.Sub(in.Window.Start) > maxWindow {
		return "", ErrOutsideWindow
	}

	// Idempotent: a repeat for a known order answers with its state and starts
	// nothing new.
	var state string
	err := s.db.QueryRow(`SELECT state FROM sec_orders WHERE order_id=$1`, in.OrderID).Scan(&state)
	if err == nil {
		return state, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return "", err
	}
	if s.cfg.EngineMonthlyTokens >= 0 {
		used, uerr := s.db.LLMTokensSince(monthStart(now))
		if uerr != nil {
			return "", uerr
		}
		if used >= s.cfg.EngineMonthlyTokens {
			return "", ErrBudgetExhausted
		}
	}

	tmplName := TemplatePassive
	if in.Profile == "standard" {
		tmplName = TemplateStandard
	}
	tmpl, err := s.db.TaskTemplateByName(tmplName)
	if err != nil {
		return "", err
	}
	if tmpl == nil {
		return "", fmt.Errorf("task template %s is missing; the engine seeds it at start", tmplName)
	}

	companyID, err := vakt.EnsureCompany(s.db, "order-"+in.OrderID, in.Hosts, "sikkerhetssjekk order")
	if err != nil {
		return "", err
	}

	// The window's end is the task's timeout, so the window holds even if the
	// platform is down. At least one second: the window-open check above means
	// end is in the future.
	timeout := int(in.Window.End.Sub(now).Seconds())
	if timeout < 1 {
		timeout = 1
	}
	off := false
	opts := db.TaskCreateOptions{
		Name: in.Profile + " sikkerhetssjekk " + in.Hosts[0], TimeoutSeconds: timeout,
		CompanyIDs: []int64{companyID}, CoverageEnabled: &off, InterceptRules: tmpl.InterceptRules,
	}
	taskID, err := s.tasks.StartEngineTask(ctx, tmpl.Description, tmpl.Goal, opts, in.Hosts)
	if err != nil {
		return "", err
	}

	// A task with no order row would send traffic nobody can stop by order id:
	// whatever goes wrong from here stops it.
	state, recorded, err := s.recordStart(in, companyID, taskID)
	if !recorded {
		if serr := s.tasks.StopEngineTask(taskID); serr != nil {
			log.Printf("[sec] order %s: stop the unrecorded task %d: %v", in.OrderID, taskID, serr)
		}
	}
	return state, err
}

// recordStart stores the order with its task and emits security.status started.
// recorded is false when nothing was stored: an error, or a concurrent start of
// the same order that recorded first (its state is returned).
func (s *Service) recordStart(in CheckInput, companyID, taskID int64) (state string, recorded bool, err error) {
	tx, err := s.db.Begin()
	if err != nil {
		return "", false, err
	}
	defer tx.Rollback()
	hostsRaw, _ := json.Marshal(in.Hosts)
	contactRaw, _ := json.Marshal(in.Contact)
	res, err := tx.Exec(`INSERT INTO sec_orders(order_id, org_id, hosts, profile, window_start, window_end, authorisation_hash, contact, company_id, task_id, state)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,'started') ON CONFLICT (order_id) DO NOTHING`,
		in.OrderID, in.OrgID, hostsRaw, in.Profile, in.Window.Start.UTC(), in.Window.End.UTC(), in.AuthorisationHash, contactRaw, companyID, taskID)
	if err != nil {
		return "", false, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		err := tx.QueryRow(`SELECT state FROM sec_orders WHERE order_id=$1`, in.OrderID).Scan(&state)
		return state, false, err
	}
	if err := db.EmitEngineEvent(tx, "security.status", in.ids(), map[string]any{"state": "started", "reason": ""}); err != nil {
		return "", false, err
	}
	if err := tx.Commit(); err != nil {
		return "", false, err
	}
	return "started", true, nil
}

type order struct {
	OrderID, OrgID, Profile, State string
	TaskID                         *int64
	Hosts                          []string
	WindowEnd                      time.Time
}

func (o *order) ids() db.EngineIDs { return db.EngineIDs{OrderID: o.OrderID, OrgID: o.OrgID} }

const orderCols = `order_id::text, org_id::text, profile, state, task_id, hosts, window_end`

func scanOrder(row interface{ Scan(...any) error }) (*order, error) {
	var o order
	var hosts []byte
	if err := row.Scan(&o.OrderID, &o.OrgID, &o.Profile, &o.State, &o.TaskID, &hosts, &o.WindowEnd); err != nil {
		return nil, err
	}
	return &o, json.Unmarshal(hosts, &o.Hosts)
}

func (s *Service) loadOrder(q interface {
	QueryRow(string, ...any) *sql.Row
}, orderID string, lock bool) (*order, error) {
	query := `SELECT ` + orderCols + ` FROM sec_orders WHERE order_id=$1`
	if lock {
		query += ` FOR UPDATE`
	}
	o, err := scanOrder(q.QueryRow(query, orderID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return o, err
}

// Stop stops the order's task now and marks the order stopped. Final: a stopped
// task cannot be resumed. A repeat answers "stopped".
func (s *Service) Stop(ctx context.Context, orderID, by string) error {
	if by != "customer" && by != "staff" {
		return ErrInvalid
	}
	o, err := s.loadOrder(s.db, orderID, false)
	if err != nil {
		return err
	}
	if o.TaskID != nil {
		if err := s.tasks.StopEngineTask(*o.TaskID); err != nil {
			return err
		}
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	o, err = s.loadOrder(tx, orderID, true)
	if err != nil {
		return err
	}
	if o.State == "stopped" {
		return tx.Commit()
	}
	if o.State != "started" {
		// Already finished or failed on its own: do not rewrite a terminal state.
		return tx.Commit()
	}
	if _, err := tx.Exec(`UPDATE sec_orders SET state='stopped', stopped_by=$2, ended_at=now() WHERE order_id=$1`, orderID, by); err != nil {
		return err
	}
	if err := db.EmitEngineEvent(tx, "security.status", o.ids(), map[string]any{"state": "stopped", "reason": by}); err != nil {
		return err
	}
	if err := s.emitUsage(tx, o); err != nil {
		return err
	}
	return tx.Commit()
}

// Retest starts ARTEX's retester for one finding of the order, refused after the
// retest window. retestUntil is the platform's cut-off; it must not be more than
// 60 days after the order's window ended.
func (s *Service) Retest(ctx context.Context, orderID, findingID string, retestUntil time.Time) error {
	fid, err := strconv.ParseInt(findingID, 10, 64)
	if err != nil || fid <= 0 {
		return ErrInvalid
	}
	if retestUntil.IsZero() {
		return ErrInvalid
	}
	o, err := s.loadOrder(s.db, orderID, false)
	if err != nil {
		return err
	}
	now := s.now().UTC()
	if now.After(retestUntil) || retestUntil.After(o.WindowEnd.Add(retestMaxAfterWindow)) {
		return ErrRetestOver
	}
	// The finding must belong to this order's task.
	if o.TaskID == nil {
		return ErrNotFound
	}
	var ok bool
	if err := s.db.QueryRow(`SELECT EXISTS (SELECT 1 FROM findings WHERE id=$1 AND task_id=$2)`, fid, *o.TaskID).Scan(&ok); err != nil {
		return err
	}
	if !ok {
		return ErrNotFound
	}
	retestID, err := s.tasks.StartEngineRetest(ctx, fid, o.Hosts)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(`INSERT INTO sec_retests(retest_id, order_id, finding_id) VALUES ($1,$2,$3) ON CONFLICT (retest_id) DO NOTHING`, retestID, orderID, fid)
	return err
}

func monthStart(t time.Time) time.Time {
	t = t.UTC()
	return time.Date(t.Year(), t.Month(), 1, 0, 0, 0, 0, time.UTC)
}

// Run follows the orders the engine started: it emits the findings their tasks
// wrote, finalises an order when its task ends, and sends retest outcomes. The
// caller seeds first (Seed), so the templates exist before the first order.
func (s *Service) Run(ctx context.Context) {
	t := time.NewTicker(10 * time.Second)
	defer t.Stop()
	var purged time.Time
	for {
		s.tick(ctx)
		if s.now().Sub(purged) >= time.Hour {
			// The feed keeps events 30 days (docs/engine-api.md §4).
			if _, err := s.db.Exec(`DELETE FROM engine_feed WHERE at < $1`, s.now().UTC().Add(-30*24*time.Hour)); err != nil {
				log.Printf("[sec] purge: %v", err)
			}
			purged = s.now()
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// findingsFollowedFor is how long after an order ended staff's re-triage of its
// findings still reaches the feed: the review and the retest horizon.
const findingsFollowedFor = 90 * 24 * time.Hour

func (s *Service) tick(ctx context.Context) {
	rows, err := s.db.Query(`SELECT `+orderCols+` FROM sec_orders WHERE state='started' OR ended_at > $1 ORDER BY created_at`,
		s.now().UTC().Add(-findingsFollowedFor))
	if err != nil {
		log.Printf("[sec] tick: %v", err)
		return
	}
	var orders []*order
	for rows.Next() {
		o, err := scanOrder(rows)
		if err == nil {
			orders = append(orders, o)
		}
	}
	rows.Close()
	for _, o := range orders {
		if ctx.Err() != nil {
			return
		}
		if err := s.followOrder(o); err != nil {
			log.Printf("[sec] order %s: %v", o.OrderID, err)
		}
	}
	if err := s.followRetests(); err != nil {
		log.Printf("[sec] retests: %v", err)
	}
}
