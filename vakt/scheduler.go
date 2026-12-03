package vakt

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"hash/fnv"
	"log"
	"strconv"
	"time"

	"github.com/Autumn-27/artex/db"
)

// workers is how many hosts are probed at a time (docs/engine-api.md §8).
const workers = 2

// A check's schedule and its probe.
type checkSpec struct {
	name    string
	every   time.Duration
	enabled func(*site) bool
	run     func(*Service, context.Context, *job) result
}

func always(*site) bool { return true }

var checkSpecs = []checkSpec{
	{"up", 5 * time.Minute, always, (*Service).runUp},
	{"tls", 24 * time.Hour, always, (*Service).runTLS},
	{"content", 24 * time.Hour, always, (*Service).runContent},
	{"domain", 7 * 24 * time.Hour, always, (*Service).runDomain},
	{"links", 7 * 24 * time.Hour, func(s *site) bool { return s.Config.Checks.Links }, (*Service).runLinks},
	{"forms", 7 * 24 * time.Hour, func(s *site) bool { return s.Config.Checks.Forms && len(s.Config.Forms) > 0 }, (*Service).runForms},
	{"software", 7 * 24 * time.Hour, func(s *site) bool { return s.Config.Checks.Software }, (*Service).runSoftware},
	{"headers", 7 * 24 * time.Hour, func(s *site) bool { return s.Config.Checks.Headers }, (*Service).runHeaders},
}

func specFor(name string) (checkSpec, bool) {
	for _, c := range checkSpecs {
		if c.name == name {
			return c, true
		}
	}
	return checkSpec{}, false
}

const (
	// upConfirmAfter is the second attempt after a failed up check.
	upConfirmAfter = time.Minute
	// baselineRetry is how soon a failed baseline is tried again.
	baselineRetry = 15 * time.Minute
)

// job is one check run (or one retest) for one site.
type job struct {
	site     *site
	check    string // a check name, or "retest"
	incident int64  // retest: the finding
	requests []request
	changes  []pageChange // content: pages that differ from their baseline
}

// request is one web-runner call, as kept in vakt_results.requests.
type request struct {
	At     time.Time `json:"at"`
	Tool   string    `json:"tool"`
	Target string    `json:"target"`
}

func (j *job) key() string {
	return j.site.ID + "|" + j.check + "|" + strconv.FormatInt(j.incident, 10)
}

// hash32 spreads sites and checks over time without state.
func hash32(parts ...string) uint32 {
	h := fnv.New32a()
	for _, p := range parts {
		_, _ = h.Write([]byte(p))
		_, _ = h.Write([]byte{0})
	}
	return h.Sum32()
}

type lastRun struct {
	at     time.Time
	failed bool
}

// dueAt decides when a check of a site runs next.
func dueAt(st *site, spec checkSpec, last *lastRun, downOpen bool) time.Time {
	if spec.name == "content" && st.Rebaseline {
		if last == nil || last.at.Before(st.OnSince) {
			return st.OnSince // a baseline within a minute of being turned on
		}
		return last.at.Add(baselineRetry)
	}
	if last == nil {
		// Spread over the check's own interval, at most an hour, so a new site's up check runs within five minutes.
		spread := uint32(min(spec.every, time.Hour) / time.Second)
		return st.OnSince.Add(time.Duration(hash32(st.ID, spec.name)%spread) * time.Second)
	}
	if spec.name == "up" && last.failed && !downOpen {
		return last.at.Add(upConfirmAfter)
	}
	jitter := time.Duration(hash32(st.ID, spec.name, last.at.String())) % (spec.every / 10)
	return last.at.Add(spec.every + jitter)
}

// tick runs the up guard for the minutes that closed and queues what is due.
func (s *Service) tick(ctx context.Context) {
	now := s.now().UTC()
	s.evaluate(now)
	if err := s.schedule(now); err != nil {
		log.Printf("[vakt] schedule: %v", err)
	}
}

func (s *Service) schedule(now time.Time) error {
	sites, err := s.loadSitesOn()
	if err != nil || len(sites) == 0 {
		return err
	}
	last := map[string]*lastRun{}
	rows, err := s.db.Query(`SELECT DISTINCT ON (r.site_id, r.check_name) r.site_id::text, r.check_name, r.at, r.status
FROM vakt_results r JOIN vakt_sites s ON s.site_id = r.site_id WHERE s.state='on'
ORDER BY r.site_id, r.check_name, r.at DESC, r.id DESC`)
	if err != nil {
		return err
	}
	for rows.Next() {
		var id, check, status string
		var at time.Time
		if err := rows.Scan(&id, &check, &at, &status); err != nil {
			rows.Close()
			return err
		}
		last[id+"|"+check] = &lastRun{at: at, failed: status == "fail"}
	}
	rows.Close()
	down := map[string]bool{}
	drows, err := s.db.Query(`SELECT site_id::text FROM vakt_incidents WHERE kind='down' AND closed_at IS NULL`)
	if err != nil {
		return err
	}
	for drows.Next() {
		var id string
		if drows.Scan(&id) == nil {
			down[id] = true
		}
	}
	drows.Close()
	for _, st := range sites {
		for _, spec := range checkSpecs {
			if spec.enabled(st) && !dueAt(st, spec, last[st.ID+"|"+spec.name], down[st.ID]).After(now) {
				s.enqueue(&job{site: st, check: spec.name})
			}
		}
	}
	return nil
}

func (s *Service) poke() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

// enqueue adds a job unless the same one is queued or running.
func (s *Service) enqueue(j *job) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.pending[j.key()] {
		return false
	}
	s.pending[j.key()] = true
	s.queue = append(s.queue, j)
	s.poke()
	return true
}

// take removes the next job whose host is free: up checks first, so a long
// crawl never delays down detection on another site.
func (s *Service) take() *job {
	s.mu.Lock()
	defer s.mu.Unlock()
	pick := -1
	for i, j := range s.queue {
		if s.busy[j.site.Host] {
			continue
		}
		if j.check == "up" {
			pick = i
			break
		}
		if pick < 0 {
			pick = i
		}
	}
	if pick < 0 {
		return nil
	}
	j := s.queue[pick]
	s.queue = append(s.queue[:pick], s.queue[pick+1:]...)
	s.busy[j.site.Host] = true
	return j
}

func (s *Service) work(ctx context.Context) {
	for ctx.Err() == nil {
		j := s.take()
		if j == nil {
			select {
			case <-ctx.Done():
				return
			case <-s.wake:
			case <-time.After(time.Second):
			}
			continue
		}
		s.runJob(ctx, j)
	}
}

// drain runs every queued job in the caller's goroutine (tests).
func (s *Service) drain(ctx context.Context) {
	for j := s.take(); j != nil; j = s.take() {
		s.runJob(ctx, j)
	}
}

func (s *Service) runJob(ctx context.Context, j *job) {
	ctx, cancel := context.WithCancel(ctx)
	s.mu.Lock()
	if s.running[j.site.ID] == nil {
		s.running[j.site.ID] = map[*job]context.CancelFunc{}
	}
	s.running[j.site.ID][j] = cancel
	s.mu.Unlock()
	defer func() {
		cancel()
		s.mu.Lock()
		delete(s.running[j.site.ID], j)
		delete(s.busy, j.site.Host)
		delete(s.pending, j.key())
		s.mu.Unlock()
		s.poke()
	}()
	// The site may have been turned off since the job was queued.
	st, err := s.loadSite(j.site.ID)
	if err != nil || st == nil || st.State != "on" {
		return
	}
	j.site = st
	if err := s.syncScope(st); err != nil {
		log.Printf("[vakt] site %s: scope: %v", st.ID, err)
		return
	}
	if j.check == "retest" {
		s.runRetest(ctx, j)
		return
	}
	spec, ok := specFor(j.check)
	if !ok {
		return
	}
	res := spec.run(s, ctx, j)
	if ctx.Err() != nil {
		return // stopped: a cancelled run is not a result
	}
	if err := s.record(j, res); err != nil {
		log.Printf("[vakt] site %s %s: record: %v", st.ID, j.check, err)
		return
	}
	if j.check == "content" {
		s.afterContent(ctx, j)
	}
}

// call sends one tool call for the job's site under the site's scope and logs it.
func (s *Service) call(ctx context.Context, j *job, tool string, in map[string]any, out any) error {
	in["scope"] = "site-" + j.site.ID
	target := ""
	for _, k := range []string{"url", "startUrl", "page", "host", "domain", "name"} {
		if v, ok := in[k].(string); ok {
			target = v
			break
		}
	}
	j.requests = append(j.requests, request{At: s.now().UTC(), Tool: tool, Target: target})
	err := s.run.call(ctx, j.site.Host, tool, in, out)
	if err != nil && ctx.Err() == nil {
		// A runner fault is an error result, which the feed does not carry for up: the log is where it shows.
		log.Printf("[vakt] site %s %s: %v", j.site.ID, tool, err)
	}
	return err
}

// minDegradedFailing: one or two failing sites say nothing about the engine's
// own network; the platform's second fetch covers small numbers.
const minDegradedFailing = 3

// evaluate runs the up guard for every minute that closed since the last run.
func (s *Service) evaluate(now time.Time) {
	cur := now.Truncate(time.Minute)
	for m := s.evaluated.Add(time.Minute); m.Before(cur); m = m.Add(time.Minute) {
		if err := s.evaluateMinute(m); err != nil {
			log.Printf("[vakt] up guard %s: %v", m.Format(time.RFC3339), err)
			return
		}
		s.evaluated = m
	}
}

// evaluateMinute counts the up probes of one minute. When more than a fifth of
// them failed (and at least minDegradedFailing), the engine is degraded and no
// site is confirmed down that minute; otherwise each failure that follows a
// failure of the same site a minute earlier opens a down incident.
func (s *Service) evaluateMinute(m time.Time) error {
	rows, err := s.db.Query(`SELECT r.site_id::text, r.status, r.at FROM vakt_results r JOIN vakt_sites s ON s.site_id=r.site_id
WHERE r.check_name='up' AND r.at >= $1 AND r.at < $2 AND s.state='on' ORDER BY r.at`, m, m.Add(time.Minute))
	if err != nil {
		return err
	}
	type probe struct {
		site string
		at   time.Time
	}
	var failed []probe
	total := 0
	for rows.Next() {
		var p probe
		var status string
		if err := rows.Scan(&p.site, &status, &p.at); err != nil {
			rows.Close()
			return err
		}
		total++
		if status == "fail" {
			failed = append(failed, p)
		}
	}
	rows.Close()
	if total == 0 {
		return nil
	}
	degraded := len(failed) >= minDegradedFailing && len(failed)*5 > total
	if degraded != s.degraded {
		typ := "engine.recovered"
		if degraded {
			typ = "engine.degraded"
		}
		data := map[string]any{"failing": len(failed), "total": total, "share": float64(len(failed)) / float64(total)}
		if err := s.emit(typ, db.EngineIDs{}, data); err != nil {
			return err
		}
		s.degraded = degraded
	}
	if degraded {
		return nil
	}
	for _, p := range failed {
		if err := s.confirmDown(p.site, p.at); err != nil {
			return err
		}
	}
	return nil
}

// emit writes one event in its own transaction.
func (s *Service) emit(typ string, ids db.EngineIDs, data any) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := db.EmitEngineEvent(tx, typ, ids, data); err != nil {
		return err
	}
	return tx.Commit()
}

type upAttempt struct {
	At     time.Time `json:"at"`
	Status *int      `json:"status"`
	Error  *string   `json:"error"`
}

// confirmDown opens the down incident when the failure at `at` follows another
// failure of the site about a minute before.
func (s *Service) confirmDown(siteID string, at time.Time) error {
	st, err := s.loadSite(siteID)
	if err != nil || st == nil {
		return err
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var open bool
	if err := tx.QueryRow(`SELECT EXISTS (SELECT 1 FROM vakt_incidents WHERE site_id=$1 AND kind='down' AND closed_at IS NULL)`, siteID).Scan(&open); err != nil || open {
		return err
	}
	q := `SELECT status, params, measured, at FROM vakt_results WHERE site_id=$1 AND check_name='up' AND at <= $2 ORDER BY at DESC, id DESC LIMIT 2`
	rows, err := tx.Query(q, siteID, at)
	if err != nil {
		return err
	}
	type run struct {
		status           string
		params, measured map[string]any
		at               time.Time
	}
	var runs []run
	for rows.Next() {
		var r run
		var p, m []byte
		if err := rows.Scan(&r.status, &p, &m, &r.at); err != nil {
			rows.Close()
			return err
		}
		_ = json.Unmarshal(p, &r.params)
		_ = json.Unmarshal(m, &r.measured)
		runs = append(runs, r)
	}
	rows.Close()
	if len(runs) < 2 || runs[0].status != "fail" || runs[1].status != "fail" {
		return nil
	}
	if gap := runs[0].at.Sub(runs[1].at); gap < 45*time.Second || gap > 15*time.Minute {
		return nil
	}
	attempts := make([]upAttempt, 0, 2)
	for _, r := range []run{runs[1], runs[0]} {
		a := upAttempt{At: r.at.UTC()}
		if v, ok := r.measured["status"].(float64); ok && v > 0 {
			n := int(v)
			a.Status = &n
		}
		if v, ok := r.measured["error"].(string); ok && v != "" {
			a.Error = &v
		}
		attempts = append(attempts, a)
	}
	cause, _ := runs[0].params["cause"].(string)
	data := map[string]any{"url": st.StartURL, "cause": cause, "since": runs[1].at.UTC(), "attempts": attempts}
	raw, _ := json.Marshal(data)
	if _, err := tx.Exec(`INSERT INTO vakt_incidents(site_id, kind, data) VALUES ($1, 'down', $2)`, siteID, raw); err != nil {
		return err
	}
	if err := db.EmitEngineEvent(tx, "site.suspect_down", st.ids(), map[string]any{"url": st.StartURL, "cause": cause, "attempts": attempts}); err != nil {
		return err
	}
	if err := db.EmitEngineEvent(tx, "check.result", st.ids(), checkData("up", result{Status: "fail", Code: "site_down",
		Params: runs[0].params, Measured: runs[0].measured, URL: st.StartURL})); err != nil {
		return err
	}
	return tx.Commit()
}

// noRows is sql.ErrNoRows under errors.Is.
func noRows(err error) bool { return errors.Is(err, sql.ErrNoRows) }
