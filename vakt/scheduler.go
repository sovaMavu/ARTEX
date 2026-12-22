package vakt

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"hash/fnv"
	"log"
	"net/url"
	"strconv"
	"time"
	_ "time/tzdata" // the image has no time zone files

	"github.com/Autumn-27/artex/db"
)

// Two lanes of workers (docs/engine-api.md §8): up checks have their own, so a
// crawl or a slow page never delays them, not even on the same host.
const (
	upWorkers = 2
	workers   = 2
)

// A check's schedule and its probe.
type checkSpec struct {
	name    string
	every   time.Duration
	night   bool // repeated runs stay between 01 and 05 in Oslo
	enabled func(*site) bool
	run     func(*Service, context.Context, *job) result
}

func always(*site) bool { return true }

var checkSpecs = []checkSpec{
	{"up", 5 * time.Minute, false, always, (*Service).runUp},
	{"tls", 24 * time.Hour, false, always, (*Service).runTLS},
	{"content", 24 * time.Hour, false, always, (*Service).runContent},
	{"dns", 24 * time.Hour, false, always, (*Service).runDNS},
	{"domain", 7 * 24 * time.Hour, false, always, (*Service).runDomain},
	{"links", 7 * 24 * time.Hour, true, func(s *site) bool { return s.Config.Checks.Links }, (*Service).runLinks},
	{"forms", 7 * 24 * time.Hour, true, func(s *site) bool { return s.Config.Checks.Forms && len(s.Config.Forms) > 0 }, (*Service).runForms},
	{"software", 7 * 24 * time.Hour, false, func(s *site) bool { return s.Config.Checks.Software }, (*Service).runSoftware},
	{"headers", 7 * 24 * time.Hour, false, func(s *site) bool { return s.Config.Checks.Headers }, (*Service).runHeaders},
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
	// upConfirmAfter is the second look after an up check that found trouble.
	upConfirmAfter = time.Minute
	// retryAfter is the second attempt of the slower checks.
	retryAfter = time.Hour
	// baselineRetry is how soon a failed baseline is tried again.
	baselineRetry = 15 * time.Minute
	// The night window ends at 05; the spread stops short of it so that the last
	// site's run still starts inside.
	nightStart, nightEnd = 1, 5
	nightSpread          = (nightEnd-nightStart)*3600 - 600 // seconds
)

// oslo is the customers' time zone: nights, days and the daily limit follow it.
var oslo = func() *time.Location {
	l, err := time.LoadLocation("Europe/Oslo")
	if err != nil {
		panic(err) // embedded above
	}
	return l
}()

func isNight(t time.Time) bool {
	h := t.In(oslo).Hour()
	return h >= nightStart && h < nightEnd
}

// osloDay is midnight in Oslo of the day t falls on.
func osloDay(t time.Time) time.Time {
	y, m, d := t.In(oslo).Date()
	return time.Date(y, m, d, 0, 0, 0, 0, oslo)
}

// job is one check run (or one retest) for one site.
type job struct {
	site     *site
	check    string // a check name, or "retest"
	incident int64  // retest: the finding
	asked    int64  // the newest vakt_runs row this run answers; 0: the schedule started it
	requests []request
	changes  []pageChange      // content: pages that differ from their baseline
	also     map[string]result // content: the results of the checks it carries (index, pages)
}

// lane is what a job keeps busy: its host, apart for up checks.
func (j *job) lane() string {
	if j.check == "up" {
		return "up|" + j.site.Host
	}
	return j.site.Host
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
	at      time.Time
	failed  bool
	attempt int // 1: found trouble once, a second look is due (see record)
}

// retry reports whether the next run is the second attempt of this one.
func (l *lastRun) retry() bool { return l.attempt == 1 }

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
	if spec.name == "up" && (last.retry() || (last.failed && !downOpen)) {
		return last.at.Add(upConfirmAfter)
	}
	if last.retry() {
		return last.at.Add(retryAfter)
	}
	if spec.night {
		y, m, d := last.at.Add(spec.every).In(oslo).Date()
		return time.Date(y, m, d, nightStart, 0, int(hash32(st.ID, spec.name)%nightSpread), 0, oslo)
	}
	jitter := time.Duration(hash32(st.ID, spec.name, last.at.String())) % (spec.every / 10)
	return last.at.Add(spec.every + jitter)
}

// tick runs the up guard for the minutes that closed and queues what is due.
func (s *Service) tick(ctx context.Context) {
	now := s.now().UTC()
	s.evaluate(ctx, now)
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
	rows, err := s.db.Query(`SELECT DISTINCT ON (r.site_id, r.check_name) r.site_id::text, r.check_name, r.at, r.status, COALESCE((r.params->>'attempt')::int, 0)
FROM vakt_results r JOIN vakt_sites s ON s.site_id = r.site_id WHERE s.state='on'
ORDER BY r.site_id, r.check_name, r.at DESC, r.id DESC`)
	if err != nil {
		return err
	}
	for rows.Next() {
		var id, check, status string
		l := &lastRun{}
		if err := rows.Scan(&id, &check, &l.at, &status, &l.attempt); err != nil {
			rows.Close()
			return err
		}
		l.failed = status == "fail"
		last[id+"|"+check] = l
	}
	rows.Close()
	asked := map[string]int64{}
	arows, err := s.db.Query(`SELECT site_id::text, check_name, max(id) FROM vakt_runs WHERE done_at IS NULL GROUP BY site_id, check_name`)
	if err != nil {
		return err
	}
	for arows.Next() {
		var id, check string
		var run int64
		if arows.Scan(&id, &check, &run) == nil {
			asked[id+"|"+check] = run
		}
	}
	arows.Close()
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
			if !spec.enabled(st) {
				continue
			}
			l, run := last[st.ID+"|"+spec.name], asked[st.ID+"|"+spec.name]
			if run > 0 && spec.name == "up" && l != nil && l.failed && !down[st.ID] {
				run = 0 // it was looked at and failed: the answer waits for the second look
			}
			if run == 0 {
				if dueAt(st, spec, l, down[st.ID]).After(now) || (spec.night && l != nil && !l.retry() && !isNight(now)) {
					continue
				}
			}
			s.enqueue(&job{site: st, check: spec.name, asked: run})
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

// take removes the next job of a lane (up checks, or everything else) whose host
// is free there. A run somebody asked for goes first.
func (s *Service) take(up bool) *job {
	s.mu.Lock()
	defer s.mu.Unlock()
	pick := -1
	for i, j := range s.queue {
		if (j.check == "up") != up || s.busy[j.lane()] {
			continue
		}
		if j.asked > 0 {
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
	s.busy[j.lane()] = true
	return j
}

func (s *Service) work(ctx context.Context, up bool) {
	for ctx.Err() == nil {
		j := s.take(up)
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
	for _, up := range []bool{true, false} {
		for j := s.take(up); j != nil; j = s.take(up) {
			s.runJob(ctx, j)
		}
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
		delete(s.busy, j.lane())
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
	if !ok || !spec.enabled(st) {
		return
	}
	// A run asked for after this point is not answered by this one.
	if err := s.db.QueryRow(`SELECT COALESCE(max(id), 0) FROM vakt_runs WHERE site_id=$1 AND check_name=$2 AND done_at IS NULL`,
		st.ID, j.check).Scan(&j.asked); err != nil {
		log.Printf("[vakt] site %s %s: %v", st.ID, j.check, err)
		return
	}
	res := spec.run(s, ctx, j)
	if ctx.Err() != nil {
		return // stopped: a cancelled run is not a result
	}
	if err := s.record(j, j.check, res); err != nil {
		log.Printf("[vakt] site %s %s: record: %v", st.ID, j.check, err)
		return
	}
	for check, r := range j.also {
		if err := s.record(j, check, r); err != nil {
			log.Printf("[vakt] site %s %s: record: %v", st.ID, check, err)
		}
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

// referenceSite is the scope the reference addresses are asked under: no
// platform site has this id.
const referenceSite = "00000000-0000-0000-0000-000000000000"

// referencesAnswer asks the reference addresses through the web-runner, so over
// the same network as every probe. One answer of any kind is enough.
func (s *Service) referencesAnswer(ctx context.Context) bool {
	hosts := make([]string, len(s.cfg.ReferenceURLs))
	for i, raw := range s.cfg.ReferenceURLs {
		u, err := url.Parse(raw)
		if err != nil {
			return false
		}
		hosts[i] = u.Hostname()
	}
	if err := s.tasks.SyncSiteScope(referenceSite, nil, hosts, s.cfg.testCIDRStrings()); err != nil {
		log.Printf("[vakt] reference addresses: scope: %v", err)
		return false
	}
	answers := make(chan bool, len(hosts))
	for i, raw := range s.cfg.ReferenceURLs {
		go func() {
			r, err := s.httpGet(ctx, &job{site: &site{ID: referenceSite, Host: hosts[i]}}, raw)
			answers <- err == nil && r.Error == nil
		}()
	}
	ok := false
	for range hosts {
		ok = <-answers || ok
	}
	return ok
}

// evaluate runs the up guard for every minute that closed since the last run.
func (s *Service) evaluate(ctx context.Context, now time.Time) {
	cur := now.Truncate(time.Minute)
	for m := s.evaluated.Add(time.Minute); m.Before(cur); m = m.Add(time.Minute) {
		if err := s.evaluateMinute(ctx, m); err != nil {
			log.Printf("[vakt] up guard %s: %v", m.Format(time.RFC3339), err)
			return
		}
		s.evaluated = m
	}
}

// outageLasts is how long after the guard saw a real outage a site that goes
// down still counts as part of it.
const outageLasts = 15 * time.Minute

// evaluateMinute counts the up probes of one minute. When more than a fifth of
// them found their site down (and at least minDegradedFailing), the reference
// addresses decide: when they fail too, the engine is degraded and no site is
// confirmed down that minute; when one answers, the outage is real. Each failure
// that follows a failure of the same site a minute earlier opens a down incident.
// A wrong page is an answer, so it says nothing about the engine's network.
func (s *Service) evaluateMinute(ctx context.Context, m time.Time) error {
	rows, err := s.db.Query(`SELECT r.site_id::text, r.status, r.code, r.at FROM vakt_results r JOIN vakt_sites s ON s.site_id=r.site_id
WHERE r.check_name='up' AND r.at >= $1 AND r.at < $2 AND s.state='on' ORDER BY r.at`, m, m.Add(time.Minute))
	if err != nil {
		return err
	}
	type probe struct {
		site, code string
		at         time.Time
	}
	var failed []probe
	total, down := 0, 0
	for rows.Next() {
		var p probe
		var status string
		if err := rows.Scan(&p.site, &status, &p.code, &p.at); err != nil {
			rows.Close()
			return err
		}
		total++
		if status == "fail" {
			failed = append(failed, p)
		}
		if p.code == "site_down" {
			down++
		}
	}
	rows.Close()
	if total == 0 {
		return nil
	}
	degraded := down >= minDegradedFailing && down*5 > total
	if degraded && s.referencesAnswer(ctx) {
		log.Printf("[vakt] %d of %d sites fail and the reference addresses answer: a real outage", down, total)
		degraded, s.outage = false, m
	}
	if degraded != s.degraded {
		typ := "engine.recovered"
		if degraded {
			typ = "engine.degraded"
		}
		data := map[string]any{"failing": down, "total": total, "share": float64(down) / float64(total)}
		if err := s.emit(typ, db.EngineIDs{}, data); err != nil {
			return err
		}
		s.degraded = degraded
	}
	var shared map[string]provider
	if !degraded && len(failed) > 0 && m.Sub(s.outage) < outageLasts {
		if shared, err = s.sharedProviders(m.Add(time.Minute)); err != nil {
			return err
		}
	}
	for _, p := range failed {
		if degraded && p.code == "site_down" {
			continue
		}
		if err := s.confirmDown(p.site, p.at, shared[p.site]); err != nil {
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
// failure of the site about a minute before. A wrong page needs two of its own
// kind. prov is set when other sites at the same provider are down too.
func (s *Service) confirmDown(siteID string, at time.Time, prov provider) error {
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
	q := `SELECT status, code, params, measured, at FROM vakt_results WHERE site_id=$1 AND check_name='up' AND at <= $2 ORDER BY at DESC, id DESC LIMIT 2`
	rows, err := tx.Query(q, siteID, at)
	if err != nil {
		return err
	}
	type run struct {
		status, code     string
		params, measured map[string]any
		at               time.Time
	}
	var runs []run
	for rows.Next() {
		var r run
		var p, m []byte
		if err := rows.Scan(&r.status, &r.code, &p, &m, &r.at); err != nil {
			rows.Close()
			return err
		}
		_ = json.Unmarshal(p, &r.params)
		_ = json.Unmarshal(m, &r.measured)
		runs = append(runs, r)
	}
	rows.Close()
	if len(runs) < 2 || runs[0].status != "fail" || runs[1].status != "fail" ||
		(runs[0].code == "wrong_page" && runs[1].code != "wrong_page") {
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
	event := map[string]any{"url": st.StartURL, "cause": runs[0].params["cause"], "attempts": attempts}
	switch {
	case runs[0].code == "wrong_page":
		event["cause"], event["reason"], event["word"] = "wrong_page", runs[0].params["reason"], runs[0].params["word"]
	case prov.Key != "":
		event["siteCause"], event["cause"] = event["cause"], "provider"
		event["provider"], event["providerSites"] = prov.Key, prov.Sites
	}
	data := map[string]any{"since": runs[1].at.UTC()}
	for k, v := range event {
		data[k] = v
	}
	raw, _ := json.Marshal(data)
	if _, err := tx.Exec(`INSERT INTO vakt_incidents(site_id, kind, data) VALUES ($1, 'down', $2)`, siteID, raw); err != nil {
		return err
	}
	// Somebody who asked for this look has their answer now.
	if _, err := tx.Exec(`UPDATE vakt_runs SET done_at=$2 WHERE site_id=$1 AND check_name='up' AND done_at IS NULL AND at <= $3`,
		siteID, s.now().UTC(), runs[0].at); err != nil {
		return err
	}
	if err := db.EmitEngineEvent(tx, "site.suspect_down", st.ids(), event); err != nil {
		return err
	}
	if err := db.EmitEngineEvent(tx, "check.result", st.ids(), checkData("up", result{Status: "fail", Code: runs[0].code,
		Params: runs[0].params, Measured: runs[0].measured, URL: st.StartURL})); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	s.pokePlatform()
	return nil
}

// noRows is sql.ErrNoRows under errors.Is.
func noRows(err error) bool { return errors.Is(err, sql.ErrNoRows) }
