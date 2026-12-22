package vakt

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log"
	"net"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
)

// Errors the engine API maps to its codes.
var (
	ErrNotFound    = errors.New("not_found")
	ErrInvalid     = errors.New("invalid_body")
	ErrOutOfScope  = errors.New("out_of_scope")
	ErrNotOpen     = errors.New("finding_not_open")
	ErrRetestLimit = errors.New("retest_limit")
	ErrRunLimit    = errors.New("run_limit")
	ErrSiteOff     = errors.New("site_off")
)

// Tasks is the part of the ARTEX server the engine drives (*server.Server).
type Tasks interface {
	StartEngineTask(ctx context.Context, description, goal string, opts db.TaskCreateOptions, hosts []string) (int64, error)
	PauseEngineTask(taskID int64) error
	SyncSiteScope(siteID string, companyID *int64, domains, cidrs []string) error
	RemoveSiteScope(siteID string) error
}

// Service is the vakt engine. One per process.
type Service struct {
	db    *db.DB
	tasks Tasks
	cfg   Config
	run   *runner
	now   func() time.Time

	mu      sync.Mutex
	queue   []*job
	pending map[string]bool                        // job keys queued or running
	busy    map[string]bool                        // lanes with a running job (job.lane)
	running map[string]map[*job]context.CancelFunc // site id → its running jobs
	wake    chan struct{}

	degraded  bool
	outage    time.Time // the last minute many sites were down and the engine's network was not
	evaluated time.Time // the last minute the up guard evaluated

	news      chan struct{}   // an event the platform should read now
	lastRead  time.Time       // when the platform last read the feed, or the start; under mu
	told      map[string]bool // the down sites staff know of in this silence, nil before the e-mail; under mu
	resendURL string
}

// New builds the service. Run starts its loops.
func New(pg *db.DB, tasks Tasks, cfg Config) *Service {
	s := &Service{db: pg, tasks: tasks, cfg: cfg, run: newRunner(cfg.RunnerURL, cfg.RunnerToken), now: time.Now,
		pending: map[string]bool{}, busy: map[string]bool{}, running: map[string]map[*job]context.CancelFunc{},
		wake: make(chan struct{}, 1), news: make(chan struct{}, 1), lastRead: time.Now(), resendURL: resendURL}
	s.evaluated = s.now().UTC().Truncate(time.Minute).Add(-time.Minute)
	var last string
	_ = pg.QueryRow(`SELECT type FROM engine_feed WHERE type IN ('engine.degraded','engine.recovered') ORDER BY id DESC LIMIT 1`).Scan(&last)
	s.degraded = last == "engine.degraded"
	return s
}

// SiteInput is the body of PUT /engine/v1/sites/{siteId}.
type SiteInput struct {
	OrgID        string     `json:"orgId"`
	Host         string     `json:"host"`
	StartURL     string     `json:"startUrl"`
	State        string     `json:"state"`
	Config       SiteConfig `json:"config"`
	ScopeVersion int        `json:"scopeVersion"`
}

// SiteConfig is the vakt part of the platform's settings (spec 4.3).
type SiteConfig struct {
	WatchedPages []string  `json:"watchedPages"`
	Forms        []FormRef `json:"forms"`
	Checks       Checks    `json:"checks"`
	// FrontWords are candidates for the word that must be on the front page, best first.
	FrontWords []string `json:"frontWords,omitempty"`
}

// Checks are the checks the owner can turn off.
type Checks struct {
	Links    bool `json:"links"`
	Forms    bool `json:"forms"`
	Software bool `json:"software"`
	Headers  bool `json:"headers"`
}

// FormRef is one form the owner picked for the form test.
type FormRef struct {
	Page      string `json:"page"`
	FormIndex int    `json:"formIndex"`
}

// SiteState is one row of POST /engine/v1/sites/list.
type SiteState struct {
	SiteID       string `json:"siteId"`
	State        string `json:"state"`
	ConfigHash   string `json:"configHash"`
	ScopeVersion int    `json:"scopeVersion"`
}

// PutResult is the answer of PUT /engine/v1/sites/{siteId}.
type PutResult struct {
	SiteID     string `json:"siteId"`
	State      string `json:"state"`
	Baseline   string `json:"baseline"`
	ConfigHash string `json:"configHash"`
}

type site struct {
	ID, OrgID, Host, StartURL, State string
	Config                           SiteConfig
	ConfigHash                       string
	ScopeVersion                     int
	Pages                            []string
	CompanyID                        *int64
	Rebaseline                       bool
	OnSince                          time.Time
	Front                            *front    // nil until the first good look
	DNS                              *dnsFacts // nil until the first look
}

// hosts is the site's scope: the host and its www form (an IP host alone).
func (s *site) hosts() []string {
	if net.ParseIP(s.Host) != nil {
		return []string{s.Host}
	}
	return []string{s.Host, "www." + s.Host}
}

func (s *site) ids() db.EngineIDs { return db.EngineIDs{SiteID: s.ID, OrgID: s.OrgID} }

const siteCols = `site_id::text, org_id::text, host, start_url, state, config, config_hash, scope_version, pages, company_id, rebaseline, COALESCE(on_since, created_at), front, dns`

func scanSite(row interface{ Scan(...any) error }) (*site, error) {
	var st site
	var cfg, pages, front, dns []byte
	if err := row.Scan(&st.ID, &st.OrgID, &st.Host, &st.StartURL, &st.State, &cfg, &st.ConfigHash, &st.ScopeVersion,
		&pages, &st.CompanyID, &st.Rebaseline, &st.OnSince, &front, &dns); err != nil {
		return nil, err
	}
	for _, col := range []struct {
		raw  []byte
		into any
	}{{cfg, &st.Config}, {pages, &st.Pages}, {front, &st.Front}, {dns, &st.DNS}} {
		if len(col.raw) == 0 {
			continue
		}
		if err := json.Unmarshal(col.raw, col.into); err != nil {
			return nil, err
		}
	}
	return &st, nil
}

func (s *Service) loadSite(id string) (*site, error) {
	st, err := scanSite(s.db.QueryRow(`SELECT `+siteCols+` FROM vakt_sites WHERE site_id=$1`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return st, err
}

func (s *Service) loadSitesOn() ([]*site, error) {
	rows, err := s.db.Query(`SELECT ` + siteCols + ` FROM vakt_sites WHERE state='on' ORDER BY site_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*site
	for rows.Next() {
		st, err := scanSite(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, st)
	}
	return out, rows.Err()
}

// validHost accepts a lower-case domain without "www." (or, in test setups, an
// address inside ARTEX_VAKT_SCOPE_TEST_CIDRS).
func (s *Service) validHost(host string) bool {
	if s.cfg.testIP(host) {
		return true
	}
	if host != strings.ToLower(host) || strings.HasPrefix(host, "www.") {
		return false
	}
	r, err := db.ParseScopeLine(host)
	return err == nil && r.Kind == "domain" && r.Domain == host
}

// inScope checks that raw is an http(s) URL on host or www.host.
func inScope(raw, host string) error {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil {
		return ErrInvalid
	}
	h := strings.ToLower(u.Hostname())
	if h != host && (net.ParseIP(host) != nil || h != "www."+host) {
		return ErrOutOfScope
	}
	return nil
}

func (s *Service) validate(in *SiteInput) error {
	if !s.validHost(in.Host) || (in.State != "on" && in.State != "off") || in.ScopeVersion < 1 ||
		len(in.Config.WatchedPages) > 6 || len(in.Config.Forms) > 3 || len(in.Config.FrontWords) > 5 {
		return ErrInvalid
	}
	for _, w := range in.Config.FrontWords {
		if n := utf8.RuneCountInString(strings.TrimSpace(w)); n < 2 || n > 80 {
			return ErrInvalid
		}
	}
	urls := append([]string{in.StartURL}, in.Config.WatchedPages...)
	for _, f := range in.Config.Forms {
		if f.FormIndex < 0 || f.FormIndex > 20 {
			return ErrInvalid
		}
		urls = append(urls, f.Page)
	}
	for _, u := range urls {
		if err := inScope(u, in.Host); err != nil {
			return err
		}
	}
	if in.Config.WatchedPages == nil {
		in.Config.WatchedPages = []string{}
	}
	if in.Config.Forms == nil {
		in.Config.Forms = []FormRef{}
	}
	return nil
}

// rebaselineAfter: a site turned on again keeps its baseline unless it is older.
const rebaselineAfter = 30 * 24 * time.Hour

// PutSite creates or updates a site (idempotent on siteID).
func (s *Service) PutSite(ctx context.Context, siteID string, in SiteInput) (PutResult, error) {
	if err := s.validate(&in); err != nil {
		return PutResult{}, err
	}
	cfgRaw, err := json.Marshal(in.Config)
	if err != nil {
		return PutResult{}, err
	}
	sum := sha256.Sum256(cfgRaw)
	hash := hex.EncodeToString(sum[:])
	now := s.now().UTC()

	tx, err := s.db.Begin()
	if err != nil {
		return PutResult{}, err
	}
	defer tx.Rollback()
	var curOrg, curHost, curState, curStart string
	var curPages, curWords []byte
	var rebaseline bool
	var onSince sql.NullTime
	err = tx.QueryRow(`SELECT org_id::text, host, state, start_url, pages, config->'frontWords', rebaseline, on_since FROM vakt_sites WHERE site_id=$1 FOR UPDATE`, siteID).
		Scan(&curOrg, &curHost, &curState, &curStart, &curPages, &curWords, &rebaseline, &onSince)
	exists := err == nil
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return PutResult{}, err
	}
	pages := in.Config.WatchedPages
	switch {
	case !exists:
		rebaseline = true
	case curOrg != in.OrgID || curHost != in.Host:
		// Another owner or another host is another site: nothing of the old one carries over.
		for _, q := range []string{`DELETE FROM vakt_incidents WHERE site_id=$1`, `DELETE FROM vakt_results WHERE site_id=$1`,
			`DELETE FROM vakt_baselines WHERE site_id=$1`, `DELETE FROM vakt_runs WHERE site_id=$1`} {
			if _, err := tx.Exec(q, siteID); err != nil {
				return PutResult{}, err
			}
		}
		rebaseline, exists = true, false
	case len(pages) == 0:
		_ = json.Unmarshal(curPages, &pages) // keep the pages picked at baseline
	}
	// Only when it is turned on: a stale baseline of a running site still holds,
	// or a config change would quietly accept whatever the page shows now.
	if in.State == "on" && exists && curState != "on" && !rebaseline {
		var last sql.NullTime
		if err := tx.QueryRow(`SELECT max(created_at) FROM vakt_baselines WHERE site_id=$1`, siteID).Scan(&last); err != nil {
			return PutResult{}, err
		}
		rebaseline = !last.Valid || now.Sub(last.Time) > rebaselineAfter
	}
	if in.State == "on" && (!exists || curState != "on") {
		onSince = sql.NullTime{Time: now, Valid: true}
	}
	if pages == nil {
		pages = []string{}
	}
	pagesRaw, _ := json.Marshal(pages)
	if _, err := tx.Exec(`INSERT INTO vakt_sites(site_id, org_id, host, start_url, state, config, config_hash, scope_version, pages, rebaseline, on_since)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)
ON CONFLICT (site_id) DO UPDATE SET org_id=EXCLUDED.org_id, host=EXCLUDED.host, start_url=EXCLUDED.start_url, state=EXCLUDED.state,
  config=EXCLUDED.config, config_hash=EXCLUDED.config_hash, scope_version=EXCLUDED.scope_version, pages=EXCLUDED.pages,
  rebaseline=EXCLUDED.rebaseline, on_since=EXCLUDED.on_since, updated_at=now(), deleted_at=NULL`,
		siteID, in.OrgID, in.Host, in.StartURL, in.State, cfgRaw, hash, in.ScopeVersion, pagesRaw, rebaseline, onSince); err != nil {
		return PutResult{}, err
	}
	// What the front page and the domain looked like goes with the baseline; new words or another start page pick again.
	var words []string
	if len(curWords) > 0 {
		if err := json.Unmarshal(curWords, &words); err != nil {
			return PutResult{}, err
		}
	}
	if _, err := tx.Exec(`UPDATE vakt_sites SET front = CASE WHEN $2 OR $3 THEN NULL ELSE front END, dns = CASE WHEN $2 THEN NULL ELSE dns END
WHERE site_id=$1`, siteID, rebaseline, curStart != in.StartURL || !slices.Equal(words, in.Config.FrontWords)); err != nil {
		return PutResult{}, err
	}
	if err := tx.Commit(); err != nil {
		return PutResult{}, err
	}

	st, err := s.loadSite(siteID)
	if err != nil {
		return PutResult{}, err
	}
	if err := s.ensureCompany(st); err != nil {
		return PutResult{}, err
	}
	if st.State == "on" {
		if err := s.syncScope(st); err != nil {
			return PutResult{}, err
		}
		s.poke()
	} else {
		s.stop(siteID)
	}
	baseline := "pending"
	if !st.Rebaseline && len(st.Pages) > 0 {
		var missing bool
		if err := s.db.QueryRow(`SELECT EXISTS (SELECT 1 FROM jsonb_array_elements_text($2::jsonb) p
WHERE NOT EXISTS (SELECT 1 FROM vakt_baselines b WHERE b.site_id=$1 AND b.page=p))`, siteID, pagesRaw).Scan(&missing); err != nil {
			return PutResult{}, err
		}
		if !missing {
			baseline = "ready"
		}
	}
	return PutResult{SiteID: siteID, State: st.State, Baseline: baseline, ConfigHash: hash}, nil
}

// ensureCompany gives the site its own ARTEX company, site-<siteId>, whose
// scope is the site's hosts and nothing else.
func (s *Service) ensureCompany(st *site) error {
	id, err := EnsureCompany(s.db, "site-"+st.ID, st.hosts(), "vakt site")
	if err != nil {
		return err
	}
	st.CompanyID = &id
	_, err = s.db.Exec(`UPDATE vakt_sites SET company_id=$2 WHERE site_id=$1`, st.ID, id)
	return err
}

// EnsureCompany creates or updates the ARTEX company name whose scope is hosts
// and nothing else, and returns its id. The sec build gives each order one.
func EnsureCompany(pg *db.DB, name string, hosts []string, reason string) (int64, error) {
	cs := pg.Companies()
	inputs := make([]db.ScopeInput, 0, len(hosts))
	for _, h := range hosts {
		kind := "domain"
		if net.ParseIP(h) != nil {
			kind = "ip"
		}
		inputs = append(inputs, db.ScopeInput{Kind: kind, Value: h})
	}
	c, err := cs.GetCompanyByName(name)
	if err != nil {
		return 0, err
	}
	if c == nil {
		id, _, _, _, _, err := cs.CreateCompanyWithScope(name, "", inputs, reason)
		return id, err
	}
	_, _, _, err = cs.UpdateScopeInputsChecked(c.ID, inputs, reason)
	return c.ID, err
}

func (s *Service) syncScope(st *site) error {
	var domains []string
	if net.ParseIP(st.Host) == nil {
		domains = st.hosts()
	}
	return s.tasks.SyncSiteScope(st.ID, st.CompanyID, domains, s.cfg.testCIDRStrings())
}

// DeleteSite stops the site now; retention purges its data 30 days later. A
// site the engine does not know is answered the same way.
func (s *Service) DeleteSite(ctx context.Context, siteID string) error {
	if _, err := s.db.Exec(`UPDATE vakt_sites SET state='deleted', deleted_at=COALESCE(deleted_at, now()), updated_at=now() WHERE site_id=$1`, siteID); err != nil {
		return err
	}
	s.stop(siteID)
	return nil
}

// ListSites returns every site the engine holds, deleted ones included.
func (s *Service) ListSites(ctx context.Context) ([]SiteState, error) {
	rows, err := s.db.Query(`SELECT site_id::text, state, config_hash, scope_version FROM vakt_sites ORDER BY created_at, site_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []SiteState{}
	for rows.Next() {
		var r SiteState
		if err := rows.Scan(&r.SiteID, &r.State, &r.ConfigHash, &r.ScopeVersion); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// SitesOn counts the sites that are on, for the health answer.
func (s *Service) SitesOn() (int, error) {
	var n int
	err := s.db.QueryRow(`SELECT count(*) FROM vakt_sites WHERE state='on'`).Scan(&n)
	return n, err
}

// stop ends every request to a site: queued jobs are dropped, running ones
// cancelled, its scope file removed (the runner then refuses it), and the
// ARTEX tasks working on it paused.
func (s *Service) stop(siteID string) {
	s.mu.Lock()
	kept := s.queue[:0]
	for _, j := range s.queue {
		if j.site.ID == siteID {
			delete(s.pending, j.key())
			continue
		}
		kept = append(kept, j)
	}
	s.queue = kept
	for _, cancel := range s.running[siteID] {
		cancel()
	}
	s.mu.Unlock()
	if err := s.tasks.RemoveSiteScope(siteID); err != nil {
		log.Printf("[vakt] site %s: remove scope: %v", siteID, err)
	}
	rows, err := s.db.Query(`SELECT task_id FROM vakt_tasks WHERE site_id=$1 AND ended_at IS NULL AND task_id IS NOT NULL`, siteID)
	if err != nil {
		log.Printf("[vakt] site %s: list tasks: %v", siteID, err)
		return
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		if rows.Scan(&id) == nil {
			if err := s.tasks.PauseEngineTask(id); err != nil {
				log.Printf("[vakt] site %s: pause task %d: %v", siteID, id, err)
			}
		}
	}
}

// QueueDepth is the number of check runs waiting, for the health answer.
func (s *Service) QueueDepth() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.queue)
}

// Run starts the workers and loops and returns when ctx ends and they stopped.
func (s *Service) Run(ctx context.Context) {
	if err := s.seed(); err != nil {
		log.Printf("[vakt] seed: %v", err)
	}
	var wg sync.WaitGroup
	for i := range upWorkers + workers {
		wg.Go(func() { s.work(ctx, i < upWorkers) })
	}
	wg.Go(func() { s.pokeLoop(ctx) })
	loop := func(every time.Duration, f func(context.Context)) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			t := time.NewTicker(every)
			defer t.Stop()
			for {
				f(ctx)
				select {
				case <-ctx.Done():
					return
				case <-t.C:
				}
			}
		}()
	}
	loop(10*time.Second, s.tick)
	loop(30*time.Second, s.pollTasks)
	loop(5*time.Minute, s.sendDays)
	loop(time.Minute, s.heartbeat)
	loop(time.Minute, s.watchReader)
	loop(time.Hour, s.purge)
	wg.Wait()
}
