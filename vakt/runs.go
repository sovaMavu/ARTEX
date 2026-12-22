package vakt

import (
	"context"
	"log"
	"time"

	"github.com/Autumn-27/artex/db"
)

// runsPerDay is the limit of checks asked for by hand per site and Oslo day.
const runsPerDay = 6

// RunCheck queues one check of a site now. Its result is always reported. A
// check already asked for and not done yet is not counted again.
func (s *Service) RunCheck(ctx context.Context, siteID, check string) error {
	spec, ok := specFor(check)
	if !ok {
		return ErrNotFound
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	st, err := scanSite(tx.QueryRow(`SELECT `+siteCols+` FROM vakt_sites WHERE site_id=$1 FOR UPDATE`, siteID))
	if noRows(err) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	if st.State != "on" {
		return ErrSiteOff
	}
	if !spec.enabled(st) {
		return ErrNotFound
	}
	var waiting bool
	var today int
	if err := tx.QueryRow(`SELECT COALESCE(bool_or(check_name=$2 AND done_at IS NULL), false), count(*) FILTER (WHERE at >= $3)
FROM vakt_runs WHERE site_id=$1`, siteID, check, osloDay(s.now()).UTC()).Scan(&waiting, &today); err != nil {
		return err
	}
	if waiting {
		return nil
	}
	if today >= runsPerDay {
		return ErrRunLimit
	}
	var run int64
	if err := tx.QueryRow(`INSERT INTO vakt_runs(site_id, check_name, at) VALUES ($1,$2,$3) RETURNING id`,
		siteID, check, s.now().UTC()).Scan(&run); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	s.enqueue(&job{site: st, check: check, asked: run})
	return nil
}

// SentRequest is one web-runner call of a site's request log.
type SentRequest struct {
	request
	Check string `json:"check"`
}

// Requests is the newest part of a site's request log.
func (s *Service) Requests(ctx context.Context, siteID string, limit int) ([]SentRequest, error) {
	st, err := s.loadSite(siteID)
	if err != nil {
		return nil, err
	}
	if st == nil {
		return nil, ErrNotFound
	}
	rows, err := s.db.Query(`SELECT (q->>'at')::timestamptz AS sent, q->>'tool', q->>'target', r.check_name
FROM vakt_results r CROSS JOIN LATERAL jsonb_array_elements(r.requests) q
WHERE r.site_id=$1 AND jsonb_typeof(r.requests)='array' ORDER BY sent DESC, r.id DESC LIMIT $2`, siteID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []SentRequest{}
	for rows.Next() {
		var r SentRequest
		if err := rows.Scan(&r.At, &r.Tool, &r.Target, &r.Check); err != nil {
			return nil, err
		}
		r.At = r.At.UTC()
		out = append(out, r)
	}
	return out, rows.Err()
}

// SiteLook is when a site was last looked at, in the answer of the feed.
type SiteLook struct {
	SiteID string     `json:"siteId"`
	At     *time.Time `json:"lastUpAt"`
	Status *string    `json:"lastUpStatus"`
}

// Looks returns the last up check that measured, for every site that is on: the
// platform's proof that somebody checked.
func (s *Service) Looks(ctx context.Context) ([]SiteLook, error) {
	rows, err := s.db.Query(`SELECT s.site_id::text, u.at, u.status FROM vakt_sites s
LEFT JOIN LATERAL (SELECT at, status FROM vakt_results WHERE site_id=s.site_id AND check_name='up' AND status <> 'error'
  ORDER BY at DESC, id DESC LIMIT 1) u ON true
WHERE s.state='on' ORDER BY s.site_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []SiteLook{}
	for rows.Next() {
		var l SiteLook
		if err := rows.Scan(&l.SiteID, &l.At, &l.Status); err != nil {
			return nil, err
		}
		if l.At != nil {
			utc := l.At.UTC()
			l.At = &utc
		}
		out = append(out, l)
	}
	return out, rows.Err()
}

// lookCovers is the longest time one up check speaks for: three of its intervals.
const lookCovers = 15 * time.Minute

// sendDays writes site.day for every Oslo day that ended and was not sent, once
// the last look of the day has a next one or stopped counting.
func (s *Service) sendDays(ctx context.Context) {
	last := osloDay(s.now().Add(-lookCovers)).AddDate(0, 0, -1)
	rows, err := s.db.Query(`SELECT `+siteCols+`, day_sent::text FROM vakt_sites WHERE state <> 'deleted' AND (day_sent IS NULL OR day_sent < $1::date) ORDER BY site_id`,
		last.Format(time.DateOnly))
	if err != nil {
		log.Printf("[vakt] days: %v", err)
		return
	}
	type owed struct {
		site *site
		from time.Time
	}
	var all []owed
	for rows.Next() {
		var sent *string
		st, err := scanSite(alsoScan{rows, &sent})
		if err != nil {
			log.Printf("[vakt] days: %v", err)
			continue
		}
		from := last.AddDate(0, 0, 1).Add(-retention)
		if sent != nil {
			if day, err := time.ParseInLocation(time.DateOnly, *sent, oslo); err == nil && day.After(from) {
				from = day.AddDate(0, 0, 1)
			}
		}
		all = append(all, owed{st, osloDay(from)})
	}
	rows.Close()
	for _, o := range all {
		if ctx.Err() != nil {
			return
		}
		if err := s.sendSiteDays(o.site, o.from, last); err != nil {
			log.Printf("[vakt] site %s: days: %v", o.site.ID, err)
		}
	}
}

// alsoScan lets scanSite read a row that has one more column.
type alsoScan struct {
	row   interface{ Scan(...any) error }
	extra any
}

func (a alsoScan) Scan(dest ...any) error { return a.row.Scan(append(dest, a.extra)...) }

func (s *Service) sendSiteDays(st *site, from, last time.Time) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`UPDATE vakt_sites SET day_sent=$2::date WHERE site_id=$1`, st.ID, last.Format(time.DateOnly)); err != nil {
		return err
	}
	var days []map[string]any
	for day := from; !day.After(last); day = day.AddDate(0, 0, 1) {
		start, end := day.UTC(), day.AddDate(0, 0, 1).UTC()
		runs := map[string]int{}
		rows, err := tx.Query(`SELECT check_name, count(*) FROM vakt_results
WHERE site_id=$1 AND at >= $2 AND at < $3 AND status <> 'error' AND check_name <> 'retest' GROUP BY check_name`, st.ID, start, end)
		if err != nil {
			return err
		}
		for rows.Next() {
			var check string
			var n int
			if err := rows.Scan(&check, &n); err != nil {
				rows.Close()
				return err
			}
			runs[check] = n
		}
		if err := rows.Err(); err != nil {
			return err
		}
		if len(runs) == 0 {
			continue // nobody watched
		}
		var watched float64
		var failed int
		var p50 *float64
		// Every look speaks for the time to the next one, at most lookCovers, inside the day.
		if err := tx.QueryRow(`WITH looks AS (
  SELECT at, status, (measured->>'timingMs')::float8 AS ms,
    LEAST(COALESCE(LEAD(at) OVER (ORDER BY at, id), at + $4 * interval '1 second'), at + $4 * interval '1 second') AS until
  FROM vakt_results WHERE site_id=$1 AND check_name='up' AND status <> 'error' AND at >= $2::timestamptz - $4 * interval '1 second' AND at < $3::timestamptz + $4 * interval '1 second')
SELECT COALESCE(sum(GREATEST(0, EXTRACT(EPOCH FROM LEAST(until, $3) - GREATEST(at, $2)))), 0)::float8 / 60,
  count(*) FILTER (WHERE status='fail' AND at >= $2 AND at < $3),
  percentile_cont(0.5) WITHIN GROUP (ORDER BY ms) FILTER (WHERE status='ok' AND at >= $2 AND at < $3)
FROM looks`, st.ID, start, end, lookCovers.Seconds()).Scan(&watched, &failed, &p50); err != nil {
			return err
		}
		event := map[string]any{"day": day.Format(time.DateOnly), "watchedMinutes": int(watched + 0.5), "upRuns": runs["up"], "upFailed": failed,
			"p50Ms": nil, "runs": runs}
		if p50 != nil {
			event["p50Ms"] = int(*p50 + 0.5)
		}
		days = append(days, event)
	}
	for _, event := range days {
		if err := db.EmitEngineEvent(tx, "site.day", st.ids(), event); err != nil {
			return err
		}
	}
	return tx.Commit()
}
