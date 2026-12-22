package vakt

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// The engine's own calls out, apart from the probes: the poke to the platform,
// the heartbeat, and the staff e-mail when nobody reads the feed. Each is off
// until its settings are filled in.

// send makes one small request. The address stays out of the error: the
// heartbeat's is a secret.
func (s *Service) send(ctx context.Context, method, to string, header map[string]string, body []byte) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, to, bytes.NewReader(body))
	if err != nil {
		return errors.New("bad address")
	}
	for k, v := range header {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			return ue.Err
		}
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode >= 300 {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return nil
}

// pokePlatform asks for a read of the feed now, after the commit of an event
// that cannot wait for the platform's next one. Pokes close together become one.
func (s *Service) pokePlatform() {
	if s.cfg.PokeURL == "" {
		return
	}
	select {
	case s.news <- struct{}{}:
	default:
	}
}

func (s *Service) pokeLoop(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-s.news:
		}
		s.poked(ctx)
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Second):
		}
	}
}

func (s *Service) poked(ctx context.Context) {
	u, err := url.Parse(s.cfg.PokeURL)
	if err != nil {
		return
	}
	if err := s.send(ctx, http.MethodPost, s.cfg.PokeURL, map[string]string{"X-Webtoget-Signature": s.cfg.Sign(http.MethodPost, u.EscapedPath())}, nil); err != nil {
		log.Printf("[vakt] poke: %v (the platform finds the events at its next read)", err)
	}
}

// working reports whether the engine does its job: the database answers, and
// some site was looked at in the last 15 minutes when any has been on that long.
func (s *Service) working() (bool, error) {
	var ok bool
	err := s.db.QueryRow(`SELECT NOT EXISTS (SELECT 1 FROM vakt_sites WHERE state='on' AND on_since < $1)
OR EXISTS (SELECT 1 FROM vakt_results WHERE at >= $1 AND check_name='up' AND status <> 'error')`, s.now().UTC().Add(-lookCovers)).Scan(&ok)
	return ok, err
}

// heartbeat tells an outside service that the engine works. That service alerts
// staff when the calls stop.
func (s *Service) heartbeat(ctx context.Context) {
	if s.cfg.HeartbeatURL == "" {
		return
	}
	ok, err := s.working()
	if err != nil || !ok {
		log.Printf("[vakt] no heartbeat: looked at a site in the last 15 minutes: %v, database: %v", ok, err)
		return
	}
	if err := s.send(ctx, http.MethodGet, s.cfg.HeartbeatURL, nil, nil); err != nil {
		log.Printf("[vakt] heartbeat: %v", err)
	}
}

// silentAfter is how long the feed may go unread before staff hear it from the
// engine itself.
const silentAfter = 15 * time.Minute

const resendURL = "https://api.resend.com/emails"

// FeedRead notes that the platform asked for the feed.
func (s *Service) FeedRead() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lastRead = s.now()
	s.told = nil
}

type downSite struct {
	id, host string
	wrong    bool // it answers with another page
	since    time.Time
}

func (s *Service) downSites() ([]downSite, error) {
	rows, err := s.db.Query(`SELECT s.site_id::text, s.host, i.data FROM vakt_incidents i JOIN vakt_sites s ON s.site_id=i.site_id
WHERE i.kind='down' AND i.closed_at IS NULL AND s.state='on' ORDER BY i.opened_at, i.id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []downSite
	for rows.Next() {
		var d downSite
		var raw []byte
		var inc struct {
			Cause string    `json:"cause"`
			Since time.Time `json:"since"`
		}
		if err := rows.Scan(&d.id, &d.host, &raw); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(raw, &inc); err != nil {
			return nil, err
		}
		d.wrong, d.since = inc.Cause == "wrong_page", inc.Since
		out = append(out, d)
	}
	return out, rows.Err()
}

func clock(t time.Time) string { return "kl. " + t.In(oslo).Format("15.04 2.1.2006") }

func silenceMail(since time.Time, down []downSite) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Plattformen har ikke hentet nytt fra Nettsidevakt siden %s. Kundene får ingen varsler før den gjør det igjen.\n\n", clock(since))
	if len(down) == 0 {
		b.WriteString("Ingen av nettstedene er nede nå.\n\n")
	} else {
		b.WriteString("Disse nettstedene trenger hjelp nå:\n")
		for _, d := range down {
			what := "nede"
			if d.wrong {
				what = "viser feil side"
			}
			fmt.Fprintf(&b, "- %s: %s siden %s\n", d.host, what, clock(d.since))
		}
		b.WriteString("\n")
	}
	b.WriteString("Vakten sjekker nettstedene som før. Du får en ny e-post bare hvis flere går ned.\n")
	return b.String()
}

// watchReader e-mails staff once when nobody has read the feed for a while, and
// again when another site goes down in the same silence.
func (s *Service) watchReader(ctx context.Context) {
	if s.cfg.ResendKey == "" {
		return
	}
	s.mu.Lock()
	since, told := s.lastRead, s.told
	s.mu.Unlock()
	if s.now().Sub(since) < silentAfter {
		return
	}
	on, err := s.SitesOn()
	if err != nil || on == 0 {
		return // nothing is watched, or the heartbeat says that the database is gone
	}
	down, err := s.downSites()
	if err != nil {
		log.Printf("[vakt] staff e-mail: %v", err)
		return
	}
	next, more := map[string]bool{}, told == nil
	for _, d := range down {
		more = more || !told[d.id]
		next[d.id] = true
	}
	if !more {
		return
	}
	body, err := json.Marshal(map[string]any{"from": s.cfg.AlertFrom, "to": s.cfg.AlertTo,
		"subject": "Nettsidevakt: varslene når ikke fram", "text": silenceMail(since, down)})
	if err != nil {
		return
	}
	if err := s.send(ctx, http.MethodPost, s.resendURL, map[string]string{"Authorization": "Bearer " + s.cfg.ResendKey, "Content-Type": "application/json"}, body); err != nil {
		log.Printf("[vakt] staff e-mail: %v (tried again in a minute)", err)
		return
	}
	for id := range told {
		next[id] = true // told once in this silence is enough
	}
	s.mu.Lock()
	if s.lastRead.Equal(since) {
		s.told = next
	}
	s.mu.Unlock()
	log.Printf("[vakt] nobody read the feed since %s: staff got an e-mail about %d site(s)", since.UTC().Format(time.RFC3339), len(down))
}
