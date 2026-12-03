package sec

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"regexp"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// followOrder emits the findings of an order's task as they stand, then
// finalises the order when its task has ended.
func (s *Service) followOrder(o *order) error {
	if o.TaskID == nil {
		return nil
	}
	if err := s.emitFindings(o); err != nil {
		return err
	}
	if o.State != "started" {
		return nil // ended: only re-triage of its findings is still followed
	}
	var status, endReason string
	err := s.db.QueryRow(`SELECT status, COALESCE(end_reason,'') FROM tasks WHERE id=$1`, *o.TaskID).Scan(&status, &endReason)
	gone := errors.Is(err, sql.ErrNoRows)
	if err != nil && !gone {
		return err
	}
	if !gone && !db.IsTerminal(status) {
		// The task's deadline counts from its first run and a pause adds time to
		// it, so the timeout alone can overrun the window; the window is the
		// authorisation's, and it ends here.
		if s.now().Before(o.WindowEnd) {
			return nil
		}
		if err := s.tasks.StopEngineTask(*o.TaskID); err != nil {
			return err
		}
		return s.finalize(o, "finished", "window_end")
	}
	state, reason := "finished", ""
	switch {
	case gone:
		reason = "task_gone"
	case status == "timeout":
		reason = "window_end"
	case status == "failed" && endReason == db.EndReasonStopped:
		state = "stopped"
	case status == "failed":
		state, reason = "failed", "task_failed"
	}
	return s.finalize(o, state, reason)
}

// finalize marks the order ended, emits security.status and the usage of the
// order's task per UTC day.
func (s *Service) finalize(o *order, state, reason string) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	cur, err := s.loadOrder(tx, o.OrderID, true)
	if err != nil {
		return err
	}
	if cur.State != "started" {
		return tx.Commit() // decided concurrently (a stop)
	}
	if _, err := tx.Exec(`UPDATE sec_orders SET state=$2, ended_at=now() WHERE order_id=$1`, o.OrderID, state); err != nil {
		return err
	}
	if err := db.EmitEngineEvent(tx, "security.status", o.ids(), map[string]any{"state": state, "reason": reason}); err != nil {
		return err
	}
	if err := s.emitUsage(tx, o); err != nil {
		return err
	}
	return tx.Commit()
}

// finding is one ARTEX finding of an order's task, as the feed sends it.
type finding struct {
	ID                 int64
	VulnClass, Name    string
	Severity, Summary  string
	Status, Confidence string
	Evidence           string
}

// digest is the content the feed watches: a change of status, severity or
// summary (and name/vulnclass) sends the finding again.
func (f finding) digest() string {
	sum := sha256.Sum256([]byte(f.Status + "\x00" + f.Severity + "\x00" + f.Summary + "\x00" + f.Name + "\x00" + f.VulnClass + "\x00" + f.Confidence))
	return hex.EncodeToString(sum[:])
}

// emitFindings sends security.finding for each finding of the task that is new
// or whose status, severity or summary changed since it was last sent.
func (s *Service) emitFindings(o *order) error {
	rows, err := s.db.Query(`SELECT f.id, f.vulnclass, COALESCE(f.name,''), f.severity, f.summary,
  COALESCE(f.status,'pending'), COALESCE(f.verification_status,'unverified'), f.evidence
FROM findings f WHERE f.task_id=$1 ORDER BY f.id`, *o.TaskID)
	if err != nil {
		return err
	}
	var findings []finding
	for rows.Next() {
		var f finding
		if err := rows.Scan(&f.ID, &f.VulnClass, &f.Name, &f.Severity, &f.Summary, &f.Status, &f.Confidence, &f.Evidence); err != nil {
			rows.Close()
			return err
		}
		findings = append(findings, f)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, f := range findings {
		var sent string
		err := s.db.QueryRow(`SELECT sent_hash FROM sec_findings WHERE finding_id=$1`, f.ID).Scan(&sent)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		h := f.digest()
		if err == nil && sent == h {
			continue
		}
		if err := s.emitFinding(o, f, h); err != nil {
			return err
		}
	}
	return nil
}

func (s *Service) emitFinding(o *order, f finding, hash string) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`INSERT INTO sec_findings(finding_id, order_id, sent_hash) VALUES ($1,$2,$3)
ON CONFLICT (finding_id) DO UPDATE SET sent_hash=EXCLUDED.sent_hash`, f.ID, o.OrderID, hash); err != nil {
		return err
	}
	data := map[string]any{
		"findingId": strconv.FormatInt(f.ID, 10), "name": f.Name, "vulnclass": f.VulnClass,
		"severity": f.Severity, "confidence": f.Confidence, "status": f.Status,
		"summary": mask(f.Summary, 1000), "evidence": mask(f.Evidence, 3500), "url": findingURL(f, o),
	}
	if err := db.EmitEngineEvent(tx, "security.finding", o.ids(), data); err != nil {
		return err
	}
	return tx.Commit()
}

// emitUsage sends the order's token totals per UTC day (kind security); a later
// event for the same order and day replaces an earlier one.
func (s *Service) emitUsage(tx *sql.Tx, o *order) error {
	if o.TaskID == nil {
		return nil
	}
	rows, err := tx.Query(`SELECT (ts AT TIME ZONE 'UTC')::date::text, COALESCE(SUM(input_tokens),0), COALESCE(SUM(output_tokens),0)
FROM llm_usage WHERE task_id=$1 GROUP BY 1 ORDER BY 1`, strconv.FormatInt(*o.TaskID, 10))
	if err != nil {
		return err
	}
	type dayUse struct {
		day     string
		in, out int64
	}
	var days []dayUse
	for rows.Next() {
		var d dayUse
		if err := rows.Scan(&d.day, &d.in, &d.out); err != nil {
			rows.Close()
			return err
		}
		days = append(days, d)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, d := range days {
		cost := float64(d.in)/1e6*s.cfg.PriceInPerMTok + float64(d.out)/1e6*s.cfg.PriceOutPerMTok
		if err := db.EmitEngineEvent(tx, "usage", o.ids(), map[string]any{"day": d.day, "kind": "security",
			"tokensIn": d.in, "tokensOut": d.out, "costUsd": cost}); err != nil {
			return err
		}
	}
	return nil
}

// followRetests sends the outcome of each retest the engine started once its
// finding_retests row is terminal, and marks it sent.
func (s *Service) followRetests() error {
	rows, err := s.db.Query(`SELECT r.retest_id, r.order_id::text, o.org_id::text, r.finding_id, fr.status, fr.verdict
FROM sec_retests r
JOIN sec_orders o ON o.order_id = r.order_id
JOIN finding_retests fr ON fr.id = r.retest_id
WHERE NOT r.sent AND fr.status IN ('completed','failed','stopped') ORDER BY r.retest_id`)
	if err != nil {
		return err
	}
	type done struct {
		retestID        int64
		orderID, orgID  string
		findingID       int64
		status, verdict string
	}
	var items []done
	for rows.Next() {
		var d done
		if err := rows.Scan(&d.retestID, &d.orderID, &d.orgID, &d.findingID, &d.status, &d.verdict); err != nil {
			rows.Close()
			return err
		}
		items = append(items, d)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, d := range items {
		outcome := "inconclusive"
		if d.status == "completed" && (d.verdict == "reproduced" || d.verdict == "fixed") {
			outcome = d.verdict
		}
		tx, err := s.db.Begin()
		if err != nil {
			return err
		}
		if _, err := tx.Exec(`UPDATE sec_retests SET sent=true WHERE retest_id=$1`, d.retestID); err != nil {
			tx.Rollback()
			return err
		}
		if err := db.EmitEngineEvent(tx, "security.retest", db.EngineIDs{OrderID: d.orderID, OrgID: d.orgID},
			map[string]any{"findingId": strconv.FormatInt(d.findingID, 10), "outcome": outcome}); err != nil {
			tx.Rollback()
			return err
		}
		if err := tx.Commit(); err != nil {
			return err
		}
	}
	return nil
}

var (
	emailRE = regexp.MustCompile(`[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}`)
	phoneRE = regexp.MustCompile(`\+?\d[\d \-]{6,}\d`)
	urlRE   = regexp.MustCompile(`https?://[^\s"'<>)]+`)
)

// mask removes e-mail addresses and phone numbers (SPEC 10.3) and caps the
// length; the feed carries an ARTEX finding for staff review, not raw data.
func mask(s string, n int) string {
	s = phoneRE.ReplaceAllString(emailRE.ReplaceAllString(s, "[e-post]"), "[telefon]")
	if r := []rune(s); len(r) > n {
		s = string(r[:n]) + "…"
	}
	return s
}

// findingURL is the first URL in the finding's evidence or summary, else the
// order's first host: enough for staff to place the finding.
func findingURL(f finding, o *order) string {
	if u := urlRE.FindString(f.Evidence + "\n" + f.Summary); u != "" {
		return u
	}
	if len(o.Hosts) > 0 {
		h := o.Hosts[0]
		if strings.Contains(h, ":") && !strings.Contains(h, ".") {
			return "https://[" + h + "]/"
		}
		return "https://" + h + "/"
	}
	return ""
}
