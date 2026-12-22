package vakt

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"reflect"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"golang.org/x/net/publicsuffix"
)

// result is one check run: the probe contract's status, code, params and
// measured, plus the URL its evidence is about.
type result struct {
	Status   string
	Code     string
	Params   map[string]any
	Measured map[string]any
	URL      string
}

// checkData is the data of a check.result event.
func checkData(check string, r result) map[string]any {
	params, measured := r.Params, r.Measured
	if params == nil {
		params = map[string]any{}
	}
	if measured == nil {
		measured = map[string]any{}
	}
	return map[string]any{"check": check, "status": r.Status, "code": r.Code, "params": params, "measured": measured,
		"evidence": map[string]any{"url": r.URL, "quotes": []any{}, "screenshot": nil}}
}

// errResult is a run that could not measure: the runner refused or failed.
func errResult(err error, url string) result {
	reason := "runner_unreachable"
	var re *runnerError
	switch {
	case errors.As(err, &re):
		reason = re.Code
	case errors.Is(err, context.DeadlineExceeded):
		reason = "runner_timeout"
	}
	return result{Status: "error", Code: "check_error", Params: map[string]any{"reason": reason}, URL: url}
}

// netResult is a run the site's network failure stopped (inside the runner's result).
func netResult(e *netError, url string) result {
	return result{Status: "error", Code: "check_error", Params: map[string]any{"reason": e.Code}, URL: url}
}

// storedRun is an earlier run of a check, as record compares with it.
type storedRun struct {
	Status, Code string
	Params       map[string]any
}

func (r *storedRun) attempt() int {
	n, _ := r.Params["attempt"].(float64)
	return int(n)
}

// lastResult is the check's last run, or nil. measured skips the runs that could not measure.
func lastResult(q interface {
	QueryRow(string, ...any) *sql.Row
}, siteID, check string, measured bool) (*storedRun, error) {
	var r storedRun
	var params []byte
	err := q.QueryRow(`SELECT status, code, params FROM vakt_results WHERE site_id=$1 AND check_name=$2 AND (NOT $3 OR status <> 'error')
ORDER BY at DESC, id DESC LIMIT 1`, siteID, check, measured).Scan(&r.Status, &r.Code, &params)
	if noRows(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &r, json.Unmarshal(params, &r.Params)
}

// refused reports whether an up code says the site answered but kept the engine out.
func refused(code string) bool { return code == "site_blocked" || code == "site_locked" }

// record stores a run and emits check.result when it says something new: the
// status, code or params differ from the check's last run, or somebody asked for
// the run. Trouble that a second look may clear (an error, a failed form, a
// refused up check) is attempt 1 and is reported only when attempt 2 finds it
// too. up keeps its own rules: a failure is reported by confirmDown, and a site
// that answers closes the open down incident.
func (s *Service) record(j *job, check string, r result) error {
	st, up := j.site, check == "up"
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	prev, err := lastResult(tx, st.ID, check, up)
	if err != nil {
		return err
	}
	r.Params = nonNil(r.Params)
	var down int64 // the open down incident
	var inc struct {
		Since time.Time `json:"since"`
	}
	if up {
		var raw []byte
		err := tx.QueryRow(`SELECT id, data FROM vakt_incidents WHERE site_id=$1 AND kind='down' AND closed_at IS NULL FOR UPDATE`, st.ID).Scan(&down, &raw)
		if err != nil && !noRows(err) {
			return err
		}
		if err == nil {
			if err := json.Unmarshal(raw, &inc); err != nil {
				return err
			}
		}
	}
	closes := down > 0 && (r.Status == "ok" || r.Status == "warn")
	attempt := 0
	if (up && r.Status == "warn") || (!up && r.Status == "error") || (check == "forms" && r.Status == "fail") {
		attempt = 1
		if closes || (prev != nil && prev.Status == r.Status && prev.Code == r.Code) {
			attempt = 2
		}
		r.Params["attempt"] = attempt
	}
	if up && r.Status == "warn" {
		// Whether it let the engine in before it began to refuse.
		wasOk := prev != nil && prev.Code == "site_up"
		if prev != nil && refused(prev.Code) {
			wasOk, _ = prev.Params["wasOk"].(bool)
		}
		r.Params["wasOk"] = wasOk
	}
	params, err := json.Marshal(r.Params)
	if err != nil {
		return err
	}
	report := j.asked > 0
	switch {
	case up && r.Status == "ok":
		report = report || prev == nil || prev.Code != r.Code
	case up && r.Status == "warn":
		report = report || closes || (attempt == 2 && prev.attempt() == 1)
	case up && r.Status == "fail":
		report = report && down > 0 // otherwise confirmDown answers, after the second look
	case up:
	case attempt != 1:
		var stored map[string]any
		if err := json.Unmarshal(params, &stored); err != nil {
			return err
		}
		report = report || prev == nil || prev.Status != r.Status || prev.Code != r.Code || !reflect.DeepEqual(prev.Params, stored)
	}
	measured, _ := json.Marshal(nonNil(r.Measured))
	reqs, _ := json.Marshal(j.requests)
	now := s.now().UTC()
	if _, err := tx.Exec(`INSERT INTO vakt_results(site_id, check_name, status, code, params, measured, requests, at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,
		st.ID, check, r.Status, r.Code, params, measured, reqs, now); err != nil {
		return err
	}
	if report && j.asked > 0 {
		if _, err := tx.Exec(`UPDATE vakt_runs SET done_at=$4 WHERE site_id=$1 AND check_name=$2 AND id <= $3 AND done_at IS NULL`,
			st.ID, check, j.asked, now); err != nil {
			return err
		}
	}
	if closes {
		if _, err := tx.Exec(`UPDATE vakt_incidents SET state='closed', closed_at=now() WHERE id=$1`, down); err != nil {
			return err
		}
		if err := db.EmitEngineEvent(tx, "site.up_again", st.ids(), map[string]any{"url": st.StartURL, "since": inc.Since.UTC()}); err != nil {
			return err
		}
	}
	if report {
		if err := db.EmitEngineEvent(tx, "check.result", st.ids(), checkData(check, r)); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	j.requests = nil // stored: the checks a run also carries do not log them again
	if closes || (report && (j.asked > 0 || (up && r.Status == "warn") || (check == "forms" && r.Status == "fail"))) {
		s.pokePlatform()
	}
	return nil
}

func nonNil(m map[string]any) map[string]any {
	if m == nil {
		return map[string]any{}
	}
	return m
}

type httpGetResult struct {
	URL               string            `json:"url"`
	FinalURL          string            `json:"finalUrl"`
	Status            int               `json:"status"`
	Headers           map[string]string `json:"headers"`
	TimingMs          int               `json:"timingMs"`
	Body              string            `json:"body"` // the first 64 kB
	BodyTruncated     bool              `json:"bodyTruncated"`
	StoppedOutOfScope bool              `json:"stoppedOutOfScope"`
	Error             *netError         `json:"error"`
}

func (s *Service) httpGet(ctx context.Context, j *job, url string) (httpGetResult, error) {
	var r httpGetResult
	err := s.call(ctx, j, "http_get", map[string]any{"url": url, "as": "vakt", "maxRedirects": 5}, &r)
	return r, err
}

// runUp: GET of the start URL. A network error, 5xx, or 4xx on the start page
// fails, and so does a page that is not the site's front page any more. A site
// that keeps the engine out may be fine for visitors, so that is a warning.
func (s *Service) runUp(ctx context.Context, j *job) result {
	url := j.site.StartURL
	r, err := s.httpGet(ctx, j, url)
	if err != nil {
		return errResult(err, url)
	}
	measured := map[string]any{"status": r.Status, "timingMs": r.TimingMs}
	cause := ""
	switch {
	case r.Error != nil:
		measured["error"] = r.Error.Code
		cause = r.Error.Code
		if cause == "connect" || cause == "reset" {
			cause = "timeout" // the site did not answer: the platform's words have no other cause for it
		}
	case r.Status == 429 || r.Status == 403 || r.Headers["cf-mitigated"] == "challenge":
		return result{Status: "warn", Code: "site_blocked", Measured: measured, URL: url,
			Params: map[string]any{"status": r.Status, "challenge": r.Headers["cf-mitigated"] == "challenge"}}
	case r.Status == 401:
		return result{Status: "warn", Code: "site_locked", Params: map[string]any{"status": r.Status}, Measured: measured, URL: url}
	case r.Status >= 500:
		cause = "http_5xx"
	case r.Status >= 400:
		cause = "http_4xx_on_start"
	}
	if cause == "" {
		p := map[string]any{"status": r.Status}
		reason, err := s.lookAtFront(j.site, r, p)
		if err != nil {
			return errResult(err, url)
		}
		if reason != "" {
			p["reason"] = reason
			return result{Status: "fail", Code: "wrong_page", Params: p, Measured: measured, URL: url}
		}
		return result{Status: "ok", Code: "site_up", Params: p, Measured: measured, URL: url}
	}
	return result{Status: "fail", Code: "site_down", Params: map[string]any{"cause": cause, "status": r.Status}, Measured: measured, URL: url}
}

// runTLS: the certificate of the host on 443. Lifetimes run from six days to a
// year, so how soon is too soon is a share of the certificate's own.
func (s *Service) runTLS(ctx context.Context, j *job) result {
	var r struct {
		NotBefore   time.Time `json:"notBefore"`
		NotAfter    time.Time `json:"notAfter"`
		DaysLeft    int       `json:"daysLeft"`
		ChainValid  bool      `json:"chainValid"`
		NameMatches bool      `json:"nameMatches"`
		Error       *netError `json:"error"`
	}
	url := "https://" + j.site.Host + "/"
	if err := s.call(ctx, j, "tls_info", map[string]any{"host": j.site.Host, "port": 443}, &r); err != nil {
		return errResult(err, url)
	}
	invalid := func(reason string) result {
		return result{Status: "fail", Code: "tls_invalid", Params: map[string]any{"reason": reason}, URL: url}
	}
	left, lifetime := r.NotAfter.Sub(s.now()), r.NotAfter.Sub(r.NotBefore)
	switch {
	case r.Error != nil:
		return invalid(r.Error.Code)
	case left <= 0:
		return invalid("expired") // before the chain, which an expired certificate fails as well
	case !r.ChainValid:
		return invalid("chain")
	case !r.NameMatches:
		return invalid("name")
	}
	p := map[string]any{"daysLeft": r.DaysLeft, "notAfter": r.NotAfter, "lifetimeDays": int(lifetime.Round(24*time.Hour) / (24 * time.Hour))}
	m := map[string]any{"daysLeft": r.DaysLeft}
	switch {
	case left < lifetime/10:
		return result{Status: "fail", Code: "tls_expires_soon", Params: p, Measured: m, URL: url}
	case left < lifetime/5:
		return result{Status: "warn", Code: "tls_expires_soon", Params: p, Measured: m, URL: url}
	}
	return result{Status: "ok", Code: "tls_ok", Params: p, Measured: m, URL: url}
}

// runDomain: the registered domain's expiry from RDAP.
func (s *Service) runDomain(ctx context.Context, j *job) result {
	domain, err := publicsuffix.EffectiveTLDPlusOne(j.site.Host)
	if err != nil {
		return result{Status: "skipped", Code: "domain_unknown", URL: j.site.StartURL}
	}
	var r struct {
		Expires *string   `json:"expires"`
		Error   *netError `json:"error"`
	}
	if err := s.call(ctx, j, "rdap_domain", map[string]any{"domain": domain}, &r); err != nil {
		return errResult(err, j.site.StartURL)
	}
	if r.Error != nil {
		return netResult(r.Error, j.site.StartURL)
	}
	if r.Expires == nil {
		return result{Status: "skipped", Code: "domain_unknown", URL: j.site.StartURL}
	}
	exp, err := time.Parse(time.RFC3339, *r.Expires)
	if err != nil {
		return result{Status: "skipped", Code: "domain_unknown", URL: j.site.StartURL}
	}
	days := int(exp.Sub(s.now()).Hours() / 24)
	p := map[string]any{"daysLeft": days, "expires": *r.Expires}
	if days < 30 {
		return result{Status: "warn", Code: "domain_expires_soon", Params: p, Measured: map[string]any{"daysLeft": days}, URL: j.site.StartURL}
	}
	return result{Status: "ok", Code: "domain_ok", Params: p, Measured: map[string]any{"daysLeft": days}, URL: j.site.StartURL}
}

// runLinks: a crawl of the host for internal links that answer 404 or 5xx.
func (s *Service) runLinks(ctx context.Context, j *job) result {
	var r struct {
		Pages  int `json:"pages"`
		Broken []struct {
			From   *string `json:"from"` // null for the start URL
			To     string  `json:"to"`
			Status int     `json:"status"`
		} `json:"broken"`
		Error *netError `json:"error"`
	}
	if err := s.call(ctx, j, "crawl_links", map[string]any{"startUrl": j.site.StartURL, "maxPages": 200}, &r); err != nil {
		return errResult(err, j.site.StartURL)
	}
	if r.Error != nil {
		return netResult(r.Error, j.site.StartURL)
	}
	if len(r.Broken) == 0 {
		return result{Status: "ok", Code: "links_ok", Params: map[string]any{"checked": r.Pages}, URL: j.site.StartURL}
	}
	total := len(r.Broken)
	if total > 50 {
		r.Broken = r.Broken[:50]
	}
	return result{Status: "warn", Code: "broken_links", Params: map[string]any{"broken": r.Broken, "checked": r.Pages, "total": total},
		Measured: map[string]any{"broken": total}, URL: j.site.StartURL}
}

// The identity of the form test (spec 4.6).
const (
	formTestName    = "Webtoget Nettsidevakt"
	formTestMessage = "Automatisk test fra Nettsidevakt. Denne meldingen kan slettes."
)

// formResult is one form's outcome in params.forms.
type formResult struct {
	FormRef
	Status string `json:"status"`
	Code   string `json:"code"`
	Reason string `json:"reason"`
}

// passedBefore are the forms that worked in the attempt this run repeats: they
// are not sent a second time.
func (s *Service) passedBefore(j *job) (map[FormRef]formResult, error) {
	prev, err := lastResult(s.db, j.site.ID, "forms", false)
	if err != nil || prev == nil || prev.attempt() != 1 || j.asked > 0 {
		return nil, err
	}
	raw, _ := json.Marshal(prev.Params["forms"])
	var forms []formResult
	if err := json.Unmarshal(raw, &forms); err != nil {
		return nil, err
	}
	out := map[FormRef]formResult{}
	for _, f := range forms {
		if f.Status == "ok" || f.Status == "skipped" {
			out[f.FormRef] = f
		}
	}
	return out, nil
}

// runForms: each picked form sent with marked test data. params.forms has every
// form's outcome; the worst one is the result.
func (s *Service) runForms(ctx context.Context, j *job) result {
	worst := result{Status: "ok", Code: "form_ok", URL: j.site.StartURL}
	rank := map[string]int{"ok": 0, "skipped": 1, "error": 2, "fail": 3}
	passed, err := s.passedBefore(j)
	if err != nil {
		return errResult(err, j.site.StartURL)
	}
	all := []formResult{}
	for _, f := range j.site.Config.Forms {
		if done, ok := passed[f]; ok {
			all = append(all, done)
			if rank[done.Status] > rank[worst.Status] {
				worst = result{Status: done.Status, Code: done.Code, Params: map[string]any{"page": f.Page, "formIndex": f.FormIndex}, URL: f.Page}
			}
			continue
		}
		var r struct {
			Outcome string `json:"outcome"`
			Reason  string `json:"reason"`
		}
		var res result
		identity := map[string]any{"name": formTestName, "email": "vakt+" + j.site.ID + "@webtoget.no", "message": formTestMessage}
		err := s.call(ctx, j, "form_submit", map[string]any{"page": f.Page, "formIndex": f.FormIndex, "identity": identity}, &r)
		p := map[string]any{"page": f.Page, "formIndex": f.FormIndex}
		switch {
		case err != nil:
			res = errResult(err, f.Page)
			res.Params["page"], res.Params["formIndex"] = f.Page, f.FormIndex
		case r.Outcome == "ok":
			res = result{Status: "ok", Code: "form_ok", Params: p, URL: f.Page}
		case r.Outcome == "captcha":
			res = result{Status: "skipped", Code: "form_has_captcha", Params: p, URL: f.Page}
		case r.Outcome == "unsafe_fields":
			res = result{Status: "skipped", Code: "form_unsafe_fields", Params: p, URL: f.Page}
		default: // failed, not_found
			p["reason"] = r.Reason
			if r.Outcome == "not_found" {
				p["reason"] = "not_found"
			}
			res = result{Status: "fail", Code: "form_failed", Params: p, URL: f.Page}
		}
		reason, _ := res.Params["reason"].(string)
		all = append(all, formResult{FormRef: f, Status: res.Status, Code: res.Code, Reason: reason})
		if rank[res.Status] > rank[worst.Status] {
			worst = res
		}
	}
	worst.Params = nonNil(worst.Params)
	worst.Params["forms"] = all
	return worst
}

// runSoftware: versions the pages show, against the latest known.
func (s *Service) runSoftware(ctx context.Context, j *job) result {
	var r struct {
		Items []struct {
			Kind    string `json:"kind"`
			Name    string `json:"name"`
			Version string `json:"version"`
			Latest  string `json:"latest"`
			Where   string `json:"where"`
		} `json:"items"`
		Error *netError `json:"error"`
	}
	if err := s.call(ctx, j, "software_versions", map[string]any{"url": j.site.StartURL}, &r); err != nil {
		return errResult(err, j.site.StartURL)
	}
	if r.Error != nil {
		return netResult(r.Error, j.site.StartURL)
	}
	if len(r.Items) == 0 {
		return result{Status: "info", Code: "software_unknown", URL: j.site.StartURL}
	}
	var outdated []map[string]any
	code := "plugin_outdated"
	for _, it := range r.Items {
		if it.Version == "" || it.Latest == "" || compareVersions(it.Version, it.Latest) >= 0 {
			continue
		}
		if it.Kind == "cms" {
			code = "cms_outdated"
		}
		outdated = append(outdated, map[string]any{"name": it.Name, "version": it.Version, "latest": it.Latest, "where": it.Where})
	}
	if len(outdated) == 0 {
		return result{Status: "ok", Code: "software_current", URL: j.site.StartURL}
	}
	return result{Status: "warn", Code: code, Params: map[string]any{"items": outdated}, URL: j.site.StartURL}
}

// compareVersions compares dotted numeric versions ("6.4.2" < "6.5").
func compareVersions(a, b string) int {
	pa, pb := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < len(pa) || i < len(pb); i++ {
		var x, y int
		if i < len(pa) {
			x, _ = strconv.Atoi(strings.TrimLeft(pa[i], "v"))
		}
		if i < len(pb) {
			y, _ = strconv.Atoi(strings.TrimLeft(pb[i], "v"))
		}
		if x != y {
			if x < y {
				return -1
			}
			return 1
		}
	}
	return 0
}

// runHeaders: the security headers of the start URL's answer.
func (s *Service) runHeaders(ctx context.Context, j *job) result {
	url := j.site.StartURL
	r, err := s.httpGet(ctx, j, url)
	if err != nil {
		return errResult(err, url)
	}
	if r.Error != nil {
		return netResult(r.Error, url)
	}
	h := map[string]string{}
	for k, v := range r.Headers {
		h[strings.ToLower(k)] = v
	}
	missing := []string{}
	if strings.HasPrefix(r.FinalURL, "https://") && h["strict-transport-security"] == "" {
		missing = append(missing, "strict-transport-security")
	}
	if h["x-content-type-options"] == "" {
		missing = append(missing, "x-content-type-options")
	}
	if h["x-frame-options"] == "" && !strings.Contains(strings.ToLower(h["content-security-policy"]), "frame-ancestors") {
		missing = append(missing, "x-frame-options")
	}
	if len(missing) > 0 {
		return result{Status: "warn", Code: "header_missing", Params: map[string]any{"missing": missing}, URL: url}
	}
	return result{Status: "ok", Code: "headers_ok", URL: url}
}
