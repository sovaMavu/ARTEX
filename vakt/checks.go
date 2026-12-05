package vakt

import (
	"context"
	"encoding/json"
	"errors"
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

// record stores a run and emits check.result when the status or code differs
// from the check's last run, or the check never ran. up is special: a single
// failure is not reported (the up guard confirms it), and recovery closes the
// down incident.
func (s *Service) record(j *job, r result) error {
	st := j.site
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var lastStatus, lastCode string
	err = tx.QueryRow(`SELECT status, code FROM vakt_results WHERE site_id=$1 AND check_name=$2 ORDER BY at DESC, id DESC LIMIT 1`,
		st.ID, j.check).Scan(&lastStatus, &lastCode)
	first := noRows(err)
	if err != nil && !first {
		return err
	}
	params, _ := json.Marshal(nonNil(r.Params))
	measured, _ := json.Marshal(nonNil(r.Measured))
	reqs, _ := json.Marshal(j.requests)
	if _, err := tx.Exec(`INSERT INTO vakt_results(site_id, check_name, status, code, params, measured, requests, at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,
		st.ID, j.check, r.Status, r.Code, params, measured, reqs, s.now().UTC()); err != nil {
		return err
	}
	report := first || lastStatus != r.Status || lastCode != r.Code
	if j.check == "up" {
		report = false
		if r.Status == "ok" {
			var id int64
			var data []byte
			err := tx.QueryRow(`SELECT id, data FROM vakt_incidents WHERE site_id=$1 AND kind='down' AND closed_at IS NULL FOR UPDATE`, st.ID).Scan(&id, &data)
			switch {
			case err == nil:
				var inc struct {
					Since time.Time `json:"since"`
				}
				_ = json.Unmarshal(data, &inc)
				if _, err := tx.Exec(`UPDATE vakt_incidents SET state='closed', closed_at=now() WHERE id=$1`, id); err != nil {
					return err
				}
				if err := db.EmitEngineEvent(tx, "site.up_again", st.ids(), map[string]any{"url": st.StartURL, "since": inc.Since.UTC()}); err != nil {
					return err
				}
				report = true
			case !noRows(err):
				return err
			default:
				report = first
			}
		}
	}
	if report {
		if err := db.EmitEngineEvent(tx, "check.result", st.ids(), checkData(j.check, r)); err != nil {
			return err
		}
	}
	return tx.Commit()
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
	StoppedOutOfScope bool              `json:"stoppedOutOfScope"`
	Error             *netError         `json:"error"`
}

func (s *Service) httpGet(ctx context.Context, j *job, url string) (httpGetResult, error) {
	var r httpGetResult
	err := s.call(ctx, j, "http_get", map[string]any{"url": url, "as": "vakt", "maxRedirects": 5}, &r)
	return r, err
}

// runUp: GET of the start URL. A network error, 5xx, or 4xx on the start page fails.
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
	case r.Status >= 500:
		cause = "http_5xx"
	case r.Status >= 400:
		cause = "http_4xx_on_start"
	}
	if cause == "" {
		return result{Status: "ok", Code: "site_up", Params: map[string]any{"status": r.Status}, Measured: measured, URL: url}
	}
	return result{Status: "fail", Code: "site_down", Params: map[string]any{"cause": cause, "status": r.Status}, Measured: measured, URL: url}
}

// runTLS: the certificate of the host on 443.
func (s *Service) runTLS(ctx context.Context, j *job) result {
	var r struct {
		NotAfter    string    `json:"notAfter"`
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
	switch {
	case r.Error != nil:
		return invalid(r.Error.Code)
	case !r.ChainValid:
		return invalid("chain")
	case !r.NameMatches:
		return invalid("name")
	}
	p := map[string]any{"daysLeft": r.DaysLeft, "notAfter": r.NotAfter}
	m := map[string]any{"daysLeft": r.DaysLeft}
	switch {
	case r.DaysLeft < 3:
		return result{Status: "fail", Code: "tls_expires_soon", Params: p, Measured: m, URL: url}
	case r.DaysLeft < 14:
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
	if len(r.Broken) > 50 {
		r.Broken = r.Broken[:50]
	}
	return result{Status: "warn", Code: "broken_links", Params: map[string]any{"broken": r.Broken, "checked": r.Pages},
		Measured: map[string]any{"broken": len(r.Broken)}, URL: j.site.StartURL}
}

// The identity of the form test (spec 4.6).
const (
	formTestName    = "Webtoget Nettsidevakt"
	formTestMessage = "Automatisk test fra Nettsidevakt. Denne meldingen kan slettes."
)

// runForms: each picked form sent with marked test data. The worst outcome is the result.
func (s *Service) runForms(ctx context.Context, j *job) result {
	worst := result{Status: "ok", Code: "form_ok", URL: j.site.StartURL}
	rank := map[string]int{"ok": 0, "skipped": 1, "error": 2, "fail": 3}
	for _, f := range j.site.Config.Forms {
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
		if rank[res.Status] > rank[worst.Status] {
			worst = res
		}
	}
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
