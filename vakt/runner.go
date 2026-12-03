package vakt

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"
)

// runner calls the web-runner's tools over plain HTTP:
// POST {url}/tools/{tool} with the JSON tool input, bearer token auth.
type runner struct {
	url, token string
	client     *http.Client

	gap  time.Duration // hostGap; tests set 0
	mu   sync.Mutex
	next map[string]time.Time // per site host: the earliest time of its next request
}

// hostGap is the least time between two requests to one host (docs/engine-api.md §8).
const hostGap = time.Second

// toolTimeout bounds one call; the runner applies its own timeouts inside.
var toolTimeout = map[string]time.Duration{
	"http_get": 30 * time.Second, "tls_info": 30 * time.Second, "dns_lookup": 30 * time.Second,
	"rdap_domain": 60 * time.Second, "page_snapshot": 2 * time.Minute, "crawl_links": 15 * time.Minute,
	"form_submit": 3 * time.Minute, "software_versions": 2 * time.Minute,
}

func newRunner(url, token string) *runner {
	return &runner{url: url, token: token, client: &http.Client{}, gap: hostGap, next: map[string]time.Time{}}
}

// runnerError is a refusal or fault of the runner itself (ok: false), not a
// network failure towards the site, which comes inside the result.
type runnerError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

func (e *runnerError) Error() string { return "web-runner: " + e.Code + ": " + e.Message }

// netError is a failure towards the site, as the runner reports it in a result.
type netError struct {
	Code string `json:"code"`
}

// wait blocks until host may be sent another request.
func (r *runner) wait(ctx context.Context, host string) error {
	r.mu.Lock()
	now := time.Now()
	at := r.next[host]
	if at.Before(now) {
		at = now
	}
	r.next[host] = at.Add(r.gap)
	r.mu.Unlock()
	if d := time.Until(at); d > 0 {
		t := time.NewTimer(d)
		defer t.Stop()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-t.C:
		}
	}
	return nil
}

func (r *runner) call(ctx context.Context, host, tool string, in map[string]any, out any) error {
	if err := r.wait(ctx, host); err != nil {
		return err
	}
	if d, ok := toolTimeout[tool]; ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, d)
		defer cancel()
	}
	body, err := json.Marshal(in)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, r.url+"/tools/"+tool, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+r.token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := r.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return err
	}
	var env struct {
		OK     bool            `json:"ok"`
		Result json.RawMessage `json:"result"`
		Error  *runnerError    `json:"error"`
	}
	if err := json.Unmarshal(raw, &env); err != nil {
		return fmt.Errorf("web-runner %s: HTTP %d, not a tool answer", tool, resp.StatusCode)
	}
	if !env.OK {
		if env.Error == nil {
			env.Error = &runnerError{Code: "runner_error", Message: fmt.Sprintf("HTTP %d", resp.StatusCode)}
		}
		return env.Error
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(env.Result, out)
}
