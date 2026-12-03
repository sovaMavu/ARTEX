package agent

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
)

// openRouterHost is the gateway whose chat completions openRouterTransport edits.
const openRouterHost = "openrouter.ai"

// isOpenRouter reports whether baseURL points at OpenRouter.
func isOpenRouter(baseURL string) bool {
	u, err := url.Parse(strings.TrimSpace(baseURL))
	return err == nil && strings.EqualFold(u.Hostname(), openRouterHost)
}

// openRouterTransport edits each chat completions request sent to OpenRouter:
//   - provider.data_collection = deny: page text from customer sites reaches the
//     model, so no upstream provider may keep or train on it;
//   - usage.include = true: OpenRouter then reports usage.cost;
//   - a per-request thinking-off is dropped: models such as z-ai/glm-5.3 refuse
//     a request that turns reasoning off ("Reasoning is mandatory").
//
// Every other request, and every response, passes through untouched.
type openRouterTransport struct {
	base     http.RoundTripper
	chatPath string
}

func (t *openRouterTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Method != http.MethodPost || !strings.EqualFold(req.URL.Hostname(), openRouterHost) ||
		req.URL.Path != t.chatPath || req.Body == nil {
		return t.base.RoundTrip(req)
	}
	raw, err := io.ReadAll(req.Body)
	_ = req.Body.Close()
	if err != nil {
		return nil, err
	}
	if edited, ok := editOpenRouterBody(raw); ok {
		raw = edited
	}
	q := req.Clone(req.Context())
	q.Body = io.NopCloser(bytes.NewReader(raw))
	q.ContentLength = int64(len(raw))
	q.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(raw)), nil }
	return t.base.RoundTrip(q)
}

// editOpenRouterBody returns the edited body; ok is false when raw is not a JSON
// object, which is then sent as it is.
func editOpenRouterBody(raw []byte) ([]byte, bool) {
	var body map[string]json.RawMessage
	if json.Unmarshal(raw, &body) != nil || body == nil {
		return nil, false
	}
	provider := map[string]json.RawMessage{}
	if p, ok := body["provider"]; ok {
		_ = json.Unmarshal(p, &provider)
	}
	provider["data_collection"] = json.RawMessage(`"deny"`)
	usage := map[string]json.RawMessage{}
	if u, ok := body["usage"]; ok {
		_ = json.Unmarshal(u, &usage)
	}
	usage["include"] = json.RawMessage(`true`)
	var thinking struct {
		Type string `json:"type"`
	}
	if t, ok := body["thinking"]; ok && json.Unmarshal(t, &thinking) == nil && thinking.Type == "disabled" {
		delete(body, "thinking")
	}
	var err error
	if body["provider"], err = json.Marshal(provider); err != nil {
		return nil, false
	}
	if body["usage"], err = json.Marshal(usage); err != nil {
		return nil, false
	}
	out, err := json.Marshal(body)
	return out, err == nil
}
