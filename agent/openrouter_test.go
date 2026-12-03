package agent

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/Autumn-27/norma/llm"
)

// toServer sends every request to an httptest server standing in for OpenRouter.
type toServer struct {
	base string
}

func (t toServer) RoundTrip(req *http.Request) (*http.Response, error) {
	u, _ := url.Parse(t.base)
	q := req.Clone(req.Context())
	q.URL.Scheme, q.URL.Host, q.Host = u.Scheme, u.Host, u.Host
	return http.DefaultTransport.RoundTrip(q)
}

// Through Norma's OpenAI provider: the request to OpenRouter's chat
// completions denies data collection, asks for the cost, and carries no
// thinking-off; the streamed answer still arrives.
func TestOpenRouterRequestEdits(t *testing.T) {
	var mu sync.Mutex
	var bodies []map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var b map[string]any
		_ = json.Unmarshal(raw, &b)
		mu.Lock()
		bodies = append(bodies, b)
		mu.Unlock()
		if r.URL.Path != "/api/v1/chat/completions" {
			t.Errorf("path = %s", r.URL.Path)
		}
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"OK\"}}]}\n\n"+
			"data: {\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"stop\"}],\"usage\":{\"prompt_tokens\":3,\"completion_tokens\":1,\"cost\":0.0001}}\n\n"+
			"data: [DONE]\n\n")
	}))
	defer srv.Close()

	const base = "https://openrouter.ai/api/v1"
	if !isOpenRouter(base) || isOpenRouter("https://api.openai.com/v1") {
		t.Fatal("isOpenRouter")
	}
	client := &http.Client{Transport: quotaAwareTransport{base: &openRouterTransport{base: toServer{srv.URL}, chatPath: "/api/v1/chat/completions"}}}
	prov, err := llm.NewProvider(llm.Config{Format: llm.FormatOpenAI, BaseURL: base, APIKey: "test-key-not-real", Model: "z-ai/glm-5.3", HTTPClient: client})
	if err != nil {
		t.Fatal(err)
	}
	var text strings.Builder
	for ev, err := range prov.Stream(context.Background(), llm.CompletionRequest{Messages: []llm.Message{llm.UserText("hi")}, Thinking: "disabled", MaxTokens: 10}) {
		if err != nil {
			t.Fatal(err)
		}
		text.WriteString(ev.Text)
	}
	if !strings.Contains(text.String(), "OK") {
		t.Fatalf("streamed text = %q", text.String())
	}
	mu.Lock()
	defer mu.Unlock()
	if len(bodies) != 1 {
		t.Fatalf("%d requests", len(bodies))
	}
	b := bodies[0]
	if p, _ := b["provider"].(map[string]any); p["data_collection"] != "deny" {
		t.Errorf("provider = %v", b["provider"])
	}
	if u, _ := b["usage"].(map[string]any); u["include"] != true {
		t.Errorf("usage = %v", b["usage"])
	}
	if _, ok := b["thinking"]; ok {
		t.Errorf("thinking-off was sent: %v", b["thinking"])
	}
	if b["model"] != "z-ai/glm-5.3" || b["stream"] != true {
		t.Errorf("body lost fields: %v", b)
	}
}

// Other hosts and paths pass through unchanged, and thinking on is kept.
func TestOpenRouterTransportLeavesOthersAlone(t *testing.T) {
	var got []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got, _ = io.ReadAll(r.Body)
	}))
	defer srv.Close()
	tr := &openRouterTransport{base: http.DefaultTransport, chatPath: "/api/v1/chat/completions"}
	body := `{"thinking":{"type":"disabled"}}`
	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/api/v1/chat/completions", strings.NewReader(body))
	if _, err := tr.RoundTrip(req); err != nil {
		t.Fatal(err)
	}
	if string(got) != body {
		t.Fatalf("a request to another host was edited: %s", got)
	}
	edited, ok := editOpenRouterBody([]byte(`{"thinking":{"type":"enabled"},"provider":{"order":["z-ai"]}}`))
	var b map[string]any
	if !ok || json.Unmarshal(edited, &b) != nil || b["thinking"] == nil || b["provider"].(map[string]any)["order"] == nil {
		t.Fatalf("edited = %s", edited)
	}
}
