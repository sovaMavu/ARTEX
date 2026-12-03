package engineapi

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"strconv"
	"testing"
	"time"
)

type vector struct {
	Secret string `json:"secret"`
	Now    int64  `json:"now"`
	Cases  []struct {
		Method string `json:"method"`
		Path   string `json:"path"`
		Body   string `json:"body"`
		Header string `json:"header"`
	} `json:"cases"`
}

func loadVector(t *testing.T) vector {
	t.Helper()
	raw, err := os.ReadFile("../testdata/engine-signature-vector.json")
	if err != nil {
		t.Fatal(err)
	}
	var v vector
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func verifierAt(now time.Time, secrets ...string) *verifier {
	var keys [][]byte
	for _, s := range secrets {
		keys = append(keys, []byte(s))
	}
	v := newVerifier(keys)
	v.now = func() time.Time { return now }
	return v
}

func sign(secret, method, path, body string, at time.Time) string {
	sum := sha256.Sum256([]byte(body))
	t := strconv.FormatInt(at.Unix(), 10)
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(t + "\n" + method + "\n" + path + "\n" + hex.EncodeToString(sum[:])))
	return "t=" + t + ",v1=" + hex.EncodeToString(mac.Sum(nil))
}

// The platform's signer made the vector: every case verifies at its now, and
// no case verifies with one byte of its body changed.
func TestSignatureVector(t *testing.T) {
	v := loadVector(t)
	now := time.UnixMilli(v.Now)
	for _, c := range v.Cases {
		if !verifierAt(now, v.Secret).verify(c.Method, c.Path, c.Header, []byte(c.Body)) {
			t.Errorf("%s %s: refused", c.Method, c.Path)
		}
		changed := []byte(c.Body + " ")
		if len(c.Body) > 0 {
			changed = []byte(c.Body)
			changed[len(changed)/2] ^= 1
		}
		if verifierAt(now, v.Secret).verify(c.Method, c.Path, c.Header, changed) {
			t.Errorf("%s %s: accepted with a changed body", c.Method, c.Path)
		}
	}
}

func TestSignatureReplaySkewAndSecrets(t *testing.T) {
	now := time.Unix(1796342400, 0)
	body := `{"cursor":null,"limit":10}`
	h := sign("first-test-secret", "POST", "/engine/v1/changes", body, now)

	v := verifierAt(now, "first-test-secret")
	// A header that fails against another body is not remembered: with its own body it still passes once.
	if v.verify("POST", "/engine/v1/changes", h, []byte(`{"cursor":"9","limit":10}`)) {
		t.Fatal("accepted a body the header does not sign")
	}
	if !v.verify("POST", "/engine/v1/changes", h, []byte(body)) {
		t.Fatal("refused a valid request")
	}
	if v.verify("POST", "/engine/v1/changes", h, []byte(body)) {
		t.Fatal("accepted a replay")
	}
	if v.verify("POST", "/engine/v1/health", h, []byte(body)) || v.verify("GET", "/engine/v1/changes", h, []byte(body)) {
		t.Fatal("the signature does not bind the path and method")
	}

	for _, d := range []time.Duration{299 * time.Second, -299 * time.Second} {
		if !verifierAt(now.Add(d), "first-test-secret").verify("POST", "/engine/v1/changes", h, []byte(body)) {
			t.Errorf("skew %v refused", d)
		}
	}
	for _, d := range []time.Duration{301 * time.Second, -301 * time.Second} {
		if verifierAt(now.Add(d), "first-test-secret").verify("POST", "/engine/v1/changes", h, []byte(body)) {
			t.Errorf("skew %v accepted", d)
		}
	}

	// Rotation: either configured secret verifies; a third does not.
	next := sign("next-test-secret", "POST", "/engine/v1/changes", body, now)
	both := verifierAt(now, "first-test-secret", "next-test-secret")
	if !both.verify("POST", "/engine/v1/changes", next, []byte(body)) || !both.verify("POST", "/engine/v1/changes", h, []byte(body)) {
		t.Fatal("a configured secret was refused")
	}
	if verifierAt(now, "other-test-secret").verify("POST", "/engine/v1/changes", next, []byte(body)) {
		t.Fatal("an unknown secret was accepted")
	}

	for _, bad := range []string{"", "t=1796342400", "v1=" + h[len(h)-64:], h + ",x=1", "t=abc,v1=" + h[len(h)-64:]} {
		if verifierAt(now, "first-test-secret").verify("POST", "/engine/v1/changes", bad, []byte(body)) {
			t.Errorf("malformed header %q accepted", bad)
		}
	}
}
