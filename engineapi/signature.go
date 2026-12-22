package engineapi

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"regexp"
	"strconv"
	"sync"
	"time"
)

const (
	// maxBody is the largest body the engine reads (docs/engine-api.md §2).
	maxBody = 256 << 10
	// maxSkew is how far a signature's time may be from the engine's clock.
	maxSkew = 300 * time.Second
	// replayWindow is how long an accepted header is refused when it comes again.
	replayWindow = 10 * time.Minute
	// signatureHeader carries t=<unix seconds>,v1=<hex>.
	signatureHeader = "X-Webtoget-Signature"
)

var headerRE = regexp.MustCompile(`^t=([0-9]{1,12}),v1=([0-9a-f]{64})$`)

// verifier checks the platform's request signature:
// v1 = hex(HMAC-SHA256(secret, "<t>\n<METHOD>\n<path>\n<hex sha256 of body>")).
type verifier struct {
	secrets [][]byte
	now     func() time.Time

	mu   sync.Mutex
	seen map[string]time.Time // accepted headers → when they may be accepted again
}

func newVerifier(secrets [][]byte) *verifier {
	return &verifier{secrets: secrets, now: time.Now, seen: map[string]time.Time{}}
}

// verify reports whether header signs method, path and body with one of the
// secrets, within the clock skew, and was not accepted before in the replay
// window. A header is remembered only once it verified, so a header sent with a
// wrong body does not block the same header with its own body.
func (v *verifier) verify(method, path, header string, body []byte) bool {
	m := headerRE.FindStringSubmatch(header)
	if m == nil {
		return false
	}
	secs, err := strconv.ParseInt(m[1], 10, 64)
	if err != nil {
		return false
	}
	now := v.now()
	if d := now.Sub(time.Unix(secs, 0)); d > maxSkew || d < -maxSkew {
		return false
	}
	got, err := hex.DecodeString(m[2])
	if err != nil {
		return false
	}
	sum := sha256.Sum256(body)
	msg := []byte(m[1] + "\n" + method + "\n" + path + "\n" + hex.EncodeToString(sum[:]))
	ok := false
	for _, secret := range v.secrets {
		mac := hmac.New(sha256.New, secret)
		_, _ = mac.Write(msg)
		if hmac.Equal(mac.Sum(nil), got) {
			ok = true
		}
	}
	if !ok {
		return false
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	for h, until := range v.seen {
		if now.After(until) {
			delete(v.seen, h)
		}
	}
	if _, replay := v.seen[header]; replay {
		return false
	}
	v.seen[header] = now.Add(replayWindow)
	return true
}

// sign makes the header for a request to the platform: the same signature, the
// other way.
func sign(secret, method, path, body string, at time.Time) string {
	sum := sha256.Sum256([]byte(body))
	t := strconv.FormatInt(at.Unix(), 10)
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(t + "\n" + method + "\n" + path + "\n" + hex.EncodeToString(sum[:])))
	return "t=" + t + ",v1=" + hex.EncodeToString(mac.Sum(nil))
}
