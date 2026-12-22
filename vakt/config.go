// Package vakt is the monitoring engine of the vakt build (Nettsidevakt): the
// site registry, the schedules, the probes through the web-runner, baselines
// and diffs, incidents, and the triage and retest tasks. Everything it learns
// reaches the platform through the engine feed (db.EmitEngineEvent).
package vakt

import (
	"errors"
	"fmt"
	"log"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
)

// Config is the vakt engine's environment (docs/engine-api.md §1).
type Config struct {
	RunnerURL   string
	RunnerToken string
	// SiteMonthlyTokens and EngineMonthlyTokens are token caps per calendar
	// month; -1 when unset (no cap). 0 is a cap of zero.
	SiteMonthlyTokens   int64
	EngineMonthlyTokens int64
	PriceInPerMTok      float64
	PriceOutPerMTok     float64
	// TestCIDRs are added to every site scope file and accepted as a site host.
	// End-to-end tests only: a site on a private test network.
	TestCIDRs []*net.IPNet
	// ReferenceURLs are asked when many sites fail at once: when one of them
	// answers, the engine's own network works and the outage is real.
	ReferenceURLs []string
	// PokeURL is the platform's route that starts a read of the feed; Sign signs
	// a request to it the way the platform signs its own.
	PokeURL string
	Sign    func(method, path string) string
	// HeartbeatURL is called every minute while the engine works.
	HeartbeatURL string
	// ResendKey, AlertTo and AlertFrom send the staff e-mail when nobody reads the feed.
	ResendKey string
	AlertTo   []string
	AlertFrom string
}

// defaultReferences are two addresses run by different companies.
const defaultReferences = "https://www.gstatic.com/generate_204,https://one.one.one.one/"

// ConfigFromEnv reads the vakt settings.
func ConfigFromEnv() (Config, error) {
	c := Config{
		RunnerURL:   strings.TrimRight(strings.TrimSpace(os.Getenv("ARTEX_WEB_RUNNER_URL")), "/"),
		RunnerToken: strings.TrimSpace(os.Getenv("ARTEX_WEB_RUNNER_TOKEN")),
	}
	if c.RunnerURL == "" || c.RunnerToken == "" {
		return c, errors.New("ARTEX_WEB_RUNNER_URL and ARTEX_WEB_RUNNER_TOKEN are required on the vakt build")
	}
	var err error
	if c.SiteMonthlyTokens, err = envCap("ARTEX_VAKT_SITE_MONTHLY_TOKENS"); err != nil {
		return c, err
	}
	if c.EngineMonthlyTokens, err = envCap("ARTEX_ENGINE_MONTHLY_TOKENS"); err != nil {
		return c, err
	}
	if c.PriceInPerMTok, err = EnvPrice("ARTEX_ENGINE_PRICE_IN_PER_MTOK"); err != nil {
		return c, err
	}
	if c.PriceOutPerMTok, err = EnvPrice("ARTEX_ENGINE_PRICE_OUT_PER_MTOK"); err != nil {
		return c, err
	}
	refs := envList("ARTEX_VAKT_REFERENCE_URLS")
	if len(refs) == 0 {
		refs = strings.Split(defaultReferences, ",")
	}
	c.ReferenceURLs = refs
	c.PokeURL = strings.TrimSpace(os.Getenv("ARTEX_ENGINE_POKE_URL"))
	c.HeartbeatURL = strings.TrimSpace(os.Getenv("ARTEX_ENGINE_HEARTBEAT_URL"))
	for name, urls := range map[string][]string{"ARTEX_VAKT_REFERENCE_URLS": refs,
		"ARTEX_ENGINE_POKE_URL": {c.PokeURL}, "ARTEX_ENGINE_HEARTBEAT_URL": {c.HeartbeatURL}} {
		for _, raw := range urls {
			if u, err := url.Parse(raw); raw != "" && (err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https")) {
				return c, fmt.Errorf("%s must hold http(s) addresses", name)
			}
		}
	}
	c.ResendKey = strings.TrimSpace(os.Getenv("ARTEX_ENGINE_RESEND_API_KEY"))
	c.AlertTo = envList("ARTEX_ENGINE_ALERT_TO")
	c.AlertFrom = strings.TrimSpace(os.Getenv("ARTEX_ENGINE_ALERT_FROM"))
	if c.ResendKey != "" && (len(c.AlertTo) == 0 || c.AlertFrom == "") {
		return c, errors.New("ARTEX_ENGINE_RESEND_API_KEY needs ARTEX_ENGINE_ALERT_TO and ARTEX_ENGINE_ALERT_FROM")
	}
	for _, raw := range envList("ARTEX_VAKT_SCOPE_TEST_CIDRS") {
		_, n, err := net.ParseCIDR(raw)
		if err != nil {
			return c, fmt.Errorf("ARTEX_VAKT_SCOPE_TEST_CIDRS: %v", err)
		}
		c.TestCIDRs = append(c.TestCIDRs, n)
	}
	if len(c.TestCIDRs) > 0 {
		log.Printf("[vakt] WARNING: ARTEX_VAKT_SCOPE_TEST_CIDRS is set: every site scope also allows %v. Test setups only.", c.TestCIDRs)
	}
	return c, nil
}

// envList reads a comma-separated setting.
func envList(name string) []string {
	var out []string
	for _, v := range strings.Split(os.Getenv(name), ",") {
		if v = strings.TrimSpace(v); v != "" {
			out = append(out, v)
		}
	}
	return out
}

func envCap(name string) (int64, error) {
	raw := strings.TrimSpace(os.Getenv(name))
	if raw == "" {
		return -1, nil
	}
	n, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || n < 0 {
		return 0, fmt.Errorf("%s must be a whole number of tokens", name)
	}
	return n, nil
}

// EnvPrice reads a USD price per million tokens; unset is 0.
func EnvPrice(name string) (float64, error) {
	raw := strings.TrimSpace(os.Getenv(name))
	if raw == "" {
		return 0, nil
	}
	f, err := strconv.ParseFloat(raw, 64)
	if err != nil || f < 0 {
		return 0, fmt.Errorf("%s must be a non-negative number", name)
	}
	return f, nil
}

func (c Config) testIP(host string) bool {
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	for _, n := range c.TestCIDRs {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

func (c Config) testCIDRStrings() []string {
	out := make([]string, 0, len(c.TestCIDRs))
	for _, n := range c.TestCIDRs {
		out = append(out, n.String())
	}
	return out
}
