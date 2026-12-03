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
}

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
	for _, raw := range strings.Split(os.Getenv("ARTEX_VAKT_SCOPE_TEST_CIDRS"), ",") {
		if raw = strings.TrimSpace(raw); raw == "" {
			continue
		}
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
