// Package sec is the engine of the sec build (Sikkerhetssjekk): it turns one
// authorised security-check order from the platform into one ARTEX company,
// scope and task inside the time window, stops it on request, retests one
// finding, and reports every change back through the engine feed
// (db.EmitEngineEvent). ARTEX's agents, skills and prompts stay as they are;
// this package only drives them and never relaxes a control (docs/engine-api.md
// §6, SPEC 5.7).
package sec

import (
	"os"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/vakt"
)

// Config is the sec engine's environment (docs/engine-api.md §1).
type Config struct {
	// StandardEnabled is ARTEX_SEC_STANDARD_ENABLED=1: without it the standard
	// profile is refused (profile_disabled) and only passive runs.
	StandardEnabled bool
	// EngineMonthlyTokens is the whole-engine monthly token ceiling; -1 = none.
	// At the ceiling no new order starts.
	EngineMonthlyTokens int64
	PriceInPerMTok      float64
	PriceOutPerMTok     float64
}

// ConfigFromEnv reads the sec settings. The token caps and prices share the
// engine-wide names with the vakt build.
func ConfigFromEnv() (Config, error) {
	c := Config{StandardEnabled: strings.TrimSpace(os.Getenv("ARTEX_SEC_STANDARD_ENABLED")) == "1"}
	raw := strings.TrimSpace(os.Getenv("ARTEX_ENGINE_MONTHLY_TOKENS"))
	c.EngineMonthlyTokens = -1
	if raw != "" {
		n, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || n < 0 {
			return c, errBadInt("ARTEX_ENGINE_MONTHLY_TOKENS")
		}
		c.EngineMonthlyTokens = n
	}
	var err error
	if c.PriceInPerMTok, err = vakt.EnvPrice("ARTEX_ENGINE_PRICE_IN_PER_MTOK"); err != nil {
		return c, err
	}
	c.PriceOutPerMTok, err = vakt.EnvPrice("ARTEX_ENGINE_PRICE_OUT_PER_MTOK")
	return c, err
}

type cfgError string

func (e cfgError) Error() string { return string(e) }

func errBadInt(name string) error { return cfgError(name + " must be a whole number of tokens") }
