package vakt

import (
	"os"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// Own database per package (#80). The vakt tests need PostgreSQL; without
// ARTEX_PG_DSN they skip.
func TestMain(m *testing.M) {
	db.SuffixTestDatabase("vakt")
	if os.Getenv("ARTEX_PG_DSN") != "" {
		// SeedHTTPMCP seals the runner token: a fixed test key (env, no key file).
		os.Setenv("ARTEX_SECRET_KEY", "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=")
	}
	os.Exit(m.Run())
}
