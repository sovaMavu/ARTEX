package sec

import (
	"os"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// Own database per package (#80). The sec tests need PostgreSQL; without
// ARTEX_PG_DSN they skip.
func TestMain(m *testing.M) {
	db.SuffixTestDatabase("sec")
	if os.Getenv("ARTEX_PG_DSN") != "" {
		os.Setenv("ARTEX_SECRET_KEY", "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=")
	}
	os.Exit(m.Run())
}
