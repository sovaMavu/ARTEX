package vakt

import (
	"context"
	"log"
	"time"

	"github.com/Autumn-27/artex/agent"
)

// The skills that unlock the web-runner's tools for the task workers.
var vaktSkills = []string{"vakt-triage", "vakt-retest"}

// seed registers what the vakt build's tasks need, without overwriting an
// operator's edits: the web-runner as MCP server web_runner (its tools are
// unlocked only by the vakt skills), the skills' visibility to the worker, and
// the agent rows vakt_triage and vakt_retest whose prompts are the tasks'
// descriptions (editable in the console).
func (s *Service) seed() error {
	if added, err := s.db.SeedHTTPMCP("web_runner", s.cfg.RunnerURL+"/mcp",
		map[string]string{"Authorization": "Bearer " + s.cfg.RunnerToken}); err != nil {
		return err
	} else if added {
		log.Printf("[vakt] registered the web-runner as MCP server web_runner")
	}
	for _, name := range vaktSkills {
		if _, err := s.db.Exec(`INSERT INTO agent_skill_visibility(agent_id, skill_name, enabled)
SELECT id, $1, true FROM agents WHERE key='worker' ON CONFLICT (agent_id, skill_name) DO NOTHING`, name); err != nil {
			return err
		}
	}
	for key, a := range map[string]struct{ name, desc, prompt string }{
		"vakt_triage": {"Nettsidevakt triage", "The task description of a vakt-triage task (rendered per change by the vakt engine).", agent.VaktTriagePrompt},
		"vakt_retest": {"Nettsidevakt retest", "The task description of a vakt-retest task (rendered per retest by the vakt engine).", agent.VaktRetestPrompt},
	} {
		row, err := s.db.GetAgentByKey(key)
		if err != nil {
			return err
		}
		if row == nil {
			if row, err = s.db.CreateAgent(key, a.name, a.desc); err != nil {
				return err
			}
		}
		if err := s.db.SeedPromptIfEmpty(row.ID, a.prompt); err != nil {
			return err
		}
	}
	return nil
}

// retention is how long the engine keeps what it no longer needs.
const retention = 30 * 24 * time.Hour

// purge deletes check results and feed rows older than 30 days, sites deleted
// 30 days ago with everything of theirs, and evidence past its date.
func (s *Service) purge(ctx context.Context) {
	cutoff := s.now().UTC().Add(-retention)
	rows, err := s.db.Query(`SELECT site_id::text, company_id FROM vakt_sites WHERE state='deleted' AND deleted_at < $1`, cutoff)
	if err != nil {
		log.Printf("[vakt] purge: %v", err)
		return
	}
	type gone struct {
		id      string
		company *int64
	}
	var sites []gone
	for rows.Next() {
		var g gone
		if rows.Scan(&g.id, &g.company) == nil {
			sites = append(sites, g)
		}
	}
	rows.Close()
	for _, g := range sites {
		if _, err := s.db.Exec(`DELETE FROM engine_evidence WHERE site_id=$1`, g.id); err != nil {
			log.Printf("[vakt] purge site %s: %v", g.id, err)
			continue
		}
		if _, err := s.db.Exec(`DELETE FROM vakt_sites WHERE site_id=$1`, g.id); err != nil {
			log.Printf("[vakt] purge site %s: %v", g.id, err)
			continue
		}
		if g.company != nil {
			if err := s.db.Companies().DeleteCompany(*g.company); err != nil {
				log.Printf("[vakt] purge site %s: company: %v", g.id, err)
			}
		}
	}
	for _, q := range []string{
		`DELETE FROM vakt_results WHERE at < $1`,
		`DELETE FROM engine_feed WHERE at < $1`,
		`DELETE FROM vakt_runs WHERE at < $1`,
	} {
		if _, err := s.db.Exec(q, cutoff); err != nil {
			log.Printf("[vakt] purge: %v", err)
		}
	}
	if _, err := s.db.Exec(`DELETE FROM engine_evidence WHERE delete_after < now()`); err != nil {
		log.Printf("[vakt] purge: %v", err)
	}
}
