package vakt

import (
	"strings"
	"sync"

	"github.com/Autumn-27/artex/agent"
)

// localTools are the agents' tools that touch nothing outside the process and
// its work directory.
var localTools = []string{"Read", "Write", "Edit", "MultiEdit", "LS", "Glob", "Grep", "Sleep", "TodoWrite", "Skill", "SearchExtraTools"}

var allowedTools = sync.OnceValue(func() map[string]bool {
	m := map[string]bool{}
	for _, n := range localTools {
		m[n] = true
	}
	// ARTEX's own store tools (facts, findings, goals, intents, assets).
	for _, s := range agent.BuiltinToolSeeds() {
		m[s.Key] = true
	}
	return m
})

// AllowTool is the vakt build's tool policy (guard.RestrictTools): a customer
// who agreed to monitoring must never receive a security test, so websites are
// reached only through the web-runner's tools, which check the site's scope
// themselves. Every other tool that can send a request or run a command (Bash,
// shells, WebFetch, web search, the browser and every other MCP server, custom
// and platform tools) is refused; a tool this list does not know is refused too.
func AllowTool(name string) bool {
	return strings.HasPrefix(name, "mcp__web_runner__") || allowedTools()[name]
}
