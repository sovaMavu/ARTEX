package server

import (
	"context"
	"errors"
	"fmt"
	"log"
	"strconv"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
)

// The engine API (engineapi, vakt) drives tasks through these methods, inside
// the process: there is no service token for the console API.

// StartEngineTask creates a task with the target gate on, pins every host of
// hosts that resolves (all ports) through the same request-and-approval rows a
// person's approval writes, and launches the task as the console does. A host
// that does not resolve is left unpinned: the gate then refuses it.
//
// The pins are name-only, as an approval behind the egress proxy records them:
// the sites sit behind CDNs whose addresses rotate, so an address pin would
// raise approvals nobody answers. The agent reaches a site only through the
// web-runner, which checks the scope by name and pins the address per call.
func (s *Server) StartEngineTask(ctx context.Context, description, goal string, opts db.TaskCreateOptions, hosts []string) (int64, error) {
	on := true
	opts.TargetGate = &on
	t, err := s.m.CreateTaskWithOptions(description, goal, opts)
	if err != nil {
		return 0, err
	}
	id, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil {
		return 0, err
	}
	s.pinEngineTargets(ctx, db.TargetScopeRef{TaskID: id}, hosts)
	log.Printf("[engine] created task #%d «%s»", id, opts.Name)
	s.launchTask(t, description+" "+goal, false)
	return id, nil
}

func (s *Server) pinEngineTargets(ctx context.Context, scope db.TargetScopeRef, hosts []string) {
	for _, host := range hosts {
		if err := s.pinEngineTarget(ctx, scope, host); err != nil {
			log.Printf("[engine] %+v: %s not pinned: %v", scope, host, err)
		}
	}
}

func (s *Server) pinEngineTarget(ctx context.Context, scope db.TargetScopeRef, host string) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	ips, resolver, at, err := s.m.interceptor.LookupTarget(ctx, host)
	if err != nil {
		return err
	}
	pg := s.m.PG()
	reqID, _, err := pg.FindOrCreateTargetRequest(db.TargetRequest{
		Scope: scope, Host: host, AgentName: "engine", ToolName: "engineapi",
		Reason: "a host of the site or order the platform sent, approved by the engine when it started the work",
		Audit: &db.InterceptAudit{Correlation: "unavailable", InitialAction: "ask", ExecutionStatus: "not_started",
			Targets: []db.InterceptTarget{{Host: host, Kind: intercept.TargetDomain, ResolvedIPs: ips, Resolver: resolver, ResolvedAt: at,
				Outcome: "requested", NameOnlyEffective: true}}},
	})
	if err != nil {
		return err
	}
	if reqID == 0 {
		return errors.New("the approval request was decided concurrently")
	}
	if _, ok, err := pg.ResolveTargetRequest(reqID, true, "engine", ""); err != nil || !ok {
		return fmt.Errorf("approve request %d: ok=%v err=%v", reqID, ok, err)
	}
	return nil
}

// PauseEngineTask pauses a task the engine started, as the console's pause does.
func (s *Server) PauseEngineTask(taskID int64) error {
	t, ok := s.m.Task(strconv.FormatInt(taskID, 10))
	if !ok {
		return nil
	}
	_, err := s.applyTaskControl(t, "pause")
	return err
}

// StopEngineTask stops a task the engine started, as the console's stop does. A
// task that is gone or already ended is left as it is.
func (s *Server) StopEngineTask(taskID int64) error {
	t, ok := s.m.Task(strconv.FormatInt(taskID, 10))
	if !ok || isTerminalStatus(t.lifecycleSnapshot().Status) {
		return nil
	}
	if _, err := s.applyTaskControl(t, "stop"); err != nil && !isTerminalStatus(t.lifecycleSnapshot().Status) {
		return err
	}
	return nil
}

// StartEngineRetest starts ARTEX's retester on one finding, as the console's
// retest does, and returns the retest's id; a retest already running for the
// finding is returned as it is. The retest conversation takes the target gate of
// the finding's task, and its pins are its own: the engine pins hosts there
// before the first turn, so the retest reaches them and any other host waits
// for a person.
func (s *Server) StartEngineRetest(ctx context.Context, findingID int64, hosts []string) (int64, error) {
	if code, msg := s.retestUnavailable(); code != 0 {
		return 0, errors.New(msg)
	}
	retest, conv, created, err := s.m.pg.CreateFindingRetest(ctx, findingID, "")
	if err != nil {
		return 0, err
	}
	if created {
		s.pinEngineTargets(ctx, db.TargetScopeRef{ConversationID: conv.ID}, hosts)
		s.dispatchRetest(retest, conv)
	}
	return retest.ID, nil
}

// ReloadInterceptRules makes the next tool call read the intercept rules again,
// after the engine seeded some.
func (s *Server) ReloadInterceptRules() { s.m.interceptor.Invalidate() }

// SyncSiteScope writes the signed scope file of one monitored site.
func (s *Server) SyncSiteScope(siteID string, companyID *int64, domains, cidrs []string) error {
	return s.scope.SyncSite(siteID, companyID, domains, cidrs)
}

// RemoveSiteScope deletes the scope file of one monitored site.
func (s *Server) RemoveSiteScope(siteID string) error {
	return s.scope.RemoveSite(siteID)
}
