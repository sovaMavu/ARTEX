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
	for _, host := range hosts {
		if err := s.pinEngineTarget(ctx, id, host); err != nil {
			log.Printf("[engine] task %d: %s not pinned: %v", id, host, err)
		}
	}
	log.Printf("[engine] created task #%d «%s»", id, opts.Name)
	s.launchTask(t, description+" "+goal, false)
	return id, nil
}

func (s *Server) pinEngineTarget(ctx context.Context, taskID int64, host string) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	ips, resolver, at, err := s.m.interceptor.LookupTarget(ctx, host)
	if err != nil {
		return err
	}
	pg := s.m.PG()
	reqID, _, err := pg.FindOrCreateTargetRequest(db.TargetRequest{
		Scope: db.TargetScopeRef{TaskID: taskID}, Host: host, AgentName: "engine", ToolName: "engineapi",
		Reason: "the monitored site's host, approved by the engine when it started the task",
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

// SyncSiteScope writes the signed scope file of one monitored site.
func (s *Server) SyncSiteScope(siteID string, companyID *int64, domains, cidrs []string) error {
	return s.scope.SyncSite(siteID, companyID, domains, cidrs)
}

// RemoveSiteScope deletes the scope file of one monitored site.
func (s *Server) RemoveSiteScope(siteID string) error {
	return s.scope.RemoveSite(siteID)
}
