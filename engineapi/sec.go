package engineapi

import (
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/Autumn-27/artex/sec"
)

// secRoutes are the routes of the sec build (docs/engine-api.md §6).
func (s *Server) secRoutes(mux *http.ServeMux) {
	mux.HandleFunc("POST /engine/v1/security-checks", s.createCheck)
	mux.HandleFunc("POST /engine/v1/security-checks/{orderId}/stop", s.stopCheck)
	mux.HandleFunc("POST /engine/v1/security-checks/{orderId}/retest", s.retestCheck)
}

// secErr answers an error of the sec service with its code.
func (s *Server) secErr(w http.ResponseWriter, where string, err error) {
	for _, e := range []struct {
		err    error
		status int
	}{
		{sec.ErrInvalid, http.StatusBadRequest}, {sec.ErrNotFound, http.StatusNotFound},
		{sec.ErrOutsideWindow, http.StatusConflict}, {sec.ErrProfileDisabled, http.StatusConflict},
		{sec.ErrBudgetExhausted, http.StatusConflict}, {sec.ErrRetestOver, http.StatusConflict},
	} {
		if errors.Is(err, e.err) {
			writeErr(w, e.status, e.err.Error())
			return
		}
	}
	s.internal(w, where, err)
}

func (s *Server) createCheck(w http.ResponseWriter, r *http.Request) {
	var in sec.CheckInput
	if !decode(w, r, &in) {
		return
	}
	in.OrderID, in.OrgID = strings.ToLower(in.OrderID), strings.ToLower(in.OrgID)
	if !uuidRE.MatchString(in.OrderID) || !uuidRE.MatchString(in.OrgID) {
		writeErr(w, http.StatusBadRequest, "invalid_body")
		return
	}
	for i, h := range in.Hosts {
		in.Hosts[i] = strings.ToLower(strings.TrimSpace(h))
	}
	state, err := s.sec.Start(r.Context(), in)
	if err != nil {
		s.secErr(w, "create security check", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"orderId": in.OrderID, "state": state})
}

func (s *Server) stopCheck(w http.ResponseWriter, r *http.Request) {
	id, ok := uuidParam(w, r, "orderId")
	if !ok {
		return
	}
	var req struct {
		By string `json:"by"`
	}
	if !decode(w, r, &req) {
		return
	}
	if err := s.sec.Stop(r.Context(), id, req.By); err != nil {
		s.secErr(w, "stop security check", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"orderId": id, "state": "stopped"})
}

func (s *Server) retestCheck(w http.ResponseWriter, r *http.Request) {
	id, ok := uuidParam(w, r, "orderId")
	if !ok {
		return
	}
	var req struct {
		FindingID   string    `json:"findingId"`
		RetestUntil time.Time `json:"retestUntil"`
	}
	if !decode(w, r, &req) {
		return
	}
	if err := s.sec.Retest(r.Context(), id, req.FindingID, req.RetestUntil.UTC()); err != nil {
		s.secErr(w, "retest security check", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"findingId": req.FindingID, "retest": "queued"})
}
