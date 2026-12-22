package engineapi

import (
	"errors"
	"net/http"
	"strings"

	"github.com/Autumn-27/artex/vakt"
)

// vaktRoutes are the routes of the vakt build (docs/engine-api.md §5).
func (s *Server) vaktRoutes(mux *http.ServeMux) {
	mux.HandleFunc("PUT /engine/v1/sites/{siteId}", s.putSite)
	mux.HandleFunc("DELETE /engine/v1/sites/{siteId}", s.deleteSite)
	mux.HandleFunc("POST /engine/v1/sites/list", s.listSites)
	mux.HandleFunc("POST /engine/v1/sites/{siteId}/checks/{check}/run", s.runCheck)
	mux.HandleFunc("POST /engine/v1/sites/{siteId}/requests", s.requests)
	mux.HandleFunc("POST /engine/v1/sites/{siteId}/findings/{findingId}/answer", s.answer)
	mux.HandleFunc("POST /engine/v1/sites/{siteId}/findings/{findingId}/retest", s.retest)
}

// vaktErr answers an error of the vakt service with its code.
func (s *Server) vaktErr(w http.ResponseWriter, where string, err error) {
	for _, e := range []struct {
		err    error
		status int
	}{
		{vakt.ErrNotFound, http.StatusNotFound}, {vakt.ErrInvalid, http.StatusBadRequest},
		{vakt.ErrOutOfScope, http.StatusBadRequest}, {vakt.ErrNotOpen, http.StatusConflict},
		{vakt.ErrSiteOff, http.StatusConflict}, {vakt.ErrRetestLimit, http.StatusTooManyRequests},
		{vakt.ErrRunLimit, http.StatusTooManyRequests},
	} {
		if errors.Is(err, e.err) {
			writeErr(w, e.status, e.err.Error())
			return
		}
	}
	s.internal(w, where, err)
}

func (s *Server) putSite(w http.ResponseWriter, r *http.Request) {
	id, ok := uuidParam(w, r, "siteId")
	if !ok {
		return
	}
	var in vakt.SiteInput
	if !decode(w, r, &in) {
		return
	}
	in.OrgID = strings.ToLower(in.OrgID)
	if !uuidRE.MatchString(in.OrgID) {
		writeErr(w, http.StatusBadRequest, "invalid_body")
		return
	}
	res, err := s.vakt.PutSite(r.Context(), id, in)
	if err != nil {
		s.vaktErr(w, "put site", err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) deleteSite(w http.ResponseWriter, r *http.Request) {
	id, ok := uuidParam(w, r, "siteId")
	if !ok || !decode(w, r, &struct{}{}) {
		return
	}
	if err := s.vakt.DeleteSite(r.Context(), id); err != nil {
		s.vaktErr(w, "delete site", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"siteId": id, "state": "deleted"})
}

func (s *Server) listSites(w http.ResponseWriter, r *http.Request) {
	if !decode(w, r, &struct{}{}) {
		return
	}
	sites, err := s.vakt.ListSites(r.Context())
	if err != nil {
		s.vaktErr(w, "list sites", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"sites": sites})
}

func (s *Server) runCheck(w http.ResponseWriter, r *http.Request) {
	id, ok := uuidParam(w, r, "siteId")
	if !ok || !decode(w, r, &struct{}{}) {
		return
	}
	check := r.PathValue("check")
	if err := s.vakt.RunCheck(r.Context(), id, check); err != nil {
		s.vaktErr(w, "run check", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"siteId": id, "check": check, "run": "queued"})
}

func (s *Server) requests(w http.ResponseWriter, r *http.Request) {
	id, ok := uuidParam(w, r, "siteId")
	if !ok {
		return
	}
	var req struct {
		Limit int `json:"limit"`
	}
	if !decode(w, r, &req) {
		return
	}
	if req.Limit < 1 || req.Limit > 200 {
		writeErr(w, http.StatusBadRequest, "invalid_body")
		return
	}
	sent, err := s.vakt.Requests(r.Context(), id, req.Limit)
	if err != nil {
		s.vaktErr(w, "requests", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"requests": sent})
}

func (s *Server) answer(w http.ResponseWriter, r *http.Request) {
	id, ok := uuidParam(w, r, "siteId")
	if !ok {
		return
	}
	var req struct {
		Answer string `json:"answer"`
	}
	if !decode(w, r, &req) {
		return
	}
	if req.Answer != "accept" && req.Answer != "reject" {
		writeErr(w, http.StatusBadRequest, "invalid_body")
		return
	}
	findingID := r.PathValue("findingId")
	if err := s.vakt.Answer(r.Context(), id, findingID, req.Answer); err != nil {
		s.vaktErr(w, "answer", err)
		return
	}
	state := map[string]string{"accept": "accepted", "reject": "rejected"}[req.Answer]
	writeJSON(w, http.StatusOK, map[string]string{"findingId": findingID, "state": state})
}

func (s *Server) retest(w http.ResponseWriter, r *http.Request) {
	id, ok := uuidParam(w, r, "siteId")
	if !ok || !decode(w, r, &struct{}{}) {
		return
	}
	findingID := r.PathValue("findingId")
	if err := s.vakt.Retest(r.Context(), id, findingID); err != nil {
		s.vaktErr(w, "retest", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"findingId": findingID, "retest": "queued"})
}
