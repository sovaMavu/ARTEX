// Package engineapi is the engine API (docs/engine-api.md): a signed HTTP API on
// its own listener through which one outside platform drives ARTEX. It runs
// inside the ARTEX process and calls its Go code directly, never the console
// API. ARTEX_ENGINE_BUILD picks the routes: vakt (website monitoring) or sec
// (authorised security checks; its routes are added beside the vakt ones).
package engineapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/guard"
	"github.com/Autumn-27/artex/sec"
	"github.com/Autumn-27/artex/vakt"
)

// Tasks is the part of the ARTEX server both builds drive, in the process.
type Tasks interface {
	vakt.Tasks
	sec.Tasks
}

// Server is the running engine API and the build's engine (vakt or sec).
type Server struct {
	build   string
	version string
	db      *db.DB
	vakt    *vakt.Service // nil on the sec build
	sec     *sec.Service  // nil on the vakt build
	verify  *verifier
	ceiling int64 // ARTEX_ENGINE_MONTHLY_TOKENS; -1 when unset

	http *http.Server
	done chan struct{} // closed when the build's loops stopped
}

// Start reads the ARTEX_ENGINE_* settings and starts the API and the build's
// loops, which stop when ctx ends. It returns nil, nil when ARTEX_ENGINE_ADDR is
// empty: the engine is off and ARTEX runs as it always did.
func Start(ctx context.Context, pg *db.DB, tasks Tasks, version string) (*Server, error) {
	addr := strings.TrimSpace(os.Getenv("ARTEX_ENGINE_ADDR"))
	if addr == "" {
		return nil, nil
	}
	s, err := newServer(pg, os.Getenv("ARTEX_ENGINE_BUILD"), os.Getenv("ARTEX_ENGINE_SECRET"), os.Getenv("ARTEX_ENGINE_SECRET_NEXT"), version)
	if err != nil {
		return nil, err
	}
	if raw := strings.TrimSpace(os.Getenv("ARTEX_ENGINE_MONTHLY_TOKENS")); raw != "" {
		if s.ceiling, err = strconv.ParseInt(raw, 10, 64); err != nil || s.ceiling < 0 {
			return nil, errors.New("ARTEX_ENGINE_MONTHLY_TOKENS must be a whole number of tokens")
		}
	}
	if s.build == "vakt" {
		if strings.TrimSpace(os.Getenv("ARTEX_SCOPE_KEY")) == "" {
			return nil, errors.New("the vakt build needs ARTEX_SCOPE_KEY: the web-runner refuses calls without a signed scope")
		}
		cfg, err := vakt.ConfigFromEnv()
		if err != nil {
			return nil, err
		}
		cfg.Sign = func(method, path string) string {
			return sign(os.Getenv("ARTEX_ENGINE_SECRET"), method, path, "", time.Now())
		}
		s.vakt = vakt.New(pg, tasks, cfg)
		// D5 in code: on this engine no agent reaches a website but through the web-runner.
		guard.RestrictTools(vakt.AllowTool)
		log.Printf("[engine] vakt build: agents may reach websites only through the web_runner tools")
	}
	if s.build == "sec" {
		cfg, err := sec.ConfigFromEnv()
		if err != nil {
			return nil, err
		}
		// RestrictTools is the vakt build's web-runner lock; the sec build is ARTEX
		// as it is today and must never enable it.
		s.sec = sec.New(pg, tasks, cfg)
		// Before the listener: the first order needs the templates and the rules.
		if err := s.sec.Seed(); err != nil {
			return nil, err
		}
		log.Printf("[engine] sec build: Sikkerhetssjekk, standard profile enabled=%v", cfg.StandardEnabled)
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("engine API listen %s: %w", addr, err)
	}
	s.http = &http.Server{Handler: s.Handler(), ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second,
		WriteTimeout: 60 * time.Second, IdleTimeout: 2 * time.Minute}
	go func() {
		if err := s.http.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Printf("[engine] serve: %v", err)
		}
	}()
	go func() {
		defer close(s.done)
		switch {
		case s.vakt != nil:
			s.vakt.Run(ctx)
		case s.sec != nil:
			s.sec.Run(ctx)
		}
	}()
	log.Printf("[engine] %s build: engine API listening on %s", s.build, addr)
	return s, nil
}

func newServer(pg *db.DB, build, secret, next, version string) (*Server, error) {
	build = strings.TrimSpace(build)
	if build != "vakt" && build != "sec" {
		return nil, errors.New("ARTEX_ENGINE_BUILD must be vakt or sec")
	}
	if strings.TrimSpace(secret) == "" {
		return nil, errors.New("ARTEX_ENGINE_SECRET is required with ARTEX_ENGINE_ADDR")
	}
	secrets := [][]byte{[]byte(secret)}
	if next != "" {
		secrets = append(secrets, []byte(next))
	}
	return &Server{build: build, version: version, db: pg, verify: newVerifier(secrets), ceiling: -1, done: make(chan struct{})}, nil
}

// Shutdown stops the listener and waits for the build's loops, which end with
// the context Start was given.
func (s *Server) Shutdown(ctx context.Context) error {
	if s == nil {
		return nil
	}
	err := s.http.Shutdown(ctx)
	select {
	case <-s.done:
	case <-ctx.Done():
		return errors.Join(err, ctx.Err())
	}
	return err
}

// Handler is the signed mux: every request, known route or not, is verified
// before anything else reads it.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /engine/v1/changes", s.changes)
	mux.HandleFunc("GET /engine/v1/health", s.health)
	mux.HandleFunc("GET /engine/v1/evidence/{id}", s.evidence)
	if s.vakt != nil {
		s.vaktRoutes(mux)
	}
	if s.sec != nil {
		s.secRoutes(mux)
	}
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) { writeErr(w, http.StatusNotFound, "not_found") })
	return s.signed(mux)
}

type bodyKey struct{}

func (s *Server) signed(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBody))
		if err != nil {
			var tooBig *http.MaxBytesError
			if errors.As(err, &tooBig) {
				writeErr(w, http.StatusRequestEntityTooLarge, "body_too_large")
				return
			}
			writeErr(w, http.StatusBadRequest, "invalid_body")
			return
		}
		if !s.verify.verify(r.Method, r.URL.EscapedPath(), r.Header.Get(signatureHeader), body) {
			writeErr(w, http.StatusUnauthorized, "bad_signature")
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), bodyKey{}, body)))
	})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, status int, code string) {
	writeJSON(w, status, map[string]any{"error": map[string]string{"code": code}})
}

// decode reads the verified body into v: one JSON value, no unknown key. An
// empty body reads as {}.
func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	body, _ := r.Context().Value(bodyKey{}).([]byte)
	if len(bytes.TrimSpace(body)) == 0 {
		body = []byte("{}")
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil || dec.Decode(&struct{}{}) != io.EOF {
		writeErr(w, http.StatusBadRequest, "invalid_body")
		return false
	}
	return true
}

var uuidRE = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// uuidParam returns the lower-case UUID of a path parameter, or answers 400.
func uuidParam(w http.ResponseWriter, r *http.Request, name string) (string, bool) {
	id := strings.ToLower(r.PathValue(name))
	if !uuidRE.MatchString(id) {
		writeErr(w, http.StatusBadRequest, "invalid_body")
		return "", false
	}
	return id, true
}

func (s *Server) changes(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Cursor *string `json:"cursor"`
		Limit  int     `json:"limit"`
	}
	if !decode(w, r, &req) {
		return
	}
	cursor := ""
	if req.Cursor != nil {
		cursor = *req.Cursor
	}
	if req.Limit < 1 || req.Limit > 500 || (req.Cursor != nil && cursor == "") {
		writeErr(w, http.StatusBadRequest, "invalid_body")
		return
	}
	events, more, err := s.db.EngineEvents(cursor, req.Limit)
	if err != nil {
		if strings.Contains(err.Error(), "bad cursor") {
			writeErr(w, http.StatusBadRequest, "invalid_body")
			return
		}
		s.internal(w, "changes", err)
		return
	}
	next := req.Cursor
	if len(events) > 0 {
		next = &events[len(events)-1].ID
	}
	out := map[string]any{"events": events, "cursor": next, "more": more}
	if s.vakt != nil {
		s.vakt.FeedRead()
		if !more {
			if out["sites"], err = s.vakt.Looks(r.Context()); err != nil {
				s.internal(w, "changes", err)
				return
			}
		}
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) health(w http.ResponseWriter, r *http.Request) {
	now := time.Now().UTC()
	used, err := s.db.LLMTokensSince(time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC))
	if err != nil {
		s.internal(w, "health", err)
		return
	}
	var ceiling any
	if s.ceiling >= 0 {
		ceiling = s.ceiling
	}
	out := map[string]any{"ok": true, "build": s.build, "version": s.version, "queueDepth": 0,
		"budget": map[string]any{"month": now.Format("2006-01"), "tokensUsed": used, "tokensCeiling": ceiling}}
	if s.vakt != nil {
		n, err := s.vakt.SitesOn()
		if err != nil {
			s.internal(w, "health", err)
			return
		}
		out["sites"], out["queueDepth"] = n, s.vakt.QueueDepth()
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) evidence(w http.ResponseWriter, r *http.Request) {
	ct, body, ok, err := s.db.EngineEvidence(r.PathValue("id"))
	if err != nil {
		s.internal(w, "evidence", err)
		return
	}
	if !ok {
		writeErr(w, http.StatusNotFound, "not_found")
		return
	}
	w.Header().Set("Content-Type", ct)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_, _ = w.Write(body)
}

func (s *Server) internal(w http.ResponseWriter, where string, err error) {
	log.Printf("[engine] %s: %v", where, err)
	writeErr(w, http.StatusInternalServerError, "internal")
}
