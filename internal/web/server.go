// SPDX-FileCopyrightText: Copyright 2026 The minder-remediator Authors
// SPDX-License-Identifier: Apache-2.0

// Package web serves a local, single-page review UI for a rendered plan.
//
// The server binds to loopback, authenticates the first request with a random
// one-time token, and keeps the plan in memory. It never writes credentials to
// disk and never sends plan data to a remote service.
package web

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"io/fs"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/arnavsharma990/minder-remediator/internal/preview"
	"github.com/arnavsharma990/minder-remediator/pkg/remediate"
)

//go:embed assets/*
var assets embed.FS

// Options configures a local review server.
type Options struct {
	Plan    remediate.Plan
	Engine  *remediate.Engine
	RepoDir string
	APIBase string

	// Token is the one-time login token. Empty generates a random token.
	Token string
	// TokenProvided reports whether the caller has an API credential. It
	// controls whether the apply button is enabled for pull requests.
	TokenProvided bool
}

// Server is a local review and apply server.
type Server struct {
	plan   remediate.Plan
	engine *remediate.Engine
	view   preview.View

	sessionToken string
	csrfToken    string
	apiBase      string
	tokenPresent bool

	applyMu  sync.Mutex
	applied  bool
	results  []remediate.Result
	applyErr string

	loginMu   sync.Mutex
	loginUsed bool

	index *template.Template
}

// New creates a review server. Call Listen and Serve to start it.
func New(opts Options) (*Server, error) {
	if err := opts.Plan.Validate(); err != nil {
		return nil, err
	}
	sessionToken := opts.Token
	if sessionToken == "" {
		var err error
		sessionToken, err = randomToken()
		if err != nil {
			return nil, err
		}
	}
	csrfToken, err := randomToken()
	if err != nil {
		return nil, err
	}
	if opts.APIBase == "" {
		opts.APIBase = "https://api.github.com"
	}

	view := preview.Build(opts.Plan, opts.RepoDir).AnnotateBaseHost(opts.APIBase)
	if opts.Engine == nil {
		view.CanApply = false
		view.ApplyBlocker = "No executor is configured for this plan."
	}
	if opts.Plan.Empty() {
		view.CanApply = false
		view.ApplyBlocker = "There is nothing to apply for this evaluation result."
	}
	for _, action := range opts.Plan.Actions {
		if opts.TokenProvided {
			break
		}
		switch action.Kind {
		case remediate.KindPullRequest:
			view.CanApply = false
			view.ApplyBlocker = "A GitHub token is required to open a pull request (use --token or GITHUB_TOKEN)."
		case remediate.KindBranchProtection:
			view.CanApply = false
			view.ApplyBlocker = "A GitHub token is required to update branch protection (use --token or GITHUB_TOKEN)."
		}
		if !view.CanApply {
			break
		}
	}

	indexBytes, err := assets.ReadFile("assets/index.html")
	if err != nil {
		return nil, fmt.Errorf("cannot read embedded UI: %w", err)
	}
	index, err := template.New("index").Parse(string(indexBytes))
	if err != nil {
		return nil, fmt.Errorf("cannot parse embedded UI: %w", err)
	}

	return &Server{
		plan:         opts.Plan,
		engine:       opts.Engine,
		view:         view,
		sessionToken: sessionToken,
		csrfToken:    csrfToken,
		apiBase:      opts.APIBase,
		tokenPresent: opts.TokenProvided,
		index:        index,
	}, nil
}

// Token returns the one-time login token. It is printed to the terminal and
// is not written anywhere else.
func (s *Server) Token() string {
	return s.sessionToken
}

// Listen starts a loopback listener. An address with port 0 picks an ephemeral
// port.
func (s *Server) Listen(addr string) (net.Listener, error) {
	if addr == "" {
		addr = "127.0.0.1:0"
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("invalid --addr %q: %w", addr, err)
	}
	if !isLoopbackHost(host) {
		return nil, fmt.Errorf("refusing to bind %q: the review UI must listen on a loopback address", addr)
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("cannot listen on %s: %w", addr, err)
	}
	return ln, nil
}

// Serve runs the HTTP server until ctx is cancelled.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	httpServer := &http.Server{
		Handler:           s.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      5 * time.Minute,
		IdleTimeout:       60 * time.Second,
	}

	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = httpServer.Shutdown(shutdownCtx)
		case <-done:
		}
	}()

	err := httpServer.Serve(ln)
	close(done)
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// LoginURL returns the URL the user should open. The token is exchanged for a
// cookie and removed from the address bar by the root handler.
func (s *Server) LoginURL(ln net.Listener) string {
	return fmt.Sprintf("http://%s/?token=%s", ln.Addr().String(), s.sessionToken)
}

// Handler returns the HTTP handler. It is exported for tests.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", s.handleIndex)
	mux.HandleFunc("/favicon.ico", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("/api/health", s.handleHealth)
	mux.HandleFunc("/api/plan", s.handlePlan)
	mux.HandleFunc("/api/apply", s.handleApply)

	assetFS, err := fs.Sub(assets, "assets")
	if err != nil {
		return mux
	}
	mux.Handle("/assets/", http.StripPrefix("/assets/", http.FileServer(http.FS(assetFS))))

	return s.securityHeaders(s.auth(mux))
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}

	// Exchange the one-time URL token for an HttpOnly cookie, then remove the
	// token from browser history and referrer headers.
	if token := r.URL.Query().Get("token"); token != "" {
		if !s.validToken(token) {
			http.Error(w, "invalid or expired token", http.StatusUnauthorized)
			return
		}
		s.loginMu.Lock()
		used := s.loginUsed
		if !used {
			s.loginUsed = true
		}
		s.loginMu.Unlock()
		if used {
			http.Error(w, "this review link has already been used; restart the serve command for a new link", http.StatusUnauthorized)
			return
		}
		http.SetCookie(w, &http.Cookie{
			Name:     "minder_review",
			Value:    s.sessionToken,
			Path:     "/",
			HttpOnly: true,
			SameSite: http.SameSiteStrictMode,
			MaxAge:   3600,
		})
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}

	if !s.authorized(r) {
		http.Error(w, "missing review token; open the URL printed by the serve command", http.StatusUnauthorized)
		return
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := s.index.Execute(w, map[string]string{
		"CSRFToken": s.csrfToken,
	}); err != nil {
		http.Error(w, "cannot render page", http.StatusInternalServerError)
	}
}

type planResponse struct {
	preview.View
	TokenPresent bool               `json:"token_present"`
	Applied      bool               `json:"applied"`
	Results      []remediate.Result `json:"results,omitempty"`
	ApplyError   string             `json:"apply_error,omitempty"`
}

func (s *Server) handlePlan(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	s.applyMu.Lock()
	response := planResponse{
		View:         s.view,
		TokenPresent: s.tokenPresent,
		Applied:      s.applied,
		Results:      append([]remediate.Result(nil), s.results...),
		ApplyError:   s.applyErr,
	}
	s.applyMu.Unlock()
	writeJSON(w, http.StatusOK, response)
}

type applyRequest struct {
	Confirm bool `json:"confirm"`
}

type applyResponse struct {
	OK      bool               `json:"ok"`
	Results []remediate.Result `json:"results,omitempty"`
	Error   string             `json:"error,omitempty"`
}

func (s *Server) handleApply(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if r.Header.Get("X-Minder-CSRF") != s.csrfToken {
		http.Error(w, "invalid CSRF token", http.StatusForbidden)
		return
	}

	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<16))
	if err != nil {
		http.Error(w, "cannot read request", http.StatusBadRequest)
		return
	}
	var request applyRequest
	if len(body) > 0 {
		if err := json.Unmarshal(body, &request); err != nil {
			http.Error(w, "invalid JSON request", http.StatusBadRequest)
			return
		}
	}
	if !request.Confirm {
		http.Error(w, "confirmation is required", http.StatusBadRequest)
		return
	}

	s.applyMu.Lock()
	defer s.applyMu.Unlock()
	if s.applied {
		writeJSON(w, http.StatusConflict, applyResponse{
			OK:      false,
			Results: s.results,
			Error:   "this plan has already been applied",
		})
		return
	}
	if s.engine == nil {
		writeJSON(w, http.StatusConflict, applyResponse{OK: false, Error: "no executor is configured"})
		return
	}
	if !s.view.CanApply {
		writeJSON(w, http.StatusConflict, applyResponse{OK: false, Error: s.view.ApplyBlocker})
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 4*time.Minute)
	defer cancel()
	results, applyErr := s.engine.Apply(ctx, s.plan)
	s.applied = true
	s.results = results
	if applyErr != nil {
		s.applyErr = applyErr.Error()
	}
	writeJSON(w, http.StatusOK, applyResponse{
		OK:      applyErr == nil,
		Results: results,
		Error:   s.applyErr,
	})
}

func (s *Server) auth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Static assets are public: they contain no plan data.
		if strings.HasPrefix(r.URL.Path, "/assets/") || r.URL.Path == "/favicon.ico" || r.URL.Path == "/api/health" {
			next.ServeHTTP(w, r)
			return
		}
		if r.URL.Path == "/" && r.URL.Query().Get("token") != "" {
			next.ServeHTTP(w, r)
			return
		}
		if !s.authorized(r) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) authorized(r *http.Request) bool {
	cookie, err := r.Cookie("minder_review")
	return err == nil && s.validToken(cookie.Value)
}

func (s *Server) validToken(token string) bool {
	return subtle.ConstantTimeCompare([]byte(token), []byte(s.sessionToken)) == 1
}

func (s *Server) securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; script-src 'self'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		next.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	encoder := json.NewEncoder(w)
	encoder.SetEscapeHTML(false)
	encoder.SetIndent("", "  ")
	_ = encoder.Encode(value)
}

func randomToken() (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("cannot generate review token: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

func isLoopbackHost(host string) bool {
	if host == "" {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
