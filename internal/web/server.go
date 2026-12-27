package web

import (
	"bytes"
	"database/sql"
	"fmt"
	"html/template"
	"io/fs"
	"net"
	"net/http"

	"github.com/Yakiyo/sapling/internal/auth"
	"github.com/Yakiyo/sapling/internal/config"
	"github.com/Yakiyo/sapling/internal/model"
	webassets "github.com/Yakiyo/sapling/web"
)

// Server wires HTTP routes, embedded templates, static assets, and database access.
type Server struct {
	cfg       config.Config
	db        *sql.DB
	version   string
	sessions  *auth.Store
	templates map[string]*template.Template
	staticFS  fs.FS
}

// PageData holds shared layout fields passed into every rendered HTML page.
type PageData struct {
	Title          string
	Mode           string // "portal", "vuln", or "secure"
	ActiveNav      string
	Version        string
	BindAddr       string
	VulnEnabled    bool
	SecureOnly     bool
	LoopbackOnly   bool
	DBOK           bool
	EmployeeCount  int
	SQLiteVersion  string
	ResetCSRFToken string
	Trace          *model.QueryTrace
}

// NewServer constructs a Server using the embedded templates and static assets.
func NewServer(cfg config.Config, conn *sql.DB, version string) (*Server, error) {
	pages := []string{"home.html", "login.html", "home_dashboard.html", "profile_edit.html", "sql_console.html", "query_logic.html", "prepared_statement.html", "exercises_list.html", "exercise_detail.html"}
	templates, err := parsePageTemplates(webassets.Files, pages)
	if err != nil {
		return nil, err
	}

	staticFS, err := fs.Sub(webassets.Files, "static")
	if err != nil {
		return nil, fmt.Errorf("sub static fs: %w", err)
	}

	return &Server{
		cfg:       cfg,
		db:        conn,
		version:   version,
		sessions:  auth.NewStore(auth.DefaultSessionTTL),
		templates: templates,
		staticFS:  staticFS,
	}, nil
}

// parsePageTemplates parses layout.html and shared partials freshly for every
// page template so each page's {{define "content"}} block stays isolated.
func parsePageTemplates(files fs.FS, pages []string) (map[string]*template.Template, error) {
	hasInspector := false
	if _, err := fs.Stat(files, "templates/partials/inspector.html"); err == nil {
		hasInspector = true
	}

	out := make(map[string]*template.Template, len(pages))
	for _, page := range pages {
		patterns := []string{"templates/layout.html"}
		if hasInspector {
			patterns = append(patterns, "templates/partials/inspector.html")
		}
		patterns = append(patterns, "templates/"+page)

		tmpl, err := template.New("layout.html").ParseFS(files, patterns...)
		if err != nil {
			return nil, fmt.Errorf("parse template %q: %w", page, err)
		}
		out[page] = tmpl
	}
	return out, nil
}

// Handler returns Routes guarded against DNS rebinding: a website that points
// its own domain at 127.0.0.1 still sends that domain in the Host header.
// The guard is off when the operator opted in to non-loopback access.
func (s *Server) Handler() http.Handler {
	routes := s.Routes()
	if s.cfg.AllowNonLocalhost {
		return routes
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := r.Host
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		if !config.IsLoopbackHost(host) {
			http.Error(w, "Forbidden: open Sapling at http://127.0.0.1 or http://localhost", http.StatusForbidden)
			return
		}
		routes.ServeHTTP(w, r)
	})
}

// Routes returns the configured HTTP routes for the Sapling server.
func (s *Server) Routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", s.handleHome)
	mux.HandleFunc("GET /health", s.handleHealth)
	mux.HandleFunc("GET /exercises", s.handleExercises)
	mux.HandleFunc("GET /exercises/{slug}", s.handleExercise)
	mux.HandleFunc("GET /exercises/query-logic", s.handleQueryLogic)
	mux.HandleFunc("POST /exercises/query-logic", s.handleQueryLogic)
	mux.Handle("POST /lab/reset", auth.ProtectCSRF(http.HandlerFunc(s.handleLabReset)))

	// Vulnerable SEED Labs drop-in routes + /vuln/* aliases (omitted in --secure-only mode).
	// Intentionally NO CSRF middleware here so SEED curl/browser GET workflows work verbatim.
	if s.cfg.VulnEnabled() {
		// The console runs arbitrary SQL, so it is as unsafe as the vulnerable app.
		mux.HandleFunc("GET /sql", s.handleSQLConsoleForm)
		mux.Handle("POST /sql", auth.ProtectCSRF(http.HandlerFunc(s.handleSQLConsoleExec)))
		// Task 4 also runs student SQL, though only on a throwaway database.
		mux.HandleFunc("GET /exercises/prepared-statement", s.handleDefense)
		mux.Handle("POST /exercises/prepared-statement", auth.ProtectCSRF(http.HandlerFunc(s.handleDefense)))

		requireVuln := func(h http.HandlerFunc) http.Handler {
			return s.sessions.RequireSession(auth.ModeVuln, "/index.html", h)
		}
		mux.HandleFunc("GET /index.html", s.handleVulnLoginForm)
		mux.HandleFunc("GET /vuln/login", s.handleVulnLoginForm)
		mux.HandleFunc("GET /unsafe_home.php", s.handleVulnHome)
		mux.HandleFunc("POST /unsafe_home.php", s.handleVulnHome)
		mux.HandleFunc("GET /vuln/home", s.handleVulnHome)
		mux.HandleFunc("POST /vuln/home", s.handleVulnHome)
		mux.Handle("GET /unsafe_edit_frontend.php", requireVuln(s.handleVulnProfileEditForm))
		mux.Handle("GET /vuln/profile/edit", requireVuln(s.handleVulnProfileEditForm))
		mux.Handle("GET /unsafe_edit_backend.php", requireVuln(s.handleVulnProfileEditSubmit))
		mux.Handle("POST /unsafe_edit_backend.php", requireVuln(s.handleVulnProfileEditSubmit))
		mux.Handle("POST /vuln/profile/edit", requireVuln(s.handleVulnProfileEditSubmit))
		mux.HandleFunc("GET /logoff.php", s.handleVulnLogout) // name used by the SEED lab
		mux.HandleFunc("GET /logout.php", s.handleVulnLogout)
		mux.HandleFunc("POST /vuln/logout", s.handleVulnLogout)
	}

	// Secure Employee App routes (always enabled, including --secure-only).
	requireSecure := func(h http.HandlerFunc) http.Handler {
		return noStore(s.sessions.RequireSession(auth.ModeSecure, "/secure/login", h))
	}
	mux.HandleFunc("GET /secure/login", s.handleSecureLoginForm)
	mux.Handle("POST /secure/login", auth.ProtectCSRF(http.HandlerFunc(s.handleSecureLoginSubmit)))
	mux.Handle("POST /secure/logout", auth.ProtectCSRF(http.HandlerFunc(s.handleSecureLogout)))
	mux.Handle("GET /secure/home", requireSecure(s.handleSecureHome))
	mux.Handle("GET /secure/profile/edit", requireSecure(s.handleSecureProfileEditForm))
	mux.Handle("POST /secure/profile/edit", auth.ProtectCSRF(requireSecure(s.handleSecureProfileEditSubmit)))
	mux.Handle("POST /secure/profile/password", auth.ProtectCSRF(requireSecure(s.handleSecurePasswordChange)))

	fileServer := http.StripPrefix("/static/", http.FileServer(http.FS(s.staticFS)))
	mux.Handle("GET /static/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		fileServer.ServeHTTP(w, r)
	}))

	return securityHeaders(mux)
}

// securityHeaders stops other sites from framing Sapling's pages (clickjacking)
// and allows only its own scripts and styles. SQL injection is unaffected.
func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'; object-src 'none'")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "same-origin")
		next.ServeHTTP(w, r)
	})
}

// noStore keeps employee records out of the browser cache, so the Back button
// does not show them after logging out.
func noStore(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

func (s *Server) pageData(w http.ResponseWriter, r *http.Request, title, mode, activeNav string) PageData {
	d := s.basePageData(title, mode, activeNav)
	if w != nil && r != nil {
		if tok, err := auth.EnsureCSRFToken(w, r); err == nil {
			d.ResetCSRFToken = tok
		}
	}
	return d
}

func (s *Server) basePageData(title, mode, activeNav string) PageData {
	return PageData{
		Title:        title,
		Mode:         mode,
		ActiveNav:    activeNav,
		Version:      s.version,
		BindAddr:     s.cfg.Addr(),
		VulnEnabled:  s.cfg.VulnEnabled(),
		SecureOnly:   s.cfg.SecureOnly,
		LoopbackOnly: config.IsLoopbackHost(s.cfg.Host),
	}
}

// flashTrace returns the trace of the query that led to this page through a
// redirect (such as a profile UPDATE), or fallback when there is none.
func (s *Server) flashTrace(sess auth.Session, fallback *model.QueryTrace) *model.QueryTrace {
	if trace, ok := s.sessions.TakeFlash(sess.ID).(*model.QueryTrace); ok && trace != nil {
		return trace
	}
	return fallback
}

func (s *Server) render(w http.ResponseWriter, status int, page string, data any) {
	tmpl, ok := s.templates[page]
	if !ok {
		http.Error(w, "template not found", http.StatusInternalServerError)
		return
	}

	var buf bytes.Buffer
	if err := tmpl.ExecuteTemplate(&buf, "layout", data); err != nil {
		http.Error(w, "failed to render page", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_, _ = buf.WriteTo(w)
}
