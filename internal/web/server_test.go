package web

import (
	"bytes"
	"context"
	"encoding/json"
	"html/template"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/Yakiyo/sapling/internal/config"
	"github.com/Yakiyo/sapling/internal/db"
	"github.com/Yakiyo/sapling/internal/model"
)

func newTestServer(t *testing.T, secureOnly bool) *Server {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "web.db")
	conn, err := db.Open(dbPath)
	if err != nil {
		t.Fatalf("db.Open failed: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	if _, err := db.Seed(context.Background(), conn); err != nil {
		t.Fatalf("db.Seed failed: %v", err)
	}

	cfg := config.Default()
	cfg.SecureOnly = secureOnly
	srv, err := NewServer(cfg, conn, "0.1.0-test")
	if err != nil {
		t.Fatalf("NewServer failed: %v", err)
	}
	return srv
}

func TestPortalHome_AndStaticAssets(t *testing.T) {
	srv := newTestServer(t, false)
	handler := srv.Routes()

	t.Run("GET / returns 200 portal page with live DB stats", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 OK, got %d", rec.Code)
		}
		if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
			t.Fatalf("expected text/html Content-Type, got %q", ct)
		}
		if rec.Header().Get("X-Content-Type-Options") != "nosniff" {
			t.Errorf("expected X-Content-Type-Options: nosniff")
		}
		body := rec.Body.String()
		for _, want := range []string{"Sapling", "LOCAL LAB PORTAL", "DB Ready", "3.49.1", "Vuln + Secure", "Task 1", "Task 3.3", "/static/css/style.css", "/static/js/app.js"} {
			if !strings.Contains(body, want) {
				t.Errorf("expected home page to contain %q", want)
			}
		}
	})

	t.Run("GET /static/css/style.css returns 200", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/static/css/style.css", nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 OK, got %d", rec.Code)
		}
		if !strings.Contains(rec.Body.String(), "--portal:") {
			t.Errorf("expected stylesheet content")
		}
	})

	t.Run("GET /static/js/app.js returns 200", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/static/js/app.js", nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 OK, got %d", rec.Code)
		}
		if !strings.Contains(rec.Body.String(), "data-copy-target") {
			t.Errorf("expected app.js content")
		}
	})

	t.Run("GET /unknown returns 404 instead of home page", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/does-not-exist", nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("expected 404 Not Found, got %d", rec.Code)
		}
	})
}

func TestPortalHome_SecureOnlyModeBanner(t *testing.T) {
	srv := newTestServer(t, true)
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	rec := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d", rec.Code)
	}
	body := rec.Body.String()
	if !strings.Contains(body, "--secure-only") || !strings.Contains(body, "Secure Only") {
		t.Errorf("expected secure-only status banner on home page")
	}
}

func TestHealthEndpoint(t *testing.T) {
	cases := []struct {
		name       string
		secureOnly bool
		wantVuln   bool
	}{
		{"default mode", false, true},
		{"secure-only mode", true, false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := newTestServer(t, tc.secureOnly)
			req := httptest.NewRequest(http.MethodGet, "/health", nil)
			rec := httptest.NewRecorder()
			srv.Routes().ServeHTTP(rec, req)

			if rec.Code != http.StatusOK {
				t.Fatalf("expected 200 OK, got %d", rec.Code)
			}
			var got healthResponse
			if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
				t.Fatalf("decode JSON failed: %v", err)
			}
			if got.Status != "ok" || !got.DBOK || got.EmployeeCount != 6 || got.VulnEnabled != tc.wantVuln {
				t.Fatalf("unexpected health response: %+v", got)
			}
		})
	}
}

func TestHealthEndpoint_ReportsMissingTable(t *testing.T) {
	srv := newTestServer(t, false)
	if _, err := srv.db.ExecContext(context.Background(), "DROP TABLE credential"); err != nil {
		t.Fatalf("drop failed: %v", err)
	}
	rec := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/health", nil))
	if rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), `"status":"degraded"`) {
		t.Fatalf("got %d %s, want 503 degraded", rec.Code, rec.Body.String())
	}
}

func TestTemplates_AutoEscapesUntrustedStrings(t *testing.T) {
	srv := newTestServer(t, false)

	payload := `<script>alert("xss")</script>`
	data := srv.basePageData(payload, "vuln", "")
	data.BindAddr = `<img src=x onerror=alert(1)>`
	data.Trace = model.NewQueryTrace(model.TraceModeVuln, payload, payload)

	var buf bytes.Buffer
	if err := srv.templates["home.html"].ExecuteTemplate(&buf, "layout", HomePageData{PageData: data, Notice: payload}); err != nil {
		t.Fatalf("ExecuteTemplate failed: %v", err)
	}
	out := buf.String()
	if strings.Contains(out, payload) {
		t.Fatalf("raw <script> payload was NOT auto-escaped in output")
	}
	if strings.Contains(out, `<img src=x onerror=alert(1)>`) {
		t.Fatalf("raw <img> payload was NOT auto-escaped in output")
	}
	if !strings.Contains(out, template.HTMLEscapeString(payload)) {
		t.Fatalf("expected HTML-escaped title in output")
	}
}

func TestParsePageTemplates_NoBlockCollisionsAndModeBanners(t *testing.T) {
	mockFS := fstest.MapFS{
		"templates/layout.html": &fstest.MapFile{
			Data: []byte(`{{define "layout"}}mode={{.Mode}}|{{template "content" .}}{{end}}`),
		},
		"templates/a.html": &fstest.MapFile{
			Data: []byte(`{{define "content"}}PAGE_A{{end}}`),
		},
		"templates/b.html": &fstest.MapFile{
			Data: []byte(`{{define "content"}}PAGE_B{{end}}`),
		},
	}

	tmpls, err := parsePageTemplates(mockFS, []string{"a.html", "b.html"})
	if err != nil {
		t.Fatalf("parsePageTemplates failed: %v", err)
	}

	var outA, outB bytes.Buffer
	if err := tmpls["a.html"].ExecuteTemplate(&outA, "layout", PageData{Mode: "vuln"}); err != nil {
		t.Fatalf("render a.html failed: %v", err)
	}
	if err := tmpls["b.html"].ExecuteTemplate(&outB, "layout", PageData{Mode: "secure"}); err != nil {
		t.Fatalf("render b.html failed: %v", err)
	}

	if outA.String() != "mode=vuln|PAGE_A" {
		t.Errorf("page a output = %q, want %q", outA.String(), "mode=vuln|PAGE_A")
	}
	if outB.String() != "mode=secure|PAGE_B" {
		t.Errorf("page b output = %q, want %q", outB.String(), "mode=secure|PAGE_B")
	}
}

func TestHandler_RejectsForeignHostHeader(t *testing.T) {
	srv := newTestServer(t, false)
	get := func(host string) int {
		req := httptest.NewRequest(http.MethodGet, "/health", nil)
		req.Host = host
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		return rec.Code
	}

	for _, host := range []string{"127.0.0.1:8080", "localhost:8080", "localhost", "[::1]:8080", "[::1]"} {
		if code := get(host); code != http.StatusOK {
			t.Errorf("Host %q: got %d, want 200", host, code)
		}
	}
	for _, host := range []string{"evil.example:8080", "127.0.0.1.evil.example", ""} {
		if code := get(host); code != http.StatusForbidden {
			t.Errorf("Host %q: got %d, want 403", host, code)
		}
	}

	srv.cfg.AllowNonLocalhost = true
	if code := get("lab.example"); code != http.StatusOK {
		t.Errorf("--allow-non-localhost: got %d, want 200", code)
	}
}

func TestBanner_SaysWhenNotLoopback(t *testing.T) {
	srv := newTestServer(t, true)
	const claim, warning = "Bound strictly to loopback", "Other computers can reach this lab"
	if body := getPage(srv.Routes(), "/").Body.String(); !strings.Contains(body, claim) || strings.Contains(body, warning) {
		t.Error("the default bind must be shown as loopback")
	}
	srv.cfg.Host, srv.cfg.AllowNonLocalhost = "0.0.0.0", true
	if body := getPage(srv.Routes(), "/").Body.String(); strings.Contains(body, claim) || !strings.Contains(body, warning) {
		t.Error("a non-loopback bind must not be shown as loopback")
	}
}
