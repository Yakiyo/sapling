package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Yakiyo/sapling/internal/config"
	"github.com/Yakiyo/sapling/internal/db"
)

func TestResolveCommand(t *testing.T) {
	cases := []struct {
		args    []string
		wantCmd string
		wantLen int
	}{
		{nil, "serve", 0},
		{[]string{}, "serve", 0},
		{[]string{"--port", "0"}, "serve", 2},
		{[]string{"serve", "--port", "9000"}, "serve", 2},
		{[]string{"seed"}, "seed", 0},
		{[]string{"reset"}, "reset", 0},
		{[]string{"sql", "SELECT 1"}, "sql", 1},
		{[]string{"version"}, "version", 0},
		{[]string{"-v"}, "version", 0},
		{[]string{"--version"}, "version", 0},
		{[]string{"-h"}, "help", 0},
		{[]string{"--help"}, "help", 0},
		{[]string{"help"}, "help", 0},
	}

	for _, tc := range cases {
		cmd, rest := resolveCommand(tc.args)
		if cmd != tc.wantCmd || len(rest) != tc.wantLen {
			t.Errorf("resolveCommand(%v) = (%q, len=%d), want (%q, len=%d)", tc.args, cmd, len(rest), tc.wantCmd, tc.wantLen)
		}
	}
}

func TestRun_CLIUnsafeHostAndSubcommands(t *testing.T) {
	noEnv := func(string) string { return "" }

	t.Run("host 0.0.0.0 exits non-zero", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := run(context.Background(), []string{"serve", "--host", "0.0.0.0"}, noEnv, &stdout, &stderr)
		if code == 0 {
			t.Fatal("expected non-zero exit code for --host 0.0.0.0")
		}
		if !strings.Contains(stderr.String(), "non-loopback") {
			t.Fatalf("expected non-loopback error, got %q", stderr.String())
		}
	})

	t.Run("leading unsafe flag defaults to serve and exits non-zero", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := run(context.Background(), []string{"--host", "0.0.0.0"}, noEnv, &stdout, &stderr)
		if code == 0 {
			t.Fatal("expected non-zero exit code for leading --host 0.0.0.0")
		}
	})

	t.Run("version command", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := run(context.Background(), []string{"version"}, noEnv, &stdout, &stderr)
		if code != 0 {
			t.Fatalf("expected exit 0, got %d (stderr: %s)", code, stderr.String())
		}
		if !strings.Contains(stdout.String(), "sapling") {
			t.Fatalf("expected version output to mention sapling, got %q", stdout.String())
		}
	})

	t.Run("help command", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := run(context.Background(), []string{"help"}, noEnv, &stdout, &stderr)
		if code != 0 {
			t.Fatalf("expected exit 0, got %d", code)
		}
		if !strings.Contains(stdout.String(), "serve") {
			t.Fatalf("expected help output to list serve, got %q", stdout.String())
		}
	})

	t.Run("unknown command exits 2", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := run(context.Background(), []string{"nope"}, noEnv, &stdout, &stderr)
		if code != 2 {
			t.Fatalf("expected exit 2, got %d", code)
		}
	})
}

func TestRun_SeedAndResetCommands(t *testing.T) {
	noEnv := func(string) string { return "" }
	dbPath := filepath.Join(t.TempDir(), "cli.db")

	var stdout, stderr bytes.Buffer
	if code := run(context.Background(), []string{"seed", "--db", dbPath}, noEnv, &stdout, &stderr); code != 0 {
		t.Fatalf("seed failed with code %d: %s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "Seeded 6") {
		t.Fatalf("expected 'Seeded 6' output, got %q", stdout.String())
	}

	// Second seed must be idempotent.
	stdout.Reset()
	stderr.Reset()
	if code := run(context.Background(), []string{"seed", "--db", dbPath}, noEnv, &stdout, &stderr); code != 0 {
		t.Fatalf("second seed failed with code %d: %s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "already seeded") {
		t.Fatalf("expected idempotent 'already seeded' output, got %q", stdout.String())
	}

	// Reset restores cleanly.
	stdout.Reset()
	stderr.Reset()
	if code := run(context.Background(), []string{"reset", "--db", dbPath}, noEnv, &stdout, &stderr); code != 0 {
		t.Fatalf("reset failed with code %d: %s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "Reset") {
		t.Fatalf("expected reset confirmation, got %q", stdout.String())
	}
}

func TestHealthEndpoint(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "health.db")
	conn, err := db.Open(dbPath)
	if err != nil {
		t.Fatalf("db.Open failed: %v", err)
	}
	defer func() { _ = conn.Close() }()
	if _, err := db.Seed(context.Background(), conn); err != nil {
		t.Fatalf("db.Seed failed: %v", err)
	}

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
			cfg := config.Default()
			cfg.SecureOnly = tc.secureOnly

			req := httptest.NewRequest(http.MethodGet, "/health", nil)
			rec := httptest.NewRecorder()
			newMux(cfg, conn).ServeHTTP(rec, req)

			if rec.Code != http.StatusOK {
				t.Fatalf("expected 200 OK, got %d", rec.Code)
			}
			if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
				t.Fatalf("expected application/json Content-Type, got %q", ct)
			}
			var got healthResponse
			if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
				t.Fatalf("failed to decode JSON: %v", err)
			}
			if got.Status != "ok" {
				t.Errorf("expected status ok, got %q", got.Status)
			}
			if !got.DBOK {
				t.Errorf("expected db_ok=true")
			}
			if got.EmployeeCount != 6 {
				t.Errorf("expected employee_count=6, got %d", got.EmployeeCount)
			}
			if got.VulnEnabled != tc.wantVuln {
				t.Errorf("expected vuln_enabled=%v, got %v", tc.wantVuln, got.VulnEnabled)
			}
		})
	}
}

func TestServe_HealthAndGracefulShutdown(t *testing.T) {
	cfg := config.Default()
	cfg.Port = 0
	cfg.DBPath = filepath.Join(t.TempDir(), "serve.db")

	conn, err := db.Open(cfg.DBPath)
	if err != nil {
		t.Fatalf("db.Open failed: %v", err)
	}
	defer func() { _ = conn.Close() }()
	if _, err := db.EnsureSeeded(context.Background(), conn); err != nil {
		t.Fatalf("db.EnsureSeeded failed: %v", err)
	}

	ln, err := net.Listen("tcp", cfg.Addr())
	if err != nil {
		t.Fatalf("listen failed: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var stdout bytes.Buffer
	srv := &http.Server{
		Handler:           newMux(cfg, conn),
		ReadHeaderTimeout: 5 * time.Second,
	}

	done := make(chan error, 1)
	go func() {
		done <- serve(ctx, ln, srv, cfg, &stdout)
	}()

	resp, err := http.Get("http://" + ln.Addr().String() + "/health")
	if err != nil {
		t.Fatalf("GET /health failed: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d", resp.StatusCode)
	}

	cancel()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("expected clean shutdown, got error: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for graceful shutdown")
	}
}
