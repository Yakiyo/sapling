package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Yakiyo/sapling/internal/config"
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
			cfg := config.Default()
			cfg.SecureOnly = tc.secureOnly

			req := httptest.NewRequest(http.MethodGet, "/health", nil)
			rec := httptest.NewRecorder()
			newMux(cfg).ServeHTTP(rec, req)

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
			if got.VulnEnabled != tc.wantVuln {
				t.Errorf("expected vuln_enabled=%v, got %v", tc.wantVuln, got.VulnEnabled)
			}
		})
	}
}

func TestServe_HealthAndGracefulShutdown(t *testing.T) {
	cfg := config.Default()
	cfg.Port = 0

	ln, err := net.Listen("tcp", cfg.Addr())
	if err != nil {
		t.Fatalf("listen failed: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var stdout bytes.Buffer
	srv := &http.Server{
		Handler:           newMux(cfg),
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
