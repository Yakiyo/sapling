package main

import (
	"bytes"
	"context"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Yakiyo/sapling/internal/config"
	"github.com/Yakiyo/sapling/internal/db"
	"github.com/Yakiyo/sapling/internal/web"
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

func TestRun_SQLCommand_AT1(t *testing.T) {
	noEnv := func(string) string { return "" }
	dbPath := filepath.Join(t.TempDir(), "sql.db")

	var stdout, stderr bytes.Buffer
	code := run(context.Background(), []string{"sql", "--db", dbPath, "SELECT * FROM credential WHERE Name='Alice';"}, noEnv, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("sapling sql failed with code %d: %s", code, stderr.String())
	}
	out := stdout.String()
	for _, want := range []string{"Alice", "EID5001", "20000", "(1 row(s))"} {
		if !strings.Contains(out, want) {
			t.Errorf("sapling sql output missing %q: %s", want, out)
		}
	}

	// Stacked query rejected with non-zero exit code.
	stdout.Reset()
	stderr.Reset()
	code = run(context.Background(), []string{"sql", "--db", dbPath, "SELECT 1; DROP TABLE credential;"}, noEnv, &stdout, &stderr)
	if code == 0 {
		t.Fatalf("expected non-zero exit code for stacked query in sapling sql")
	}
	if !strings.Contains(stderr.String(), "multi-statement") {
		t.Fatalf("expected multi-statement error, got %q", stderr.String())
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

	webSrv, err := web.NewServer(cfg, conn, version)
	if err != nil {
		t.Fatalf("web.NewServer failed: %v", err)
	}

	ln, err := net.Listen("tcp", cfg.Addr())
	if err != nil {
		t.Fatalf("listen failed: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var stdout bytes.Buffer
	srv := &http.Server{
		Handler:           webSrv.Routes(),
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
