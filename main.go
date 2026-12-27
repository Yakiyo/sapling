package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"slices"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/Yakiyo/sapling/internal/config"
	"github.com/Yakiyo/sapling/internal/db"
	"github.com/Yakiyo/sapling/internal/vuln"
	"github.com/Yakiyo/sapling/internal/web"
)

var (
	version = "0.1.0-dev"
	commit  = "none"
	date    = "unknown"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	os.Exit(run(ctx, os.Args[1:], os.Getenv, os.Stdout, os.Stderr))
}

func run(ctx context.Context, args []string, getenv func(string) string, stdout, stderr io.Writer) int {
	cmd, cmdArgs := resolveCommand(args)

	switch cmd {
	case "serve":
		return runServe(ctx, cmdArgs, getenv, stdout, stderr)
	case "seed":
		return runSeed(ctx, cmdArgs, getenv, stdout, stderr)
	case "reset":
		return runReset(ctx, cmdArgs, getenv, stdout, stderr)
	case "sql":
		return runSQL(ctx, cmdArgs, getenv, os.Stdin, stdout, stderr)
	case "version":
		printVersion(stdout)
		return 0
	case "help":
		printUsage(stdout)
		return 0
	default:
		fmt.Fprintf(stderr, "error: unknown command %q\n\n", cmd)
		printUsage(stderr)
		return 2
	}
}

// resolveCommand defaults to "serve" when invoked with no arguments (e.g.,
// double-clicking sapling.exe on Windows) or directly with server flags.
func resolveCommand(args []string) (cmd string, cmdArgs []string) {
	if len(args) == 0 {
		return "serve", nil
	}
	first := args[0]
	if first == "-h" || first == "--help" {
		return "help", nil
	}
	if first == "-v" || first == "--version" {
		return "version", nil
	}
	if strings.HasPrefix(first, "-") {
		return "serve", args
	}
	return first, args[1:]
}

func runServe(ctx context.Context, args []string, getenv func(string) string, stdout, stderr io.Writer) int {
	cfg, err := config.Load("sapling serve", args, getenv, stderr)
	if errors.Is(err, flag.ErrHelp) {
		return 0
	}
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 2
	}

	conn, err := db.Open(cfg.DBPath)
	if err != nil {
		fmt.Fprintf(stderr, "error: failed to open database: %v\n", err)
		return 1
	}
	defer func() { _ = conn.Close() }()

	seeded, err := db.EnsureSeeded(ctx, conn)
	if err != nil {
		fmt.Fprintf(stderr, "error: failed to seed database: %v (run \"sapling reset\" to rebuild it)\n", err)
		return 1
	}
	if seeded {
		fmt.Fprintf(stdout, "Initialized and seeded baseline SEED fixtures into %s\n", cfg.DBPath)
	}
	if db.FixturesOutdated(ctx, conn) {
		fmt.Fprintln(stdout, "NOTE: this database holds older employee records. Run \"sapling reset\" to load the current SEED data.")
	}

	ln, err := net.Listen("tcp", cfg.Addr())
	if err != nil {
		fmt.Fprintf(stderr, "error: failed to listen on %s: %v\n", cfg.Addr(), err)
		return 1
	}

	defer func() { _ = ln.Close() }()
	if addr, ok := ln.Addr().(*net.TCPAddr); ok {
		cfg.Port = addr.Port // the real port when --port 0 was requested
	}

	webSrv, err := web.NewServer(cfg, conn, version)
	if err != nil {
		fmt.Fprintf(stderr, "error: failed to initialize web server: %v\n", err)
		return 1
	}
	srv := &http.Server{
		Handler:           webSrv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	if err := serve(ctx, ln, srv, cfg, stdout); err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	return 0
}

func runSeed(ctx context.Context, args []string, getenv func(string) string, stdout, stderr io.Writer) int {
	dbPath, err := loadDBPath("sapling seed", args, getenv, stderr)
	if errors.Is(err, flag.ErrHelp) {
		return 0
	}
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 2
	}
	conn, err := db.Open(dbPath)
	if err != nil {
		fmt.Fprintf(stderr, "error: failed to open database: %v\n", err)
		return 1
	}
	defer func() { _ = conn.Close() }()

	inserted, err := db.Seed(ctx, conn)
	if err != nil {
		fmt.Fprintf(stderr, "error: failed to seed database: %v\n", err)
		return 1
	}
	if inserted == 0 {
		fmt.Fprintf(stdout, "Database %s already seeded (0 rows inserted)\n", dbPath)
	} else {
		fmt.Fprintf(stdout, "Seeded %d baseline employee record(s) into %s\n", inserted, dbPath)
	}
	return 0
}

func runReset(ctx context.Context, args []string, getenv func(string) string, stdout, stderr io.Writer) int {
	dbPath, err := loadDBPath("sapling reset", args, getenv, stderr)
	if errors.Is(err, flag.ErrHelp) {
		return 0
	}
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 2
	}
	conn, err := db.Open(dbPath)
	if err != nil {
		fmt.Fprintf(stderr, "error: failed to open database: %v\n", err)
		return 1
	}
	defer func() { _ = conn.Close() }()

	if err := db.Reset(ctx, conn); err != nil {
		fmt.Fprintf(stderr, "error: failed to reset database: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "Reset %s to the 6 canonical SEED Labs employee fixtures\n", dbPath)
	return 0
}

func runSQL(ctx context.Context, args []string, getenv func(string) string, stdin io.Reader, stdout, stderr io.Writer) int {
	dbPath := config.DefaultDBPath
	if getenv != nil {
		if v := strings.TrimSpace(getenv("SAPLING_DB")); v != "" {
			dbPath = v
		}
	}
	fs := flag.NewFlagSet("sapling sql", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&dbPath, "db", dbPath, "Path to SQLite database file")
	words, err := parseSQLArgs(fs, args)
	if errors.Is(err, flag.ErrHelp) {
		return 0
	}
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 2
	}

	query := strings.TrimSpace(strings.Join(words, " "))
	if query == "" && stdin != nil {
		raw, err := io.ReadAll(stdin)
		if err != nil {
			fmt.Fprintf(stderr, "error: reading stdin: %v\n", err)
			return 1
		}
		query = strings.TrimSpace(string(raw))
	}
	if query == "" {
		fmt.Fprintln(stderr, "error: usage: sapling sql [--db path] \"SELECT * FROM credential WHERE Name='Alice';\"")
		return 2
	}

	conn, err := db.Open(dbPath)
	if err != nil {
		fmt.Fprintf(stderr, "error: failed to open database: %v\n", err)
		return 1
	}
	defer func() { _ = conn.Close() }()

	if _, err := db.EnsureSeeded(ctx, conn); err != nil {
		fmt.Fprintf(stderr, "error: failed to initialize database: %v\n", err)
		return 1
	}

	res, err := vuln.ExecuteConsoleQuery(ctx, conn, query)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}

	if res.HasRows {
		tw := tabwriter.NewWriter(stdout, 0, 2, 2, ' ', 0)
		_, _ = fmt.Fprintln(tw, strings.Join(res.Columns, "\t"))
		for _, row := range res.Rows {
			_, _ = fmt.Fprintln(tw, strings.Join(row, "\t"))
		}
		_ = tw.Flush()
		fmt.Fprintf(stdout, "(%d row(s))\n", len(res.Rows))
		if res.Truncated {
			fmt.Fprintln(stdout, "(limit reached; more rows exist)")
		}
		return 0
	}

	fmt.Fprintf(stdout, "OK (%d row(s) affected)\n", res.RowsAffected)
	return 0
}

// parseSQLArgs parses flags and returns the words of the query. The flag package
// stops at the first non-flag argument, so --db after the query is handled here;
// anything else is kept because SQL itself may contain words such as "-1".
func parseSQLArgs(fs *flag.FlagSet, args []string) ([]string, error) {
	var words []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		args = fs.Args()
		i := slices.IndexFunc(args, func(a string) bool {
			name, _, _ := strings.Cut(a, "=")
			return name == "--db" || name == "-db"
		})
		if i < 0 {
			return append(words, args...), nil
		}
		words = append(words, args[:i]...)
		args = args[i:]
	}
}

func loadDBPath(name string, args []string, getenv func(string) string, stderr io.Writer) (string, error) {
	dbPath := config.DefaultDBPath
	if getenv != nil {
		if v := strings.TrimSpace(getenv("SAPLING_DB")); v != "" {
			dbPath = v
		}
	}
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	if stderr != nil {
		fs.SetOutput(stderr)
	}
	fs.StringVar(&dbPath, "db", dbPath, "Path to SQLite database file")
	if err := fs.Parse(args); err != nil {
		return "", err
	}
	if fs.NArg() > 0 {
		return "", fmt.Errorf("unexpected positional arguments: %s", strings.Join(fs.Args(), " "))
	}
	if strings.TrimSpace(dbPath) == "" {
		return "", errors.New("database path must not be empty")
	}
	return dbPath, nil
}

func serve(ctx context.Context, ln net.Listener, srv *http.Server, cfg config.Config, stdout io.Writer) error {
	mode := "vulnerable + secure (educational)"
	if cfg.SecureOnly {
		mode = "secure-only"
	}
	fmt.Fprintf(stdout, "Sapling %s listening on http://%s (mode: %s, db: %s)\n", version, ln.Addr().String(), mode, cfg.DBPath)
	if cfg.VulnEnabled() && !config.IsLoopbackHost(cfg.Host) {
		fmt.Fprintf(stdout, "WARNING: vulnerable mode is bound to non-loopback host %q — do NOT expose to untrusted networks!\n", cfg.Host)
	}

	errCh := make(chan error, 1)
	go func() {
		err := srv.Serve(ln)
		if errors.Is(err, http.ErrServerClosed) {
			err = nil
		}
		errCh <- err
	}()

	select {
	case err := <-errCh:
		return err
	case <-ctx.Done():
		fmt.Fprintln(stdout, "Shutting down gracefully...")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := srv.Shutdown(shutdownCtx); err != nil {
			return fmt.Errorf("graceful shutdown failed: %w", err)
		}
		return <-errCh
	}
}

func printVersion(w io.Writer) {
	if commit != "none" || date != "unknown" {
		fmt.Fprintf(w, "sapling %s (commit %s, built %s)\n", version, commit, date)
		return
	}
	fmt.Fprintf(w, "sapling %s\n", version)
}

func printUsage(w io.Writer) {
	fmt.Fprintln(w, `Sapling — Self-contained SQL Injection Learning Platform (SEED Labs compatible)

Usage:
  sapling [command] [flags]

Commands:
  serve     Start the local HTTP server (default when no command is given)
  seed      Initialize and seed the SQLite database (idempotent)
  reset     Reset the SQLite database to the 6 baseline SEED fixtures
  sql       Run a SQL query with MySQL compatibility (Task 1)
  version   Print version information
  help      Show this help message

Serve Flags:
  --host string            Host/interface to bind (default "127.0.0.1")
  --port int               TCP port to listen on; 0 picks an ephemeral port (default 8080)
  --db string              Path to SQLite database file (default "./data/sapling.db")
  --secure-only            Disable /unsafe_*.php, /vuln/*, and /sql endpoints
  --allow-non-localhost    Allow binding to non-loopback hosts (unsafe)

Environment Variables:
  SAPLING_HOST, SAPLING_PORT, SAPLING_DB, SAPLING_SECURE_ONLY, SAPLING_ALLOW_NON_LOCALHOST`)
}
