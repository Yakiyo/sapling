package db

import (
	"context"
	"crypto/sha1"
	"database/sql"
	"database/sql/driver"
	_ "embed"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"modernc.org/sqlite"
)

//go:embed schema.sql
var schemaSQL string

var (
	registerSHA1Once sync.Once
	registerSHA1Err  error
)

// SHA1Hex returns the 40-character lowercase hexadecimal SHA-1 digest of s.
func SHA1Hex(s string) string {
	sum := sha1.Sum([]byte(s))
	return hex.EncodeToString(sum[:])
}

func registerSHA1() error {
	registerSHA1Once.Do(func() {
		registerSHA1Err = sqlite.RegisterDeterministicScalarFunction(
			"SHA1",
			1,
			func(_ *sqlite.FunctionContext, args []driver.Value) (driver.Value, error) {
				if len(args) != 1 {
					return nil, errors.New("SHA1 requires exactly 1 argument")
				}
				if args[0] == nil {
					return nil, nil
				}
				var data []byte
				switch v := args[0].(type) {
				case string:
					data = []byte(v)
				case []byte:
					data = v
				default:
					data = []byte(fmt.Sprint(v))
				}
				sum := sha1.Sum(data)
				return hex.EncodeToString(sum[:]), nil
			},
		)
	})
	return registerSHA1Err
}

// Open opens (or creates) a SQLite database at path, registers the deterministic
// SHA1() scalar function, enables WAL mode and busy_timeout, and initializes
// the schema.
func Open(path string) (*sql.DB, error) {
	if err := registerSHA1(); err != nil {
		return nil, fmt.Errorf("register SHA1() UDF: %w", err)
	}

	if path != ":memory:" && !strings.HasPrefix(path, "file:") {
		dir := filepath.Dir(path)
		if dir != "." && dir != "" {
			if err := os.MkdirAll(dir, 0o755); err != nil {
				return nil, fmt.Errorf("create database directory %q: %w", dir, err)
			}
		}
	}

	conn, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, fmt.Errorf("open sqlite %q: %w", path, err)
	}

	// Single connection keeps :memory: databases coherent and prevents SQLITE_BUSY
	// write contention in local single-student lab usage.
	conn.SetMaxOpenConns(1)

	ctx := context.Background()
	pragmas := []string{
		"PRAGMA journal_mode=WAL;",
		"PRAGMA busy_timeout=5000;",
		"PRAGMA foreign_keys=ON;",
	}
	for _, p := range pragmas {
		if _, err := conn.ExecContext(ctx, p); err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("apply %s: %w", p, err)
		}
	}

	if err := InitSchema(ctx, conn); err != nil {
		_ = conn.Close()
		return nil, err
	}

	if err := conn.PingContext(ctx); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("ping sqlite: %w", err)
	}

	return conn, nil
}

// InitSchema ensures the credential and lab_meta tables exist.
func InitSchema(ctx context.Context, conn *sql.DB) error {
	if _, err := conn.ExecContext(ctx, schemaSQL); err != nil {
		return fmt.Errorf("initialize schema: %w", err)
	}
	return nil
}

// Health checks database connectivity and returns the current employee count.
func Health(ctx context.Context, conn *sql.DB) (dbOK bool, employeeCount int) {
	if conn == nil {
		return false, 0
	}
	if err := conn.PingContext(ctx); err != nil {
		return false, 0
	}
	if err := conn.QueryRowContext(ctx, "SELECT COUNT(*) FROM credential").Scan(&employeeCount); err != nil {
		return false, 0
	}
	return true, employeeCount
}

// SQLiteVersion returns the embedded SQLite engine version (expected 3.49.1 for
// modernc.org/sqlite v1.37.0).
func SQLiteVersion(ctx context.Context, conn *sql.DB) (string, error) {
	var v string
	if err := conn.QueryRowContext(ctx, "SELECT sqlite_version()").Scan(&v); err != nil {
		return "", err
	}
	return v, nil
}
