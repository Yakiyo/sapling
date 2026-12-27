// INTENTIONALLY VULNERABLE CODE — FOR LOCAL EDUCATIONAL USE ONLY.
package vuln

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"

	"github.com/Yakiyo/sapling/internal/db"
	"github.com/Yakiyo/sapling/internal/model"
)

// ErrEmptyQuery is returned when the user submits a blank SQL statement.
var ErrEmptyQuery = errors.New("please enter a SQL query")

// ConsoleResult holds the flexible tabular or write result from the built-in
// SQL console (sapling sql CLI & /sql Web UI for SEED Task 1).
type ConsoleResult struct {
	Columns      []string
	Rows         [][]string
	RowsAffected int64
	HasRows      bool
	Trace        *model.QueryTrace
}

// ExecuteConsoleQuery runs a single SQL statement through MySQL-to-SQLite
// command translation (SHOW TABLES, DESCRIBE), stacked-query rejection, and
// quote-aware `#` -> `--` comment rewriting.
func ExecuteConsoleQuery(ctx context.Context, conn *sql.DB, rawQuery string) (ConsoleResult, error) {
	trimmed := strings.TrimSpace(rawQuery)
	trace := model.NewQueryTrace(model.TraceModeConsole, "SQL Console", trimmed)
	if trimmed == "" {
		trace.Error = ErrEmptyQuery.Error()
		return ConsoleResult{Trace: trace}, ErrEmptyQuery
	}

	// Enforce single-statement rule BEFORE command translation or comment rewrite.
	prepared, rewroteComments, err := db.PrepareVulnQuery(trimmed)
	if err != nil {
		trace.Blocked = true
		trace.Error = err.Error()
		return ConsoleResult{Trace: trace}, err
	}
	if rewroteComments {
		trace.AddCompatNote("Rewrote MySQL '#' line comment to SQLite '--' comment.")
	}

	translated, didTranslate := db.TranslateMySQLCommand(prepared)
	if didTranslate {
		trace.AddCompatNote("Translated MySQL exploratory command to equivalent SQLite query.")
		prepared = translated
	}
	trace.ExecutedSQL = prepared

	// Dispatch row-returning queries via QueryContext and write/DDL via ExecContext.
	if returnsRows(prepared) {
		rows, err := conn.QueryContext(ctx, prepared)
		if err != nil {
			trace.Error = err.Error()
			return ConsoleResult{Trace: trace}, err
		}
		defer func() { _ = rows.Close() }()

		cols, err := rows.Columns()
		if err != nil {
			trace.Error = err.Error()
			return ConsoleResult{Trace: trace}, err
		}

		var outRows [][]string
		for rows.Next() {
			vals := make([]any, len(cols))
			ptrs := make([]any, len(cols))
			for i := range vals {
				ptrs[i] = &vals[i]
			}
			if err := rows.Scan(ptrs...); err != nil {
				trace.Error = err.Error()
				return ConsoleResult{Trace: trace}, err
			}
			rowStrs := make([]string, len(cols))
			for i, v := range vals {
				rowStrs[i] = formatSQLValue(v)
			}
			outRows = append(outRows, rowStrs)
		}
		if err := rows.Err(); err != nil {
			trace.Error = err.Error()
			return ConsoleResult{Trace: trace}, err
		}

		trace.RowCount = len(outRows)
		return ConsoleResult{
			Columns: cols,
			Rows:    outRows,
			HasRows: true,
			Trace:   trace,
		}, nil
	}

	res, err := conn.ExecContext(ctx, prepared)
	if err != nil {
		trace.Error = err.Error()
		return ConsoleResult{Trace: trace}, err
	}
	affected, _ := res.RowsAffected()
	trace.RowsAffected = affected
	return ConsoleResult{
		RowsAffected: affected,
		HasRows:      false,
		Trace:        trace,
	}, nil
}

func returnsRows(q string) bool {
	s := strings.TrimSpace(q)
	// Strip leading SQL line/block comments before inspecting the first keyword.
	for {
		switch {
		case strings.HasPrefix(s, "--"):
			if idx := strings.IndexByte(s, '\n'); idx >= 0 {
				s = strings.TrimSpace(s[idx+1:])
				continue
			}
			return false
		case strings.HasPrefix(s, "/*"):
			if idx := strings.Index(s, "*/"); idx >= 0 {
				s = strings.TrimSpace(s[idx+2:])
				continue
			}
			return false
		}
		break
	}
	upper := strings.ToUpper(s)
	for _, kw := range []string{"SELECT", "PRAGMA", "WITH", "EXPLAIN", "VALUES"} {
		if strings.HasPrefix(upper, kw) {
			if len(upper) == len(kw) || isSep(upper[len(kw)]) {
				return true
			}
		}
	}
	return false
}

func isSep(b byte) bool {
	return b == ' ' || b == '\t' || b == '\n' || b == '\r' || b == '(' || b == ';'
}

func formatSQLValue(v any) string {
	switch val := v.(type) {
	case nil:
		return "NULL"
	case []byte:
		return string(val)
	case string:
		return val
	default:
		return fmt.Sprint(val)
	}
}
