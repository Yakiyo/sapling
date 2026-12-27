// INTENTIONALLY VULNERABLE CODE — FOR LOCAL EDUCATIONAL USE ONLY.
package vuln

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"regexp"
	"slices"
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
	Truncated    bool // more than maxConsoleRows rows were available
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
	prepared, notes, err := db.PrepareVulnQuery(trimmed)
	if err != nil {
		trace.Blocked = true
		trace.Error = err.Error()
		return ConsoleResult{Trace: trace}, err
	}
	trace.CompatibilityNotes = notes

	translated, didTranslate := db.TranslateMySQLCommand(prepared)
	if didTranslate {
		trace.AddCompatNote("Translated MySQL exploratory command to equivalent SQLite query.")
		prepared = translated
	}
	trace.ExecutedSQL = prepared

	if err := checkConsoleStatement(prepared); err != nil {
		trace.Blocked = true
		trace.Error = err.Error()
		return ConsoleResult{Trace: trace}, err
	}

	ctx, cancel := withQueryTimeout(ctx)
	defer cancel()

	// Dispatch row-returning queries via QueryContext and write/DDL via ExecContext.
	if returnsRows(prepared) {
		rows, err := conn.QueryContext(ctx, prepared)
		if err != nil {
			err = queryErr(ctx, err)
			trace.Error = err.Error()
			return ConsoleResult{Trace: trace}, err
		}
		defer func() { _ = rows.Close() }()

		cols, err := rows.Columns()
		if err != nil {
			err = queryErr(ctx, err)
			trace.Error = err.Error()
			return ConsoleResult{Trace: trace}, err
		}

		var outRows [][]string
		truncated := false
		for rows.Next() {
			if len(outRows) == maxConsoleRows {
				truncated = true
				break
			}
			vals := make([]any, len(cols))
			ptrs := make([]any, len(cols))
			for i := range vals {
				ptrs[i] = &vals[i]
			}
			if err := rows.Scan(ptrs...); err != nil {
				err = queryErr(ctx, err)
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
			err = queryErr(ctx, err)
			trace.Error = err.Error()
			return ConsoleResult{Trace: trace}, err
		}

		if !strings.Contains(strings.ToLower(trimmed), strings.ToLower(internalColumn)) {
			var hidden bool
			cols, outRows, hidden = hideInternalColumn(cols, outRows, didTranslate)
			if hidden {
				trace.AddCompatNote("Hid " + internalColumn + ", a Sapling-only column for Secure Mode that the SEED table does not have.")
			}
		}

		trace.RowCount = len(outRows)
		return ConsoleResult{
			Columns:   cols,
			Rows:      outRows,
			HasRows:   true,
			Truncated: truncated,
			Trace:     trace,
		}, nil
	}

	res, err := conn.ExecContext(ctx, prepared)
	if err != nil {
		err = queryErr(ctx, err)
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

// ErrConsoleStatement is returned for statements that reach outside the lab
// database or would leave the shared connection in an unusable state.
var ErrConsoleStatement = errors.New("this statement is disabled in the SQL console")

var inspectPragmaRe = regexp.MustCompile(`(?i)^PRAGMA\s+(?:table_info|table_xinfo|table_list|index_list|index_info|foreign_key_list)\s*(?:\(|;|$)`)

// checkConsoleStatement blocks file access (ATTACH, VACUUM INTO), transaction
// control, and PRAGMAs other than schema inspection. SELECT, INSERT, UPDATE,
// DELETE, and DDL stay available because a lab reset can undo them.
func checkConsoleStatement(q string) error {
	stmt := skipLeadingTrivia(q)
	switch kw := leadingKeyword(stmt); kw {
	case "ATTACH", "DETACH", "VACUUM",
		"BEGIN", "COMMIT", "END", "ROLLBACK", "SAVEPOINT", "RELEASE":
		return fmt.Errorf("%w: %s", ErrConsoleStatement, kw)
	case "PRAGMA":
		if !inspectPragmaRe.MatchString(stmt) {
			return fmt.Errorf("%w: only schema PRAGMAs such as table_info are allowed", ErrConsoleStatement)
		}
	}
	return nil
}

// internalColumn exists only for Secure Mode and is not part of the SEED table.
const internalColumn = "PasswordBcrypt"

// hideInternalColumn removes internalColumn from SELECT * results and, for
// translated commands such as DESCRIBE, the row that lists it.
func hideInternalColumn(cols []string, rows [][]string, isSchemaListing bool) ([]string, [][]string, bool) {
	if isSchemaListing {
		kept := slices.DeleteFunc(rows, func(row []string) bool {
			return slices.Contains(row, internalColumn)
		})
		return cols, kept, len(kept) != len(rows)
	}
	i := slices.Index(cols, internalColumn)
	if i < 0 {
		return cols, rows, false
	}
	for r := range rows {
		rows[r] = slices.Delete(rows[r], i, i+1)
	}
	return slices.Delete(cols, i, i+1), rows, true
}

func returnsRows(q string) bool {
	switch leadingKeyword(skipLeadingTrivia(q)) {
	case "SELECT", "PRAGMA", "WITH", "EXPLAIN", "VALUES":
		return true
	}
	return false
}

// skipLeadingTrivia drops everything SQLite ignores before a statement:
// whitespace, byte order marks, empty statements, and comments.
func skipLeadingTrivia(s string) string {
	for {
		s = strings.TrimLeft(s, " \t\n\f\r;\ufeff")
		var end string
		switch {
		case strings.HasPrefix(s, "--"):
			end = "\n"
		case strings.HasPrefix(s, "/*"):
			end = "*/"
		default:
			return s
		}
		_, rest, found := strings.Cut(s[2:], end)
		if !found {
			return ""
		}
		s = rest
	}
}

func leadingKeyword(s string) string {
	end := strings.IndexFunc(s, func(r rune) bool {
		return (r < 'a' || r > 'z') && (r < 'A' || r > 'Z')
	})
	if end < 0 {
		end = len(s)
	}
	return strings.ToUpper(s[:end])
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
