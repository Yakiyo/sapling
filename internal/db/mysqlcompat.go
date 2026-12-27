package db

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// ErrStackedQuery is returned when a vulnerable-mode or SQL-console query
// contains more than one SQL statement separated by semicolons, reproducing
// PHP mysqli::query()'s single-statement restriction (SEED Task 2.3).
var ErrStackedQuery = errors.New("multi-statement (stacked) SQL execution is disabled (matching PHP mysqli::query() restriction)")

// commandEnd matches an optional semicolon and a trailing (rewritten) comment.
const commandEnd = `\s*;?\s*(?:--.*)?$`

var (
	showTablesRe    = regexp.MustCompile(`(?is)^\s*SHOW\s+(?:FULL\s+)?TABLES` + commandEnd)
	showDatabasesRe = regexp.MustCompile(`(?is)^\s*SHOW\s+(?:DATABASES|SCHEMAS)` + commandEnd)
	useRe           = regexp.MustCompile("(?is)^\\s*USE\\s+`?sqllab_users`?" + commandEnd)
	describeRe      = regexp.MustCompile("(?is)^\\s*(?:DESCRIBE|DESC|SHOW\\s+(?:FULL\\s+)?COLUMNS\\s+(?:FROM|IN))\\s+`?([A-Za-z_][A-Za-z0-9_]*)`?" + commandEnd)
)

// PrepareVulnQuery enforces single-statement execution and rewrites MySQL `#`
// comments and `||` / `&&` operators to their SQLite equivalents. It returns
// one note per kind of rewrite for display in the Query Inspector.
//
// This function MUST only be invoked by internal/vuln and the /sql console —
// never by internal/secure.
func PrepareVulnQuery(sqlText string) (prepared string, notes []string, err error) {
	if err := RejectStackedStatements(sqlText); err != nil {
		return "", nil, err
	}
	prepared, changed := RewriteComments(sqlText)
	if changed {
		notes = append(notes, "Rewrote MySQL '#' line comment to SQLite '--' comment.")
	}
	prepared, changed = RewriteOperators(prepared)
	if changed {
		notes = append(notes, "Rewrote MySQL '||' / '&&' to OR / AND.")
	}
	return prepared, notes, nil
}

// RewriteOperators replaces `||` with OR and `&&` with AND outside quotes and
// comments. SQLite reads `||` as string concatenation, whereas MySQL 8.0 treats
// it as a logical OR by default. Run it after RewriteComments.
func RewriteOperators(sqlText string) (rewritten string, changed bool) {
	var b strings.Builder
	n := len(sqlText)
	for i := 0; i < n; {
		end := i + 1
		pair := ""
		if i+1 < n {
			pair = sqlText[i : i+2]
		}
		switch {
		case sqlText[i] == '\'' || sqlText[i] == '"' || sqlText[i] == '`':
			end = scanQuoted(sqlText, i, sqlText[i])
		case pair == "--":
			end = scanLineComment(sqlText, i)
		case pair == "/*":
			end = scanBlockComment(sqlText, i)
		case pair == "||", pair == "&&":
			if pair == "||" {
				b.WriteString(" OR ")
			} else {
				b.WriteString(" AND ")
			}
			changed = true
			i += 2
			continue
		}
		b.WriteString(sqlText[i:end])
		i = end
	}
	return b.String(), changed
}

// RewriteComments performs a quote- and comment-aware rewrite of MySQL `#`
// line comment tokens to SQLite `--` line comments.
//
// Characters inside single quotes ('...'), double quotes ("..."), backticks
// (`...`), existing `--` line comments, and `/* ... */` block comments are
// preserved verbatim (including SQL-standard doubled escapes such as ”).
func RewriteComments(sqlText string) (rewritten string, changed bool) {
	var b strings.Builder
	b.Grow(len(sqlText) + 4)

	n := len(sqlText)
	for i := 0; i < n; {
		ch := sqlText[i]

		switch ch {
		case '\'', '"', '`':
			end := scanQuoted(sqlText, i, ch)
			b.WriteString(sqlText[i:end])
			i = end
		case '-':
			if i+1 < n && sqlText[i+1] == '-' {
				end := scanLineComment(sqlText, i)
				b.WriteString(sqlText[i:end])
				i = end
				continue
			}
			b.WriteByte(ch)
			i++
		case '/':
			if i+1 < n && sqlText[i+1] == '*' {
				end := scanBlockComment(sqlText, i)
				b.WriteString(sqlText[i:end])
				i = end
				continue
			}
			b.WriteByte(ch)
			i++
		case '#':
			b.WriteString("--")
			changed = true
			i++
		default:
			b.WriteByte(ch)
			i++
		}
	}

	return b.String(), changed
}

// RejectStackedStatements returns ErrStackedQuery if sqlText contains more than
// one non-empty SQL statement separated by a semicolon outside quotes and
// comments (including MySQL `#` line comments, `--` line comments, and
// `/* ... */` block comments).
//
// A trailing semicolon followed only by whitespace or comments is permitted.
func RejectStackedStatements(sqlText string) error {
	stmts := 0
	hasToken := false

	n := len(sqlText)
	for i := 0; i < n; {
		ch := sqlText[i]

		switch {
		case ch == '\'' || ch == '"' || ch == '`':
			hasToken = true
			i = scanQuoted(sqlText, i, ch)
		case ch == '-' && i+1 < n && sqlText[i+1] == '-':
			i = scanLineComment(sqlText, i)
		case ch == '#':
			i = scanLineComment(sqlText, i)
		case ch == '/' && i+1 < n && sqlText[i+1] == '*':
			i = scanBlockComment(sqlText, i)
		case ch == ';':
			if hasToken {
				stmts++
				hasToken = false
			}
			i++
		case isASCIIWhitespace(ch):
			i++
		default:
			hasToken = true
			i++
		}

		if stmts > 1 || (stmts == 1 && hasToken) {
			return fmt.Errorf("%w: only a single SQL statement is allowed per query", ErrStackedQuery)
		}
	}

	return nil
}

// CountPlaceholders returns the number of `?` parameters in sqlText, ignoring
// question marks inside quotes and comments.
func CountPlaceholders(sqlText string) int {
	count := 0
	for i := 0; i < len(sqlText); {
		rest := sqlText[i:]
		switch {
		case rest[0] == '\'' || rest[0] == '"' || rest[0] == '`':
			i = scanQuoted(sqlText, i, rest[0])
		case rest[0] == '#' || strings.HasPrefix(rest, "--"):
			i = scanLineComment(sqlText, i)
		case strings.HasPrefix(rest, "/*"):
			i = scanBlockComment(sqlText, i)
		default:
			if rest[0] == '?' {
				count++
			}
			i++
		}
	}
	return count
}

// TranslateMySQLCommand translates MySQL exploratory commands commonly used in
// SEED Task 1 (USE, SHOW DATABASES/TABLES/COLUMNS, DESCRIBE) into SQLite queries.
func TranslateMySQLCommand(sqlText string) (translated string, didTranslate bool) {
	if showTablesRe.MatchString(sqlText) {
		return "SELECT name AS Tables_in_sapling FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name;", true
	}
	if showDatabasesRe.MatchString(sqlText) {
		return "SELECT 'sqllab_users' AS \"Database\";", true
	}
	if useRe.MatchString(sqlText) {
		return "SELECT 'Database changed' AS Result;", true
	}
	if m := describeRe.FindStringSubmatch(sqlText); m != nil {
		return fmt.Sprintf(`PRAGMA table_info("%s");`, m[1]), true
	}
	return sqlText, false
}

// scanQuoted advances past a quoted literal or identifier starting at start
// with delimiter quote, respecting SQL-standard doubled escapes (e.g., ”).
func scanQuoted(s string, start int, quote byte) int {
	n := len(s)
	for i := start + 1; i < n; i++ {
		if s[i] == quote {
			if i+1 < n && s[i+1] == quote {
				i++ // skip escaped doubled quote
				continue
			}
			return i + 1
		}
	}
	return n
}

// scanLineComment advances to the end of the line (or EOF), keeping '\n' as
// the next character to process if present.
func scanLineComment(s string, start int) int {
	n := len(s)
	for i := start; i < n; i++ {
		if s[i] == '\n' {
			return i
		}
	}
	return n
}

// scanBlockComment advances past a closing "*/" (or EOF if unclosed).
func scanBlockComment(s string, start int) int {
	n := len(s)
	for i := start + 2; i+1 < n; i++ {
		if s[i] == '*' && s[i+1] == '/' {
			return i + 2
		}
	}
	return n
}

func isASCIIWhitespace(b byte) bool {
	return b == ' ' || b == '\t' || b == '\n' || b == '\r' || b == '\f' || b == '\v'
}
