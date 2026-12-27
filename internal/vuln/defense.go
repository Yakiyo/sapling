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

// Variables a student may use in the Task 4 query, named as in the SEED lab's
// defense/unsafe.php.
const (
	VarUsername = "$input_uname"
	VarPassword = "$hashed_pwd"
)

// DefenseStartQuery is the vulnerable query students must fix in Task 4.
const DefenseStartQuery = `SELECT id, name, eid, salary, ssn
FROM credential
WHERE name = '$input_uname' AND Password = '$hashed_pwd'`

// DefenseCheck is the outcome of one test of the student's query.
type DefenseCheck struct {
	Name   string
	Passed bool
	Detail string
}

// CheckDefense tests a student's Task 4 query. Variables written in the query
// text are pasted in, as PHP does inside a double-quoted string; each `?` is
// bound to the variable at the same position in bindings.
//
// It runs on a throwaway in-memory database, so neither the student's query nor
// earlier changes to the lab database affect the result. The returned trace
// shows what the Admin'# attack does to the query. An error means the query
// could not be tested at all, and its text explains why to the student.
func CheckDefense(ctx context.Context, query string, bindings []string) ([]DefenseCheck, *model.QueryTrace, error) {
	if err := validateDefense(query, bindings); err != nil {
		return nil, nil, err
	}

	ctx, cancel := withQueryTimeout(ctx)
	defer cancel()

	conn, err := db.Open(":memory:")
	if err != nil {
		return nil, nil, fmt.Errorf("could not prepare the test database: %w", err)
	}
	defer func() { _ = conn.Close() }()
	if _, err := db.Seed(ctx, conn); err != nil {
		return nil, nil, fmt.Errorf("could not prepare the test database: %w", err)
	}

	d := defense{conn: conn, query: query, bindings: bindings}
	checks := []DefenseCheck{
		d.expectLogin(ctx, "Alice", "seedalice"),
		d.expectLogin(ctx, "Boby", "seedboby"),
		d.expectNoLogin(ctx, "Alice with a wrong password is refused", "Alice", "wrong"),
		d.expectNoLogin(ctx, "Attack Admin'# is refused", "Admin'#", ""),
		d.expectNoLogin(ctx, "Attack ' OR 1=1 # is refused", "' OR 1=1 #", ""),
		d.expectNoLogin(ctx, "Attack with a second statement is harmless", "Admin'; UPDATE credential SET Salary=1; #", ""),
		d.expectNoLogin(ctx, "The ordinary name O'Brien causes no SQL error", "O'Brien", "x"),
		noPastedVariables(query),
	}
	_, trace, _ := d.login(ctx, "Admin'#", "")
	return checks, trace, nil
}

func validateDefense(query string, bindings []string) error {
	if leadingKeyword(skipLeadingTrivia(query)) != "SELECT" {
		return errors.New("The query must be a single SELECT statement.")
	}

	n := db.CountPlaceholders(query)
	if n == 0 && strings.Contains(query, "?") {
		return errors.New("Your ? is inside quotes, so the database sees a plain question mark. Remove the quotes around it.")
	}
	if n != len(bindings) {
		return fmt.Errorf("Your query has %d ? placeholder(s), but you chose %d value(s). Choose one value for each ?, in order.", n, len(bindings))
	}
	for i, b := range bindings {
		if b == "" {
			return fmt.Errorf("Choose a value for ? number %d.", i+1)
		}
		if b != VarUsername && b != VarPassword {
			return fmt.Errorf("Unknown value %q for a placeholder.", b)
		}
	}
	return nil
}

func noPastedVariables(query string) DefenseCheck {
	c := DefenseCheck{Name: "No variable is pasted into the SQL text", Passed: true}
	for _, v := range []string{VarUsername, VarPassword} {
		if strings.Contains(query, v) {
			c.Passed = false
			c.Detail = v + " is still part of the SQL text. Replace it, and the quotes around it, with a ?."
			break
		}
	}
	return c
}

type defense struct {
	conn     *sql.DB
	query    string
	bindings []string
}

func (d defense) expectLogin(ctx context.Context, user, password string) DefenseCheck {
	c := DefenseCheck{Name: user + " can log in with the right password"}
	names, _, err := d.login(ctx, user, password)
	switch {
	case err != nil:
		c.Detail = "SQL error: " + err.Error()
	case len(names) == 0:
		c.Detail = "No row was returned. Check that each ? has the right value and that both conditions are still there."
	case len(names) > 1:
		c.Detail = "More than one row was returned. Check that both conditions are still there."
	case names[0] != user:
		c.Detail = fmt.Sprintf("The query returned %q instead of %s.", names[0], user)
	default:
		c.Passed = true
	}
	return c
}

func (d defense) expectNoLogin(ctx context.Context, name, user, password string) DefenseCheck {
	c := DefenseCheck{Name: name}
	names, _, err := d.login(ctx, user, password)
	switch {
	case err != nil:
		c.Detail = "The input changed the SQL and caused an error: " + err.Error()
	case len(names) > 0:
		c.Detail = fmt.Sprintf("Logged in as %s without the right password.", names[0])
	default:
		c.Passed = true
	}
	return c
}

// login runs the student's query for one login attempt and returns the name in
// each returned row, reading at most two rows.
func (d defense) login(ctx context.Context, user, password string) ([]string, *model.QueryTrace, error) {
	values := map[string]string{VarUsername: user, VarPassword: db.SHA1Hex(password)}

	trace := model.NewQueryTrace(model.TraceModeVuln, "Your query under the Admin'# attack", d.query)
	args := make([]any, len(d.bindings))
	for i, b := range d.bindings {
		args[i] = values[b]
		trace.AddParam(fmt.Sprintf("? %d = %s", i+1, b), values[b], false)
	}
	fail := func(err error) ([]string, *model.QueryTrace, error) {
		err = queryErr(ctx, err)
		trace.Error = err.Error()
		return nil, trace, err
	}

	// A single pass, so a value that itself contains "$hashed_pwd" stays as typed.
	pasted := strings.NewReplacer(VarUsername, user, VarPassword, values[VarPassword]).Replace(d.query)
	trace.ExecutedSQL = pasted
	prepared, notes, err := db.PrepareVulnQuery(pasted)
	if err != nil {
		trace.Blocked = true
		return fail(err)
	}
	trace.ExecutedSQL = prepared
	trace.CompatibilityNotes = notes

	rows, err := d.conn.QueryContext(ctx, prepared, args...)
	if err != nil {
		return fail(err)
	}
	defer func() { _ = rows.Close() }()

	cols, err := rows.Columns()
	if err != nil {
		return fail(err)
	}
	nameCol := -1
	for i, c := range cols {
		if strings.EqualFold(c, "name") {
			nameCol = i
		}
	}
	if nameCol < 0 {
		return fail(errors.New("the query must return the name column"))
	}

	var names []string
	for len(names) < 2 && rows.Next() {
		vals := make([]any, len(cols))
		ptrs := make([]any, len(cols))
		for i := range vals {
			ptrs[i] = &vals[i]
		}
		if err := rows.Scan(ptrs...); err != nil {
			return fail(err)
		}
		names = append(names, formatSQLValue(vals[nameCol]))
	}
	if err := rows.Err(); err != nil {
		return fail(err)
	}
	trace.RowCount = len(names)
	return names, trace, nil
}
