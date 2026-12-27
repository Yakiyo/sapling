// INTENTIONALLY VULNERABLE CODE — FOR LOCAL EDUCATIONAL USE ONLY.
package vuln

import (
	"context"
	"database/sql"
	"fmt"
	"strings"

	"github.com/Yakiyo/sapling/internal/model"
)

// ListVisibleEmployees reproduces SEED Labs unsafe_home.php display logic:
// if the authenticated user is Admin (case-insensitive), return all rows from
// credential; otherwise return only the logged-in user's row.
func ListVisibleEmployees(ctx context.Context, conn *sql.DB, currentUser model.Credential) ([]model.Credential, *model.QueryTrace, error) {
	if currentUser.IsAdmin() {
		const query = `SELECT id, name, eid, salary, birth, ssn, phonenumber, address, email, nickname FROM credential ORDER BY id ASC`
		trace := model.NewQueryTrace(model.TraceModeVuln, "Admin All-Records View", query)

		rows, err := conn.QueryContext(ctx, query)
		if err != nil {
			trace.Error = err.Error()
			return nil, trace, err
		}
		defer func() { _ = rows.Close() }()

		var list []model.Credential
		for rows.Next() {
			c, err := scanCredentialFlexible(rows)
			if err != nil {
				trace.Error = err.Error()
				return nil, trace, err
			}
			list = append(list, c)
		}
		if err := rows.Err(); err != nil {
			trace.Error = err.Error()
			return nil, trace, err
		}
		trace.RowCount = len(list)
		return list, trace, nil
	}

	// Self-record lookup for standard users.
	query := fmt.Sprintf(
		"SELECT id, name, eid, salary, birth, ssn, phonenumber, address, email, nickname FROM credential WHERE id = %d LIMIT 1",
		currentUser.ID,
	)
	trace := model.NewQueryTrace(model.TraceModeVuln, "Employee Self View", query)
	rows, err := conn.QueryContext(ctx, query)
	if err != nil {
		trace.Error = err.Error()
		return nil, trace, err
	}
	defer func() { _ = rows.Close() }()

	if !rows.Next() {
		if err := rows.Err(); err != nil {
			trace.Error = err.Error()
			return nil, trace, err
		}
		// Fallback to the login row if the user was returned by an unusual UNION.
		if strings.TrimSpace(currentUser.Name) != "" {
			trace.RowCount = 1
			return []model.Credential{currentUser}, trace, nil
		}
		trace.RowCount = 0
		return nil, trace, nil
	}

	c, err := scanCredentialFlexible(rows)
	if err != nil {
		trace.Error = err.Error()
		return nil, trace, err
	}
	trace.RowCount = 1
	return []model.Credential{c}, trace, nil
}

// GetEmployeeByID fetches a single employee record for Vulnerable Mode profile
// editing without password columns.
func GetEmployeeByID(ctx context.Context, conn *sql.DB, id int) (model.Credential, *model.QueryTrace, error) {
	query := fmt.Sprintf(
		"SELECT id, name, eid, salary, birth, ssn, phonenumber, address, email, nickname FROM credential WHERE id = %d LIMIT 1",
		id,
	)
	trace := model.NewQueryTrace(model.TraceModeVuln, "Load Profile", query)
	fail := func(err error) (model.Credential, *model.QueryTrace, error) {
		trace.Error = err.Error()
		return model.Credential{}, trace, err
	}

	rows, err := conn.QueryContext(ctx, query)
	if err != nil {
		return fail(err)
	}
	defer func() { _ = rows.Close() }()
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return fail(err)
		}
		return fail(sql.ErrNoRows)
	}
	cred, err := scanCredentialFlexible(rows)
	if err != nil {
		return fail(err)
	}
	trace.RowCount = 1
	return cred, trace, nil
}
