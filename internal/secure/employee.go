package secure

import (
	"context"
	"database/sql"
	"errors"

	"github.com/Yakiyo/sapling/internal/model"
)

// ErrNotFound is returned when the requested employee record does not exist.
var ErrNotFound = errors.New("employee record not found")

// GetEmployeeByID fetches a single employee record by primary key using a
// parameterized query. Password columns are never selected.
func GetEmployeeByID(ctx context.Context, conn *sql.DB, userID int) (model.Credential, *model.QueryTrace, error) {
	const query = `SELECT ID, Name, EID, Salary, birth, ssn, PhoneNumber, Address, Email, nickname FROM credential WHERE ID = ? LIMIT 1`

	trace := model.NewQueryTrace(model.TraceModeSecure, "Load Profile", query)
	trace.AddParam("id", intToString(userID), false)

	var c model.Credential
	err := conn.QueryRowContext(ctx, query, userID).Scan(
		&c.ID,
		&c.Name,
		&c.EID,
		&c.Salary,
		&c.Birth,
		&c.SSN,
		&c.PhoneNumber,
		&c.Address,
		&c.Email,
		&c.Nickname,
	)
	if errors.Is(err, sql.ErrNoRows) {
		trace.RowCount = 0
		trace.Error = ErrNotFound.Error()
		return model.Credential{}, trace, ErrNotFound
	}
	if err != nil {
		trace.Error = ErrDatabase.Error()
		return model.Credential{}, trace, ErrDatabase
	}

	trace.RowCount = 1
	return c, trace, nil
}

// ListVisibleEmployees enforces role-based access control using the caller's
// database record as the source of truth: Admin views all employee rows, while
// standard employees view only their own row.
func ListVisibleEmployees(ctx context.Context, conn *sql.DB, actorID int) ([]model.Credential, *model.QueryTrace, error) {
	actor, trace, err := GetEmployeeByID(ctx, conn, actorID)
	if err != nil {
		return nil, trace, err
	}

	if !actor.IsAdmin() {
		return []model.Credential{actor}, trace, nil
	}

	const allQuery = `SELECT ID, Name, EID, Salary, birth, ssn, PhoneNumber, Address, Email, nickname FROM credential ORDER BY ID ASC`
	allTrace := model.NewQueryTrace(model.TraceModeSecure, "Admin Directory", allQuery)

	rows, err := conn.QueryContext(ctx, allQuery)
	if err != nil {
		allTrace.Error = ErrDatabase.Error()
		return nil, allTrace, ErrDatabase
	}
	defer func() { _ = rows.Close() }()

	var list []model.Credential
	for rows.Next() {
		var c model.Credential
		if err := rows.Scan(
			&c.ID,
			&c.Name,
			&c.EID,
			&c.Salary,
			&c.Birth,
			&c.SSN,
			&c.PhoneNumber,
			&c.Address,
			&c.Email,
			&c.Nickname,
		); err != nil {
			allTrace.Error = ErrDatabase.Error()
			return nil, allTrace, ErrDatabase
		}
		list = append(list, c)
	}
	if err := rows.Err(); err != nil {
		allTrace.Error = ErrDatabase.Error()
		return nil, allTrace, ErrDatabase
	}

	allTrace.RowCount = len(list)
	return list, allTrace, nil
}
