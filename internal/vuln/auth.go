// INTENTIONALLY VULNERABLE CODE — FOR LOCAL EDUCATIONAL USE ONLY.
package vuln

import (
	"context"
	"database/sql"
	"fmt"
	"strings"

	"github.com/Yakiyo/sapling/internal/db"
	"github.com/Yakiyo/sapling/internal/model"
)

// Authenticate performs the intentionally vulnerable SEED Labs login query
// (Tasks 2.1, 2.2, and 2.3) using direct string concatenation and routing
// through the MySQL-to-SQLite compatibility layer.
//
// Intended template (matches SEED Labs unsafe_home.php verbatim):
//
//	SELECT id, name, eid, salary, birth, ssn, phonenumber, address, email, nickname
//	FROM credential
//	WHERE name = '<username>' AND Password = '<sha1(Password)>'
func Authenticate(ctx context.Context, conn *sql.DB, username, password string) (model.Credential, bool, *model.QueryTrace, error) {
	const intendedTemplate = `SELECT id, name, eid, salary, birth, ssn, phonenumber, address, email, nickname FROM credential WHERE name = '<username>' AND Password = '<sha1(Password)>'`

	pwHash := db.SHA1Hex(password)
	rawSQL := fmt.Sprintf(
		"SELECT id, name, eid, salary, birth, ssn, phonenumber, address, email, nickname FROM credential WHERE name = '%s' AND Password = '%s'",
		username, pwHash,
	)

	trace := model.NewQueryTrace(model.TraceModeVuln, "Vulnerable Login (unsafe_home.php)", intendedTemplate)
	trace.ExecutedSQL = rawSQL

	prepared, rewrote, err := db.PrepareVulnQuery(rawSQL)
	if err != nil {
		trace.Blocked = true
		trace.Error = err.Error()
		return model.Credential{}, false, trace, err
	}
	if rewrote {
		trace.ExecutedSQL = prepared
		trace.AddCompatNote("Rewrote MySQL '#' line comment to SQLite '--' comment.")
	}

	ctx, cancel := withQueryTimeout(ctx)
	defer cancel()

	rows, err := conn.QueryContext(ctx, prepared)
	if err != nil {
		err = queryErr(ctx, err)
		trace.Error = err.Error()
		return model.Credential{}, false, trace, err
	}
	defer func() { _ = rows.Close() }()

	if !rows.Next() {
		if err := rows.Err(); err != nil {
			err = queryErr(ctx, err)
			trace.Error = err.Error()
			return model.Credential{}, false, trace, err
		}
		trace.RowCount = 0
		return model.Credential{}, false, trace, nil
	}

	cred, err := scanCredentialFlexible(rows)
	if err != nil {
		err = queryErr(ctx, err)
		trace.Error = err.Error()
		return model.Credential{}, false, trace, err
	}
	trace.RowCount = 1
	return cred, true, trace, nil
}

// scanCredentialFlexible scans a credential row using nullable types so
// experimental student UNION payloads with NULLs or text in numeric columns
// never panic or crash the server.
func scanCredentialFlexible(rows *sql.Rows) (model.Credential, error) {
	var (
		id, salary                      sql.NullInt64
		name, eid, birth, ssn           sql.NullString
		phone, address, email, nickname sql.NullString
		rawCols                         []any
		cols, err                       = rows.Columns()
	)
	if err != nil {
		return model.Credential{}, err
	}

	if len(cols) == 10 {
		if err := rows.Scan(&id, &name, &eid, &salary, &birth, &ssn, &phone, &address, &email, &nickname); err == nil {
			return model.Credential{
				ID:          int(id.Int64),
				Name:        name.String,
				EID:         eid.String,
				Salary:      int(salary.Int64),
				Birth:       birth.String,
				SSN:         ssn.String,
				PhoneNumber: phone.String,
				Address:     address.String,
				Email:       email.String,
				Nickname:    nickname.String,
			}, nil
		}
		// Fallback below if student UNION returned non-integer strings in ID/Salary.
		return model.Credential{}, fmt.Errorf("unexpected column types returned by query")
	}

	// Best-effort fallback for unusual column counts from experimental queries.
	rawCols = make([]any, len(cols))
	ptrs := make([]any, len(cols))
	for i := range rawCols {
		ptrs[i] = &rawCols[i]
	}
	if err := rows.Scan(ptrs...); err != nil {
		return model.Credential{}, err
	}
	strAt := func(i int) string {
		if i >= len(rawCols) || rawCols[i] == nil {
			return ""
		}
		return strings.TrimSpace(fmt.Sprint(rawCols[i]))
	}
	return model.Credential{
		Name: strAt(1),
		EID:  strAt(2),
	}, nil
}
