// INTENTIONALLY VULNERABLE CODE — FOR LOCAL EDUCATIONAL USE ONLY.
package vuln

import (
	"context"
	"database/sql"
	"fmt"

	"github.com/Yakiyo/sapling/internal/db"
	"github.com/Yakiyo/sapling/internal/model"
)

// ProfileEditInput carries the exact SEED Labs parameter values submitted to
// /unsafe_edit_backend.php (and /vuln/profile/edit).
type ProfileEditInput struct {
	NickName    string
	Email       string
	Address     string
	PhoneNumber string
	Password    string
}

// UpdateProfile executes the intentionally vulnerable SEED Labs UPDATE query
// (Tasks 3.1, 3.2, and 3.3) via direct string concatenation and routes through
// the MySQL-to-SQLite compatibility layer.
//
// Intended template (when Password is empty):
//
//	UPDATE credential SET nickname='<NickName>', email='<Email>', address='<Address>',
//	    PhoneNumber='<PhoneNumber>' WHERE ID=<session_id>
//
// Intended template (when Password is non-empty):
//
//	UPDATE credential SET nickname='<NickName>', email='<Email>', address='<Address>',
//	    Password='<sha1(Password)>', PhoneNumber='<PhoneNumber>' WHERE ID=<session_id>
func UpdateProfile(ctx context.Context, conn *sql.DB, sessionUserID int, input ProfileEditInput) (*model.QueryTrace, error) {
	var (
		intended string
		rawSQL   string
	)
	if input.Password != "" {
		intended = `UPDATE credential SET nickname='<NickName>', email='<Email>', address='<Address>', Password='<sha1(Password)>', PhoneNumber='<PhoneNumber>' WHERE ID=<session_id>`
		rawSQL = fmt.Sprintf(
			"UPDATE credential SET nickname='%s', email='%s', address='%s', Password='%s', PhoneNumber='%s' WHERE ID=%d",
			input.NickName, input.Email, input.Address, db.SHA1Hex(input.Password), input.PhoneNumber, sessionUserID,
		)
	} else {
		intended = `UPDATE credential SET nickname='<NickName>', email='<Email>', address='<Address>', PhoneNumber='<PhoneNumber>' WHERE ID=<session_id>`
		rawSQL = fmt.Sprintf(
			"UPDATE credential SET nickname='%s', email='%s', address='%s', PhoneNumber='%s' WHERE ID=%d",
			input.NickName, input.Email, input.Address, input.PhoneNumber, sessionUserID,
		)
	}

	trace := model.NewQueryTrace(model.TraceModeVuln, "Vulnerable Profile Edit (unsafe_edit_backend.php)", intended)
	trace.ExecutedSQL = rawSQL

	prepared, rewrote, err := db.PrepareVulnQuery(rawSQL)
	if err != nil {
		trace.Blocked = true
		trace.Error = err.Error()
		return trace, err
	}
	if rewrote {
		trace.ExecutedSQL = prepared
		trace.AddCompatNote("Rewrote MySQL '#' line comment to SQLite '--' comment.")
	}

	ctx, cancel := withQueryTimeout(ctx)
	defer cancel()

	res, err := conn.ExecContext(ctx, prepared)
	if err != nil {
		err = queryErr(ctx, err)
		trace.Error = err.Error()
		return trace, err
	}
	if n, err := res.RowsAffected(); err == nil {
		trace.RowsAffected = n
	}
	return trace, nil
}
