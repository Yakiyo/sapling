package secure

import (
	"context"
	"database/sql"
	"errors"
	"strconv"

	"github.com/Yakiyo/sapling/internal/model"
	"golang.org/x/crypto/bcrypt"
)

// ErrInvalidCurrentPassword is returned when the user supplies the wrong
// current password during a password change.
var ErrInvalidCurrentPassword = errors.New("Current password is incorrect.")

// UpdateProfile updates strictly allowlisted profile fields bound to the
// authenticated sessionUserID using a parameterized UPDATE statement.
// Salary, Name, EID, ID, and Password columns can never be altered here.
func UpdateProfile(ctx context.Context, conn *sql.DB, sessionUserID int, input model.ProfileUpdate) (*model.QueryTrace, error) {
	if err := input.Validate(); err != nil {
		trace := model.NewQueryTrace(model.TraceModeSecure, "Update Profile (Validation Rejected)", "UPDATE credential SET nickname = ?, Email = ?, Address = ?, PhoneNumber = ? WHERE ID = ?")
		trace.Blocked = true
		trace.Error = err.Error()
		return trace, err
	}

	clean := input.Sanitize()
	const query = `UPDATE credential SET nickname = ?, Email = ?, Address = ?, PhoneNumber = ? WHERE ID = ?`

	trace := model.NewQueryTrace(model.TraceModeSecure, "Update Profile", query)
	trace.AddParam("nickname", clean.Nickname, false)
	trace.AddParam("email", clean.Email, false)
	trace.AddParam("address", clean.Address, false)
	trace.AddParam("phone", clean.PhoneNumber, false)
	trace.AddParam("id", intToString(sessionUserID), false)

	res, err := conn.ExecContext(ctx, query, clean.Nickname, clean.Email, clean.Address, clean.PhoneNumber, sessionUserID)
	if err != nil {
		trace.Error = ErrDatabase.Error()
		return trace, ErrDatabase
	}
	if n, err := res.RowsAffected(); err == nil {
		trace.RowsAffected = n
	}
	return trace, nil
}

// ChangePassword verifies currentPassword against the user's stored bcrypt hash,
// validates newPassword, and updates PasswordBcrypt strictly for sessionUserID.
func ChangePassword(ctx context.Context, conn *sql.DB, sessionUserID int, currentPassword, newPassword string) (*model.QueryTrace, error) {
	const selectQuery = `SELECT PasswordBcrypt FROM credential WHERE ID = ? LIMIT 1`
	const updateQuery = `UPDATE credential SET PasswordBcrypt = ? WHERE ID = ?`

	trace := model.NewQueryTrace(model.TraceModeSecure, "Change Password", updateQuery)
	trace.AddParam("current_password", currentPassword, true)
	trace.AddParam("new_password_bcrypt", newPassword, true)
	trace.AddParam("id", intToString(sessionUserID), false)

	if err := model.ValidatePassword(newPassword); err != nil {
		trace.Blocked = true
		trace.Error = err.Error()
		return trace, err
	}

	var existingHash string
	err := conn.QueryRowContext(ctx, selectQuery, sessionUserID).Scan(&existingHash)
	if errors.Is(err, sql.ErrNoRows) {
		trace.Error = ErrNotFound.Error()
		return trace, ErrNotFound
	}
	if err != nil {
		trace.Error = ErrDatabase.Error()
		return trace, ErrDatabase
	}

	if err := bcrypt.CompareHashAndPassword([]byte(existingHash), []byte(currentPassword)); err != nil {
		trace.Blocked = true
		trace.Error = ErrInvalidCurrentPassword.Error()
		return trace, ErrInvalidCurrentPassword
	}

	newHash, err := bcrypt.GenerateFromPassword([]byte(newPassword), bcrypt.DefaultCost)
	if err != nil {
		trace.Error = ErrDatabase.Error()
		return trace, ErrDatabase
	}

	res, err := conn.ExecContext(ctx, updateQuery, string(newHash), sessionUserID)
	if err != nil {
		trace.Error = ErrDatabase.Error()
		return trace, ErrDatabase
	}
	if n, err := res.RowsAffected(); err == nil {
		trace.RowsAffected = n
	}
	return trace, nil
}

func intToString(v int) string {
	return strconv.Itoa(v)
}
