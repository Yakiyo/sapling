package secure

import (
	"context"
	"database/sql"
	"errors"
	"sync"

	"github.com/Yakiyo/sapling/internal/model"
	"golang.org/x/crypto/bcrypt"
)

// ErrInvalidCredentials is returned identically for nonexistent users, wrong
// passwords, and SQLi payloads to avoid leaking account existence or DB errors.
var ErrInvalidCredentials = errors.New("Invalid username or password.")

// ErrDatabase is returned when an unexpected database failure occurs in Secure Mode.
var ErrDatabase = errors.New("A database error occurred. Please try again.")

var (
	dummyHashOnce sync.Once
	dummyHash     []byte
)

func getDummyBcryptHash() []byte {
	dummyHashOnce.Do(func() {
		h, err := bcrypt.GenerateFromPassword([]byte("sapling-dummy-timing-guard"), bcrypt.DefaultCost)
		if err == nil {
			dummyHash = h
		}
	})
	return dummyHash
}

// Authenticate verifies username and password using a strictly parameterized
// SQLite query and salted bcrypt comparison in Go memory.
//
// The mysqlcompat rewrite layer is intentionally NOT invoked here.
func Authenticate(ctx context.Context, conn *sql.DB, username, password string) (model.Credential, *model.QueryTrace, error) {
	const query = `SELECT ID, Name, EID, Salary, birth, ssn, PhoneNumber, Address, Email, nickname, PasswordBcrypt FROM credential WHERE Name = ? LIMIT 1`

	trace := model.NewQueryTrace(model.TraceModeSecure, "Secure Login", query)
	trace.AddParam("username", username, false)
	trace.AddParam("password", password, true)

	if username == "" || password == "" {
		_ = bcrypt.CompareHashAndPassword(getDummyBcryptHash(), []byte("invalid"))
		trace.Error = ErrInvalidCredentials.Error()
		return model.Credential{}, trace, ErrInvalidCredentials
	}

	var cred model.Credential
	var bcryptHash string
	err := conn.QueryRowContext(ctx, query, username).Scan(
		&cred.ID,
		&cred.Name,
		&cred.EID,
		&cred.Salary,
		&cred.Birth,
		&cred.SSN,
		&cred.PhoneNumber,
		&cred.Address,
		&cred.Email,
		&cred.Nickname,
		&bcryptHash,
	)
	if errors.Is(err, sql.ErrNoRows) {
		_ = bcrypt.CompareHashAndPassword(getDummyBcryptHash(), []byte(password))
		trace.RowCount = 0
		trace.Error = ErrInvalidCredentials.Error()
		return model.Credential{}, trace, ErrInvalidCredentials
	}
	if err != nil {
		trace.Error = ErrDatabase.Error()
		return model.Credential{}, trace, ErrDatabase
	}

	if err := bcrypt.CompareHashAndPassword([]byte(bcryptHash), []byte(password)); err != nil {
		trace.RowCount = 0
		trace.Error = ErrInvalidCredentials.Error()
		return model.Credential{}, trace, ErrInvalidCredentials
	}

	cred.PasswordBcrypt = ""
	trace.RowCount = 1
	return cred, trace, nil
}
