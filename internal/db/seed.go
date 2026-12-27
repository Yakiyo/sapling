package db

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/bcrypt"
)

// SeedVersion identifies the canonical fixture set version stored in lab_meta.
const SeedVersion = "seed-labs-20.04-v2"

// SeedFixture defines a canonical employee record from the SEED Labs 20.04
// sqllab_users.sql file. The lab leaves the contact fields and nickname blank.
type SeedFixture struct {
	ID          int
	Name        string
	EID         string
	Salary      int
	Birth       string
	SSN         string
	PhoneNumber string
	Address     string
	Email       string
	Nickname    string
	PlainPass   string
}

// CanonicalFixtures returns a copy of the 6 canonical SEED Labs employee rows.
func CanonicalFixtures() []SeedFixture {
	return []SeedFixture{
		{ID: 1, Name: "Alice", EID: "10000", Salary: 20000, Birth: "9/20", SSN: "10211002", PlainPass: "seedalice"},
		{ID: 2, Name: "Boby", EID: "20000", Salary: 30000, Birth: "4/20", SSN: "10213352", PlainPass: "seedboby"},
		{ID: 3, Name: "Ryan", EID: "30000", Salary: 50000, Birth: "4/10", SSN: "98993524", PlainPass: "seedryan"},
		{ID: 4, Name: "Samy", EID: "40000", Salary: 90000, Birth: "1/11", SSN: "32193525", PlainPass: "seedsamy"},
		{ID: 5, Name: "Ted", EID: "50000", Salary: 110000, Birth: "11/3", SSN: "32111111", PlainPass: "seedted"},
		{ID: 6, Name: "Admin", EID: "99999", Salary: 400000, Birth: "3/5", SSN: "43254314", PlainPass: "seedadmin"},
	}
}

type hashedFixture struct {
	SeedFixture
	sha1Hash   string
	bcryptHash string
}

var (
	hashedFixturesOnce sync.Once
	hashedFixturesData []hashedFixture
	hashedFixturesErr  error
)

// loadHashedFixtures computes SHA-1 and bcrypt hashes for the static canonical
// fixtures once per process so repeated Seed/Reset calls in tests stay fast
// while still using full bcrypt.DefaultCost hashes.
func loadHashedFixtures() ([]hashedFixture, error) {
	hashedFixturesOnce.Do(func() {
		raw := CanonicalFixtures()
		out := make([]hashedFixture, 0, len(raw))
		for _, f := range raw {
			bh, err := bcrypt.GenerateFromPassword([]byte(f.PlainPass), bcrypt.DefaultCost)
			if err != nil {
				hashedFixturesErr = fmt.Errorf("bcrypt hash for %s: %w", f.Name, err)
				return
			}
			out = append(out, hashedFixture{
				SeedFixture: f,
				sha1Hash:    SHA1Hex(f.PlainPass),
				bcryptHash:  string(bh),
			})
		}
		hashedFixturesData = out
	})
	return hashedFixturesData, hashedFixturesErr
}

// Seed idempotently inserts any missing canonical SEED Labs employee rows.
// Existing rows are left untouched (INSERT OR IGNORE). Returns the number of
// newly inserted rows.
func Seed(ctx context.Context, conn *sql.DB) (int, error) {
	if err := InitSchema(ctx, conn); err != nil {
		return 0, err
	}
	fixtures, err := loadHashedFixtures()
	if err != nil {
		return 0, err
	}

	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return 0, fmt.Errorf("begin seed tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	stmt, err := tx.PrepareContext(ctx, `
		INSERT OR IGNORE INTO credential (
			ID, Name, EID, Salary, birth, ssn, PhoneNumber, Address, Email, nickname, Password, PasswordBcrypt
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`)
	if err != nil {
		return 0, fmt.Errorf("prepare seed insert: %w", err)
	}
	defer func() { _ = stmt.Close() }()

	inserted := 0
	for _, f := range fixtures {
		res, err := stmt.ExecContext(ctx,
			f.ID, f.Name, f.EID, f.Salary, f.Birth, f.SSN,
			f.PhoneNumber, f.Address, f.Email, f.Nickname,
			f.sha1Hash, f.bcryptHash,
		)
		if err != nil {
			return 0, fmt.Errorf("insert fixture %s: %w", f.Name, err)
		}
		n, err := res.RowsAffected()
		if err == nil {
			inserted += int(n)
		}
	}

	if inserted == len(fixtures) { // a partial top-up does not make an old database current
		if err := setMetaTx(ctx, tx, "seed_version", SeedVersion); err != nil {
			return 0, err
		}
		if err := setMetaTx(ctx, tx, "seeded_at", time.Now().UTC().Format(time.RFC3339)); err != nil {
			return 0, err
		}
	}

	if err := tx.Commit(); err != nil {
		return 0, fmt.Errorf("commit seed tx: %w", err)
	}
	return inserted, nil
}

// Reset transactionally rebuilds the database from schema.sql and restores the
// exact 6 canonical SEED Labs fixtures.
//
// It drops every user-created object rather than only deleting rows, so it also
// recovers from altered columns, replaced tables or views, and leftover triggers.
func Reset(ctx context.Context, conn *sql.DB) error {
	fixtures, err := loadHashedFixtures()
	if err != nil {
		return err
	}

	c, err := conn.Conn(ctx)
	if err != nil {
		return fmt.Errorf("acquire reset connection: %w", err)
	}
	defer func() { _ = c.Close() }()

	// Undo connection state a console experiment may have left on the single
	// pooled connection. ROLLBACK fails when no transaction is open; that is fine.
	_, _ = c.ExecContext(ctx, "ROLLBACK")
	for _, p := range []string{"PRAGMA query_only=OFF", "PRAGMA foreign_keys=OFF"} {
		if _, err := c.ExecContext(ctx, p); err != nil {
			return fmt.Errorf("apply %s: %w", p, err)
		}
	}
	defer func() {
		_, _ = c.ExecContext(context.WithoutCancel(ctx), "PRAGMA foreign_keys=ON")
	}()

	tx, err := c.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin reset tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	if err := dropUserObjects(ctx, tx); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, schemaSQL); err != nil {
		return fmt.Errorf("recreate schema: %w", err)
	}
	stmt, err := tx.PrepareContext(ctx, `
		INSERT INTO credential (
			ID, Name, EID, Salary, birth, ssn, PhoneNumber, Address, Email, nickname, Password, PasswordBcrypt
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`)
	if err != nil {
		return fmt.Errorf("prepare reset insert: %w", err)
	}
	defer func() { _ = stmt.Close() }()

	for _, f := range fixtures {
		if _, err := stmt.ExecContext(ctx,
			f.ID, f.Name, f.EID, f.Salary, f.Birth, f.SSN,
			f.PhoneNumber, f.Address, f.Email, f.Nickname,
			f.sha1Hash, f.bcryptHash,
		); err != nil {
			return fmt.Errorf("insert fixture %s: %w", f.Name, err)
		}
	}

	if err := setMetaTx(ctx, tx, "seed_version", SeedVersion); err != nil {
		return err
	}
	if err := setMetaTx(ctx, tx, "last_reset_at", time.Now().UTC().Format(time.RFC3339)); err != nil {
		return err
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit reset tx: %w", err)
	}
	return nil
}

// dropUserObjects removes all triggers, views, and tables except SQLite's own.
func dropUserObjects(ctx context.Context, tx *sql.Tx) error {
	for _, kind := range []string{"trigger", "view", "table"} {
		names, err := objectNames(ctx, tx, kind)
		if err != nil {
			return err
		}
		for _, name := range names {
			quoted := `"` + strings.ReplaceAll(name, `"`, `""`) + `"`
			// IF EXISTS: dropping a virtual table also drops its shadow tables.
			if _, err := tx.ExecContext(ctx, "DROP "+kind+" IF EXISTS "+quoted); err != nil {
				return fmt.Errorf("drop %s %s: %w", kind, name, err)
			}
		}
	}
	return nil
}

func objectNames(ctx context.Context, tx *sql.Tx, kind string) ([]string, error) {
	// Virtual tables sort first so their shadow tables are never dropped directly.
	rows, err := tx.QueryContext(ctx, `
		SELECT name FROM sqlite_master
		WHERE type = ? AND name NOT LIKE 'sqlite\_%' ESCAPE '\'
		ORDER BY sql LIKE 'CREATE VIRTUAL%' DESC, name
	`, kind)
	if err != nil {
		return nil, fmt.Errorf("list %ss: %w", kind, err)
	}
	defer func() { _ = rows.Close() }()

	var names []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, fmt.Errorf("list %ss: %w", kind, err)
		}
		names = append(names, name)
	}
	return names, rows.Err()
}

// FixturesOutdated reports whether the database was seeded with an earlier
// fixture set, which Seed never overwrites.
func FixturesOutdated(ctx context.Context, conn *sql.DB) bool {
	var v string
	err := conn.QueryRowContext(ctx, "SELECT value FROM lab_meta WHERE key = 'seed_version'").Scan(&v)
	return err == nil && v != SeedVersion
}

// EnsureSeeded seeds the database automatically if the credential table is empty.
// Returns true if initial seeding was performed.
func EnsureSeeded(ctx context.Context, conn *sql.DB) (bool, error) {
	if err := InitSchema(ctx, conn); err != nil {
		return false, err
	}
	var count int
	if err := conn.QueryRowContext(ctx, "SELECT COUNT(*) FROM credential").Scan(&count); err != nil {
		return false, fmt.Errorf("count credential rows: %w", err)
	}
	if count > 0 {
		return false, nil
	}
	inserted, err := Seed(ctx, conn)
	if err != nil {
		return false, err
	}
	return inserted > 0, nil
}

func setMetaTx(ctx context.Context, tx *sql.Tx, key, value string) error {
	_, err := tx.ExecContext(ctx, `
		INSERT INTO lab_meta (key, value) VALUES (?, ?)
		ON CONFLICT(key) DO UPDATE SET value = excluded.value
	`, key, value)
	if err != nil {
		return fmt.Errorf("set lab_meta %q: %w", key, err)
	}
	return nil
}
