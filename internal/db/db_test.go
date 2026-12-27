package db

import (
	"context"
	"path/filepath"
	"testing"

	"golang.org/x/crypto/bcrypt"
)

func TestOpen_SQLiteVersionAndSHA1UDF(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sapling.db")
	conn, err := Open(path)
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	defer func() { _ = conn.Close() }()

	ctx := context.Background()

	ver, err := SQLiteVersion(ctx, conn)
	if err != nil {
		t.Fatalf("SQLiteVersion failed: %v", err)
	}
	if ver != "3.49.1" {
		t.Fatalf("expected locked SQLite version 3.49.1, got %q", ver)
	}

	// Verify uppercase SHA1(), lowercase sha1(), integer coercion, and NULL propagation.
	var gotUpper, gotLower, gotInt string
	if err := conn.QueryRowContext(ctx, "SELECT SHA1('seedalice'), sha1('newboby123'), SHA1(12345)").Scan(&gotUpper, &gotLower, &gotInt); err != nil {
		t.Fatalf("SHA1 UDF query failed: %v", err)
	}
	if gotUpper != SHA1Hex("seedalice") {
		t.Errorf("SHA1('seedalice') = %q, want %q", gotUpper, SHA1Hex("seedalice"))
	}
	if gotLower != SHA1Hex("newboby123") {
		t.Errorf("sha1('newboby123') = %q, want %q", gotLower, SHA1Hex("newboby123"))
	}
	if gotInt != SHA1Hex("12345") {
		t.Errorf("SHA1(12345) = %q, want %q", gotInt, SHA1Hex("12345"))
	}

	var gotNull *string
	if err := conn.QueryRowContext(ctx, "SELECT SHA1(NULL)").Scan(&gotNull); err != nil {
		t.Fatalf("SHA1(NULL) failed: %v", err)
	}
	if gotNull != nil {
		t.Errorf("expected SHA1(NULL) to be NULL, got %q", *gotNull)
	}
}

func TestSeed_IdempotentAndCanonicalFixtures(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sapling.db")
	conn, err := Open(path)
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	defer func() { _ = conn.Close() }()

	ctx := context.Background()

	n1, err := Seed(ctx, conn)
	if err != nil {
		t.Fatalf("first Seed failed: %v", err)
	}
	if n1 != 6 {
		t.Fatalf("expected 6 inserted rows, got %d", n1)
	}

	// Verify case-insensitive lookup (COLLATE NOCASE) and both SHA-1 and bcrypt hashes.
	for _, f := range CanonicalFixtures() {
		var id, salary int
		var name, eid, sha1Hash, bcryptHash string
		err := conn.QueryRowContext(ctx,
			"SELECT ID, Name, EID, Salary, Password, PasswordBcrypt FROM credential WHERE Name = ?",
			f.Name,
		).Scan(&id, &name, &eid, &salary, &sha1Hash, &bcryptHash)
		if err != nil {
			t.Fatalf("query fixture %s failed: %v", f.Name, err)
		}
		if id != f.ID || name != f.Name || eid != f.EID || salary != f.Salary {
			t.Errorf("fixture mismatch: got (%d,%s,%s,%d), want (%d,%s,%s,%d)",
				id, name, eid, salary, f.ID, f.Name, f.EID, f.Salary)
		}
		if sha1Hash != SHA1Hex(f.PlainPass) {
			t.Errorf("fixture %s SHA1 mismatch: got %q", f.Name, sha1Hash)
		}
		if err := bcrypt.CompareHashAndPassword([]byte(bcryptHash), []byte(f.PlainPass)); err != nil {
			t.Errorf("fixture %s bcrypt verification failed: %v", f.Name, err)
		}
	}

	// Lowercase lookup matches 'Admin'; EID lookup works on the SEED numbers.
	var adminID, aliceID int
	if err := conn.QueryRowContext(ctx, "SELECT ID FROM credential WHERE Name = 'admin'").Scan(&adminID); err != nil || adminID != 6 {
		t.Fatalf("COLLATE NOCASE on Name failed: id=%d err=%v", adminID, err)
	}
	if err := conn.QueryRowContext(ctx, "SELECT ID FROM credential WHERE EID = '10000'").Scan(&aliceID); err != nil || aliceID != 1 {
		t.Fatalf("EID lookup failed: id=%d err=%v", aliceID, err)
	}

	// Mutate Alice's salary and re-run Seed() -> must NOT overwrite or insert duplicates.
	if _, err := conn.ExecContext(ctx, "UPDATE credential SET Salary = 99999 WHERE Name = 'Alice'"); err != nil {
		t.Fatalf("update failed: %v", err)
	}
	n2, err := Seed(ctx, conn)
	if err != nil {
		t.Fatalf("second Seed failed: %v", err)
	}
	if n2 != 0 {
		t.Fatalf("expected second Seed to insert 0 rows, got %d", n2)
	}
	var aliceSalary int
	if err := conn.QueryRowContext(ctx, "SELECT Salary FROM credential WHERE Name = 'Alice'").Scan(&aliceSalary); err != nil {
		t.Fatalf("query Alice failed: %v", err)
	}
	if aliceSalary != 99999 {
		t.Fatalf("expected idempotent Seed to preserve mutated salary 99999, got %d", aliceSalary)
	}
}

// The SHA-1 values are copied from the official sqllab_users.sql.
func TestCanonicalFixtures_MatchOfficialPasswordHashes(t *testing.T) {
	want := map[string]string{
		"Alice": "fdbe918bdae83000aa54747fc95fe0470fff4976",
		"Boby":  "b78ed97677c161c1c82c142906674ad15242b2d4",
		"Ryan":  "a3c50276cb120637cca669eb38fb9928b017e9ef",
		"Samy":  "995b8b8c183f349b3cab0ae7fccd39133508d2af",
		"Ted":   "99343bff28a7bb51cb6f22cb20a618701a2c2f58",
		"Admin": "a5bdf35a1df4ea895905f6f6618e83951a6effc0",
	}
	for _, f := range CanonicalFixtures() {
		if got := SHA1Hex(f.PlainPass); got != want[f.Name] {
			t.Errorf("%s: SHA1 %s, want %s", f.Name, got, want[f.Name])
		}
	}
}

func TestFixturesOutdated(t *testing.T) {
	ctx := context.Background()
	conn, err := Open(filepath.Join(t.TempDir(), "sapling.db"))
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	defer func() { _ = conn.Close() }()
	if _, err := Seed(ctx, conn); err != nil {
		t.Fatalf("Seed failed: %v", err)
	}
	if FixturesOutdated(ctx, conn) {
		t.Error("a fresh database must be current")
	}
	if _, err := conn.ExecContext(ctx, "UPDATE lab_meta SET value = 'seed-labs-20.04-v1' WHERE key = 'seed_version'"); err != nil {
		t.Fatalf("update failed: %v", err)
	}
	if !FixturesOutdated(ctx, conn) {
		t.Error("a v1 database must be reported as outdated")
	}
	if err := Reset(ctx, conn); err != nil || FixturesOutdated(ctx, conn) {
		t.Errorf("Reset must make it current, err=%v", err)
	}
}

func TestReset_RestoresAfterMutationAndDrop(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sapling.db")
	conn, err := Open(path)
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	defer func() { _ = conn.Close() }()

	ctx := context.Background()

	seeded, err := EnsureSeeded(ctx, conn)
	if err != nil || !seeded {
		t.Fatalf("EnsureSeeded failed: seeded=%v err=%v", seeded, err)
	}
	seededAgain, err := EnsureSeeded(ctx, conn)
	if err != nil || seededAgain {
		t.Fatalf("second EnsureSeeded should be false: seeded=%v err=%v", seededAgain, err)
	}

	// Simulate destructive SQLi / console experiment: modify salaries and delete rows.
	if _, err := conn.ExecContext(ctx, "UPDATE credential SET Salary = 1 WHERE Name = 'Boby'"); err != nil {
		t.Fatalf("mutate failed: %v", err)
	}
	if _, err := conn.ExecContext(ctx, "DELETE FROM credential WHERE Name IN ('Ryan', 'Ted')"); err != nil {
		t.Fatalf("delete failed: %v", err)
	}

	if err := Reset(ctx, conn); err != nil {
		t.Fatalf("Reset failed: %v", err)
	}

	ok, count := Health(ctx, conn)
	if !ok || count != 6 {
		t.Fatalf("Health after Reset: ok=%v count=%d, want true, 6", ok, count)
	}

	var bobySalary int
	if err := conn.QueryRowContext(ctx, "SELECT Salary FROM credential WHERE Name = 'Boby'").Scan(&bobySalary); err != nil {
		t.Fatalf("query Boby failed: %v", err)
	}
	if bobySalary != 30000 {
		t.Fatalf("expected Boby salary restored to 30000, got %d", bobySalary)
	}

	// Simulate DROP TABLE in /sql console -> Reset must recreate table and restore all 6 rows.
	if _, err := conn.ExecContext(ctx, "DROP TABLE credential"); err != nil {
		t.Fatalf("drop table failed: %v", err)
	}
	if err := Reset(ctx, conn); err != nil {
		t.Fatalf("Reset after DROP TABLE failed: %v", err)
	}
	ok, count = Health(ctx, conn)
	if !ok || count != 6 {
		t.Fatalf("Health after DROP+Reset: ok=%v count=%d, want true, 6", ok, count)
	}
}

func TestReset_RecoversFromAnyConsoleExperiment(t *testing.T) {
	cases := map[string][]string{
		"dropped column":       {"ALTER TABLE credential DROP COLUMN ssn"},
		"renamed column":       {"ALTER TABLE credential RENAME COLUMN Salary TO pay"},
		"replaced table":       {"DROP TABLE credential", "CREATE TABLE credential(a)"},
		"replaced by view":     {"DROP TABLE credential", "CREATE VIEW credential AS SELECT 1 AS a"},
		"blocking trigger":     {"CREATE TRIGGER t BEFORE DELETE ON credential BEGIN SELECT RAISE(ABORT, 'no'); END"},
		"open transaction":     {"BEGIN", "DELETE FROM credential"},
		"read-only connection": {"PRAGMA query_only=ON"},
		"foreign key child":    {"CREATE TABLE child(id INTEGER REFERENCES credential(ID))", "INSERT INTO child VALUES (2)"},
		"odd table name":       {`CREATE TABLE "we""ird name"(a)`},
		"virtual table":        {"CREATE VIRTUAL TABLE notes USING fts5(body)"},
	}
	for name, stmts := range cases {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			conn, err := Open(filepath.Join(t.TempDir(), "sapling.db"))
			if err != nil {
				t.Fatalf("Open failed: %v", err)
			}
			defer func() { _ = conn.Close() }()
			if _, err := Seed(ctx, conn); err != nil {
				t.Fatalf("Seed failed: %v", err)
			}
			for _, s := range stmts {
				if _, err := conn.ExecContext(ctx, s); err != nil {
					t.Fatalf("setup %q failed: %v", s, err)
				}
			}

			// Twice: reset must be repeatable.
			for i := 0; i < 2; i++ {
				if err := Reset(ctx, conn); err != nil {
					t.Fatalf("Reset #%d failed: %v", i+1, err)
				}
			}

			var tables, rows, salary, fk int
			if err := conn.QueryRowContext(ctx, `SELECT
				(SELECT COUNT(*) FROM sqlite_master WHERE type IN ('table','view','trigger') AND name NOT LIKE 'sqlite%'),
				(SELECT COUNT(*) FROM credential),
				(SELECT Salary FROM credential WHERE Name = 'Boby' AND ssn <> ''),
				(SELECT foreign_keys FROM pragma_foreign_keys)`).Scan(&tables, &rows, &salary, &fk); err != nil {
				t.Fatalf("query after Reset failed: %v", err)
			}
			if tables != 2 || rows != 6 || salary != 30000 || fk != 1 {
				t.Errorf("after Reset: objects=%d rows=%d boby=%d foreign_keys=%d, want 2, 6, 30000, 1", tables, rows, salary, fk)
			}
		})
	}
}
func TestMySQLCompat_EndToEndWithSQLite(t *testing.T) {
	path := filepath.Join(t.TempDir(), "compat.db")
	conn, err := Open(path)
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	defer func() { _ = conn.Close() }()

	ctx := context.Background()
	if _, err := Seed(ctx, conn); err != nil {
		t.Fatalf("Seed failed: %v", err)
	}

	// Simulate Task 2.1 login SQL with `#` comment through PrepareVulnQuery.
	loginSQL, notes, err := PrepareVulnQuery("SELECT Name FROM credential WHERE Name = 'Admin'#' AND Password = 'wrong'")
	if err != nil || len(notes) != 1 {
		t.Fatalf("PrepareVulnQuery failed: notes=%v err=%v", notes, err)
	}
	var name string
	if err := conn.QueryRowContext(ctx, loginSQL).Scan(&name); err != nil || name != "Admin" {
		t.Fatalf("expected Admin login bypass query to return Admin, got %q (err=%v)", name, err)
	}

	// Simulate Task 3.3 password update via SHA1() UDF + `#` comment.
	updateSQL, _, err := PrepareVulnQuery("UPDATE credential SET nickname='Hacked', Password=SHA1('newboby123') WHERE Name='Boby' #', email='x' WHERE ID=2")
	if err != nil {
		t.Fatalf("PrepareVulnQuery update failed: %v", err)
	}
	if _, err := conn.ExecContext(ctx, updateSQL); err != nil {
		t.Fatalf("ExecContext update failed: %v", err)
	}
	var bobyPass string
	if err := conn.QueryRowContext(ctx, "SELECT Password FROM credential WHERE Name = 'Boby'").Scan(&bobyPass); err != nil {
		t.Fatalf("query Boby password failed: %v", err)
	}
	if bobyPass != SHA1Hex("newboby123") {
		t.Fatalf("expected Boby password %q, got %q", SHA1Hex("newboby123"), bobyPass)
	}

	// Simulate SHOW TABLES translation.
	showSQL, did := TranslateMySQLCommand("SHOW TABLES;")
	if !did {
		t.Fatal("expected SHOW TABLES to translate")
	}
	rows, err := conn.QueryContext(ctx, showSQL)
	if err != nil {
		t.Fatalf("SHOW TABLES query failed: %v", err)
	}
	defer func() { _ = rows.Close() }()
	tables := map[string]bool{}
	for rows.Next() {
		var tbl string
		if err := rows.Scan(&tbl); err != nil {
			t.Fatalf("scan table failed: %v", err)
		}
		tables[tbl] = true
	}
	if !tables["credential"] || !tables["lab_meta"] {
		t.Fatalf("expected credential and lab_meta tables, got %v", tables)
	}

	// Simulate DESCRIBE credential translation.
	descSQL, did := TranslateMySQLCommand("DESCRIBE credential;")
	if !did {
		t.Fatal("expected DESCRIBE to translate")
	}
	drows, err := conn.QueryContext(ctx, descSQL)
	if err != nil {
		t.Fatalf("DESCRIBE query failed: %v", err)
	}
	defer func() { _ = drows.Close() }()
	cols := 0
	for drows.Next() {
		cols++
	}
	if cols != 12 {
		t.Fatalf("expected 12 columns in credential table, got %d", cols)
	}
}
