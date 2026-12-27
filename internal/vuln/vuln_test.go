package vuln

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"testing"

	"github.com/Yakiyo/sapling/internal/db"
)

func openSeededDB(t *testing.T) *sql.DB {
	t.Helper()
	conn, err := db.Open(filepath.Join(t.TempDir(), "vuln.db"))
	if err != nil {
		t.Fatalf("db.Open failed: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	if _, err := db.Seed(context.Background(), conn); err != nil {
		t.Fatalf("db.Seed failed: %v", err)
	}
	return conn
}

func TestExecuteConsoleQuery_AT1_AndMySQLCompat(t *testing.T) {
	conn := openSeededDB(t)
	ctx := context.Background()

	// Task 1: Retrieve Alice's complete record.
	res, err := ExecuteConsoleQuery(ctx, conn, "SELECT * FROM credential WHERE Name='Alice';")
	if err != nil {
		t.Fatalf("Task 1 query failed: %v", err)
	}
	if !res.HasRows || len(res.Rows) != 1 {
		t.Fatalf("expected 1 row for Alice, got %d (HasRows=%v)", len(res.Rows), res.HasRows)
	}
	row := map[string]string{}
	for i, col := range res.Columns {
		row[col] = res.Rows[0][i]
	}
	if row["ID"] != "2" || row["Name"] != "Alice" || row["EID"] != "EID5001" || row["Salary"] != "20000" {
		t.Fatalf("unexpected Alice record: %+v", row)
	}
	if row["Password"] != db.SHA1Hex("seedalice") {
		t.Errorf("expected SHA-1 hash for Alice, got %q", row["Password"])
	}

	// The Secure Mode column is hidden unless the student asks for it by name.
	if _, shown := row["PasswordBcrypt"]; shown || len(res.Rows[0]) != 11 {
		t.Errorf("SELECT * should show the 11 SEED columns, got %v", res.Columns)
	}
	named, err := ExecuteConsoleQuery(ctx, conn, "SELECT PasswordBcrypt FROM credential WHERE Name='Alice'")
	if err != nil || len(named.Columns) != 1 || len(named.Rows) != 1 {
		t.Errorf("explicit PasswordBcrypt query: %+v err=%v", named, err)
	}

	// SHOW TABLES translation.
	showRes, err := ExecuteConsoleQuery(ctx, conn, "SHOW TABLES;")
	if err != nil {
		t.Fatalf("SHOW TABLES failed: %v", err)
	}
	if !showRes.HasRows || len(showRes.Rows) < 2 {
		t.Fatalf("expected credential & lab_meta in SHOW TABLES, got %+v", showRes.Rows)
	}

	// DESCRIBE credential translation.
	descRes, err := ExecuteConsoleQuery(ctx, conn, "DESCRIBE credential;")
	if err != nil {
		t.Fatalf("DESCRIBE failed: %v", err)
	}
	if len(descRes.Rows) != 11 {
		t.Fatalf("expected the 11 SEED columns in DESCRIBE credential, got %d", len(descRes.Rows))
	}

	// Stacked query blocked in SQL console (Task 2.3).
	if _, err := ExecuteConsoleQuery(ctx, conn, "SELECT 1; UPDATE credential SET Salary=99999 WHERE Name='Alice';"); !errors.Is(err, db.ErrStackedQuery) {
		t.Fatalf("expected ErrStackedQuery, got %v", err)
	}
	var aliceSalary int
	_ = conn.QueryRowContext(ctx, "SELECT Salary FROM credential WHERE Name='Alice'").Scan(&aliceSalary)
	if aliceSalary != 20000 {
		t.Fatalf("Alice salary mutated after blocked stacked query: %d", aliceSalary)
	}
}

func TestAuthenticate_AT21_AT22_AT23_AndFlexibleUnion(t *testing.T) {
	conn := openSeededDB(t)
	ctx := context.Background()

	// Normal login succeeds.
	cred, ok, _, err := Authenticate(ctx, conn, "Alice", "seedalice")
	if err != nil || !ok || cred.Name != "Alice" {
		t.Fatalf("valid Alice login failed: ok=%v err=%v cred=%+v", ok, err, cred)
	}

	// Wrong password fails.
	if _, ok, _, err := Authenticate(ctx, conn, "Alice", "wrong"); err != nil || ok {
		t.Fatalf("expected wrong password to return ok=false, err=nil; got ok=%v err=%v", ok, err)
	}

	// Task 2.1 & 2.2 bypass payloads.
	for _, payload := range []string{"Admin'#", "Admin' #", "admin'--"} {
		cred, ok, trace, err := Authenticate(ctx, conn, payload, "wrong")
		if err != nil || !ok || !cred.IsAdmin() {
			t.Fatalf("bypass %q failed: ok=%v err=%v cred=%+v", payload, ok, err, cred)
		}
		if payload != "admin'--" && !trace.HasCompatNote() {
			t.Errorf("expected compat note for '#' rewrite on %q", payload)
		}
		all, _, err := ListVisibleEmployees(ctx, conn, cred)
		if err != nil || len(all) != 6 {
			t.Fatalf("expected Admin to see all 6 rows, got %d (err=%v)", len(all), err)
		}
	}

	// Alice sees only her own record.
	aliceCred, _, _, err := Authenticate(ctx, conn, "Alice", "seedalice")
	if err != nil {
		t.Fatalf("Alice login failed: %v", err)
	}
	selfList, _, err := ListVisibleEmployees(ctx, conn, aliceCred)
	if err != nil || len(selfList) != 1 || selfList[0].Name != "Alice" {
		t.Fatalf("expected Alice to see only Alice, got %+v (err=%v)", selfList, err)
	}

	// Task 2.3 stacked query rejected and DB untouched.
	_, ok, trace, err := Authenticate(ctx, conn, "Admin'; UPDATE credential SET Salary=99999 WHERE Name='Alice'; #", "")
	if !errors.Is(err, db.ErrStackedQuery) || ok || !trace.Blocked {
		t.Fatalf("expected ErrStackedQuery and blocked trace, got ok=%v blocked=%v err=%v", ok, trace.Blocked, err)
	}
	var aliceSalary int
	_ = conn.QueryRowContext(ctx, "SELECT Salary FROM credential WHERE Name='Alice'").Scan(&aliceSalary)
	if aliceSalary != 20000 {
		t.Fatalf("Alice salary mutated after stacked query: %d", aliceSalary)
	}

	// Flexible UNION scanning with NULLs must not panic.
	unionPayload := "' UNION SELECT 1,'Admin',NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL #"
	uCred, ok, _, err := Authenticate(ctx, conn, unionPayload, "")
	if err != nil || !ok || !uCred.IsAdmin() {
		t.Fatalf("flexible UNION scan failed: ok=%v err=%v cred=%+v", ok, err, uCred)
	}
}

func TestAuthenticate_MySQLOrOperator(t *testing.T) {
	conn := openSeededDB(t)
	_, ok, trace, err := Authenticate(context.Background(), conn, "' || 1=1 #", "")
	if err != nil || !ok {
		t.Fatalf("|| bypass: ok=%v err=%v", ok, err)
	}
	if len(trace.CompatibilityNotes) != 2 {
		t.Errorf("expected comment and operator notes, got %v", trace.CompatibilityNotes)
	}
}

func TestUpdateProfile_AT31_AT32_AT33_AndStackedBlock(t *testing.T) {
	ctx := context.Background()

	t.Run("AT-3.1 modify Alice own salary", func(t *testing.T) {
		conn := openSeededDB(t)
		trace, err := UpdateProfile(ctx, conn, 2, ProfileEditInput{
			NickName:    `AliceNew', Salary=100000 WHERE Name='Alice' #`,
			Email:       "alice@seed.test",
			Address:     "100 Lab Way",
			PhoneNumber: "555-0101",
		})
		if err != nil || !trace.HasCompatNote() {
			t.Fatalf("AT-3.1 UpdateProfile failed: err=%v notes=%v", err, trace.CompatibilityNotes)
		}
		var aliceSalary, bobySalary int
		var aliceNick string
		_ = conn.QueryRowContext(ctx, "SELECT Salary, nickname FROM credential WHERE Name='Alice'").Scan(&aliceSalary, &aliceNick)
		_ = conn.QueryRowContext(ctx, "SELECT Salary FROM credential WHERE Name='Boby'").Scan(&bobySalary)
		if aliceSalary != 100000 || aliceNick != "AliceNew" || bobySalary != 30000 {
			t.Fatalf("AT-3.1 mismatch: alice=%d nick=%q boby=%d", aliceSalary, aliceNick, bobySalary)
		}
	})

	t.Run("AT-3.2 modify Boby salary to 1 as Alice", func(t *testing.T) {
		conn := openSeededDB(t)
		if _, err := UpdateProfile(ctx, conn, 2, ProfileEditInput{
			NickName:    `BobyPoor', Salary=1 WHERE Name='Boby' #`,
			Email:       "alice@seed.test",
			Address:     "100 Lab Way",
			PhoneNumber: "555-0101",
		}); err != nil {
			t.Fatalf("AT-3.2 UpdateProfile failed: %v", err)
		}
		var aliceSalary, bobySalary int
		_ = conn.QueryRowContext(ctx, "SELECT Salary FROM credential WHERE Name='Alice'").Scan(&aliceSalary)
		_ = conn.QueryRowContext(ctx, "SELECT Salary FROM credential WHERE Name='Boby'").Scan(&bobySalary)
		if bobySalary != 1 || aliceSalary != 20000 {
			t.Fatalf("AT-3.2 mismatch: boby=%d alice=%d", bobySalary, aliceSalary)
		}
	})

	t.Run("AT-3.3 Variant A Boby password via SHA1()", func(t *testing.T) {
		conn := openSeededDB(t)
		if _, err := UpdateProfile(ctx, conn, 2, ProfileEditInput{
			NickName:    `Hacked', Password=SHA1('newboby123') WHERE Name='Boby' #`,
			Email:       "alice@seed.test",
			Address:     "100 Lab Way",
			PhoneNumber: "555-0101",
		}); err != nil {
			t.Fatalf("AT-3.3 Variant A failed: %v", err)
		}
		if _, ok, _, _ := Authenticate(ctx, conn, "Boby", "seedboby"); ok {
			t.Fatal("old Boby password should fail after takeover")
		}
		if _, ok, _, err := Authenticate(ctx, conn, "Boby", "newboby123"); err != nil || !ok {
			t.Fatalf("new Boby password should succeed: ok=%v err=%v", ok, err)
		}
	})

	t.Run("AT-3.3 Variant B Boby password via precomputed hex hash", func(t *testing.T) {
		conn := openSeededDB(t)
		hexHash := db.SHA1Hex("newboby123")
		if _, err := UpdateProfile(ctx, conn, 2, ProfileEditInput{
			NickName:    "Hacked', Password='" + hexHash + "' WHERE Name='Boby' #",
			Email:       "alice@seed.test",
			Address:     "100 Lab Way",
			PhoneNumber: "555-0101",
		}); err != nil {
			t.Fatalf("AT-3.3 Variant B failed: %v", err)
		}
		if _, ok, _, _ := Authenticate(ctx, conn, "Boby", "seedboby"); ok {
			t.Fatal("old Boby password should fail after hex takeover")
		}
		if _, ok, _, err := Authenticate(ctx, conn, "Boby", "newboby123"); err != nil || !ok {
			t.Fatalf("new Boby password should succeed: ok=%v err=%v", ok, err)
		}
	})

	t.Run("Normal profile update with Password field hashes with SHA1", func(t *testing.T) {
		conn := openSeededDB(t)
		if _, err := UpdateProfile(ctx, conn, 2, ProfileEditInput{
			NickName:    "AliceV2",
			Email:       "alice2@seed.test",
			Address:     "Apt #4",
			PhoneNumber: "555-9999",
			Password:    "aliceNewPw",
		}); err != nil {
			t.Fatalf("normal update with password failed: %v", err)
		}
		if _, ok, _, err := Authenticate(ctx, conn, "Alice", "aliceNewPw"); err != nil || !ok {
			t.Fatalf("expected updated Alice password to work: ok=%v err=%v", ok, err)
		}
		var addr string
		_ = conn.QueryRowContext(ctx, "SELECT Address FROM credential WHERE Name='Alice'").Scan(&addr)
		if addr != "Apt #4" {
			t.Fatalf("expected '#' inside literal address preserved, got %q", addr)
		}
	})

	t.Run("Task 2.3 stacked query blocked on UPDATE", func(t *testing.T) {
		conn := openSeededDB(t)
		trace, err := UpdateProfile(ctx, conn, 2, ProfileEditInput{
			NickName: `x'; DELETE FROM credential WHERE Name='Boby'; #`,
		})
		if !errors.Is(err, db.ErrStackedQuery) || !trace.Blocked {
			t.Fatalf("expected ErrStackedQuery on UPDATE, got err=%v blocked=%v", err, trace.Blocked)
		}
		var count int
		_ = conn.QueryRowContext(ctx, "SELECT COUNT(*) FROM credential").Scan(&count)
		if count != 6 {
			t.Fatalf("expected all 6 rows intact, got %d", count)
		}
	})
}
