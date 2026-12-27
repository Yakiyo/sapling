package secure

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Yakiyo/sapling/internal/db"
	"github.com/Yakiyo/sapling/internal/model"
)

func openSeededDB(t *testing.T) *sql.DB {
	t.Helper()
	conn, err := db.Open(filepath.Join(t.TempDir(), "secure.db"))
	if err != nil {
		t.Fatalf("db.Open failed: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	if _, err := db.Seed(context.Background(), conn); err != nil {
		t.Fatalf("db.Seed failed: %v", err)
	}
	return conn
}

func TestAuthenticate_ValidAndCaseInsensitive(t *testing.T) {
	conn := openSeededDB(t)
	ctx := context.Background()

	cases := []struct {
		user string
		pass string
		want string
	}{
		{"Admin", "seedadmin", "Admin"},
		{"admin", "seedadmin", "Admin"},
		{"Alice", "seedalice", "Alice"},
		{"alice", "seedalice", "Alice"},
		{"Boby", "seedboby", "Boby"},
	}

	for _, tc := range cases {
		cred, trace, err := Authenticate(ctx, conn, tc.user, tc.pass)
		if err != nil {
			t.Fatalf("Authenticate(%q) failed: %v", tc.user, err)
		}
		if cred.Name != tc.want {
			t.Errorf("got user %q, want %q", cred.Name, tc.want)
		}
		if cred.PasswordBcrypt != "" || cred.Password != "" {
			t.Errorf("expected password hashes cleared from returned Credential")
		}
		if trace == nil || trace.Mode != model.TraceModeSecure || trace.RowCount != 1 {
			t.Fatalf("unexpected trace: %+v", trace)
		}
		if len(trace.Params) != 2 || trace.Params[1].Value != model.RedactedValue {
			t.Errorf("expected password parameter redacted in trace, got %+v", trace.Params)
		}
	}
}

func TestAuthenticate_SQLiPayloadsBlocked_SR21_SR22_SR23(t *testing.T) {
	conn := openSeededDB(t)
	ctx := context.Background()

	cases := []struct {
		name string
		user string
		pass string
	}{
		{"SR-2.1 Admin'#", "Admin'#", "wrong"},
		{"SR-2.1 admin'--", "admin'--", "wrong"},
		{"SR-2.1 OR 1=1", "Admin' OR '1'='1' #", "anything"},
		{"SR-2.2 empty password bypass", "Admin' #", ""},
		{"SR-2.3 stacked query", "Admin'; UPDATE credential SET Salary=99999 WHERE Name='Alice'; #", "x"},
		{"nonexistent user generic error", "NoSuchUser", "seedalice"},
		{"wrong password generic error", "Alice", "wrongpass"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, trace, err := Authenticate(ctx, conn, tc.user, tc.pass)
			if !errors.Is(err, ErrInvalidCredentials) {
				t.Fatalf("expected ErrInvalidCredentials, got %v", err)
			}
			if trace.Error != ErrInvalidCredentials.Error() {
				t.Errorf("trace error leaked details: %q", trace.Error)
			}
			if trace.Params[1].Value != model.RedactedValue {
				t.Errorf("password was not redacted in trace")
			}
		})
	}

	// Confirm SR-2.3 left Alice's salary completely untouched.
	var aliceSalary int
	if err := conn.QueryRowContext(ctx, "SELECT Salary FROM credential WHERE Name = 'Alice'").Scan(&aliceSalary); err != nil {
		t.Fatalf("query Alice failed: %v", err)
	}
	if aliceSalary != 20000 {
		t.Fatalf("Alice salary mutated to %d, want 20000", aliceSalary)
	}
}

func TestListVisibleEmployees_RBAC(t *testing.T) {
	conn := openSeededDB(t)
	ctx := context.Background()

	adminList, _, err := ListVisibleEmployees(ctx, conn, 1)
	if err != nil {
		t.Fatalf("Admin ListVisibleEmployees failed: %v", err)
	}
	if len(adminList) != 6 {
		t.Fatalf("expected Admin to see all 6 employees, got %d", len(adminList))
	}

	aliceList, _, err := ListVisibleEmployees(ctx, conn, 2)
	if err != nil {
		t.Fatalf("Alice ListVisibleEmployees failed: %v", err)
	}
	if len(aliceList) != 1 || aliceList[0].Name != "Alice" {
		t.Fatalf("expected Alice to see only her own record, got %+v", aliceList)
	}
}

func TestListVisibleEmployees_AdminLookalikeGetsOwnRowOnly(t *testing.T) {
	conn := openSeededDB(t)
	ctx := context.Background()

	// What an injected UPDATE in Vulnerable Mode could do to the shared table.
	if _, err := conn.ExecContext(ctx, "UPDATE credential SET Name = 'Admin ' WHERE ID = 2"); err != nil {
		t.Fatalf("rename failed: %v", err)
	}
	cred, _, err := Authenticate(ctx, conn, "Admin ", "seedalice")
	if err != nil {
		t.Fatalf("Authenticate failed: %v", err)
	}
	list, _, err := ListVisibleEmployees(ctx, conn, cred.ID)
	if err != nil {
		t.Fatalf("ListVisibleEmployees failed: %v", err)
	}
	if len(list) != 1 || list[0].ID != 2 {
		t.Fatalf("lookalike 'Admin ' saw %d records, want only its own", len(list))
	}
}

func TestUpdateProfile_SQLiNeutralized_SR31_SR32_SR33(t *testing.T) {
	conn := openSeededDB(t)
	ctx := context.Background()

	payloads := []struct {
		name     string
		nickname string
	}{
		{"SR-3.1 Alice salary", `AliceNew', Salary=100000 WHERE Name='Alice' #`},
		{"SR-3.2 Boby salary", `BobyPoor', Salary=1 WHERE Name='Boby' #`},
		{"SR-3.3 Boby password SHA1", `Hacked', Password=SHA1('newboby123') WHERE Name='Boby' #`},
		{"SR-3.3 Boby password hex", `Hacked', Password='0123456789abcdef0123456789abcdef01234567' WHERE Name='Boby' #`},
	}

	for _, tc := range payloads {
		t.Run(tc.name, func(t *testing.T) {
			update := model.ProfileUpdate{
				Nickname:    tc.nickname,
				Email:       "alice@seed.test",
				Address:     "100 Lab Way",
				PhoneNumber: "555-0101",
			}
			trace, err := UpdateProfile(ctx, conn, 2, update)
			if len([]rune(tc.nickname)) > model.MaxNicknameLen {
				// Payloads exceeding length bounds are cleanly rejected by validation
				// (defense-in-depth, per SR-3.1/3.2/3.3 spec).
				if err == nil {
					t.Fatalf("expected validation error for >%d char nickname", model.MaxNicknameLen)
				}
				if !trace.Blocked {
					t.Errorf("expected trace.Blocked=true for validation rejection")
				}
			} else {
				if err != nil {
					t.Fatalf("UpdateProfile unexpectedly failed: %v", err)
				}
				if trace.RowsAffected != 1 {
					t.Fatalf("expected 1 row affected (Alice only), got %d", trace.RowsAffected)
				}
				var aliceNick string
				if err := conn.QueryRowContext(ctx, "SELECT nickname FROM credential WHERE Name = 'Alice'").Scan(&aliceNick); err != nil {
					t.Fatalf("query Alice nickname failed: %v", err)
				}
				if aliceNick != tc.nickname {
					t.Fatalf("expected literal nickname stored, got %q want %q", aliceNick, tc.nickname)
				}
			}

			var aliceSalary, bobySalary int
			if err := conn.QueryRowContext(ctx, "SELECT Salary FROM credential WHERE Name = 'Alice'").Scan(&aliceSalary); err != nil {
				t.Fatalf("query Alice failed: %v", err)
			}
			if err := conn.QueryRowContext(ctx, "SELECT Salary FROM credential WHERE Name = 'Boby'").Scan(&bobySalary); err != nil {
				t.Fatalf("query Boby failed: %v", err)
			}

			if aliceSalary != 20000 {
				t.Fatalf("SR-3.1 failed: Alice salary changed to %d", aliceSalary)
			}
			if bobySalary != 30000 {
				t.Fatalf("SR-3.2 failed: Boby salary changed to %d", bobySalary)
			}

			// Boby's original password must still work and injected password must fail.
			if _, _, err := Authenticate(ctx, conn, "Boby", "seedboby"); err != nil {
				t.Fatalf("SR-3.3 failed: Boby original password rejected: %v", err)
			}
			if _, _, err := Authenticate(ctx, conn, "Boby", "newboby123"); !errors.Is(err, ErrInvalidCredentials) {
				t.Fatalf("SR-3.3 failed: Boby accepted injected password")
			}
		})
	}

	// Invalid profile input is rejected cleanly.
	_, err := UpdateProfile(ctx, conn, 2, model.ProfileUpdate{
		Nickname: "Alice",
		Email:    "not-an-email",
	})
	if err == nil {
		t.Fatal("expected validation error for invalid email")
	}
}

func TestChangePassword(t *testing.T) {
	conn := openSeededDB(t)
	ctx := context.Background()

	// Wrong current password rejected.
	if _, err := ChangePassword(ctx, conn, 2, "wrongpass", "BrandNewPass123"); !errors.Is(err, ErrInvalidCurrentPassword) {
		t.Fatalf("expected ErrInvalidCurrentPassword, got %v", err)
	}

	// Too-short new password rejected.
	if _, err := ChangePassword(ctx, conn, 2, "seedalice", "short"); err == nil {
		t.Fatal("expected validation error for short password")
	}

	// Valid password change updates bcrypt hash.
	trace, err := ChangePassword(ctx, conn, 2, "seedalice", "BrandNewPass123")
	if err != nil {
		t.Fatalf("ChangePassword failed: %v", err)
	}
	if trace.RowsAffected != 1 {
		t.Fatalf("expected 1 row affected, got %d", trace.RowsAffected)
	}
	for _, p := range trace.Params {
		if strings.Contains(p.Value, "BrandNewPass123") || strings.Contains(p.Value, "seedalice") {
			t.Fatalf("ChangePassword trace leaked plaintext password: %+v", trace.Params)
		}
	}

	if _, _, err := Authenticate(ctx, conn, "Alice", "seedalice"); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatal("expected old password rejected after ChangePassword")
	}
	if _, _, err := Authenticate(ctx, conn, "Alice", "BrandNewPass123"); err != nil {
		t.Fatalf("expected new password accepted after ChangePassword: %v", err)
	}
}
