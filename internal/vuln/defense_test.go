package vuln

import (
	"context"
	"strings"
	"testing"
)

const fixedQuery = "SELECT id, name, eid, salary, ssn FROM credential WHERE name = ? AND Password = ?"

func failedChecks(t *testing.T, query string, bindings ...string) []string {
	t.Helper()
	checks, trace, err := CheckDefense(context.Background(), query, bindings)
	if err != nil {
		t.Fatalf("CheckDefense(%q): %v", query, err)
	}
	if trace == nil {
		t.Fatal("expected a trace of the Admin'# attack")
	}
	var failed []string
	for _, c := range checks {
		if !c.Passed {
			failed = append(failed, c.Name)
			if c.Detail == "" {
				t.Errorf("failed check %q has no explanation", c.Name)
			}
		}
	}
	return failed
}

func TestCheckDefense(t *testing.T) {
	if f := failedChecks(t, fixedQuery, VarUsername, VarPassword); len(f) != 0 {
		t.Errorf("correct fix failed: %v", f)
	}
	// Order of conditions is free as long as the values follow it.
	if f := failedChecks(t, "SELECT Name FROM credential WHERE Password = ? AND Name = ?;", VarPassword, VarUsername); len(f) != 0 {
		t.Errorf("reordered fix failed: %v", f)
	}

	// The starting query works for honest users and fails every attack.
	f := failedChecks(t, DefenseStartQuery)
	if len(f) != 5 {
		t.Errorf("starting query should fail the 4 input checks and the pasting check, got %v", f)
	}
	for _, name := range f {
		if strings.Contains(name, "can log in") {
			t.Errorf("starting query should allow normal logins: %v", f)
		}
	}

	cases := []struct {
		name, query string
		bindings    []string
		wantFailed  string
	}{
		{"only username bound", "SELECT name FROM credential WHERE name = ? AND Password = '$hashed_pwd'", []string{VarUsername}, "No variable is pasted"},
		{"swapped values", fixedQuery, []string{VarPassword, VarUsername}, "Alice can log in"},
		{"password check removed", "SELECT name FROM credential WHERE name = ?", []string{VarUsername}, "wrong password"},
		{"hardcoded user", "SELECT name FROM credential WHERE name = 'Alice'", nil, "Boby can log in"},
		{"returns nothing", "SELECT name FROM credential WHERE 0", nil, "Alice can log in"},
		{"no name column", "SELECT id FROM credential WHERE name = ? AND Password = ?", []string{VarUsername, VarPassword}, "Alice can log in"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := strings.Join(failedChecks(t, tc.query, tc.bindings...), "; ")
			if !strings.Contains(f, tc.wantFailed) {
				t.Errorf("failed checks %q, want one containing %q", f, tc.wantFailed)
			}
		})
	}
}

func TestCheckDefense_RefusesUntestableQueries(t *testing.T) {
	cases := []struct {
		name, query string
		bindings    []string
		want        string
	}{
		{"quoted placeholder", "SELECT name FROM credential WHERE name = '?' AND Password = '?'", []string{VarUsername, VarPassword}, "inside quotes"},
		{"missing value", fixedQuery, []string{VarUsername}, "2 ? placeholder(s), but you chose 1"},
		{"values without placeholders", DefenseStartQuery, []string{VarUsername}, "0 ? placeholder(s)"},
		{"unknown value", fixedQuery, []string{VarUsername, "x"}, "Unknown value"},
		{"not a select", "DELETE FROM credential", nil, "single SELECT"},
		{"empty", "  ", nil, "single SELECT"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := CheckDefense(context.Background(), tc.query, tc.bindings)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("got %v, want an error containing %q", err, tc.want)
			}
		})
	}
}
