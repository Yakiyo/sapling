package db

import (
	"errors"
	"testing"
)

func TestRewriteComments(t *testing.T) {
	cases := []struct {
		name        string
		input       string
		want        string
		wantChanged bool
	}{
		{
			name:        "SEED Task 2.1 login bypass",
			input:       "SELECT * FROM credential WHERE name = 'Admin'#' AND Password = 'x'",
			want:        "SELECT * FROM credential WHERE name = 'Admin'--' AND Password = 'x'",
			wantChanged: true,
		},
		{
			name:        "SEED Task 2.2 login bypass with space",
			input:       "SELECT * FROM credential WHERE name = 'Admin' #' AND Password = ''",
			want:        "SELECT * FROM credential WHERE name = 'Admin' --' AND Password = ''",
			wantChanged: true,
		},
		{
			name:        "SEED Task 3.2 UPDATE Boby salary",
			input:       "UPDATE credential SET nickname='BobyPoor', Salary=1 WHERE Name='Boby' #', email='a@b.test' WHERE ID=2",
			want:        "UPDATE credential SET nickname='BobyPoor', Salary=1 WHERE Name='Boby' --', email='a@b.test' WHERE ID=2",
			wantChanged: true,
		},
		{
			name:        "hash inside single-quoted literal preserved",
			input:       "UPDATE credential SET address='Apt #4' WHERE ID=2",
			want:        "UPDATE credential SET address='Apt #4' WHERE ID=2",
			wantChanged: false,
		},
		{
			name:        "hash inside string after escaped quote preserved",
			input:       "UPDATE credential SET address='O''Brien Apt #4' WHERE ID=2",
			want:        "UPDATE credential SET address='O''Brien Apt #4' WHERE ID=2",
			wantChanged: false,
		},
		{
			name:        "hash after string with escaped quote rewritten",
			input:       "SELECT * FROM credential WHERE name='O''Brien' # trailing",
			want:        "SELECT * FROM credential WHERE name='O''Brien' -- trailing",
			wantChanged: true,
		},
		{
			name:        "hash inside double quotes preserved",
			input:       `SELECT "#tag" FROM credential`,
			want:        `SELECT "#tag" FROM credential`,
			wantChanged: false,
		},
		{
			name:        "hash inside backticks preserved",
			input:       "SELECT `col#1` FROM credential",
			want:        "SELECT `col#1` FROM credential",
			wantChanged: false,
		},
		{
			name:        "hash inside existing -- comment preserved",
			input:       "SELECT * FROM credential -- keep # here\nWHERE Name='Alice' # rewrite me",
			want:        "SELECT * FROM credential -- keep # here\nWHERE Name='Alice' -- rewrite me",
			wantChanged: true,
		},
		{
			name:        "hash inside block comment preserved",
			input:       "SELECT /* # keep */ * FROM credential",
			want:        "SELECT /* # keep */ * FROM credential",
			wantChanged: false,
		},
		{
			name:        "no hash unchanged",
			input:       "SELECT * FROM credential WHERE Name='Alice';",
			want:        "SELECT * FROM credential WHERE Name='Alice';",
			wantChanged: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, changed := RewriteComments(tc.input)
			if got != tc.want {
				t.Errorf("RewriteComments() = %q, want %q", got, tc.want)
			}
			if changed != tc.wantChanged {
				t.Errorf("RewriteComments() changed = %v, want %v", changed, tc.wantChanged)
			}
		})
	}
}

func TestRejectStackedStatements(t *testing.T) {
	cases := []struct {
		name      string
		sql       string
		wantError bool
	}{
		{
			name: "single query no semicolon",
			sql:  "SELECT * FROM credential WHERE Name='Alice'",
		},
		{
			name: "single query trailing semicolon",
			sql:  "SELECT * FROM credential WHERE Name='Alice';",
		},
		{
			name: "single query trailing semicolon and whitespace",
			sql:  "SELECT * FROM credential WHERE Name='Alice';   \n\t ",
		},
		{
			name: "single query trailing semicolon and -- comment",
			sql:  "SELECT * FROM credential WHERE Name='Alice'; -- trailing comment",
		},
		{
			name: "single query trailing semicolon and # comment",
			sql:  "SELECT * FROM credential WHERE Name='Alice'; # trailing hash",
		},
		{
			name: "semicolon inside single quotes allowed",
			sql:  "SELECT 'hello;world' FROM credential;",
		},
		{
			name: "semicolon inside string with escaped quotes allowed",
			sql:  "SELECT 'it''s;fine' FROM credential WHERE Name='Alice'",
		},
		{
			name: "semicolon inside double quotes allowed",
			sql:  `SELECT "a;b" FROM credential`,
		},
		{
			name: "semicolon inside block comment allowed",
			sql:  "SELECT /* ; */ * FROM credential",
		},
		{
			name: "semicolon inside hash comment allowed (Task 2.1)",
			sql:  "SELECT * FROM credential WHERE name = 'Admin'#' AND Password=';foo'",
		},
		{
			name:      "stacked SELECT and UPDATE rejected",
			sql:       "SELECT 1; UPDATE credential SET Salary=99999 WHERE Name='Alice'",
			wantError: true,
		},
		{
			name:      "SEED Task 2.3 login stacked query rejected",
			sql:       "SELECT * FROM credential WHERE name = 'Admin'; UPDATE credential SET Salary=99999 WHERE Name='Alice'; # ' AND Password = ''",
			wantError: true,
		},
		{
			name:      "stacked query after escaped quote rejected",
			sql:       "SELECT 'it''s'; DROP TABLE credential;",
			wantError: true,
		},
		{
			name:      "stacked query with leading whitespace and newline rejected",
			sql:       "SELECT * FROM credential;\nSELECT * FROM lab_meta;",
			wantError: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := RejectStackedStatements(tc.sql)
			if tc.wantError {
				if err == nil {
					t.Fatalf("expected ErrStackedQuery for %q, got nil", tc.sql)
				}
				if !errors.Is(err, ErrStackedQuery) {
					t.Fatalf("expected ErrStackedQuery, got %v", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error for %q: %v", tc.sql, err)
			}
		})
	}
}

func TestPrepareVulnQuery(t *testing.T) {
	q, notes, err := PrepareVulnQuery("SELECT * FROM credential WHERE name = 'Admin'#' AND Password = ''")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(notes) != 1 {
		t.Fatalf("expected one rewrite note, got %v", notes)
	}
	if q != "SELECT * FROM credential WHERE name = 'Admin'--' AND Password = ''" {
		t.Fatalf("unexpected prepared query: %q", q)
	}

	if _, _, err := PrepareVulnQuery("SELECT 1; DELETE FROM credential; #"); !errors.Is(err, ErrStackedQuery) {
		t.Fatalf("expected ErrStackedQuery, got %v", err)
	}
}

func TestRewriteOperators(t *testing.T) {
	cases := []struct{ in, want string }{
		{"a || b", "a  OR  b"},
		{"''||1=1", "'' OR 1=1"},
		{"a && b", "a  AND  b"},
		{"a | b & c", "a | b & c"},
		{"'a||b' = \"c&&d\"", "'a||b' = \"c&&d\""},
		{"1 -- x || y\n|| 2", "1 -- x || y\n OR  2"},
		{"/* || */ 1", "/* || */ 1"},
		{"|", "|"},
		{"", ""},
	}
	for _, tc := range cases {
		got, changed := RewriteOperators(tc.in)
		if got != tc.want || changed != (tc.in != tc.want) {
			t.Errorf("RewriteOperators(%q) = %q, %v; want %q", tc.in, got, changed, tc.want)
		}
	}
}

func TestCountPlaceholders(t *testing.T) {
	cases := map[string]int{
		"a = ? AND b = ?":        2,
		"a = '?' AND b = \"?\"":  0,
		"a = 'it''s ?' OR b = ?": 1,
		"a = ? -- ?\n AND b = ?": 2,
		"a = ? # ?":              1,
		"/* ? */ ?":              1,
		"":                       0,
	}
	for in, want := range cases {
		if got := CountPlaceholders(in); got != want {
			t.Errorf("CountPlaceholders(%q) = %d, want %d", in, got, want)
		}
	}
}

func TestTranslateMySQLCommand(t *testing.T) {
	cases := []struct {
		input         string
		wantTranslate bool
		wantContains  string
	}{
		{"SHOW TABLES;", true, "sqlite_master"},
		{"show tables", true, "sqlite_master"},
		{"SHOW FULL TABLES;", true, "sqlite_master"},
		{"DESCRIBE credential;", true, `PRAGMA table_info("credential")`},
		{"desc `credential`", true, `PRAGMA table_info("credential")`},
		{"SELECT * FROM credential WHERE Name='Alice';", false, "SELECT * FROM credential"},
		{"SHOW COLUMNS FROM credential;", true, `PRAGMA table_info("credential")`},
		{"DESCRIBE credential; -- note", true, `PRAGMA table_info("credential")`},
		{"SHOW DATABASES;", true, "sqllab_users"},
		{"use sqllab_users;", true, "Database changed"},
		{"use other_db;", false, "use other_db"},
		{"DESCRIBE bad;name", false, "DESCRIBE bad;name"},
	}

	for _, tc := range cases {
		t.Run(tc.input, func(t *testing.T) {
			got, did := TranslateMySQLCommand(tc.input)
			if did != tc.wantTranslate {
				t.Errorf("didTranslate = %v, want %v (got %q)", did, tc.wantTranslate, got)
			}
			if tc.wantContains != "" && !contains(got, tc.wantContains) {
				t.Errorf("got %q, want substring %q", got, tc.wantContains)
			}
		})
	}
}

func contains(s, sub string) bool {
	return len(s) >= len(sub) && (s == sub || len(sub) == 0 || indexOf(s, sub) >= 0)
}

func indexOf(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}
