package vuln

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestExecuteConsoleQuery_BlocksUnsafeStatements(t *testing.T) {
	conn := openSeededDB(t)
	ctx := context.Background()
	out := filepath.ToSlash(filepath.Join(t.TempDir(), "out.db"))

	for _, q := range []string{
		"ATTACH DATABASE '" + out + "' AS x",
		"VACUUM INTO '" + out + "'",
		"; vacuum into '" + out + "'",
		"/* c */ -- d\n ATTACH '" + out + "' AS x",
		"/*/ */ VACUUM INTO '" + out + "'",
		"\ufeffVACUUM INTO '" + out + "'",
		"# note\nBEGIN",
		"COMMIT",
		"PRAGMA query_only=ON",
		"PRAGMA table_info=1",
	} {
		if _, err := ExecuteConsoleQuery(ctx, conn, q); !errors.Is(err, ErrConsoleStatement) {
			t.Errorf("%q: got %v, want ErrConsoleStatement", q, err)
		}
	}
	if _, err := os.Stat(out); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a blocked statement created %s", out)
	}

	for _, q := range []string{
		"PRAGMA table_info(credential);",
		"/* c */ SELECT 1",
		"WITH a AS (SELECT 1) SELECT * FROM a",
		"UPDATE credential SET Salary=1 WHERE Name='Ted'",
		"CREATE TABLE notes(a)",
		"DROP TABLE notes",
	} {
		if _, err := ExecuteConsoleQuery(ctx, conn, q); err != nil {
			t.Errorf("%q should stay available: %v", q, err)
		}
	}
}
