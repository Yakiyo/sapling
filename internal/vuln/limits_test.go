package vuln

import (
	"context"
	"errors"
	"testing"
	"time"
)

const endless = "WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM c) SELECT "

func TestQueryLimits(t *testing.T) {
	old := queryTimeout
	queryTimeout = 200 * time.Millisecond
	t.Cleanup(func() { queryTimeout = old })

	conn := openSeededDB(t)
	ctx := context.Background()
	sub := "(" + endless + "count(*) FROM c)"

	if _, err := ExecuteConsoleQuery(ctx, conn, endless+"count(*) FROM c"); !errors.Is(err, ErrQueryTimeout) {
		t.Errorf("console SELECT: got %v, want ErrQueryTimeout", err)
	}
	if _, err := ExecuteConsoleQuery(ctx, conn, "UPDATE credential SET Salary="+sub); !errors.Is(err, ErrQueryTimeout) {
		t.Errorf("console UPDATE: got %v, want ErrQueryTimeout", err)
	}
	if _, _, _, err := Authenticate(ctx, conn, "' OR "+sub+" #", ""); !errors.Is(err, ErrQueryTimeout) {
		t.Errorf("login: got %v, want ErrQueryTimeout", err)
	}
	if _, err := UpdateProfile(ctx, conn, 2, ProfileEditInput{NickName: "N', Salary=" + sub + " #"}); !errors.Is(err, ErrQueryTimeout) {
		t.Errorf("profile edit: got %v, want ErrQueryTimeout", err)
	}

	// The shared connection is usable again and nothing was changed.
	res, err := ExecuteConsoleQuery(ctx, conn, "SELECT Salary FROM credential WHERE Name='Alice'")
	if err != nil || len(res.Rows) != 1 || res.Rows[0][0] != "20000" {
		t.Fatalf("after timeouts: rows=%v err=%v", res.Rows, err)
	}
}

func TestConsoleRowCap(t *testing.T) {
	conn := openSeededDB(t)
	res, err := ExecuteConsoleQuery(context.Background(), conn, endless+"x FROM c")
	if err != nil {
		t.Fatalf("endless rows: %v", err)
	}
	if len(res.Rows) != maxConsoleRows || !res.Truncated {
		t.Errorf("got %d rows, truncated=%v; want %d, true", len(res.Rows), res.Truncated, maxConsoleRows)
	}
}
