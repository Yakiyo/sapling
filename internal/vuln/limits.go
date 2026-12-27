// INTENTIONALLY VULNERABLE CODE — FOR LOCAL EDUCATIONAL USE ONLY.
package vuln

import (
	"context"
	"errors"
	"time"
)

// maxConsoleRows caps how many rows the SQL console reads from one query.
const maxConsoleRows = 1000

// queryTimeout bounds each student-controlled query. All requests share one
// database connection, so an endless query would otherwise block the whole app.
var queryTimeout = 5 * time.Second

// ErrQueryTimeout is returned when a query runs longer than queryTimeout.
var ErrQueryTimeout = errors.New("query stopped: it ran longer than the lab's time limit")

func withQueryTimeout(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(ctx, queryTimeout)
}

// queryErr replaces the driver's "interrupted" error with ErrQueryTimeout when
// the time limit was the cause.
func queryErr(ctx context.Context, err error) error {
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return ErrQueryTimeout
	}
	return err
}
