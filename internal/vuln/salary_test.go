package vuln

import (
	"context"
	"testing"

	"github.com/Yakiyo/sapling/internal/model"
)

// MySQL 8.0 strict mode rejects text in an integer column. Without the same
// rule, one bad salary makes every page that lists employees fail.
func TestUpdateProfile_RejectsNonIntegerSalary(t *testing.T) {
	conn := openSeededDB(t)
	ctx := context.Background()

	set := func(expr string) error {
		_, err := UpdateProfile(ctx, conn, 1, ProfileEditInput{
			NickName: "N', Salary=" + expr + " WHERE Name='Boby' #",
		})
		return err
	}

	for _, expr := range []string{"'abc'", "''", "x'00'"} {
		if err := set(expr); err == nil {
			t.Errorf("Salary=%s was accepted, want an error", expr)
		}
	}
	// Quoted and computed integers still work, as in the SEED lab.
	for _, expr := range []string{"'1'", "Salary+1", "-5", "2"} {
		if err := set(expr); err != nil {
			t.Errorf("Salary=%s was rejected: %v", expr, err)
		}
	}

	list, _, err := ListVisibleEmployees(ctx, conn, model.Credential{ID: 6, Name: "Admin"})
	if err != nil || len(list) != 6 {
		t.Fatalf("admin view: %d records, err=%v", len(list), err)
	}
}
