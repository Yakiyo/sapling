package exercises

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCatalog_CoversEveryTask(t *testing.T) {
	want := []string{"task-1", "task-2-1", "task-2-2", "task-2-3", "task-3-1", "task-3-2", "task-3-3", "task-4", "query-logic-guide"}
	all := All()
	if len(all) != len(want) {
		t.Fatalf("got %d guides, want %d", len(all), len(want))
	}
	for i, ex := range all {
		if ex.Slug != want[i] {
			t.Errorf("guide %d is %q, want %q", i, ex.Slug, want[i])
		}
		if ex.Title == "" || ex.Summary == "" || ex.Goal == "" || ex.Route == "" || ex.OpenURL == "" || ex.OpenLabel == "" || len(ex.Steps) == 0 || len(ex.Checklist) == 0 {
			t.Errorf("%s is missing content", ex.Slug)
		}
		if (ex.Vulnerable == nil) != (ex.Secure == nil) || (ex.Vulnerable == nil) != (ex.Compare == "") {
			t.Errorf("%s needs both snippets and an explanation, or none", ex.Slug)
		}
	}
}

func TestFind_Neighbours(t *testing.T) {
	if ex, prev, next := Find("task-1"); ex == nil || prev != nil || next == nil || next.Slug != "task-2-1" {
		t.Error("task-1 should be first, followed by task-2-1")
	}
	if ex, prev, next := Find("query-logic-guide"); ex == nil || next != nil || prev == nil || prev.Slug != "task-4" {
		t.Error("query-logic-guide should be last, after task-4")
	}
	if ex, _, _ := Find("nope"); ex != nil {
		t.Error("unknown slug should not be found")
	}
}

// Guides quote Sapling's own code. This fails when the code changes and the
// guide does not.
func TestSnippets_MatchSource(t *testing.T) {
	for _, ex := range All() {
		for _, sn := range []*Snippet{ex.Vulnerable, ex.Secure} {
			if sn == nil {
				continue
			}
			src, err := os.ReadFile(filepath.Join("..", "..", filepath.FromSlash(sn.File)))
			if err != nil {
				t.Fatalf("%s: %v", ex.Slug, err)
			}
			lines := strings.Split(string(src), "\n")
			pos := 0
			for _, want := range strings.Split(sn.Code, "\n") {
				want = strings.TrimSpace(want)
				for pos < len(lines) && strings.TrimSpace(lines[pos]) != want {
					pos++
				}
				if pos == len(lines) {
					t.Errorf("%s: line not found (in order) in %s:\n%s", ex.Slug, sn.File, want)
					break
				}
				pos++
			}
		}
	}
}
