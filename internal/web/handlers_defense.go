package web

import (
	"net/http"
	"strings"

	"github.com/Yakiyo/sapling/internal/vuln"
)

// DefensePageData powers prepared_statement.html for Task 4.
type DefensePageData struct {
	PageData
	Query  string
	Slots  []DefenseSlot
	Checks []vuln.DefenseCheck
	Passed int
	Solved bool
	PHP    string
	Error  string
}

// DefenseSlot is the value selector for one `?` placeholder.
type DefenseSlot struct {
	Number   int
	Field    string
	Selected string
	Options  []string
}

var defenseFields = []string{"bind1", "bind2"}

func (s *Server) handleDefense(w http.ResponseWriter, r *http.Request) {
	data := DefensePageData{
		PageData: s.pageData(w, r, "Task 4: Prepared Statement", "portal", "exercises"),
		Query:    vuln.DefenseStartQuery,
	}
	for i, field := range defenseFields {
		data.Slots = append(data.Slots, DefenseSlot{
			Number:   i + 1,
			Field:    field,
			Selected: r.PostFormValue(field),
			Options:  []string{vuln.VarUsername, vuln.VarPassword},
		})
	}
	if r.Method != http.MethodPost {
		s.render(w, http.StatusOK, "prepared_statement.html", data)
		return
	}

	data.Query = r.PostFormValue("query")
	var bindings []string
	for _, slot := range data.Slots {
		bindings = append(bindings, slot.Selected)
	}
	for len(bindings) > 0 && bindings[len(bindings)-1] == "" {
		bindings = bindings[:len(bindings)-1]
	}

	checks, trace, err := vuln.CheckDefense(r.Context(), data.Query, bindings)
	if err != nil {
		data.Error = err.Error()
		s.render(w, http.StatusBadRequest, "prepared_statement.html", data)
		return
	}
	data.Checks = checks
	data.Trace = trace
	for _, c := range checks {
		if c.Passed {
			data.Passed++
		}
	}
	data.Solved = data.Passed == len(checks)
	if data.Solved {
		data.PHP = defensePHP(data.Query, bindings)
	}
	s.render(w, http.StatusOK, "prepared_statement.html", data)
}

// defensePHP shows a solved query as the PHP a student would write in the
// original lab's defense/unsafe.php.
func defensePHP(query string, bindings []string) string {
	oneLine := strings.Join(strings.Fields(query), " ")
	escaped := strings.NewReplacer(`\`, `\\`, `"`, `\"`, `$`, `\$`).Replace(oneLine)
	return `$stmt = $conn->prepare("` + escaped + `");
$stmt->bind_param("` + strings.Repeat("s", len(bindings)) + `", ` + strings.Join(bindings, ", ") + `);
$stmt->execute();`
}
