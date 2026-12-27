package web

import (
	"encoding/json"
	"net/http"

	"github.com/Yakiyo/sapling/internal/db"
	"github.com/Yakiyo/sapling/internal/vuln"
)

// SQLConsolePageData powers sql_console.html for Task 1.
type SQLConsolePageData struct {
	PageData
	Query        string
	HasResult    bool
	HasRows      bool
	Columns      []string
	Rows         [][]string
	RowsAffected int64
	ExecutedSQL  string
	CompatNotes  []string
	Error        string
}

type healthResponse struct {
	Status        string `json:"status"`
	DBOK          bool   `json:"db_ok"`
	EmployeeCount int    `json:"employee_count"`
	VulnEnabled   bool   `json:"vuln_enabled"`
}

func (s *Server) handleHome(w http.ResponseWriter, r *http.Request) {
	dbOK, count := db.Health(r.Context(), s.db)
	sqliteVer := ""
	if dbOK {
		if v, err := db.SQLiteVersion(r.Context(), s.db); err == nil {
			sqliteVer = v
		}
	}

	data := s.basePageData("Portal", "portal", "home")
	data.DBOK = dbOK
	data.EmployeeCount = count
	data.SQLiteVersion = sqliteVer

	s.render(w, http.StatusOK, "home.html", data)
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	dbOK, count := db.Health(r.Context(), s.db)
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	resp := healthResponse{
		Status:        "ok",
		DBOK:          dbOK,
		EmployeeCount: count,
		VulnEnabled:   s.cfg.VulnEnabled(),
	}
	_ = json.NewEncoder(w).Encode(resp)
}

func (s *Server) handleSQLConsoleForm(w http.ResponseWriter, r *http.Request) {
	data := SQLConsolePageData{
		PageData: s.basePageData("SQL Console", "portal", "sql"),
		Query:    r.URL.Query().Get("query"),
	}
	s.render(w, http.StatusOK, "sql_console.html", data)
}

func (s *Server) handleSQLConsoleExec(w http.ResponseWriter, r *http.Request) {
	query := r.FormValue("query")
	res, err := vuln.ExecuteConsoleQuery(r.Context(), s.db, query)

	base := s.basePageData("SQL Console", "portal", "sql")
	base.Trace = res.Trace

	data := SQLConsolePageData{
		PageData:     base,
		Query:        query,
		Columns:      res.Columns,
		Rows:         res.Rows,
		HasRows:      res.HasRows,
		RowsAffected: res.RowsAffected,
	}
	if res.Trace != nil {
		data.ExecutedSQL = res.Trace.ExecutedSQL
		data.CompatNotes = res.Trace.CompatibilityNotes
	}

	status := http.StatusOK
	if err != nil {
		data.Error = err.Error()
		status = http.StatusBadRequest
	} else {
		data.HasResult = true
	}

	s.render(w, status, "sql_console.html", data)
}
