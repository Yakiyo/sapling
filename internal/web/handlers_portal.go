package web

import (
	"encoding/json"
	"net/http"

	"github.com/Yakiyo/sapling/internal/db"
	"github.com/Yakiyo/sapling/internal/exercises"
	"github.com/Yakiyo/sapling/internal/model"
	"github.com/Yakiyo/sapling/internal/vuln"
)

// QueryLogicPageData powers /exercises/query-logic dry-run comparator.
type QueryLogicPageData struct {
	PageData
	Scenario          string
	Input             string
	Password          string
	VulnSegments      []model.SQLSegment
	VulnPrepared      string
	VulnNotes         []string
	VulnBlocked       bool
	VulnError         string
	VulnExplanation   string
	SecureSQL         string
	SecureParams      []model.QueryParam
	SecureExplanation string
}

// HomePageData extends PageData with optional portal notices.
type HomePageData struct {
	PageData
	Notice    string
	Exercises []exercises.Exercise
}

// SQLConsolePageData powers sql_console.html for Task 1.
type SQLConsolePageData struct {
	PageData
	Query        string
	HasResult    bool
	HasRows      bool
	Truncated    bool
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

	base := s.pageData(w, r, "Portal", "portal", "home")
	base.DBOK = dbOK
	base.EmployeeCount = count
	base.SQLiteVersion = sqliteVer

	notice := ""
	if r.URL.Query().Get("reset") == "1" {
		notice = "Database reset to the 6 canonical SEED Labs employee records and all active sessions cleared."
	}

	s.render(w, http.StatusOK, "home.html", HomePageData{
		PageData:  base,
		Notice:    notice,
		Exercises: exercises.All(),
	})
}

func (s *Server) handleLabReset(w http.ResponseWriter, r *http.Request) {
	if err := db.Reset(r.Context(), s.db); err != nil {
		http.Error(w, "failed to reset database", http.StatusInternalServerError)
		return
	}
	s.sessions.ClearAll()
	http.Redirect(w, r, "/?reset=1", http.StatusFound)
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	dbOK, count := db.Health(r.Context(), s.db)
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	status, code := "ok", http.StatusOK
	if !dbOK {
		status, code = "degraded", http.StatusServiceUnavailable
	}
	resp := healthResponse{
		Status:        status,
		DBOK:          dbOK,
		EmployeeCount: count,
		VulnEnabled:   s.cfg.VulnEnabled(),
	}
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(resp)
}

func (s *Server) handleSQLConsoleForm(w http.ResponseWriter, r *http.Request) {
	data := SQLConsolePageData{
		PageData: s.pageData(w, r, "SQL Console", "portal", "sql"),
		Query:    r.URL.Query().Get("query"),
	}
	s.render(w, http.StatusOK, "sql_console.html", data)
}

func (s *Server) handleSQLConsoleExec(w http.ResponseWriter, r *http.Request) {
	query := r.FormValue("query")
	res, err := vuln.ExecuteConsoleQuery(r.Context(), s.db, query)

	base := s.pageData(w, r, "SQL Console", "portal", "sql")
	base.Trace = res.Trace

	data := SQLConsolePageData{
		PageData:     base,
		Query:        query,
		Columns:      res.Columns,
		Rows:         res.Rows,
		HasRows:      res.HasRows,
		Truncated:    res.Truncated,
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

func (s *Server) handleQueryLogic(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	scenario := r.FormValue("scenario")
	if scenario != "profile" {
		scenario = "login"
	}

	input := r.FormValue("input")
	password := r.FormValue("password")
	hasSubmitted := r.Method == http.MethodPost || r.URL.Query().Has("input") || r.URL.Query().Has("scenario")
	if !hasSubmitted {
		input = "Admin'#"
		password = "wrong"
	}

	var (
		sqlBefore   string
		sqlAfter    string
		secureSQL   string
		secParams   []model.QueryParam
		vulnExplain string
		secExplain  string
	)

	if scenario == "profile" {
		sqlBefore = "UPDATE credential SET nickname='"
		sqlAfter = "', email='alice@seed.test', address='100 Lab Way', PhoneNumber='555-0101' WHERE ID=1"
		secureSQL = "UPDATE credential SET nickname = ?, Email = ?, Address = ?, PhoneNumber = ? WHERE ID = ?"
		secParams = []model.QueryParam{
			{Name: "nickname", Value: input},
			{Name: "email", Value: "alice@seed.test"},
			{Name: "address", Value: "100 Lab Way"},
			{Name: "phone", Value: "555-0101"},
			{Name: "id", Value: "1"},
		}
		vulnExplain = "User input is concatenated directly into the SET clause. A single quote closes nickname, allowing extra column assignments (like Salary=1 or Password=SHA1(...)) and a new WHERE clause, while '#' comments out the original WHERE ID=1 restriction."
		secExplain = "The UPDATE statement structure and WHERE ID = ? clause are fixed before your input arrives. Input is bound strictly as a literal string value for nickname — it can never alter Salary, Password, or another user's row."
	} else {
		sqlBefore = "SELECT id, name, eid, salary, birth, ssn, phonenumber, address, email, nickname FROM credential WHERE name = '"
		sqlAfter = "' AND Password = '" + db.SHA1Hex(password) + "'"
		secureSQL = "SELECT ID, Name, EID, Salary, birth, ssn, PhoneNumber, Address, Email, nickname, PasswordBcrypt FROM credential WHERE Name = ? LIMIT 1"
		secParams = []model.QueryParam{
			{Name: "username", Value: input},
			{Name: "password (bcrypt verify)", Value: model.RedactedValue, Redacted: true},
		}
		vulnExplain = "User input is concatenated directly inside single quotes. A quote closes the name string early and '#' comments out the entire AND Password = '...' check, letting an attacker sign in without knowing the password."
		secExplain = "The SELECT statement structure is compiled separately from data. The database searches strictly for a row whose literal Name equals the bound value, then verifies the salted bcrypt hash in Go memory."
	}

	prepared, notes, err := db.PrepareVulnQuery(sqlBefore + input + sqlAfter)
	blocked := err != nil
	vulnErr := ""
	if err != nil {
		vulnErr = err.Error()
		vulnExplain = "Multiple semicolon-separated statements were detected. Matching PHP mysqli::query() (Task 2.3), Sapling blocks the entire query before executing anything."
	}

	data := QueryLogicPageData{
		PageData:          s.pageData(w, r, "Query Logic Lab", "portal", "logic"),
		Scenario:          scenario,
		Input:             input,
		VulnSegments:      model.BuildSQLSegments(sqlBefore, input, sqlAfter),
		VulnPrepared:      prepared,
		VulnNotes:         notes,
		VulnBlocked:       blocked,
		VulnError:         vulnErr,
		VulnExplanation:   vulnExplain,
		SecureSQL:         secureSQL,
		SecureParams:      secParams,
		SecureExplanation: secExplain,
	}
	s.render(w, http.StatusOK, "query_logic.html", data)
}
