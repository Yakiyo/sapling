package web

import (
	"encoding/json"
	"net/http"

	"github.com/Yakiyo/sapling/internal/db"
)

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
