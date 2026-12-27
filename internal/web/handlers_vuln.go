package web

import (
	"errors"
	"net/http"

	"github.com/Yakiyo/sapling/internal/auth"
	"github.com/Yakiyo/sapling/internal/db"
	"github.com/Yakiyo/sapling/internal/model"
	"github.com/Yakiyo/sapling/internal/vuln"
)

func (s *Server) handleVulnLoginForm(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.sessions.Get(r, auth.ModeVuln); ok {
		http.Redirect(w, r, "/unsafe_home.php", http.StatusFound)
		return
	}

	notice := ""
	if r.URL.Query().Get("logged_out") == "1" {
		notice = "You have been signed out of Vulnerable Mode."
	}

	data := LoginPageData{
		PageData:   s.pageData(w, r, "SEED Employee Login", "vuln", "vuln"),
		Heading:    "Sign in to SEED Employee App",
		Subheading: "Intentionally vulnerable GET login (unsafe_home.php) supporting Tasks 2.1, 2.2, and 2.3.",
		FormMethod: http.MethodGet,
		FormAction: "/unsafe_home.php",
		Notice:     notice,
	}
	s.render(w, http.StatusOK, "login.html", data)
}

// handleVulnHome serves /unsafe_home.php and /vuln/home.
//
// When username is supplied (via GET query string or POST form), it performs
// vulnerable authentication directly and renders the dashboard with 200 OK
// (no redirect) so Task 2.2 `curl` commands receive employee records verbatim.
func (s *Server) handleVulnHome(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	hasUsername := r.Form.Has("username") || r.URL.Query().Has("username")

	if hasUsername {
		username := r.FormValue("username")
		password := r.FormValue("Password")

		cred, ok, trace, err := vuln.Authenticate(r.Context(), s.db, username, password)
		if err != nil {
			status := http.StatusUnauthorized
			errMsg := err.Error()
			if errors.Is(err, db.ErrStackedQuery) {
				status = http.StatusBadRequest
			}
			s.renderVulnLoginError(w, r, status, username, errMsg, trace)
			return
		}
		if !ok {
			s.renderVulnLoginError(w, r, http.StatusUnauthorized, username, "Invalid username or password.", trace)
			return
		}

		// Issue Vulnerable Mode session cookie (isolated from Secure Mode).
		if _, err := s.sessions.Create(w, auth.ModeVuln, cred.ID, cred.Name); err != nil {
			http.Error(w, "failed to create session", http.StatusInternalServerError)
			return
		}

		s.renderVulnDashboard(w, r, cred, trace)
		return
	}

	// No credentials submitted: render dashboard if already authenticated in ModeVuln.
	sess, ok := s.sessions.Get(r, auth.ModeVuln)
	if !ok {
		http.Redirect(w, r, "/index.html", http.StatusFound)
		return
	}

	user, _, err := vuln.GetEmployeeByID(r.Context(), s.db, sess.UserID)
	if err != nil {
		// Fall back to session identity if row was deleted via SQL console.
		user = model.Credential{ID: sess.UserID, Name: sess.UserName}
	}
	s.renderVulnDashboard(w, r, user, s.flashTrace(sess, nil))
}

func (s *Server) handleVulnLogout(w http.ResponseWriter, r *http.Request) {
	s.sessions.Destroy(w, r, auth.ModeVuln)
	http.Redirect(w, r, "/index.html?logged_out=1", http.StatusFound)
}

func (s *Server) handleVulnProfileEditForm(w http.ResponseWriter, r *http.Request) {
	sess, ok := auth.SessionFromContext(r.Context())
	if !ok {
		http.Redirect(w, r, "/index.html", http.StatusFound)
		return
	}

	profile, trace, err := vuln.GetEmployeeByID(r.Context(), s.db, sess.UserID)
	if err != nil {
		profile = model.Credential{ID: sess.UserID, Name: sess.UserName}
	}

	base := s.pageData(w, r, "Edit Profile (Vulnerable)", "vuln", "vuln")
	base.Trace = trace
	data := ProfileEditPageData{
		PageData:           base,
		Profile:            profile,
		HomeURL:            "/unsafe_home.php",
		FormMethod:         http.MethodPost,
		FormAction:         "/unsafe_edit_backend.php",
		ShowPasswordChange: false,
	}
	s.render(w, http.StatusOK, "profile_edit.html", data)
}

// handleVulnProfileEditSubmit serves GET/POST /unsafe_edit_backend.php and
// POST /vuln/profile/edit (Tasks 3.1, 3.2, and 3.3).
func (s *Server) handleVulnProfileEditSubmit(w http.ResponseWriter, r *http.Request) {
	sess, ok := auth.SessionFromContext(r.Context())
	if !ok {
		http.Redirect(w, r, "/index.html", http.StatusFound)
		return
	}

	_ = r.ParseForm()
	input := vuln.ProfileEditInput{
		NickName:    r.FormValue("NickName"),
		Email:       r.FormValue("Email"),
		Address:     r.FormValue("Address"),
		PhoneNumber: r.FormValue("PhoneNumber"),
		Password:    r.FormValue("Password"),
	}

	trace, err := vuln.UpdateProfile(r.Context(), s.db, sess.UserID, input)
	if err != nil {
		status := http.StatusInternalServerError
		if errors.Is(err, db.ErrStackedQuery) {
			status = http.StatusBadRequest
		}
		profile, _, gerr := vuln.GetEmployeeByID(r.Context(), s.db, sess.UserID)
		if gerr != nil {
			profile = model.Credential{ID: sess.UserID, Name: sess.UserName}
		}
		base := s.pageData(w, r, "Edit Profile (Vulnerable)", "vuln", "vuln")
		base.Trace = trace

		data := ProfileEditPageData{
			PageData:           base,
			Profile:            profile,
			HomeURL:            "/unsafe_home.php",
			FormMethod:         http.MethodPost,
			FormAction:         "/unsafe_edit_backend.php",
			Error:              err.Error(),
			ShowPasswordChange: false,
		}
		s.render(w, status, "profile_edit.html", data)
		return
	}

	s.sessions.SetFlash(sess.ID, trace)
	http.Redirect(w, r, "/unsafe_home.php", http.StatusFound)
}

func (s *Server) renderVulnLoginError(w http.ResponseWriter, r *http.Request, status int, username, errMsg string, trace *model.QueryTrace) {
	base := s.pageData(w, r, "SEED Employee Login", "vuln", "vuln")
	base.Trace = trace

	data := LoginPageData{
		PageData:   base,
		Heading:    "Sign in to SEED Employee App",
		Subheading: "Intentionally vulnerable GET login (unsafe_home.php) supporting Tasks 2.1, 2.2, and 2.3.",
		FormMethod: http.MethodGet,
		FormAction: "/unsafe_home.php",
		Username:   username,
		Error:      errMsg,
	}
	s.render(w, status, "login.html", data)
}

func (s *Server) renderVulnDashboard(w http.ResponseWriter, r *http.Request, user model.Credential, loginTrace *model.QueryTrace) {
	employees, listTrace, err := vuln.ListVisibleEmployees(r.Context(), s.db, user)
	if err != nil {
		s.renderVulnLoginError(w, r, http.StatusInternalServerError, user.Name, err.Error(), listTrace)
		return
	}

	trace := loginTrace
	if trace == nil {
		trace = listTrace
	}

	base := s.pageData(w, r, "SEED Employee Dashboard", "vuln", "vuln")
	base.Trace = trace

	data := DashboardPageData{
		PageData:     base,
		CurrentUser:  user,
		IsAdmin:      user.IsAdmin(),
		Employees:    employees,
		EditURL:      "/unsafe_edit_frontend.php",
		LogoutURL:    "/logoff.php",
		LogoutMethod: http.MethodGet,
	}
	s.render(w, http.StatusOK, "home_dashboard.html", data)
}
