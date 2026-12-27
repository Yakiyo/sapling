package web

import (
	"errors"
	"net/http"

	"github.com/Yakiyo/sapling/internal/auth"
	"github.com/Yakiyo/sapling/internal/model"
	"github.com/Yakiyo/sapling/internal/secure"
)

// LoginPageData powers the shared login.html template in both Secure and Vuln modes.
type LoginPageData struct {
	PageData
	Heading    string
	Subheading string
	FormMethod string
	FormAction string
	Username   string
	CSRFToken  string
	Error      string
	Notice     string
}

// DashboardPageData powers the shared home_dashboard.html template.
type DashboardPageData struct {
	PageData
	CurrentUser  model.Credential
	IsAdmin      bool
	Employees    []model.Credential
	EditURL      string
	LogoutURL    string
	LogoutMethod string
	CSRFToken    string
	Notice       string
	Error        string
}

// ProfileEditPageData powers the shared profile_edit.html template.
type ProfileEditPageData struct {
	PageData
	Profile            model.Credential
	HomeURL            string
	FormMethod         string
	FormAction         string
	CSRFToken          string
	Notice             string
	Error              string
	ShowPasswordChange bool
	PasswordAction     string
	PasswordNotice     string
	PasswordError      string
}

func (s *Server) handleSecureLoginForm(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.sessions.Get(r, auth.ModeSecure); ok {
		http.Redirect(w, r, "/secure/home", http.StatusFound)
		return
	}

	csrfToken, err := auth.EnsureCSRFToken(w, r)
	if err != nil {
		http.Error(w, "failed to initialize session token", http.StatusInternalServerError)
		return
	}

	notice := ""
	if r.URL.Query().Get("logged_out") == "1" {
		notice = "You have been signed out of Secure Mode."
	}

	base := s.basePageData("Secure Login", "secure", "secure")
	base.ResetCSRFToken = csrfToken
	data := LoginPageData{
		PageData:   base,
		Heading:    "Sign in to Secure Employee App",
		Subheading: "Authenticated with parameterized SQLite queries and salted bcrypt hashing.",
		FormMethod: http.MethodPost,
		FormAction: "/secure/login",
		CSRFToken:  csrfToken,
		Notice:     notice,
	}
	s.render(w, http.StatusOK, "login.html", data)
}

func (s *Server) handleSecureLoginSubmit(w http.ResponseWriter, r *http.Request) {
	username := r.FormValue("username")
	password := r.FormValue("Password")

	cred, trace, err := secure.Authenticate(r.Context(), s.db, username, password)
	if err != nil {
		csrfToken, _ := auth.EnsureCSRFToken(w, r)
		base := s.basePageData("Secure Login", "secure", "secure")
		base.ResetCSRFToken = csrfToken
		base.Trace = trace

		errMsg := secure.ErrInvalidCredentials.Error()
		if errors.Is(err, secure.ErrDatabase) {
			errMsg = secure.ErrDatabase.Error()
		}

		data := LoginPageData{
			PageData:   base,
			Heading:    "Sign in to Secure Employee App",
			Subheading: "Authenticated with parameterized SQLite queries and salted bcrypt hashing.",
			FormMethod: http.MethodPost,
			FormAction: "/secure/login",
			Username:   username,
			CSRFToken:  csrfToken,
			Error:      errMsg,
		}
		s.render(w, http.StatusUnauthorized, "login.html", data)
		return
	}

	sess, err := s.sessions.Create(w, auth.ModeSecure, cred.ID, cred.Name)
	if err != nil {
		http.Error(w, "failed to create session", http.StatusInternalServerError)
		return
	}
	s.sessions.SetFlash(sess.ID, trace)

	http.Redirect(w, r, "/secure/home", http.StatusFound)
}

func (s *Server) handleSecureLogout(w http.ResponseWriter, r *http.Request) {
	s.sessions.Destroy(w, r, auth.ModeSecure)
	http.Redirect(w, r, "/secure/login?logged_out=1", http.StatusFound)
}

func (s *Server) handleSecureHome(w http.ResponseWriter, r *http.Request) {
	sess, ok := auth.SessionFromContext(r.Context())
	if !ok {
		http.Redirect(w, r, "/secure/login", http.StatusFound)
		return
	}

	actor, _, err := secure.GetEmployeeByID(r.Context(), s.db, sess.UserID)
	if err != nil {
		s.sessions.Destroy(w, r, auth.ModeSecure)
		http.Redirect(w, r, "/secure/login", http.StatusFound)
		return
	}

	employees, trace, err := secure.ListVisibleEmployees(r.Context(), s.db, sess.UserID)
	if err != nil {
		http.Error(w, secure.ErrDatabase.Error(), http.StatusInternalServerError)
		return
	}

	csrfToken, err := auth.EnsureCSRFToken(w, r)
	if err != nil {
		http.Error(w, "failed to initialize session token", http.StatusInternalServerError)
		return
	}

	notice := ""
	if r.URL.Query().Get("updated") == "1" {
		notice = "Your profile was updated safely using parameterized SQL."
	}

	base := s.basePageData("Secure Dashboard", "secure", "secure")
	base.ResetCSRFToken = csrfToken
	base.Trace = s.flashTrace(sess, trace)

	data := DashboardPageData{
		PageData:     base,
		CurrentUser:  actor,
		IsAdmin:      actor.IsAdmin(),
		Employees:    employees,
		EditURL:      "/secure/profile/edit",
		LogoutURL:    "/secure/logout",
		LogoutMethod: http.MethodPost,
		CSRFToken:    csrfToken,
		Notice:       notice,
	}
	s.render(w, http.StatusOK, "home_dashboard.html", data)
}

func (s *Server) handleSecureProfileEditForm(w http.ResponseWriter, r *http.Request) {
	sess, ok := auth.SessionFromContext(r.Context())
	if !ok {
		http.Redirect(w, r, "/secure/login", http.StatusFound)
		return
	}

	profile, trace, err := secure.GetEmployeeByID(r.Context(), s.db, sess.UserID)
	if err != nil {
		http.Redirect(w, r, "/secure/login", http.StatusFound)
		return
	}

	csrfToken, err := auth.EnsureCSRFToken(w, r)
	if err != nil {
		http.Error(w, "failed to initialize session token", http.StatusInternalServerError)
		return
	}

	base := s.basePageData("Edit Profile (Secure)", "secure", "secure")
	base.ResetCSRFToken = csrfToken
	base.Trace = trace

	data := ProfileEditPageData{
		PageData:           base,
		Profile:            profile,
		HomeURL:            "/secure/home",
		FormMethod:         http.MethodPost,
		FormAction:         "/secure/profile/edit",
		CSRFToken:          csrfToken,
		ShowPasswordChange: true,
		PasswordAction:     "/secure/profile/password",
	}
	s.render(w, http.StatusOK, "profile_edit.html", data)
}

func (s *Server) handleSecureProfileEditSubmit(w http.ResponseWriter, r *http.Request) {
	sess, ok := auth.SessionFromContext(r.Context())
	if !ok {
		http.Redirect(w, r, "/secure/login", http.StatusFound)
		return
	}

	update := model.ProfileUpdate{
		Nickname:    r.FormValue("NickName"),
		Email:       r.FormValue("Email"),
		Address:     r.FormValue("Address"),
		PhoneNumber: r.FormValue("PhoneNumber"),
	}

	trace, err := secure.UpdateProfile(r.Context(), s.db, sess.UserID, update)
	if err != nil {
		s.renderSecureProfileError(w, r, sess.UserID, http.StatusBadRequest, trace, err.Error(), "")
		return
	}

	s.sessions.SetFlash(sess.ID, trace)
	http.Redirect(w, r, "/secure/home?updated=1", http.StatusFound)
}

func (s *Server) handleSecurePasswordChange(w http.ResponseWriter, r *http.Request) {
	sess, ok := auth.SessionFromContext(r.Context())
	if !ok {
		http.Redirect(w, r, "/secure/login", http.StatusFound)
		return
	}

	currentPassword := r.FormValue("current_password")
	newPassword := r.FormValue("new_password")
	confirmPassword := r.FormValue("confirm_password")

	if newPassword != confirmPassword {
		s.renderSecureProfileError(w, r, sess.UserID, http.StatusBadRequest, nil, "", "New password and confirmation do not match.")
		return
	}

	trace, err := secure.ChangePassword(r.Context(), s.db, sess.UserID, currentPassword, newPassword)
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, secure.ErrInvalidCurrentPassword) {
			status = http.StatusUnauthorized
		} else if errors.Is(err, secure.ErrDatabase) {
			status = http.StatusInternalServerError
		}
		s.renderSecureProfileError(w, r, sess.UserID, status, trace, "", err.Error())
		return
	}

	// Rotate this session and sign out the user's other browsers, which may
	// belong to whoever knew the old password.
	rotated, err := s.sessions.Rotate(w, r, auth.ModeSecure)
	if err != nil {
		http.Error(w, "failed to rotate session", http.StatusInternalServerError)
		return
	}
	s.sessions.DestroyOthers(rotated)

	profile, _, err := secure.GetEmployeeByID(r.Context(), s.db, sess.UserID)
	if err != nil {
		http.Redirect(w, r, "/secure/login", http.StatusFound)
		return
	}

	csrfToken, _ := auth.EnsureCSRFToken(w, r)
	base := s.basePageData("Edit Profile (Secure)", "secure", "secure")
	base.ResetCSRFToken = csrfToken
	base.Trace = trace

	data := ProfileEditPageData{
		PageData:           base,
		Profile:            profile,
		HomeURL:            "/secure/home",
		FormMethod:         http.MethodPost,
		FormAction:         "/secure/profile/edit",
		CSRFToken:          csrfToken,
		ShowPasswordChange: true,
		PasswordAction:     "/secure/profile/password",
		PasswordNotice:     "Password updated. Your session was rotated and your other sessions were signed out.",
	}
	s.render(w, http.StatusOK, "profile_edit.html", data)
}

func (s *Server) renderSecureProfileError(
	w http.ResponseWriter,
	r *http.Request,
	userID int,
	status int,
	trace *model.QueryTrace,
	profileErr, passwordErr string,
) {
	profile, _, err := secure.GetEmployeeByID(r.Context(), s.db, userID)
	if err != nil {
		http.Redirect(w, r, "/secure/login", http.StatusFound)
		return
	}

	csrfToken, _ := auth.EnsureCSRFToken(w, r)
	base := s.basePageData("Edit Profile (Secure)", "secure", "secure")
	base.ResetCSRFToken = csrfToken
	base.Trace = trace

	data := ProfileEditPageData{
		PageData:           base,
		Profile:            profile,
		HomeURL:            "/secure/home",
		FormMethod:         http.MethodPost,
		FormAction:         "/secure/profile/edit",
		CSRFToken:          csrfToken,
		Error:              profileErr,
		ShowPasswordChange: true,
		PasswordAction:     "/secure/profile/password",
		PasswordError:      passwordErr,
	}
	s.render(w, status, "profile_edit.html", data)
}
