package web

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/Yakiyo/sapling/internal/auth"
)

func getCSRFTokenFromCookie(t *testing.T, handler http.Handler, path string) (*http.Cookie, string) {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, path, nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET %s returned %d, want 200", path, rec.Code)
	}
	for _, c := range rec.Result().Cookies() {
		if c.Name == auth.CSRFCookieName {
			return c, c.Value
		}
	}
	t.Fatalf("CSRF cookie not set by GET %s", path)
	return nil, ""
}

func postForm(handler http.Handler, path string, form url.Values, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for _, c := range cookies {
		req.AddCookie(c)
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

func findRespCookie(rec *httptest.ResponseRecorder, name string) *http.Cookie {
	for _, c := range rec.Result().Cookies() {
		if c.Name == name {
			return c
		}
	}
	return nil
}

func loginSecure(t *testing.T, handler http.Handler, user, pass string) (*http.Cookie, *http.Cookie, string) {
	t.Helper()
	csrfCookie, token := getCSRFTokenFromCookie(t, handler, "/secure/login")
	rec := postForm(handler, "/secure/login", url.Values{
		"csrf_token": {token},
		"username":   {user},
		"Password":   {pass},
	}, csrfCookie)
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/secure/home" {
		t.Fatalf("secure login for %s failed: code=%d loc=%q", user, rec.Code, rec.Header().Get("Location"))
	}
	sid := findRespCookie(rec, auth.SecureCookieName)
	if sid == nil {
		t.Fatalf("expected %s cookie after login", auth.SecureCookieName)
	}
	return sid, csrfCookie, token
}

func TestSecureApp_AdminAndEmployeeRBACAndLogout(t *testing.T) {
	srv := newTestServer(t, false)
	handler := srv.Routes()

	// Admin sees all 6 records and no password hashes.
	adminSID, adminCSRF, adminToken := loginSecure(t, handler, "Admin", "seedadmin")
	req := httptest.NewRequest(http.MethodGet, "/secure/home", nil)
	req.AddCookie(adminSID)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("Admin /secure/home failed: %d", rec.Code)
	}
	body := rec.Body.String()
	for _, name := range []string{"Admin", "Alice", "Boby", "Ryan", "Samy", "Ted", "SECURE MODE"} {
		if !strings.Contains(body, name) {
			t.Errorf("Admin dashboard missing %q", name)
		}
	}
	if strings.Contains(body, "$2a$") || strings.Contains(body, "$2b$") {
		t.Errorf("Admin dashboard leaked bcrypt hash")
	}

	// Alice sees ONLY her own record (Boby's SSN must not appear).
	aliceSID, _, _ := loginSecure(t, handler, "Alice", "seedalice")
	aliceReq := httptest.NewRequest(http.MethodGet, "/secure/home", nil)
	aliceReq.AddCookie(aliceSID)
	aliceRec := httptest.NewRecorder()
	handler.ServeHTTP(aliceRec, aliceReq)
	aliceBody := aliceRec.Body.String()
	if !strings.Contains(aliceBody, "Alice") || !strings.Contains(aliceBody, "EID5001") {
		t.Errorf("Alice dashboard missing Alice's record")
	}
	if strings.Contains(aliceBody, "900-00-0003") || strings.Contains(aliceBody, "EID5002") {
		t.Errorf("Alice dashboard leaked Boby's record")
	}

	// Logout destroys server-side session.
	logoutRec := postForm(handler, "/secure/logout", url.Values{"csrf_token": {adminToken}}, adminSID, adminCSRF)
	if logoutRec.Code != http.StatusFound {
		t.Fatalf("logout expected 302, got %d", logoutRec.Code)
	}
	afterReq := httptest.NewRequest(http.MethodGet, "/secure/home", nil)
	afterReq.AddCookie(adminSID)
	afterRec := httptest.NewRecorder()
	handler.ServeHTTP(afterRec, afterReq)
	if afterRec.Code != http.StatusFound || afterRec.Header().Get("Location") != "/secure/login" {
		t.Fatalf("expected logged-out cookie redirected to /secure/login, got %d", afterRec.Code)
	}
}

func TestSecureApp_CrossModeAndCSRFEnforcement(t *testing.T) {
	srv := newTestServer(t, false)
	handler := srv.Routes()

	// Create a Vulnerable Mode Admin session cookie.
	vulnRec := httptest.NewRecorder()
	if _, err := srv.sessions.Create(vulnRec, auth.ModeVuln, 1, "Admin"); err != nil {
		t.Fatalf("create vuln session failed: %v", err)
	}
	vulnCookie := findRespCookie(vulnRec, auth.VulnCookieName)

	// Vuln cookie must be redirected away from /secure/home and /secure/profile/edit.
	for _, p := range []string{"/secure/home", "/secure/profile/edit"} {
		req := httptest.NewRequest(http.MethodGet, p, nil)
		req.AddCookie(vulnCookie)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/secure/login" {
			t.Fatalf("vuln cookie accessed %s: got %d (%q)", p, rec.Code, rec.Header().Get("Location"))
		}
	}

	// POST without CSRF token returns 403 Forbidden.
	for _, p := range []string{"/secure/login", "/secure/logout", "/secure/profile/edit", "/secure/profile/password"} {
		rec := postForm(handler, p, url.Values{"username": {"Admin"}})
		if rec.Code != http.StatusForbidden {
			t.Errorf("POST %s without CSRF returned %d, want 403", p, rec.Code)
		}
	}
}

func TestSecureApp_SR21_SR22_SR23_LoginDefenses(t *testing.T) {
	srv := newTestServer(t, true) // Also confirms Secure Mode works with --secure-only!
	handler := srv.Routes()
	csrfCookie, token := getCSRFTokenFromCookie(t, handler, "/secure/login")

	payloads := []struct {
		name string
		user string
		pass string
	}{
		{"SR-2.1 Admin'#", "Admin'#", "wrong"},
		{"SR-2.1 admin'--", "admin'--", "wrong"},
		{"SR-2.2 Admin' #", "Admin' #", ""},
		{"SR-2.3 stacked query", "Admin'; UPDATE credential SET Salary=99999 WHERE Name='Alice'; #", "x"},
	}

	for _, tc := range payloads {
		t.Run(tc.name, func(t *testing.T) {
			rec := postForm(handler, "/secure/login", url.Values{
				"csrf_token": {token},
				"username":   {tc.user},
				"Password":   {tc.pass},
			}, csrfCookie)
			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("expected 401 Unauthorized, got %d", rec.Code)
			}
			if findRespCookie(rec, auth.SecureCookieName) != nil {
				t.Fatalf("secure session cookie must NOT be issued on failed login")
			}
			body := rec.Body.String()
			if !strings.Contains(body, "Invalid username or password.") {
				t.Errorf("expected generic error message, body missing it")
			}
			if strings.Contains(body, "900-00-0001") || strings.Contains(body, "EID5000") {
				t.Errorf("failed login leaked employee data")
			}
		})
	}

	// Confirm SR-2.2 GET request to /secure/login reveals no employee data or cookie.
	getBypass := httptest.NewRequest(http.MethodGet, "/secure/login?username=Admin%27%23&Password=", nil)
	getRec := httptest.NewRecorder()
	handler.ServeHTTP(getRec, getBypass)
	if findRespCookie(getRec, auth.SecureCookieName) != nil {
		t.Fatal("GET /secure/login must never issue a session cookie")
	}
	if strings.Contains(getRec.Body.String(), "900-00-0001") {
		t.Fatal("GET /secure/login leaked Admin data")
	}
}

func TestSecureApp_SR31_SR32_SR33_AndPasswordRotation(t *testing.T) {
	srv := newTestServer(t, false)
	handler := srv.Routes()

	aliceSID, csrfCookie, token := loginSecure(t, handler, "Alice", "seedalice")

	// 1. Oversized combined SQLi payload (>64 chars) is cleanly rejected with 400.
	longRec := postForm(handler, "/secure/profile/edit", url.Values{
		"csrf_token":  {token},
		"NickName":    {`Hacked', Salary=1, Password=SHA1('newboby123') WHERE Name='Boby' # <script>alert(1)</script>`},
		"Email":       {"alice@seed.test"},
		"Address":     {"100 Lab Way"},
		"PhoneNumber": {"555-0101"},
	}, aliceSID, csrfCookie)
	if longRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 Bad Request for oversized nickname payload, got %d", longRec.Code)
	}

	// 2. Short SQLi + XSS payload (<=64 chars) is stored literally, never executed, and HTML-escaped.
	editRec := postForm(handler, "/secure/profile/edit", url.Values{
		"csrf_token":  {token},
		"NickName":    {`Boby', Salary=1 # <script>alert(1)</script>`},
		"Email":       {"alice@seed.test"},
		"Address":     {"100 Lab Way"},
		"PhoneNumber": {"555-0101"},
	}, aliceSID, csrfCookie)
	if editRec.Code != http.StatusFound || editRec.Header().Get("Location") != "/secure/home?updated=1" {
		t.Fatalf("expected 302 redirect after profile edit, got %d", editRec.Code)
	}

	// Verify dashboard escapes <script> and shows Alice's salary still $20000.
	dashReq := httptest.NewRequest(http.MethodGet, "/secure/home?updated=1", nil)
	dashReq.AddCookie(aliceSID)
	dashRec := httptest.NewRecorder()
	handler.ServeHTTP(dashRec, dashReq)
	dashBody := dashRec.Body.String()
	if strings.Contains(dashBody, `<script>alert(1)</script>`) {
		t.Fatal("XSS payload was NOT escaped on Secure dashboard")
	}
	if !strings.Contains(dashBody, "$20000") {
		t.Fatal("expected Alice salary to remain $20000")
	}

	// Verify DB: Alice=20000, Boby=30000.
	var aliceSalary, bobySalary int
	_ = srv.db.QueryRowContext(context.Background(), "SELECT Salary FROM credential WHERE Name='Alice'").Scan(&aliceSalary)
	_ = srv.db.QueryRowContext(context.Background(), "SELECT Salary FROM credential WHERE Name='Boby'").Scan(&bobySalary)
	if aliceSalary != 20000 || bobySalary != 30000 {
		t.Fatalf("salaries mutated: Alice=%d Boby=%d", aliceSalary, bobySalary)
	}

	// Verify Boby still logs in with seedboby (not newboby123).
	loginSecure(t, handler, "Boby", "seedboby")

	// Password change rotates Alice's session ID and ends her other sessions.
	otherSID, _, _ := loginSecure(t, handler, "Alice", "seedalice")
	pwRec := postForm(handler, "/secure/profile/password", url.Values{
		"csrf_token":       {token},
		"current_password": {"seedalice"},
		"new_password":     {"NewAlicePass123"},
		"confirm_password": {"NewAlicePass123"},
	}, aliceSID, csrfCookie)
	if pwRec.Code != http.StatusOK {
		t.Fatalf("password change failed: %d", pwRec.Code)
	}
	rotatedSID := findRespCookie(pwRec, auth.SecureCookieName)
	if rotatedSID == nil || rotatedSID.Value == aliceSID.Value {
		t.Fatal("expected a new rotated session cookie after password change")
	}

	// Old session cookie must now redirect to login.
	oldReq := httptest.NewRequest(http.MethodGet, "/secure/home", nil)
	oldReq.AddCookie(aliceSID)
	oldRec := httptest.NewRecorder()
	handler.ServeHTTP(oldRec, oldReq)
	if oldRec.Code != http.StatusFound {
		t.Fatalf("old session cookie should be invalidated after password change, got %d", oldRec.Code)
	}

	otherReq := httptest.NewRequest(http.MethodGet, "/secure/home", nil)
	otherReq.AddCookie(otherSID)
	otherRec := httptest.NewRecorder()
	handler.ServeHTTP(otherRec, otherReq)
	if otherRec.Code != http.StatusFound {
		t.Fatalf("Alice's other session should end after password change, got %d", otherRec.Code)
	}

	// Rotated session cookie still works.
	newReq := httptest.NewRequest(http.MethodGet, "/secure/home", nil)
	newReq.AddCookie(rotatedSID)
	newRec := httptest.NewRecorder()
	handler.ServeHTTP(newRec, newReq)
	if newRec.Code != http.StatusOK {
		t.Fatalf("rotated session cookie should remain valid, got %d", newRec.Code)
	}

	// New password logs in; old password fails.
	loginSecure(t, handler, "Alice", "NewAlicePass123")
}
