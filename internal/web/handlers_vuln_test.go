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

func TestSQLConsole_AT1(t *testing.T) {
	srv := newTestServer(t, false)
	handler := srv.Routes()

	// GET /sql renders console page.
	getRec := httptest.NewRecorder()
	handler.ServeHTTP(getRec, httptest.NewRequest(http.MethodGet, "/sql", nil))
	if getRec.Code != http.StatusOK || !strings.Contains(getRec.Body.String(), "SQL Console") {
		t.Fatalf("GET /sql failed: code=%d", getRec.Code)
	}

	// POST /sql without a CSRF token (as another website would send) is refused.
	if rec := postForm(handler, "/sql", url.Values{"query": {"DROP TABLE credential"}}); rec.Code != http.StatusForbidden {
		t.Fatalf("POST /sql without CSRF token returned %d, want 403", rec.Code)
	}
	csrfCookie, token := getCSRFTokenFromCookie(t, handler, "/sql")
	if !strings.Contains(getRec.Body.String(), `name="csrf_token"`) {
		t.Error("SQL console form is missing its CSRF field")
	}

	// POST /sql executes Task 1 query.
	rec := postForm(handler, "/sql", url.Values{"query": {"SELECT * FROM credential WHERE Name='Alice';"}, "csrf_token": {token}}, csrfCookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /sql returned %d, want 200", rec.Code)
	}
	body := rec.Body.String()
	for _, want := range []string{"Alice", "10000", "20000", "9/20", "10211002", "1 row(s) returned"} {
		if !strings.Contains(body, want) {
			t.Errorf("Task 1 /sql output missing %q", want)
		}
	}

	// POST /sql blocks stacked query (Task 2.3).
	stackRec := postForm(handler, "/sql", url.Values{"query": {"SELECT 1; UPDATE credential SET Salary=99999 WHERE Name='Alice';"}, "csrf_token": {token}}, csrfCookie)
	if stackRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for stacked query on /sql, got %d", stackRec.Code)
	}
	if !strings.Contains(stackRec.Body.String(), "multi-statement") {
		t.Errorf("expected multi-statement error explanation")
	}
}

func TestVulnLogin_AT21_AT22_AT23(t *testing.T) {
	srv := newTestServer(t, false)
	handler := srv.Routes()

	// Login page loads on /index.html and /vuln/login.
	for _, p := range []string{"/index.html", "/vuln/login"} {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, p, nil))
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "VULNERABLE MODE") {
			t.Fatalf("GET %s failed: code=%d", p, rec.Code)
		}
	}

	// AT-2.1 & AT-2.2: GET /unsafe_home.php?username=Admin%27%23&Password= returns 200 OK
	// with sapling_vuln_sid cookie and all 6 employees directly in body (curl-compatible!).
	for _, rawURL := range []string{
		"/unsafe_home.php?username=Admin%27%23&Password=wrong",
		"/unsafe_home.php?username=Admin%27%20%23&Password=",
		"/vuln/home?username=admin%27--&Password=",
	} {
		t.Run(rawURL, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, rawURL, nil)
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)

			if rec.Code != http.StatusOK {
				t.Fatalf("expected 200 OK, got %d", rec.Code)
			}
			sid := findRespCookie(rec, auth.VulnCookieName)
			if sid == nil {
				t.Fatalf("expected %s cookie issued", auth.VulnCookieName)
			}
			body := rec.Body.String()
			for _, name := range []string{"Admin", "Alice", "Boby", "Ryan", "Samy", "Ted", "43254314", "10213352"} {
				if !strings.Contains(body, name) {
					t.Errorf("expected all employee records in response, missing %q", name)
				}
			}

			// Verify cross-mode isolation: this vuln cookie cannot open /secure/home!
			secReq := httptest.NewRequest(http.MethodGet, "/secure/home", nil)
			secReq.AddCookie(sid)
			secRec := httptest.NewRecorder()
			handler.ServeHTTP(secRec, secReq)
			if secRec.Code != http.StatusFound || secRec.Header().Get("Location") != "/secure/login" {
				t.Fatalf("vuln bypass cookie MUST NOT access /secure/home: got %d", secRec.Code)
			}
		})
	}

	// AT-2.3: Stacked query rejected with no session cookie and Alice salary unchanged.
	q := url.Values{
		"username": {"Admin'; UPDATE credential SET Salary=99999 WHERE Name='Alice'; #"},
		"Password": {""},
	}
	stackReq := httptest.NewRequest(http.MethodGet, "/unsafe_home.php?"+q.Encode(), nil)
	stackRec := httptest.NewRecorder()
	handler.ServeHTTP(stackRec, stackReq)
	if stackRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for Task 2.3 stacked query, got %d", stackRec.Code)
	}
	if findRespCookie(stackRec, auth.VulnCookieName) != nil {
		t.Fatal("must NOT issue session cookie on stacked query rejection")
	}
	if !strings.Contains(stackRec.Body.String(), "multi-statement") {
		t.Errorf("expected error explaining multi-statement restriction")
	}
	var aliceSalary int
	_ = srv.db.QueryRowContext(context.Background(), "SELECT Salary FROM credential WHERE Name='Alice'").Scan(&aliceSalary)
	if aliceSalary != 20000 {
		t.Fatalf("Alice salary mutated to %d, want 20000", aliceSalary)
	}

	// Logout destroys vuln session.
	loginReq := httptest.NewRequest(http.MethodGet, "/unsafe_home.php?username=Alice&Password=seedalice", nil)
	loginRec := httptest.NewRecorder()
	handler.ServeHTTP(loginRec, loginReq)
	sid := findRespCookie(loginRec, auth.VulnCookieName)
	if sid == nil {
		t.Fatal("expected vuln cookie for Alice login")
	}
	// Alice sees only Alice, not Boby.
	if strings.Contains(loginRec.Body.String(), "10213352") {
		t.Fatal("Alice dashboard leaked Boby's SSN")
	}
	logoutReq := httptest.NewRequest(http.MethodGet, "/logoff.php", nil)
	logoutReq.AddCookie(sid)
	logoutRec := httptest.NewRecorder()
	handler.ServeHTTP(logoutRec, logoutReq)
	if logoutRec.Code != http.StatusFound {
		t.Fatalf("logout expected 302, got %d", logoutRec.Code)
	}
}

func TestSecureOnly_OmitsAllVulnRoutes(t *testing.T) {
	srv := newTestServer(t, true)
	handler := srv.Routes()

	for _, p := range []string{
		"/index.html",
		"/vuln/login",
		"/unsafe_home.php",
		"/vuln/home",
		"/unsafe_edit_frontend.php",
		"/vuln/profile/edit",
		"/unsafe_edit_backend.php",
		"/logoff.php",
		"/logout.php",
		"/sql",
		"/exercises/prepared-statement",
	} {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, p, nil))
		if rec.Code != http.StatusNotFound {
			t.Errorf("--secure-only MUST omit %s (got %d, want 404)", p, rec.Code)
		}
	}

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if strings.Contains(rec.Body.String(), `href="/sql"`) {
		t.Error("--secure-only portal must not link to the disabled SQL console")
	}
}

func vulnLoginHTTP(t *testing.T, handler http.Handler, user, pass string) *http.Cookie {
	t.Helper()
	q := url.Values{"username": {user}, "Password": {pass}}
	req := httptest.NewRequest(http.MethodGet, "/unsafe_home.php?"+q.Encode(), nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("vuln login for %s failed: code=%d", user, rec.Code)
	}
	sid := findRespCookie(rec, auth.VulnCookieName)
	if sid == nil {
		t.Fatalf("expected %s cookie for %s", auth.VulnCookieName, user)
	}
	return sid
}

func TestVulnProfileEdit_AT31_AT32_AT33_AndLabReset(t *testing.T) {
	srv := newTestServer(t, false)
	handler := srv.Routes()

	// Unauthenticated access to edit pages redirects to /index.html.
	for _, p := range []string{"/unsafe_edit_frontend.php", "/unsafe_edit_backend.php"} {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, p, nil))
		if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/index.html" {
			t.Fatalf("expected redirect for unauthenticated %s, got %d", p, rec.Code)
		}
	}

	// Log in as Alice and load the edit form.
	aliceSID := vulnLoginHTTP(t, handler, "Alice", "seedalice")
	formReq := httptest.NewRequest(http.MethodGet, "/unsafe_edit_frontend.php", nil)
	formReq.AddCookie(aliceSID)
	formRec := httptest.NewRecorder()
	handler.ServeHTTP(formRec, formReq)
	if formRec.Code != http.StatusOK || !strings.Contains(formRec.Body.String(), "unsafe_edit_backend.php") {
		t.Fatalf("GET /unsafe_edit_frontend.php failed: code=%d", formRec.Code)
	}

	// AT-3.1 via POST /unsafe_edit_backend.php.
	rec31 := postForm(handler, "/unsafe_edit_backend.php", url.Values{
		"NickName":    {`AliceNew', Salary=100000 WHERE Name='Alice' #`},
		"Email":       {"alice@seed.test"},
		"Address":     {"100 Lab Way"},
		"PhoneNumber": {"555-0101"},
	}, aliceSID)
	if rec31.Code != http.StatusFound || rec31.Header().Get("Location") != "/unsafe_home.php" {
		t.Fatalf("AT-3.1 expected 302 to /unsafe_home.php, got %d", rec31.Code)
	}

	// AT-3.2 via GET /unsafe_edit_backend.php (verifies GET method works too!).
	q32 := url.Values{
		"NickName":    {`BobyPoor', Salary=1 WHERE Name='Boby' #`},
		"Email":       {"alice@seed.test"},
		"Address":     {"100 Lab Way"},
		"PhoneNumber": {"555-0101"},
	}
	req32 := httptest.NewRequest(http.MethodGet, "/unsafe_edit_backend.php?"+q32.Encode(), nil)
	req32.AddCookie(aliceSID)
	rec32 := httptest.NewRecorder()
	handler.ServeHTTP(rec32, req32)
	if rec32.Code != http.StatusFound {
		t.Fatalf("AT-3.2 GET expected 302, got %d", rec32.Code)
	}

	// AT-3.3 Variant A via POST /vuln/profile/edit.
	rec33 := postForm(handler, "/vuln/profile/edit", url.Values{
		"NickName":    {`Hacked', Password=SHA1('newboby123') WHERE Name='Boby' #`},
		"Email":       {"alice@seed.test"},
		"Address":     {"100 Lab Way"},
		"PhoneNumber": {"555-0101"},
	}, aliceSID)
	if rec33.Code != http.StatusFound {
		t.Fatalf("AT-3.3 expected 302, got %d", rec33.Code)
	}

	// Verify mutated state via Boby login with new password showing Salary $1.
	bobySID := vulnLoginHTTP(t, handler, "Boby", "newboby123")
	bobyReq := httptest.NewRequest(http.MethodGet, "/unsafe_home.php", nil)
	bobyReq.AddCookie(bobySID)
	bobyRec := httptest.NewRecorder()
	handler.ServeHTTP(bobyRec, bobyReq)
	if !strings.Contains(bobyRec.Body.String(), "$1") {
		t.Fatalf("expected Boby's dashboard to show salary $1 after AT-3.2/3.3")
	}

	// Stacked query on /unsafe_edit_backend.php rejected with 400.
	stackRec := postForm(handler, "/unsafe_edit_backend.php", url.Values{
		"NickName": {`x'; UPDATE credential SET Salary=99999 WHERE Name='Ryan'; #`},
	}, aliceSID)
	if stackRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for stacked query on profile edit, got %d", stackRec.Code)
	}

	// POST /lab/reset without CSRF must fail with 403.
	noCSRFReset := postForm(handler, "/lab/reset", url.Values{})
	if noCSRFReset.Code != http.StatusForbidden {
		t.Fatalf("POST /lab/reset without CSRF expected 403, got %d", noCSRFReset.Code)
	}

	// POST /lab/reset with valid CSRF restores all 6 rows and clears all sessions.
	csrfCookie, token := getCSRFTokenFromCookie(t, handler, "/")
	resetRec := postForm(handler, "/lab/reset", url.Values{"csrf_token": {token}}, csrfCookie, aliceSID)
	if resetRec.Code != http.StatusFound || resetRec.Header().Get("Location") != "/?reset=1" {
		t.Fatalf("POST /lab/reset failed: code=%d loc=%q", resetRec.Code, resetRec.Header().Get("Location"))
	}

	// Verify sessions cleared (Alice's old cookie now redirects to login).
	afterReq := httptest.NewRequest(http.MethodGet, "/unsafe_home.php", nil)
	afterReq.AddCookie(aliceSID)
	afterRec := httptest.NewRecorder()
	handler.ServeHTTP(afterRec, afterReq)
	if afterRec.Code != http.StatusFound || afterRec.Header().Get("Location") != "/index.html" {
		t.Fatalf("expected old vuln session cleared by /lab/reset, got %d", afterRec.Code)
	}

	// Verify database values restored to canonical SEED baseline.
	var aliceSalary, bobySalary int
	_ = srv.db.QueryRowContext(context.Background(), "SELECT Salary FROM credential WHERE Name='Alice'").Scan(&aliceSalary)
	_ = srv.db.QueryRowContext(context.Background(), "SELECT Salary FROM credential WHERE Name='Boby'").Scan(&bobySalary)
	if aliceSalary != 20000 || bobySalary != 30000 {
		t.Fatalf("expected salaries restored after reset, got Alice=%d Boby=%d", aliceSalary, bobySalary)
	}
	// Boby's original password works again.
	vulnLoginHTTP(t, handler, "Boby", "seedboby")

	// Home page displays reset confirmation banner.
	homeRec := httptest.NewRecorder()
	handler.ServeHTTP(homeRec, httptest.NewRequest(http.MethodGet, "/?reset=1", nil))
	if !strings.Contains(homeRec.Body.String(), "Database reset to the 6 canonical SEED Labs employee records") {
		t.Errorf("expected reset confirmation notice on /?reset=1")
	}
}
