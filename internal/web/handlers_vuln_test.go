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

	// POST /sql executes Task 1 query.
	rec := postForm(handler, "/sql", url.Values{"query": {"SELECT * FROM credential WHERE Name='Alice';"}})
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /sql returned %d, want 200", rec.Code)
	}
	body := rec.Body.String()
	for _, want := range []string{"Alice", "EID5001", "20000", "900-00-0002", "alice@seed.test", "1 row(s) returned"} {
		if !strings.Contains(body, want) {
			t.Errorf("Task 1 /sql output missing %q", want)
		}
	}

	// POST /sql blocks stacked query (Task 2.3).
	stackRec := postForm(handler, "/sql", url.Values{"query": {"SELECT 1; UPDATE credential SET Salary=99999 WHERE Name='Alice';"}})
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
			for _, name := range []string{"Admin", "Alice", "Boby", "Ryan", "Samy", "Ted", "900-00-0001", "900-00-0003"} {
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
	if strings.Contains(loginRec.Body.String(), "900-00-0003") {
		t.Fatal("Alice dashboard leaked Boby's SSN")
	}
	logoutReq := httptest.NewRequest(http.MethodGet, "/logout.php", nil)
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

	for _, p := range []string{"/index.html", "/vuln/login", "/unsafe_home.php", "/vuln/home", "/logout.php"} {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, p, nil))
		if rec.Code != http.StatusNotFound {
			t.Errorf("--secure-only MUST omit %s (got %d, want 404)", p, rec.Code)
		}
	}
}
