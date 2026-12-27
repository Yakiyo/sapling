package web

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestQueryInspector_VulnMode_AT_QL(t *testing.T) {
	srv := newTestServer(t, false)
	handler := srv.Routes()

	// 1. Task 2.1 bypass triggers `#` -> `--` compat note in Inspector.
	req := httptest.NewRequest(http.MethodGet, "/unsafe_home.php?username=Admin%27%23&Password=wrong", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	body := rec.Body.String()

	for _, want := range []string{"SQL Query Inspector", "VULN", "Intended SQL", "Executed SQL", "Rewrote MySQL", "Rows returned:"} {
		if !strings.Contains(body, want) {
			t.Errorf("vuln inspector missing %q", want)
		}
	}

	// 2. Task 2.3 stacked query displays BLOCKED badge and diagnostic error.
	q := url.Values{
		"username": {"Admin'; UPDATE credential SET Salary=99999 WHERE Name='Alice'; #"},
		"Password": {""},
	}
	stackRec := httptest.NewRecorder()
	handler.ServeHTTP(stackRec, httptest.NewRequest(http.MethodGet, "/unsafe_home.php?"+q.Encode(), nil))
	stackBody := stackRec.Body.String()
	if !strings.Contains(stackBody, "BLOCKED") || !strings.Contains(stackBody, "Diagnostic Error:") {
		t.Errorf("expected BLOCKED badge and Diagnostic Error in inspector for stacked query")
	}

	// 3. Untrusted script payload in username is strictly HTML-escaped in Inspector.
	xssQ := url.Values{
		"username": {`<script>alert('insp')</script>`},
		"Password": {"x"},
	}
	xssRec := httptest.NewRecorder()
	handler.ServeHTTP(xssRec, httptest.NewRequest(http.MethodGet, "/unsafe_home.php?"+xssQ.Encode(), nil))
	if strings.Contains(xssRec.Body.String(), `<script>alert('insp')</script>`) {
		t.Fatal("raw <script> payload was NOT escaped inside Query Inspector")
	}
}

func TestQueryInspector_SecureModeRedacted_SR_QL(t *testing.T) {
	srv := newTestServer(t, false)
	handler := srv.Routes()

	csrfCookie, token := getCSRFTokenFromCookie(t, handler, "/secure/login")
	secretPW := "TopSecretPassword999!"

	// Failed login renders Inspector with password strictly [REDACTED].
	rec := postForm(handler, "/secure/login", url.Values{
		"csrf_token": {token},
		"username":   {"Admin'#"},
		"Password":   {secretPW},
	}, csrfCookie)
	body := rec.Body.String()

	for _, want := range []string{"SQL Query Inspector", "SECURE", "Bound Parameters", "[REDACTED]", "WHERE Name = ?"} {
		if !strings.Contains(body, want) {
			t.Errorf("secure inspector missing %q", want)
		}
	}
	if strings.Contains(body, secretPW) {
		t.Fatal("Secure Mode Query Inspector leaked plaintext password!")
	}
	if strings.Contains(body, "Diagnostic Error:") {
		t.Error("Secure Mode should show generic Outcome, not raw Diagnostic Error")
	}
}

func TestQueryLogicLab_DryRunComparator(t *testing.T) {
	srv := newTestServer(t, true) // Also confirms Query Lab works in --secure-only!
	handler := srv.Routes()

	// Default GET renders login bypass comparison with password redacted.
	getRec := httptest.NewRecorder()
	handler.ServeHTTP(getRec, httptest.NewRequest(http.MethodGet, "/exercises/query-logic", nil))
	if getRec.Code != http.StatusOK {
		t.Fatalf("GET /exercises/query-logic returned %d, want 200", getRec.Code)
	}
	getBody := getRec.Body.String()
	for _, want := range []string{"Vulnerable Mode (Concatenated)", "Secure Mode (Parameterized)", "<mark class=\"sql-hl\">", "Compatibility rewrite:", "[REDACTED]"} {
		if !strings.Contains(getBody, want) {
			t.Errorf("query-logic page missing %q", want)
		}
	}

	// Login scenario with custom secret password must redact it and never echo it.
	secretPW := "NeverShowMe123"
	loginRec := postForm(handler, "/exercises/query-logic", url.Values{
		"scenario": {"login"},
		"input":    {"Alice"},
		"password": {secretPW},
	})
	if strings.Contains(loginRec.Body.String(), secretPW) {
		t.Fatal("Query Logic Lab leaked plaintext password in login scenario")
	}
	if !strings.Contains(loginRec.Body.String(), "[REDACTED]") {
		t.Fatal("expected [REDACTED] in Query Logic Lab login scenario")
	}

	// Profile UPDATE scenario with XSS + SQLi payload: highlights safely, escapes script,
	// never leaks password, and NEVER modifies the database.
	postRec := postForm(handler, "/exercises/query-logic", url.Values{
		"scenario": {"profile"},
		"input":    {`Boby', Salary=1 # <script>alert(1)</script>`},
		"password": {secretPW},
	})
	if postRec.Code != http.StatusOK {
		t.Fatalf("POST /exercises/query-logic returned %d, want 200", postRec.Code)
	}
	postBody := postRec.Body.String()
	if strings.Contains(postBody, `<script>alert(1)</script>`) {
		t.Fatal("raw <script> payload was NOT escaped in Query Logic Lab highlight")
	}
	if strings.Contains(postBody, secretPW) {
		t.Fatal("Query Logic Lab leaked plaintext password")
	}

	// Confirm dry-run did NOT mutate Boby's salary.
	var bobySalary int
	_ = srv.db.QueryRowContext(context.Background(), "SELECT Salary FROM credential WHERE Name='Boby'").Scan(&bobySalary)
	if bobySalary != 30000 {
		t.Fatalf("dry-run comparator MUST NOT mutate DB (Boby salary=%d)", bobySalary)
	}

	// Stacked query payload shows Task 2.3 blocked notice.
	stackRec := postForm(handler, "/exercises/query-logic", url.Values{
		"scenario": {"login"},
		"input":    {`Admin'; DROP TABLE credential; #`},
	})
	if !strings.Contains(stackRec.Body.String(), "Blocked (Stacked)") {
		t.Error("expected Blocked (Stacked) indicator for stacked query dry-run")
	}
}

func TestQueryInspector_ShowsQueriesBehindRedirects(t *testing.T) {
	srv := newTestServer(t, false)
	handler := srv.Routes()
	get := func(path string, sid *http.Cookie) string {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.AddCookie(sid)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec.Body.String()
	}

	// A successful injected UPDATE (Task 3.1) appears once on the next dashboard.
	vulnSID := vulnLoginHTTP(t, handler, "Alice", "seedalice")
	if body := get("/unsafe_edit_frontend.php", vulnSID); !strings.Contains(body, "SQL Query Inspector") {
		t.Error("vulnerable edit form has no inspector")
	}
	postForm(handler, "/unsafe_edit_backend.php", url.Values{"NickName": {"N', Salary=5 WHERE Name='Alice' #"}}, vulnSID)
	body := get("/unsafe_home.php", vulnSID)
	for _, want := range []string{"UPDATE credential SET nickname=&#39;N&#39;, Salary=5", "Rewrote MySQL", "Rows affected:</strong> 1"} {
		if !strings.Contains(body, want) {
			t.Errorf("dashboard after vulnerable edit missing %q", want)
		}
	}
	if strings.Contains(get("/unsafe_home.php", vulnSID), "UPDATE credential") {
		t.Error("UPDATE trace should be shown only once")
	}

	// Secure Mode: the login lookup, then the parameterized UPDATE.
	secureSID, csrfCookie, token := loginSecure(t, handler, "Alice", "seedalice")
	body = get("/secure/home", secureSID)
	if !strings.Contains(body, "Secure Login") || !strings.Contains(body, "[REDACTED]") || strings.Contains(body, "seedalice") {
		t.Error("secure dashboard should show the login query with its password redacted")
	}
	postForm(handler, "/secure/profile/edit", url.Values{
		"csrf_token": {token}, "NickName": {"Al"}, "Email": {"alice@seed.test"},
	}, secureSID, csrfCookie)
	if body := get("/secure/home?updated=1", secureSID); !strings.Contains(body, "UPDATE credential SET nickname = ?") {
		t.Error("secure dashboard missing the UPDATE trace")
	}
}
