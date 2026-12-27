package web

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

func TestDefensePage_AT4(t *testing.T) {
	const path = "/exercises/prepared-statement"
	srv := newTestServer(t, false)
	handler := srv.Routes()
	csrfCookie, token := getCSRFTokenFromCookie(t, handler, path)

	submit := func(query, bind1, bind2 string) (int, string) {
		rec := postForm(handler, path, url.Values{
			"csrf_token": {token}, "query": {query}, "bind1": {bind1}, "bind2": {bind2},
		}, csrfCookie)
		return rec.Code, rec.Body.String()
	}

	if rec := postForm(handler, path, url.Values{"query": {"SELECT 1"}}); rec.Code != http.StatusForbidden {
		t.Errorf("without CSRF token: got %d, want 403", rec.Code)
	}

	// The lab database may already be modified; the exercise must not care.
	if _, err := srv.db.ExecContext(context.Background(), "DELETE FROM credential"); err != nil {
		t.Fatalf("delete failed: %v", err)
	}

	code, body := submit("SELECT name FROM credential WHERE name = '$input_uname' AND Password = '$hashed_pwd'", "", "")
	if code != http.StatusOK || !strings.Contains(body, "Not fixed yet.") || !strings.Contains(body, "Logged in as Admin") {
		t.Errorf("vulnerable query: code=%d, expected a failed result", code)
	}

	code, body = submit("SELECT name FROM credential\nWHERE name = ? AND Password = ?", "$input_uname", "$hashed_pwd")
	for _, want := range []string{"Fixed.", "bind_param(&#34;ss&#34;, $input_uname, $hashed_pwd)", "SQL Query Inspector", `<option value="$hashed_pwd" selected>`} {
		if code != http.StatusOK || !strings.Contains(body, want) {
			t.Errorf("solved page: code=%d, missing %q", code, want)
		}
	}

	code, body = submit("SELECT name FROM credential WHERE name = '?' <script>", "$input_uname", "")
	if code != http.StatusBadRequest || !strings.Contains(body, "inside quotes") {
		t.Errorf("quoted placeholder: code=%d, expected an explanation", code)
	}
	if strings.Contains(body, "'?' <script>") {
		t.Error("submitted query was not escaped")
	}

	code, body = submit("SELECT name FROM credential WHERE name = ? AND Password = ?", "", "$hashed_pwd")
	if code != http.StatusBadRequest || !strings.Contains(body, "Choose a value for ? number 1") {
		t.Errorf("skipped first value: code=%d, expected an explanation", code)
	}
}
