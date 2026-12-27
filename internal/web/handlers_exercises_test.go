package web

import (
	"context"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/Yakiyo/sapling/internal/auth"
	"github.com/Yakiyo/sapling/internal/db"
	"github.com/Yakiyo/sapling/internal/exercises"
)

func getPage(h http.Handler, path string, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, path, nil)
	for _, c := range cookies {
		req.AddCookie(c)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestExercisePages(t *testing.T) {
	for _, secureOnly := range []bool{false, true} {
		handler := newTestServer(t, secureOnly).Routes()

		list := getPage(handler, "/exercises")
		if list.Code != http.StatusOK {
			t.Fatalf("GET /exercises returned %d", list.Code)
		}
		for _, ex := range exercises.All() {
			if !strings.Contains(list.Body.String(), `href="/exercises/`+ex.Slug+`"`) {
				t.Errorf("list does not link to %s", ex.Slug)
			}
			rec := getPage(handler, "/exercises/"+ex.Slug)
			body := rec.Body.String()
			if rec.Code != http.StatusOK || !strings.Contains(body, html.EscapeString(ex.Title)) || !strings.Contains(body, "</html>") {
				t.Errorf("GET /exercises/%s returned %d or an incomplete page", ex.Slug, rec.Code)
			}
			if strings.Contains(body, exercises.AddrPlaceholder) {
				t.Errorf("%s shows an unfilled address", ex.Slug)
			}

			// The page the guide opens must exist, or the guide must say it is off.
			available := !secureOnly || !ex.NeedsVuln
			linked := strings.Contains(body, `href="`+ex.OpenURL+`" target="_blank"`)
			if linked != available {
				t.Errorf("secureOnly=%v: %s links to its page: %v, want %v", secureOnly, ex.Slug, linked, available)
			}
			if available && getPage(handler, ex.OpenURL).Code == http.StatusNotFound {
				t.Errorf("%s opens %s, which does not exist", ex.Slug, ex.OpenURL)
			}
		}
		if code := getPage(handler, "/exercises/nope").Code; code != http.StatusNotFound {
			t.Errorf("unknown guide returned %d, want 404", code)
		}
	}
}

// Every payload in the guides must work exactly as written.
func TestExercisePayloads_WorkVerbatim(t *testing.T) {
	srv := newTestServer(t, false)
	handler := srv.Routes()
	ctx := context.Background()

	salary := func(name string) (n int) {
		t.Helper()
		if err := srv.db.QueryRowContext(ctx, "SELECT Salary FROM credential WHERE Name = ?", name).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	// codes returns what a guide tells the student to type into one place.
	codes := func(slug, label string) (out []string) {
		t.Helper()
		ex, _, _ := exercises.Find(slug)
		for _, st := range append(append([]exercises.Step{}, ex.Steps...), ex.Solution...) {
			if st.Label == label {
				out = append(out, st.Code)
			}
		}
		if len(out) == 0 {
			t.Fatalf("%s has no %s step", slug, label)
		}
		return out
	}
	reset := func() {
		t.Helper()
		if err := db.Reset(ctx, srv.db); err != nil {
			t.Fatal(err)
		}
	}
	login := func(user, pass string) *httptest.ResponseRecorder {
		return getPage(handler, "/unsafe_home.php?"+url.Values{"username": {user}, "Password": {pass}}.Encode())
	}
	editAsAlice := func(nick string) {
		t.Helper()
		sid := vulnLoginHTTP(t, handler, "Alice", "seedalice")
		// The other fields stay blank, as in the untouched form.
		rec := postForm(handler, "/unsafe_edit_backend.php", url.Values{"NickName": {nick}, "Email": {""}, "Address": {""}, "PhoneNumber": {""}, "Password": {""}}, sid)
		if rec.Code != http.StatusFound {
			t.Fatalf("NickName %q returned %d, want 302", nick, rec.Code)
		}
	}
	isAdmin := func(body string) bool {
		return strings.Contains(body, "Welcome, Admin") && strings.Contains(body, "10211002") && strings.Contains(body, "32111111")
	}

	// SQL Console payloads of every guide.
	csrf, token := getCSRFTokenFromCookie(t, handler, "/sql")
	for _, slug := range []string{"task-1", "task-2-3"} {
		for _, q := range codes(slug, exercises.LabelConsole) {
			rec := postForm(handler, "/sql", url.Values{"query": {q}, "csrf_token": {token}}, csrf)
			if rec.Code != http.StatusOK {
				t.Errorf("%s: %q returned %d", slug, q, rec.Code)
			}
			if strings.HasPrefix(q, "SELECT *") && (!strings.Contains(rec.Body.String(), "1 row(s) returned") || !strings.Contains(rec.Body.String(), "10211002")) {
				t.Errorf("%s: %q did not return Alice's record", slug, q)
			}
		}
	}

	// Task 1's terminal command is the console query (main_test.go runs the CLI).
	if cmd, q := codes("task-1", exercises.LabelTerminal)[0], codes("task-1", exercises.LabelConsole); cmd != `sapling sql "`+q[len(q)-1]+`"` {
		t.Errorf("task-1 terminal command differs from the console query: %s", cmd)
	}

	for _, user := range codes("task-2-1", exercises.LabelUsername) {
		if !isAdmin(login(user, "").Body.String()) {
			t.Errorf("task-2-1: %q did not log in as Admin", user)
		}
	}

	curls := codes("task-2-2", exercises.LabelTerminal)
	for i, cmd := range curls {
		target := strings.TrimSuffix(strings.TrimPrefix(cmd, `curl "http://`+exercises.AddrPlaceholder), `"`)
		if !strings.HasPrefix(target, "/") {
			t.Fatalf("task-2-2: cannot read the URL in %s", cmd)
		}
		body := getPage(handler, target).Body.String()
		if attack := i == len(curls)-1; attack != isAdmin(body) || (!attack && !strings.Contains(body, "Welcome, Alice")) {
			t.Errorf("task-2-2: unexpected result for %s", cmd)
		}
	}

	rec := login(codes("task-2-3", exercises.LabelUsername)[0], "")
	if findRespCookie(rec, auth.VulnCookieName) != nil || !strings.Contains(rec.Body.String(), "multi-statement") || salary("Alice") != 20000 {
		t.Error("task-2-3: the second statement must be refused and change nothing")
	}

	editAsAlice(codes("task-3-1", exercises.LabelNickName)[0])
	if salary("Alice") != 100000 || salary("Boby") != 30000 {
		t.Errorf("task-3-1: Alice=%d Boby=%d", salary("Alice"), salary("Boby"))
	}

	reset()
	editAsAlice(codes("task-3-2", exercises.LabelNickName)[0])
	if salary("Boby") != 1 || salary("Alice") != 20000 {
		t.Errorf("task-3-2: Alice=%d Boby=%d", salary("Alice"), salary("Boby"))
	}

	user, pass := codes("task-3-3", exercises.LabelUsername)[0], codes("task-3-3", exercises.LabelPassword)[0]
	for _, nick := range codes("task-3-3", exercises.LabelNickName) {
		reset()
		editAsAlice(nick)
		if !strings.Contains(login(user, pass).Body.String(), "Welcome, Boby") {
			t.Errorf("task-3-3: cannot log in as Boby after %q", nick)
		}
		if findRespCookie(login("Boby", "seedboby"), auth.VulnCookieName) != nil {
			t.Errorf("task-3-3: Boby's old password still works after %q", nick)
		}
	}
}
