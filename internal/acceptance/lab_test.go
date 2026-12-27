// Package acceptance holds the formal test suite from docs/ACCEPTANCE_TESTS.md.
// It drives Sapling over real HTTP, as a student's browser or curl would. Every
// test gets its own server and its own database in a temporary folder.
package acceptance

import (
	"context"
	"database/sql"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Yakiyo/sapling/internal/auth"
	"github.com/Yakiyo/sapling/internal/config"
	"github.com/Yakiyo/sapling/internal/db"
	"github.com/Yakiyo/sapling/internal/web"
)

// Payloads from the specification. The acceptance tests show that they work on
// the vulnerable app; the regression tests send the same ones to the secure app.
const (
	payloadAdminLogin   = `Admin'#`
	payloadStackedLogin = `Admin'; UPDATE credential SET Salary=99999 WHERE Name='Alice'; #`
	payloadOwnSalary    = `AliceNew', Salary=100000 WHERE Name='Alice' #`
	payloadBobySalary   = `BobyPoor', Salary=1 WHERE Name='Boby' #`
	payloadPasswordSHA1 = `Hacked', Password=SHA1('newboby123') WHERE Name='Boby' #`
)

// payloadPasswordHex is Variant B of Task 3.3, with a hash computed beforehand.
var payloadPasswordHex = `Hacked', Password='` + db.SHA1Hex("newboby123") + `' WHERE Name='Boby' #`

const (
	aliceSSN = "10211002"
	bobySSN  = "10213352"
	adminSSN = "43254314"
)

type lab struct {
	t    *testing.T
	url  string
	conn *sql.DB
}

func newLab(t *testing.T, secureOnly bool) *lab {
	t.Helper()
	conn, err := db.Open(filepath.Join(t.TempDir(), "sapling.db"))
	if err != nil {
		t.Fatalf("open database: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	if err := db.Reset(context.Background(), conn); err != nil {
		t.Fatalf("reset database: %v", err)
	}

	cfg := config.Default()
	cfg.SecureOnly = secureOnly
	app, err := web.NewServer(cfg, conn, "acceptance")
	if err != nil {
		t.Fatalf("new server: %v", err)
	}
	srv := httptest.NewServer(app.Handler())
	t.Cleanup(srv.Close)
	return &lab{t: t, url: srv.URL, conn: conn}
}

// snapshot returns every column of every employee, keyed by name, so that a test
// can show exactly which records an attack changed.
func (l *lab) snapshot() map[string]string {
	l.t.Helper()
	rows, err := l.conn.Query("SELECT Name, ID, EID, Salary, birth, ssn, PhoneNumber, Address, Email, nickname, Password, PasswordBcrypt FROM credential")
	if err != nil {
		l.t.Fatalf("snapshot: %v", err)
	}
	defer func() { _ = rows.Close() }()

	out := map[string]string{}
	for rows.Next() {
		v := make([]string, 12)
		p := make([]any, len(v))
		for i := range v {
			p[i] = &v[i]
		}
		if err := rows.Scan(p...); err != nil {
			l.t.Fatalf("snapshot: %v", err)
		}
		out[v[0]] = strings.Join(v[1:], " | ")
	}
	if err := rows.Err(); err != nil {
		l.t.Fatalf("snapshot: %v", err)
	}
	return out
}

// wantChanged fails unless exactly the named employees differ from before.
func (l *lab) wantChanged(before map[string]string, names ...string) {
	l.t.Helper()
	after := l.snapshot()
	if len(after) != len(before) {
		l.t.Errorf("employee count went from %d to %d", len(before), len(after))
	}
	want := map[string]bool{}
	for _, n := range names {
		want[n] = true
	}
	for name, row := range before {
		if changed := after[name] != row; changed != want[name] {
			l.t.Errorf("%s changed=%v, want %v\nbefore: %s\nafter:  %s", name, changed, want[name], row, after[name])
		}
	}
}

// column reads one value of one employee.
func (l *lab) column(name, column string) string {
	l.t.Helper()
	var v string
	if err := l.conn.QueryRow(fmt.Sprintf("SELECT %s FROM credential WHERE Name = ?", column), name).Scan(&v); err != nil {
		l.t.Fatalf("read %s of %s: %v", column, name, err)
	}
	return v
}

// browser is an HTTP client with its own cookies that follows redirects.
type browser struct {
	l *lab
	c *http.Client
}

type page struct {
	status int
	path   string // after redirects
	header http.Header
	body   string
}

func (l *lab) browser() *browser {
	jar, _ := cookiejar.New(nil) // the error is always nil
	return &browser{l: l, c: &http.Client{Jar: jar}}
}

func (b *browser) read(resp *http.Response, err error) page {
	b.l.t.Helper()
	if err != nil {
		b.l.t.Fatalf("request failed: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		b.l.t.Fatalf("read response: %v", err)
	}
	return page{status: resp.StatusCode, path: resp.Request.URL.Path, header: resp.Header, body: string(body)}
}

func (b *browser) get(path string) page {
	b.l.t.Helper()
	return b.read(b.c.Get(b.l.url + path))
}

// post submits a form, adding the CSRF token when the browser has one, as the
// hidden field in Sapling's own forms does.
func (b *browser) post(path string, form url.Values) page {
	b.l.t.Helper()
	sent := url.Values{}
	for k, v := range form {
		sent[k] = v
	}
	if token := b.cookie(auth.CSRFCookieName); token != "" {
		sent.Set(auth.CSRFFormField, token)
	}
	return b.read(b.c.PostForm(b.l.url+path, sent))
}

func (b *browser) cookie(name string) string {
	u, _ := url.Parse(b.l.url)
	for _, c := range b.c.Jar.Cookies(u) {
		if c.Name == name {
			return c.Value
		}
	}
	return ""
}

func (b *browser) vulnLogin(user, password string) page {
	b.l.t.Helper()
	return b.get("/unsafe_home.php?" + url.Values{"username": {user}, "Password": {password}}.Encode())
}

func (b *browser) secureLogin(user, password string) page {
	b.l.t.Helper()
	b.get("/secure/login") // sets the CSRF cookie
	return b.post("/secure/login", url.Values{"username": {user}, "Password": {password}})
}

// profileForm is the edit form with nick typed into NickName.
func profileForm(nick string) url.Values {
	return url.Values{
		"NickName":    {nick},
		"Email":       {"alice@seed.test"},
		"Address":     {"100 Lab Way"},
		"PhoneNumber": {"555-0101"},
		"Password":    {""},
	}
}

// vulnEditAsAlice logs in as Alice and submits nick on the vulnerable form.
func (l *lab) vulnEditAsAlice(nick string) page {
	l.t.Helper()
	alice := l.browser()
	if p := alice.vulnLogin("Alice", "seedalice"); !strings.Contains(p.body, "Welcome, Alice") {
		l.t.Fatalf("Alice cannot log in: status %d", p.status)
	}
	return alice.post("/unsafe_edit_backend.php", profileForm(nick))
}

// secureEditAsAlice does the same on the secure form.
func (l *lab) secureEditAsAlice(nick string) page {
	l.t.Helper()
	alice := l.browser()
	if p := alice.secureLogin("Alice", "seedalice"); p.path != "/secure/home" {
		l.t.Fatalf("Alice cannot log in to the secure app: status %d", p.status)
	}
	return alice.post("/secure/profile/edit", profileForm(nick))
}

func wantContains(t *testing.T, body string, wants ...string) {
	t.Helper()
	for _, w := range wants {
		if !strings.Contains(body, w) {
			t.Errorf("page is missing %q", w)
		}
	}
}

func wantNoRecords(t *testing.T, body string) {
	t.Helper()
	for _, f := range db.CanonicalFixtures() {
		if strings.Contains(body, f.SSN) {
			t.Errorf("page shows the record of %s", f.Name)
		}
	}
}
