package acceptance

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/Yakiyo/sapling/internal/auth"
	"github.com/Yakiyo/sapling/internal/config"
	"github.com/Yakiyo/sapling/internal/db"
)

// AT-1. The command-line half is TestRun_SQLCommand_AT1 in main_test.go.
func TestTask1_RetrieveAlice(t *testing.T) {
	t.Parallel()
	l := newLab(t, false)
	before := l.snapshot()

	b := l.browser()
	b.get("/sql")
	p := b.post("/sql", url.Values{"query": {"SELECT * FROM credential WHERE Name='Alice';"}})
	if p.status != http.StatusOK {
		t.Fatalf("status %d, want 200", p.status)
	}
	wantContains(t, p.body, "1 row(s) returned", "Alice", "10000", "20000", "9/20", aliceSSN, db.SHA1Hex("seedalice"))
	for _, col := range []string{"ID", "Name", "EID", "Salary", "birth", "ssn", "PhoneNumber", "Address", "Email", "nickname", "Password"} {
		wantContains(t, p.body, col)
	}
	if strings.Contains(p.body, bobySSN) {
		t.Error("the result contains another employee")
	}
	l.wantChanged(before)
}

// AT-2.1
func TestTask2_1_WebAdminBypass(t *testing.T) {
	t.Parallel()
	for _, payload := range []string{payloadAdminLogin, `admin'--`} {
		l := newLab(t, false)
		before := l.snapshot()
		b := l.browser()
		p := b.vulnLogin(payload, "wrong")
		if p.status != http.StatusOK || b.cookie(auth.VulnCookieName) == "" {
			t.Fatalf("%s: status %d, session cookie set: %v", payload, p.status, b.cookie(auth.VulnCookieName) != "")
		}
		wantAllRecords(t, p.body)
		wantContains(t, p.body, "SQL Query Inspector", "--&#39; AND Password")
		l.wantChanged(before)
	}
}

func wantAllRecords(t *testing.T, body string) {
	t.Helper()
	wantContains(t, body, "Welcome, Admin")
	for _, f := range db.CanonicalFixtures() {
		wantContains(t, body, f.Name, f.SSN)
	}
	wantContains(t, body, "$20000", "$30000", "$50000", "$90000", "$110000", "$400000")
}

// AT-2.2. The URLs are written out as a student types them after curl.
func TestTask2_2_CurlAdminBypass(t *testing.T) {
	t.Parallel()
	l := newLab(t, false)
	before := l.snapshot()
	for _, query := range []string{
		"username=Admin%27%23&Password=",
		"username=Admin%27%20%23&Password=",
	} {
		resp, err := http.Get(l.url + "/unsafe_home.php?" + query) // no cookies, like curl
		p := l.browser().read(resp, err)
		if p.status != http.StatusOK || p.header.Get("Content-Type") != "text/html; charset=utf-8" {
			t.Errorf("%s: status %d, type %q", query, p.status, p.header.Get("Content-Type"))
		}
		if !strings.Contains(p.header.Get("Set-Cookie"), auth.VulnCookieName+"=") {
			t.Errorf("%s: no session cookie", query)
		}
		wantAllRecords(t, p.body)
	}
	l.wantChanged(before)
}

// AT-2.3
func TestTask2_3_StackedQueryBlocked(t *testing.T) {
	t.Parallel()
	l := newLab(t, false)
	before := l.snapshot()

	b := l.browser()
	p := b.vulnLogin(payloadStackedLogin, "")
	if p.status != http.StatusBadRequest || b.cookie(auth.VulnCookieName) != "" {
		t.Errorf("login: status %d, session cookie set: %v", p.status, b.cookie(auth.VulnCookieName) != "")
	}
	wantContains(t, p.body, "multi-statement", "BLOCKED")
	wantNoRecords(t, p.body)

	p = l.vulnEditAsAlice(`x'; UPDATE credential SET Salary=99999 WHERE Name='Alice'; #`)
	if p.status != http.StatusBadRequest {
		t.Errorf("profile edit: status %d, want 400", p.status)
	}
	wantContains(t, p.body, "multi-statement", "BLOCKED")

	l.wantChanged(before)
}

// AT-3.1
func TestTask3_1_ModifyAliceSalary(t *testing.T) {
	t.Parallel()
	l := newLab(t, false)
	before := l.snapshot()

	p := l.vulnEditAsAlice(payloadOwnSalary)
	if p.status != http.StatusOK || p.path != "/unsafe_home.php" {
		t.Fatalf("status %d at %s, want the dashboard", p.status, p.path)
	}
	wantContains(t, p.body, "$100000", "AliceNew")
	if s, n := l.column("Alice", "Salary"), l.column("Alice", "nickname"); s != "100000" || n != "AliceNew" {
		t.Errorf("Alice has salary %s and nickname %q", s, n)
	}
	l.wantChanged(before, "Alice")
}

// AT-3.2
func TestTask3_2_ModifyBobySalary(t *testing.T) {
	t.Parallel()
	l := newLab(t, false)
	before := l.snapshot()

	if p := l.vulnEditAsAlice(payloadBobySalary); p.status != http.StatusOK {
		t.Fatalf("status %d, want 200", p.status)
	}
	if s := l.column("Boby", "Salary"); s != "1" {
		t.Errorf("Boby has salary %s, want 1", s)
	}
	l.wantChanged(before, "Boby")
	wantContains(t, l.browser().vulnLogin("Boby", "seedboby").body, "Welcome, Boby", "$1<")
}

// AT-3.3, both variants.
func TestTask3_3_BobyPasswordTakeover(t *testing.T) {
	t.Parallel()
	for name, payload := range map[string]string{"A SHA1()": payloadPasswordSHA1, "B computed hash": payloadPasswordHex} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			l := newLab(t, false)
			before := l.snapshot()
			if p := l.vulnEditAsAlice(payload); p.status != http.StatusOK {
				t.Fatalf("status %d, want 200", p.status)
			}
			if got := l.column("Boby", "Password"); got != db.SHA1Hex("newboby123") {
				t.Errorf("Boby's stored hash is %s", got)
			}
			l.wantChanged(before, "Boby")

			old := l.browser()
			if p := old.vulnLogin("Boby", "seedboby"); p.status != http.StatusUnauthorized || old.cookie(auth.VulnCookieName) != "" {
				t.Errorf("the old password still works: status %d", p.status)
			}
			boby := l.browser()
			p := boby.vulnLogin("Boby", "newboby123")
			if p.status != http.StatusOK || boby.cookie(auth.VulnCookieName) == "" {
				t.Errorf("the new password does not work: status %d", p.status)
			}
			wantContains(t, p.body, "Welcome, Boby", "20000", "$30000")
		})
	}
}

// AT-4. All kinds of wrong answers are covered by TestCheckDefense.
func TestTask4_FixTheQuery(t *testing.T) {
	t.Parallel()
	const path = "/exercises/prepared-statement"
	l := newLab(t, false)
	before := l.snapshot()
	b := l.browser()
	b.get(path)

	p := b.post(path, url.Values{"query": {"SELECT name FROM credential WHERE name = '$input_uname' AND Password = '$hashed_pwd'"}})
	wantContains(t, p.body, "Not fixed yet.", "Logged in as Admin")
	p = b.post(path, url.Values{
		"query": {"SELECT name FROM credential WHERE name = ? AND Password = ?"},
		"bind1": {"$input_uname"}, "bind2": {"$hashed_pwd"},
	})
	wantContains(t, p.body, "Fixed.")
	l.wantChanged(before)
}

// AT-RST
func TestDBReset_RestoresFixtures(t *testing.T) {
	t.Parallel()
	l := newLab(t, false)
	baseline := l.snapshot()

	for _, damage := range []string{"UPDATE credential SET Salary=0, Password='x'", "DELETE FROM credential", "DROP TABLE credential"} {
		b := l.browser()
		b.vulnLogin("Alice", "seedalice")
		if p := b.post("/sql", url.Values{"query": {damage}}); p.status != http.StatusOK {
			t.Fatalf("%s: status %d", damage, p.status)
		}
		if p := b.post("/lab/reset", nil); p.status != http.StatusOK || p.path != "/" {
			t.Fatalf("reset after %s: status %d at %s", damage, p.status, p.path)
		}
		// bcrypt salts may differ after a reset, so compare without that column.
		after := l.snapshot()
		for name, row := range baseline {
			if withoutBcrypt(after[name]) != withoutBcrypt(row) {
				t.Errorf("after %s, %s is not restored:\n%s\n%s", damage, name, row, after[name])
			}
		}
		if len(after) != 6 {
			t.Errorf("after %s there are %d employees", damage, len(after))
		}
		if p := b.get("/unsafe_home.php"); p.path != "/index.html" {
			t.Errorf("Alice is still logged in after a reset")
		}
		if p := l.browser().secureLogin("Boby", "seedboby"); p.path != "/secure/home" {
			t.Errorf("after %s, Boby cannot log in to the secure app", damage)
		}
	}
}

func withoutBcrypt(row string) string {
	return row[:max(strings.LastIndex(row, " | "), 0)]
}

// AT-SAFE
func TestSafety_LoopbackAndSecureOnly(t *testing.T) {
	t.Parallel()
	if cfg := config.Default(); cfg.Host != "127.0.0.1" || cfg.Validate() != nil {
		t.Errorf("default host is %q, want 127.0.0.1", cfg.Host)
	}
	for _, host := range []string{"", "0.0.0.0", "::", "192.168.1.10", "example.com"} {
		cfg := config.Default()
		cfg.Host = host
		if cfg.Validate() == nil {
			t.Errorf("host %q is accepted without --allow-non-localhost", host)
		}
	}

	l := newLab(t, true)
	before := l.snapshot()
	b := l.browser()
	b.get("/")
	for _, path := range []string{
		"/index.html", "/unsafe_home.php", "/unsafe_edit_frontend.php", "/unsafe_edit_backend.php", "/logoff.php", "/logout.php",
		"/vuln/login", "/vuln/home", "/vuln/profile/edit", "/vuln/logout", "/sql", "/exercises/prepared-statement",
	} {
		if p := b.get(path + "?username=Admin%27%23&Password="); p.status != http.StatusNotFound {
			t.Errorf("--secure-only: GET %s returned %d", path, p.status)
		}
		form := profileForm(payloadBobySalary)
		form.Set("username", payloadAdminLogin)
		form.Set("query", "DELETE FROM credential")
		if p := b.post(path, form); p.status != http.StatusNotFound && p.status != http.StatusMethodNotAllowed {
			t.Errorf("--secure-only: POST %s returned %d", path, p.status)
		}
	}
	l.wantChanged(before)
	if p := b.secureLogin("Alice", "seedalice"); p.path != "/secure/home" {
		t.Error("--secure-only: the secure app must keep working")
	}
}
