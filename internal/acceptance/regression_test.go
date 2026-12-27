package acceptance

import (
	"net/http"
	"strings"
	"testing"

	"github.com/Yakiyo/sapling/internal/auth"
)

// Each test sends one payload to both apps. The vulnerable half matters as much
// as the secure half: a payload that no longer works anywhere proves nothing.

// wantSecureLoginRefused logs in to the secure app and expects the generic error.
func wantSecureLoginRefused(t *testing.T, user, password string) {
	t.Helper()
	l := newLab(t, false)
	before := l.snapshot()
	b := l.browser()
	p := b.secureLogin(user, password)
	if p.status != http.StatusUnauthorized || b.cookie(auth.SecureCookieName) != "" {
		t.Errorf("secure login as %q: status %d, session cookie set: %v", user, p.status, b.cookie(auth.SecureCookieName) != "")
	}
	wantContains(t, p.body, "Invalid username or password.")
	wantNoRecords(t, p.body)
	if q := b.get("/secure/home"); q.path != "/secure/login" {
		t.Errorf("after %q, /secure/home is open", user)
	}
	l.wantChanged(before)
}

// SR-2.1
func TestSecure_AdminBypassBlocked(t *testing.T) {
	t.Parallel()
	for _, payload := range []string{payloadAdminLogin, `admin'--`, `' OR 1=1 #`, `' OR 1=1 --`} {
		if p := newLab(t, false).browser().vulnLogin(payload, "wrong"); p.status != http.StatusOK {
			t.Errorf("%s no longer works on the vulnerable app: status %d", payload, p.status)
		}
		wantSecureLoginRefused(t, payload, "wrong")
	}
}

// SR-2.2
func TestSecure_CurlBypassBlocked(t *testing.T) {
	t.Parallel()
	const query = "?username=Admin%27%23&Password="
	l := newLab(t, false)
	before := l.snapshot()

	resp, err := http.Get(l.url + "/unsafe_home.php" + query)
	wantAllRecords(t, l.browser().read(resp, err).body)

	// The secure app ignores credentials in the URL...
	resp, err = http.Get(l.url + "/secure/login" + query)
	p := l.browser().read(resp, err)
	if strings.Contains(strings.Join(p.header.Values("Set-Cookie"), ";"), auth.SecureCookieName) {
		t.Error("GET /secure/login created a session")
	}
	wantNoRecords(t, p.body)

	// ...and refuses a form that did not come from its own page.
	resp, err = http.Post(l.url+"/secure/login", "application/x-www-form-urlencoded", strings.NewReader(query[1:]))
	p = l.browser().read(resp, err)
	if p.status != http.StatusForbidden {
		t.Errorf("POST without a CSRF token: status %d, want 403", p.status)
	}
	wantNoRecords(t, p.body)
	l.wantChanged(before)
}

// SR-2.3
func TestSecure_StackedQueryBlocked(t *testing.T) {
	t.Parallel()
	if p := newLab(t, false).browser().vulnLogin(payloadStackedLogin, ""); !strings.Contains(p.body, "multi-statement") {
		t.Error("the vulnerable app no longer reports the second statement")
	}
	wantSecureLoginRefused(t, payloadStackedLogin, "wrong")
}

// wantSecureEditHarmless submits nick on both profile forms. The vulnerable app
// must change victim's column; the secure app may only store nick as plain text.
//
// The secure app talks to SQLite directly, where # is a syntax error, so each
// payload is also sent with the comment marker SQLite understands.
func wantSecureEditHarmless(t *testing.T, payload, victim, column string) {
	t.Helper()
	for _, nick := range []string{payload, strings.Replace(payload, "#", "--", 1)} {
		checkSecureEdit(t, nick, victim, column)
	}
}

func checkSecureEdit(t *testing.T, nick, victim, column string) {
	t.Helper()
	v := newLab(t, false)
	was := v.column(victim, column)
	v.vulnEditAsAlice(nick)
	if v.column(victim, column) == was {
		t.Errorf("%q no longer changes %s of %s on the vulnerable app", nick, column, victim)
	}

	s := newLab(t, false)
	before := s.snapshot()
	bcrypt := s.column("Alice", "PasswordBcrypt")
	p := s.secureEditAsAlice(nick)
	if strings.Contains(p.body, "database error") {
		t.Errorf("%q reached the SQL of the secure app and broke it", nick)
	}
	switch p.status {
	case http.StatusOK: // saved, as text
		if got := s.column("Alice", "nickname"); got != nick {
			t.Errorf("stored nickname is %q, want the input unchanged", got)
		}
		s.wantChanged(before, "Alice")
	case http.StatusBadRequest: // refused by validation
		s.wantChanged(before)
	default:
		t.Errorf("secure edit: status %d", p.status)
	}
	if s.column("Alice", "Salary") != "20000" || s.column("Alice", "PasswordBcrypt") != bcrypt {
		t.Error("the secure edit changed Alice's salary or password")
	}
	if q := s.browser().secureLogin("Boby", "newboby123"); q.status != http.StatusUnauthorized {
		t.Errorf("Boby can log in with the attacker's password: status %d", q.status)
	}
	if q := s.browser().secureLogin("Boby", "seedboby"); q.path != "/secure/home" {
		t.Errorf("Boby can no longer log in: status %d", q.status)
	}
}

// SR-3.1
func TestSecure_AliceSalaryProtected(t *testing.T) {
	t.Parallel()
	wantSecureEditHarmless(t, payloadOwnSalary, "Alice", "Salary")
}

// SR-3.2
func TestSecure_BobySalaryProtected(t *testing.T) {
	t.Parallel()
	wantSecureEditHarmless(t, payloadBobySalary, "Boby", "Salary")
}

// SR-3.3
func TestSecure_BobyPasswordProtected(t *testing.T) {
	t.Parallel()
	wantSecureEditHarmless(t, payloadPasswordSHA1, "Boby", "Password")
	wantSecureEditHarmless(t, payloadPasswordHex, "Boby", "Password")
}
