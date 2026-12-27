package auth

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

func attachCookie(req *http.Request, c *http.Cookie) {
	req.AddCookie(c)
}

func findCookie(t *testing.T, rec *httptest.ResponseRecorder, name string) *http.Cookie {
	t.Helper()
	for _, c := range rec.Result().Cookies() {
		if c.Name == name {
			return c
		}
	}
	t.Fatalf("cookie %q not found in response", name)
	return nil
}

func TestSession_CreateCookieAttributesAndGet(t *testing.T) {
	store := NewStore(time.Hour)

	rec := httptest.NewRecorder()
	sess, err := store.Create(rec, ModeSecure, 2, "Alice")
	if err != nil {
		t.Fatalf("Create failed: %v", err)
	}

	cookie := findCookie(t, rec, SecureCookieName)
	if !cookie.HttpOnly {
		t.Error("expected HttpOnly=true")
	}
	if cookie.SameSite != http.SameSiteLaxMode {
		t.Errorf("expected SameSite=Lax, got %v", cookie.SameSite)
	}
	if cookie.Path != "/" {
		t.Errorf("expected Path=/, got %q", cookie.Path)
	}
	if cookie.Value != sess.ID {
		t.Errorf("cookie value mismatch")
	}

	req := httptest.NewRequest(http.MethodGet, "/secure/home", nil)
	attachCookie(req, cookie)

	got, ok := store.Get(req, ModeSecure)
	if !ok {
		t.Fatal("expected valid secure session")
	}
	if got.UserID != 2 || got.UserName != "Alice" || got.IsAdmin() {
		t.Fatalf("unexpected session: %+v", got)
	}
}

func TestSession_CrossModeIsolation(t *testing.T) {
	store := NewStore(time.Hour)

	// Create a Vulnerable Mode session (Admin via bypass).
	vulnRec := httptest.NewRecorder()
	vulnSess, err := store.Create(vulnRec, ModeVuln, 1, "Admin")
	if err != nil {
		t.Fatalf("Create vuln session failed: %v", err)
	}
	vulnCookie := findCookie(t, vulnRec, VulnCookieName)

	// 1. Sending the vuln cookie as-is must NOT grant access to ModeSecure.
	req1 := httptest.NewRequest(http.MethodGet, "/secure/home", nil)
	attachCookie(req1, vulnCookie)
	if _, ok := store.Get(req1, ModeSecure); ok {
		t.Fatal("vuln cookie MUST NOT authenticate into Secure Mode")
	}

	// 2. Even forging the cookie name to sapling_secure_sid with the vuln ID must fail.
	req2 := httptest.NewRequest(http.MethodGet, "/secure/home", nil)
	attachCookie(req2, &http.Cookie{Name: SecureCookieName, Value: vulnSess.ID})
	if _, ok := store.Get(req2, ModeSecure); ok {
		t.Fatal("vuln session ID placed inside secure cookie name MUST NOT authenticate into Secure Mode")
	}

	// 3. Reverse direction: secure cookie must NOT authenticate into ModeVuln.
	secRec := httptest.NewRecorder()
	secSess, err := store.Create(secRec, ModeSecure, 2, "Alice")
	if err != nil {
		t.Fatalf("Create secure session failed: %v", err)
	}
	secCookie := findCookie(t, secRec, SecureCookieName)
	req3 := httptest.NewRequest(http.MethodGet, "/vuln/home", nil)
	attachCookie(req3, secCookie)
	if _, ok := store.Get(req3, ModeVuln); ok {
		t.Fatal("secure cookie MUST NOT authenticate into Vuln Mode")
	}
	req4 := httptest.NewRequest(http.MethodGet, "/vuln/home", nil)
	attachCookie(req4, &http.Cookie{Name: VulnCookieName, Value: secSess.ID})
	if _, ok := store.Get(req4, ModeVuln); ok {
		t.Fatal("secure session ID placed inside vuln cookie name MUST NOT authenticate into Vuln Mode")
	}

	// 4. RequireSession middleware redirects vuln cookie away from /secure/home.
	protected := store.RequireSession(ModeSecure, "/secure/login", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	mwRec := httptest.NewRecorder()
	protected.ServeHTTP(mwRec, req1)
	if mwRec.Code != http.StatusFound || mwRec.Header().Get("Location") != "/secure/login" {
		t.Fatalf("expected 302 redirect to /secure/login, got %d (%q)", mwRec.Code, mwRec.Header().Get("Location"))
	}
}

func TestSession_DestroyAndRotate(t *testing.T) {
	store := NewStore(time.Hour)

	createRec := httptest.NewRecorder()
	orig, err := store.Create(createRec, ModeSecure, 2, "Alice")
	if err != nil {
		t.Fatalf("Create failed: %v", err)
	}
	origCookie := findCookie(t, createRec, SecureCookieName)

	// Rotate issues a brand-new ID and CSRF token and invalidates the old ID.
	rotateReq := httptest.NewRequest(http.MethodPost, "/secure/profile/password", nil)
	attachCookie(rotateReq, origCookie)
	rotateRec := httptest.NewRecorder()
	rotated, err := store.Rotate(rotateRec, rotateReq, ModeSecure)
	if err != nil {
		t.Fatalf("Rotate failed: %v", err)
	}
	if rotated.ID == orig.ID {
		t.Fatal("expected rotated session ID to differ from original")
	}
	if rotated.CSRFToken == orig.CSRFToken {
		t.Fatal("expected rotated CSRF token to differ from original")
	}
	if rotated.UserID != orig.UserID || rotated.UserName != orig.UserName {
		t.Fatalf("rotated session did not preserve user identity: %+v", rotated)
	}
	if _, ok := store.Get(rotateReq, ModeSecure); ok {
		t.Fatal("old session ID must be invalidated after Rotate")
	}

	newCookie := findCookie(t, rotateRec, SecureCookieName)
	verifyReq := httptest.NewRequest(http.MethodGet, "/secure/home", nil)
	attachCookie(verifyReq, newCookie)
	if _, ok := store.Get(verifyReq, ModeSecure); !ok {
		t.Fatal("new rotated session should be valid")
	}

	// Destroy invalidates server-side session and clears cookie.
	destroyRec := httptest.NewRecorder()
	store.Destroy(destroyRec, verifyReq, ModeSecure)
	cleared := findCookie(t, destroyRec, SecureCookieName)
	if cleared.MaxAge >= 0 {
		t.Errorf("expected negative MaxAge on logout cookie, got %d", cleared.MaxAge)
	}
	if _, ok := store.Get(verifyReq, ModeSecure); ok {
		t.Fatal("replaying destroyed cookie must fail")
	}
}

func TestSession_ExpirationAndClearAll(t *testing.T) {
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	store := NewStore(30 * time.Minute)
	store.now = func() time.Time { return now }

	rec := httptest.NewRecorder()
	if _, err := store.Create(rec, ModeSecure, 2, "Alice"); err != nil {
		t.Fatalf("Create failed: %v", err)
	}
	cookie := findCookie(t, rec, SecureCookieName)

	req := httptest.NewRequest(http.MethodGet, "/secure/home", nil)
	attachCookie(req, cookie)

	now = now.Add(29 * time.Minute)
	if _, ok := store.Get(req, ModeSecure); !ok {
		t.Fatal("session should still be valid before TTL")
	}

	now = now.Add(2 * time.Minute)
	if _, ok := store.Get(req, ModeSecure); ok {
		t.Fatal("session should be expired after TTL")
	}

	// PurgeExpired cleans up stale entries.
	rec2 := httptest.NewRecorder()
	_, _ = store.Create(rec2, ModeVuln, 3, "Boby")
	now = now.Add(31 * time.Minute)
	if _, err := store.Create(httptest.NewRecorder(), ModeVuln, 4, "Ryan"); err != nil {
		t.Fatalf("Create failed: %v", err)
	}
	if n := len(store.sessions); n != 1 {
		t.Fatalf("Create should sweep expired sessions, %d stored, want 1", n)
	}
	now = now.Add(31 * time.Minute)
	if purged := store.PurgeExpired(); purged != 1 {
		t.Fatalf("expected 1 purged session, got %d", purged)
	}

	// ClearAll removes active sessions from both modes.
	_, _ = store.Create(httptest.NewRecorder(), ModeVuln, 1, "Admin")
	_, _ = store.Create(httptest.NewRecorder(), ModeSecure, 2, "Alice")
	if store.Count() != 2 {
		t.Fatalf("expected 2 active sessions, got %d", store.Count())
	}
	store.ClearAll()
	if store.Count() != 0 {
		t.Fatalf("expected 0 sessions after ClearAll, got %d", store.Count())
	}
}

func TestSession_DestroyOthers(t *testing.T) {
	store := NewStore(time.Hour)
	create := func(mode Mode, id int, name string) Session {
		sess, err := store.Create(httptest.NewRecorder(), mode, id, name)
		if err != nil {
			t.Fatalf("Create failed: %v", err)
		}
		return sess
	}
	keep := create(ModeSecure, 2, "Alice")
	other := create(ModeSecure, 2, "Alice")
	vuln := create(ModeVuln, 2, "Alice")
	boby := create(ModeSecure, 3, "Boby")

	store.DestroyOthers(keep)
	if _, ok := store.sessions[other.ID]; ok {
		t.Error("Alice's other secure session should be gone")
	}
	for _, sess := range []Session{keep, vuln, boby} {
		if _, ok := store.sessions[sess.ID]; !ok {
			t.Errorf("%s session of %s should be kept", sess.Mode, sess.UserName)
		}
	}
}

func TestSession_RequireSessionContext(t *testing.T) {
	store := NewStore(time.Hour)
	rec := httptest.NewRecorder()
	_, err := store.Create(rec, ModeSecure, 1, "Admin")
	if err != nil {
		t.Fatalf("Create failed: %v", err)
	}
	cookie := findCookie(t, rec, SecureCookieName)

	var seen Session
	var found bool
	h := store.RequireSession(ModeSecure, "/secure/login", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen, found = SessionFromContext(r.Context())
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest(http.MethodGet, "/secure/home", nil)
	attachCookie(req, cookie)
	out := httptest.NewRecorder()
	h.ServeHTTP(out, req)

	if out.Code != http.StatusOK || !found || !seen.IsAdmin() {
		t.Fatalf("expected authenticated Admin in context, code=%d found=%v sess=%+v", out.Code, found, seen)
	}
}

func TestCSRF_EnsureAndProtect(t *testing.T) {
	getRec := httptest.NewRecorder()
	getReq := httptest.NewRequest(http.MethodGet, "/secure/login", nil)
	token, err := EnsureCSRFToken(getRec, getReq)
	if err != nil {
		t.Fatalf("EnsureCSRFToken failed: %v", err)
	}
	csrfCookie := findCookie(t, getRec, CSRFCookieName)
	if !csrfCookie.HttpOnly || csrfCookie.SameSite != http.SameSiteLaxMode {
		t.Fatalf("expected HttpOnly + SameSite=Lax CSRF cookie")
	}

	// Reuses existing valid token.
	reuseReq := httptest.NewRequest(http.MethodGet, "/secure/login", nil)
	attachCookie(reuseReq, csrfCookie)
	reused, err := EnsureCSRFToken(httptest.NewRecorder(), reuseReq)
	if err != nil || reused != token {
		t.Fatalf("expected EnsureCSRFToken to reuse valid token, got %q (err=%v)", reused, err)
	}

	protected := ProtectCSRF(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	// Safe method GET passes without token.
	safeRec := httptest.NewRecorder()
	protected.ServeHTTP(safeRec, httptest.NewRequest(http.MethodGet, "/secure/home", nil))
	if safeRec.Code != http.StatusOK {
		t.Fatalf("expected GET to pass CSRF middleware, got %d", safeRec.Code)
	}

	// Valid POST via form field passes.
	form := url.Values{CSRFFormField: {token}}
	okFormReq := httptest.NewRequest(http.MethodPost, "/lab/reset", strings.NewReader(form.Encode()))
	okFormReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	attachCookie(okFormReq, csrfCookie)
	okFormRec := httptest.NewRecorder()
	protected.ServeHTTP(okFormRec, okFormReq)
	if okFormRec.Code != http.StatusOK {
		t.Fatalf("expected matching form CSRF token to pass, got %d", okFormRec.Code)
	}

	// Valid POST via X-CSRF-Token header passes.
	okHdrReq := httptest.NewRequest(http.MethodPost, "/lab/reset", nil)
	okHdrReq.Header.Set(CSRFHeaderName, token)
	attachCookie(okHdrReq, csrfCookie)
	okHdrRec := httptest.NewRecorder()
	protected.ServeHTTP(okHdrRec, okHdrReq)
	if okHdrRec.Code != http.StatusOK {
		t.Fatalf("expected matching header CSRF token to pass, got %d", okHdrRec.Code)
	}

	// Missing cookie, missing token, and mismatched token all return 403.
	badCases := []struct {
		name   string
		cookie *http.Cookie
		hdr    string
	}{
		{"missing cookie", nil, token},
		{"missing submitted token", csrfCookie, ""},
		{"mismatched token", csrfCookie, "wrong-token-value-12345678901234567890"},
		{"short cookie", &http.Cookie{Name: CSRFCookieName, Value: "short"}, "short"},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/lab/reset", nil)
			if tc.cookie != nil {
				attachCookie(req, tc.cookie)
			}
			if tc.hdr != "" {
				req.Header.Set(CSRFHeaderName, tc.hdr)
			}
			rec := httptest.NewRecorder()
			protected.ServeHTTP(rec, req)
			if rec.Code != http.StatusForbidden {
				t.Fatalf("expected 403 Forbidden for %s, got %d", tc.name, rec.Code)
			}
		})
	}

	// Session-bound CSRF token helper.
	sess := Session{CSRFToken: token}
	if !ValidateSessionCSRFToken(sess, token) {
		t.Error("expected ValidateSessionCSRFToken to accept matching token")
	}
	if ValidateSessionCSRFToken(sess, "wrong") || ValidateSessionCSRFToken(sess, "") {
		t.Error("expected ValidateSessionCSRFToken to reject wrong/empty token")
	}
}

func TestSession_ConcurrencyRaceSafe(t *testing.T) {
	store := NewStore(time.Hour)
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			mode := ModeSecure
			if id%2 == 0 {
				mode = ModeVuln
			}
			rec := httptest.NewRecorder()
			if _, err := store.Create(rec, mode, id, "User"); err != nil {
				t.Errorf("Create failed: %v", err)
				return
			}
			cookie := rec.Result().Cookies()[0]
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			attachCookie(req, cookie)
			store.Get(req, mode)
			_, _ = store.Rotate(httptest.NewRecorder(), req, mode)
			store.PurgeExpired()
			store.Count()
		}(i)
	}
	wg.Wait()
}
