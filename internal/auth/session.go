package auth

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"net/http"
	"strings"
	"sync"
	"time"
)

// Mode identifies an isolated authentication context so a Vulnerable Mode
// session can never authenticate into Secure Mode (or vice versa).
type Mode string

const (
	ModeVuln   Mode = "vuln"
	ModeSecure Mode = "secure"

	VulnCookieName   = "sapling_vuln_sid"
	SecureCookieName = "sapling_secure_sid"

	DefaultSessionTTL = 2 * time.Hour
)

// ErrSessionNotFound is returned when rotating or reading a missing/expired session.
var ErrSessionNotFound = errors.New("session not found or expired")

type sessionContextKey struct{}

// CookieName returns the mode-scoped session cookie name.
func CookieName(mode Mode) string {
	if mode == ModeSecure {
		return SecureCookieName
	}
	return VulnCookieName
}

// Session represents an authenticated server-side session entry.
type Session struct {
	ID        string
	Mode      Mode
	UserID    int
	UserName  string
	CreatedAt time.Time
	ExpiresAt time.Time
	CSRFToken string

	flash any
}

// IsAdmin reports whether the session belongs to the Admin account
// (case-insensitive to match MySQL collation and credential.Name).
func (s Session) IsAdmin() bool {
	return strings.EqualFold(s.UserName, "Admin")
}

// Store is a thread-safe in-memory session store with mode-isolated cookies.
type Store struct {
	mu       sync.RWMutex
	sessions map[string]Session
	ttl      time.Duration
	now      func() time.Time
}

// NewStore returns a Store with the given TTL (defaults to DefaultSessionTTL if <= 0).
func NewStore(ttl time.Duration) *Store {
	if ttl <= 0 {
		ttl = DefaultSessionTTL
	}
	return &Store{
		sessions: make(map[string]Session),
		ttl:      ttl,
		now:      time.Now,
	}
}

// Create generates a new session for mode/user, stores it server-side, and
// writes the mode-scoped HttpOnly, SameSite=Lax cookie on w.
func (s *Store) Create(w http.ResponseWriter, mode Mode, userID int, userName string) (Session, error) {
	if mode != ModeVuln && mode != ModeSecure {
		return Session{}, errors.New("invalid session mode")
	}

	id, err := GenerateToken()
	if err != nil {
		return Session{}, err
	}
	csrfToken, err := GenerateToken()
	if err != nil {
		return Session{}, err
	}

	// Logins are rare enough that sweeping here replaces a background job.
	s.PurgeExpired()

	now := s.now()
	sess := Session{
		ID:        id,
		Mode:      mode,
		UserID:    userID,
		UserName:  userName,
		CreatedAt: now,
		ExpiresAt: now.Add(s.ttl),
		CSRFToken: csrfToken,
	}

	s.mu.Lock()
	s.sessions[id] = sess
	s.mu.Unlock()

	s.writeCookie(w, mode, id, sess.ExpiresAt)
	return sess, nil
}

// Get retrieves the active session for mode from r's mode-scoped cookie.
// It returns false if the cookie is absent, the session is expired, or the
// stored session belongs to a different mode.
func (s *Store) Get(r *http.Request, mode Mode) (Session, bool) {
	cookie, err := r.Cookie(CookieName(mode))
	if err != nil || cookie.Value == "" {
		return Session{}, false
	}

	s.mu.RLock()
	sess, ok := s.sessions[cookie.Value]
	s.mu.RUnlock()
	if !ok || sess.Mode != mode {
		return Session{}, false
	}

	if s.now().After(sess.ExpiresAt) {
		s.mu.Lock()
		delete(s.sessions, cookie.Value)
		s.mu.Unlock()
		return Session{}, false
	}

	return sess, true
}

// SetFlash attaches a one-time value to a session so that it survives a
// redirect. It is dropped together with the session.
func (s *Store) SetFlash(sessionID string, v any) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if sess, ok := s.sessions[sessionID]; ok {
		sess.flash = v
		s.sessions[sessionID] = sess
	}
}

// TakeFlash returns and clears the value stored by SetFlash, or nil.
func (s *Store) TakeFlash(sessionID string) any {
	s.mu.Lock()
	defer s.mu.Unlock()
	sess, ok := s.sessions[sessionID]
	if !ok {
		return nil
	}
	v := sess.flash
	sess.flash = nil
	s.sessions[sessionID] = sess
	return v
}

// Rotate replaces the caller's existing session ID and CSRF token with fresh
// values while preserving identity, mitigating session fixation.
func (s *Store) Rotate(w http.ResponseWriter, r *http.Request, mode Mode) (Session, error) {
	old, ok := s.Get(r, mode)
	if !ok {
		return Session{}, ErrSessionNotFound
	}

	newSess, err := s.Create(w, mode, old.UserID, old.UserName)
	if err != nil {
		return Session{}, err
	}

	s.mu.Lock()
	delete(s.sessions, old.ID)
	s.mu.Unlock()

	return newSess, nil
}

// Destroy invalidates the caller's server-side session (only if it matches mode)
// and expires the mode-scoped cookie on w.
func (s *Store) Destroy(w http.ResponseWriter, r *http.Request, mode Mode) {
	if cookie, err := r.Cookie(CookieName(mode)); err == nil && cookie.Value != "" {
		s.mu.Lock()
		if sess, ok := s.sessions[cookie.Value]; ok && sess.Mode == mode {
			delete(s.sessions, cookie.Value)
		}
		s.mu.Unlock()
	}

	http.SetCookie(w, &http.Cookie{
		Name:     CookieName(mode),
		Value:    "",
		Path:     "/",
		Expires:  time.Unix(1, 0),
		MaxAge:   -1,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	})
}

// DestroyOthers invalidates every other session of the same user and mode,
// keeping only keep. Used after a password change.
func (s *Store) DestroyOthers(keep Session) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for id, sess := range s.sessions {
		if id != keep.ID && sess.Mode == keep.Mode && sess.UserID == keep.UserID {
			delete(s.sessions, id)
		}
	}
}

// ClearAll removes all active sessions across both modes (used by lab reset).
func (s *Store) ClearAll() {
	s.mu.Lock()
	clear(s.sessions)
	s.mu.Unlock()
}

// PurgeExpired removes all expired sessions and returns how many were purged.
func (s *Store) PurgeExpired() int {
	now := s.now()
	purged := 0
	s.mu.Lock()
	for id, sess := range s.sessions {
		if now.After(sess.ExpiresAt) {
			delete(s.sessions, id)
			purged++
		}
	}
	s.mu.Unlock()
	return purged
}

// Count returns the number of currently stored non-expired sessions.
func (s *Store) Count() int {
	now := s.now()
	count := 0
	s.mu.RLock()
	for _, sess := range s.sessions {
		if !now.After(sess.ExpiresAt) {
			count++
		}
	}
	s.mu.RUnlock()
	return count
}

// RequireSession ensures a valid session exists for mode; otherwise it redirects
// to redirectURL. On success, a copy of the session is attached to the request context.
func (s *Store) RequireSession(mode Mode, redirectURL string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sess, ok := s.Get(r, mode)
		if !ok {
			http.Redirect(w, r, redirectURL, http.StatusFound)
			return
		}
		ctx := WithSession(r.Context(), sess)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// WithSession stores a copy of sess inside ctx.
func WithSession(ctx context.Context, sess Session) context.Context {
	return context.WithValue(ctx, sessionContextKey{}, sess)
}

// SessionFromContext retrieves the authenticated Session stored by RequireSession.
func SessionFromContext(ctx context.Context) (Session, bool) {
	sess, ok := ctx.Value(sessionContextKey{}).(Session)
	return sess, ok
}

func (s *Store) writeCookie(w http.ResponseWriter, mode Mode, value string, expires time.Time) {
	http.SetCookie(w, &http.Cookie{
		Name:     CookieName(mode),
		Value:    value,
		Path:     "/",
		Expires:  expires,
		MaxAge:   int(s.ttl.Seconds()),
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	})
}

// GenerateToken returns 32 bytes of cryptographically random data encoded as
// URL-safe base64 without padding.
func GenerateToken() (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}
