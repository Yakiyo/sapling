package auth

import (
	"crypto/subtle"
	"errors"
	"net/http"
)

const (
	CSRFCookieName = "sapling_csrf"
	CSRFFormField  = "csrf_token"
	CSRFHeaderName = "X-CSRF-Token"

	minCSRFTokenLen = 32
)

var (
	// ErrMissingCSRFToken is returned when either the CSRF cookie or submitted token is absent.
	ErrMissingCSRFToken = errors.New("missing CSRF token")
	// ErrInvalidCSRFToken is returned when the submitted CSRF token does not match the cookie.
	ErrInvalidCSRFToken = errors.New("invalid CSRF token")
)

// EnsureCSRFToken returns the caller's existing valid CSRF cookie token or
// generates and sets a new HttpOnly, SameSite=Lax CSRF cookie.
func EnsureCSRFToken(w http.ResponseWriter, r *http.Request) (string, error) {
	if cookie, err := r.Cookie(CSRFCookieName); err == nil && len(cookie.Value) >= minCSRFTokenLen {
		return cookie.Value, nil
	}

	token, err := GenerateToken()
	if err != nil {
		return "", err
	}
	http.SetCookie(w, &http.Cookie{
		Name:     CSRFCookieName,
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	})
	return token, nil
}

// ValidateCSRFRequest verifies the double-submit CSRF token for state-changing
// HTTP methods (POST, PUT, PATCH, DELETE) using constant-time comparison.
// Safe methods (GET, HEAD, OPTIONS) pass immediately.
func ValidateCSRFRequest(r *http.Request) error {
	switch r.Method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return nil
	}

	cookie, err := r.Cookie(CSRFCookieName)
	if err != nil || len(cookie.Value) < minCSRFTokenLen {
		return ErrMissingCSRFToken
	}

	submitted := r.Header.Get(CSRFHeaderName)
	if submitted == "" {
		submitted = r.FormValue(CSRFFormField)
	}
	if submitted == "" {
		return ErrMissingCSRFToken
	}

	if subtle.ConstantTimeCompare([]byte(cookie.Value), []byte(submitted)) != 1 {
		return ErrInvalidCSRFToken
	}
	return nil
}

// ValidateSessionCSRFToken verifies a submitted token against the token bound
// to an authenticated Session using constant-time comparison.
func ValidateSessionCSRFToken(sess Session, submitted string) bool {
	if len(sess.CSRFToken) < minCSRFTokenLen || submitted == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(sess.CSRFToken), []byte(submitted)) == 1
}

// ProtectCSRF wraps a handler to enforce ValidateCSRFRequest on non-safe methods.
// Apply this ONLY to /secure/*, /sql, and /lab/reset — never to /unsafe_*.php or /vuln/*
// so SEED Labs curl/browser compatibility remains intact.
func ProtectCSRF(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := ValidateCSRFRequest(r); err != nil {
			http.Error(w, "Forbidden: invalid or missing CSRF token", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}
