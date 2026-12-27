package model

import (
	"errors"
	"net/mail"
	"regexp"
	"strings"
	"unicode"
)

const (
	MaxNicknameLen    = 64
	MaxEmailLen       = 120
	MaxAddressLen     = 200
	MaxPhoneLen       = 32
	MinPasswordLen    = 8
	MaxPasswordBytes  = 72 // bcrypt maximum input length
)

var phonePattern = regexp.MustCompile(`^[0-9+\-().\s]+$`)

// Credential represents a row from the SEED Labs credential table.
// Password fields are omitted from JSON serialization to prevent accidental leaks.
type Credential struct {
	ID             int    `json:"id"`
	Name           string `json:"name"`
	EID            string `json:"eid"`
	Salary         int    `json:"salary"`
	Birth          string `json:"birth"`
	SSN            string `json:"ssn"`
	PhoneNumber    string `json:"phone_number"`
	Address        string `json:"address"`
	Email          string `json:"email"`
	Nickname       string `json:"nickname"`
	Password       string `json:"-"`
	PasswordBcrypt string `json:"-"`
}

// IsAdmin reports whether the credential belongs to the Admin account
// using case-insensitive comparison matching MySQL's default collation.
// Whitespace is significant: 'Admin ' is a different, non-admin account.
func (c Credential) IsAdmin() bool {
	return strings.EqualFold(c.Name, "Admin")
}

// ProfileUpdate contains the allowlisted fields a user may update on their own
// profile in Secure Mode.
type ProfileUpdate struct {
	Nickname    string
	Email       string
	Address     string
	PhoneNumber string
}

// Sanitize returns a copy with leading and trailing whitespace trimmed.
func (p ProfileUpdate) Sanitize() ProfileUpdate {
	return ProfileUpdate{
		Nickname:    strings.TrimSpace(p.Nickname),
		Email:       strings.TrimSpace(p.Email),
		Address:     strings.TrimSpace(p.Address),
		PhoneNumber: strings.TrimSpace(p.PhoneNumber),
	}
}

// Validate checks allowlisted profile fields for length bounds, valid email
// syntax, safe phone characters, and absence of control characters.
func (p ProfileUpdate) Validate() error {
	s := p.Sanitize()

	if s.Nickname == "" {
		return errors.New("nickname must not be empty")
	}
	if len([]rune(s.Nickname)) > MaxNicknameLen {
		return errors.New("nickname must be 64 characters or fewer")
	}
	if hasControlChar(s.Nickname) {
		return errors.New("nickname contains invalid control characters")
	}

	if s.Email == "" {
		return errors.New("email must not be empty")
	}
	if len(s.Email) > MaxEmailLen {
		return errors.New("email must be 120 characters or fewer")
	}
	if hasControlChar(s.Email) {
		return errors.New("email contains invalid control characters")
	}
	addr, err := mail.ParseAddress(s.Email)
	if err != nil || addr.Address != s.Email {
		return errors.New("email address is not valid")
	}

	if len([]rune(s.Address)) > MaxAddressLen {
		return errors.New("address must be 200 characters or fewer")
	}
	if hasControlChar(s.Address) {
		return errors.New("address contains invalid control characters")
	}

	if s.PhoneNumber != "" {
		if len(s.PhoneNumber) > MaxPhoneLen {
			return errors.New("phone number must be 32 characters or fewer")
		}
		if !phonePattern.MatchString(s.PhoneNumber) {
			return errors.New("phone number may contain only digits, spaces, and + - ( ) .")
		}
	}

	return nil
}

// ValidatePassword enforces basic length bounds compatible with bcrypt.
func ValidatePassword(password string) error {
	if len(password) < MinPasswordLen {
		return errors.New("password must be at least 8 characters")
	}
	if len([]byte(password)) > MaxPasswordBytes {
		return errors.New("password must be 72 bytes or fewer")
	}
	return nil
}

func hasControlChar(s string) bool {
	for _, r := range s {
		if unicode.IsControl(r) {
			return true
		}
	}
	return false
}
