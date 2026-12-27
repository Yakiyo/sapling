package model

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestCredential_IsAdminAndJSONRedaction(t *testing.T) {
	cases := []struct {
		name string
		want bool
	}{
		{"Admin", true},
		{"admin", true},
		{"ADMIN", true},
		{" ADMIN ", false},
		{"Admin ", false},
		{"Alice", false},
		{"Boby", false},
		{"", false},
	}
	for _, tc := range cases {
		c := Credential{Name: tc.name}
		if got := c.IsAdmin(); got != tc.want {
			t.Errorf("Credential{Name:%q}.IsAdmin() = %v, want %v", tc.name, got, tc.want)
		}
	}

	c := Credential{
		ID:             2,
		Name:           "Alice",
		Password:       "secret-sha1",
		PasswordBcrypt: "$2a$10$secret-bcrypt",
	}
	raw, err := json.Marshal(c)
	if err != nil {
		t.Fatalf("json.Marshal failed: %v", err)
	}
	out := string(raw)
	if strings.Contains(out, "secret-sha1") || strings.Contains(out, "secret-bcrypt") {
		t.Fatalf("credential JSON leaked password fields: %s", out)
	}
}

func TestProfileUpdate_Validate(t *testing.T) {
	valid := ProfileUpdate{
		Nickname:    "  Alice  ",
		Email:       "alice@seed.test",
		Address:     "100 Lab Way, Apt #4",
		PhoneNumber: "+1 (555) 010-1234",
	}
	if err := valid.Validate(); err != nil {
		t.Fatalf("expected valid profile update, got error: %v", err)
	}
	if s := valid.Sanitize(); s.Nickname != "Alice" {
		t.Fatalf("expected trimmed nickname Alice, got %q", s.Nickname)
	}

	invalidCases := []struct {
		name   string
		mutate func(*ProfileUpdate)
	}{
		{"empty nickname", func(p *ProfileUpdate) { p.Nickname = "   " }},
		{"nickname too long", func(p *ProfileUpdate) { p.Nickname = strings.Repeat("a", MaxNicknameLen+1) }},
		{"nickname control char", func(p *ProfileUpdate) { p.Nickname = "Alice\x00" }},
		{"empty email", func(p *ProfileUpdate) { p.Email = "" }},
		{"invalid email", func(p *ProfileUpdate) { p.Email = "not-an-email" }},
		{"display name email rejected", func(p *ProfileUpdate) { p.Email = "Alice <alice@seed.test>" }},
		{"email too long", func(p *ProfileUpdate) { p.Email = strings.Repeat("a", MaxEmailLen) + "@seed.test" }},
		{"address too long", func(p *ProfileUpdate) { p.Address = strings.Repeat("b", MaxAddressLen+1) }},
		{"address newline rejected", func(p *ProfileUpdate) { p.Address = "100 Lab Way\nInjected" }},
		{"phone too long", func(p *ProfileUpdate) { p.PhoneNumber = strings.Repeat("5", MaxPhoneLen+1) }},
		{"phone invalid chars", func(p *ProfileUpdate) { p.PhoneNumber = "555-0101; DROP TABLE" }},
	}

	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			p := valid
			tc.mutate(&p)
			if err := p.Validate(); err == nil {
				t.Fatalf("expected validation error for %s, got nil", tc.name)
			}
		})
	}
}

func TestValidatePassword(t *testing.T) {
	if err := ValidatePassword("ValidPass123"); err != nil {
		t.Fatalf("unexpected error for valid password: %v", err)
	}
	if err := ValidatePassword("short"); err == nil {
		t.Fatal("expected error for password shorter than 8 characters")
	}
	if err := ValidatePassword(strings.Repeat("x", MaxPasswordBytes+1)); err == nil {
		t.Fatal("expected error for password exceeding bcrypt 72-byte limit")
	}
}

func TestQueryTrace(t *testing.T) {
	tr := NewQueryTrace(TraceModeSecure, "Secure Login", "SELECT id FROM credential WHERE name = ?")
	tr.AddParam("username", "Alice", false)
	tr.AddParam("password", "super-secret-password", true)
	tr.AddCompatNote("")
	tr.AddCompatNote("Rewrote # comment to --")

	if len(tr.Params) != 2 {
		t.Fatalf("expected 2 params, got %d", len(tr.Params))
	}
	if tr.Params[0].Value != "Alice" || tr.Params[0].Redacted {
		t.Errorf("expected unredacted username param, got %+v", tr.Params[0])
	}
	if tr.Params[1].Value != RedactedValue || !tr.Params[1].Redacted {
		t.Errorf("expected redacted password param, got %+v", tr.Params[1])
	}
	if !tr.HasCompatNote() || len(tr.CompatibilityNotes) != 1 {
		t.Errorf("expected exactly 1 compat note (empty ignored), got %v", tr.CompatibilityNotes)
	}
}

func TestBuildSQLSegments(t *testing.T) {
	sql := "SELECT * FROM credential WHERE name = 'Admin'#' AND Password = 'x'"
	segs := BuildSQLSegments(sql, "Admin'#")
	if len(segs) != 3 {
		t.Fatalf("expected 3 segments, got %d: %+v", len(segs), segs)
	}
	if segs[0].IsUserInput || !segs[1].IsUserInput || segs[1].Text != "Admin'#" || segs[2].IsUserInput {
		t.Fatalf("unexpected segments: %+v", segs)
	}
	// Empty target or missing target returns single unhighlighted segment.
	if s := BuildSQLSegments(sql, ""); len(s) != 1 || s[0].IsUserInput {
		t.Fatalf("expected single plain segment for empty target, got %+v", s)
	}
	if s := BuildSQLSegments(sql, "nonexistent"); len(s) != 1 || s[0].IsUserInput {
		t.Fatalf("expected single plain segment for missing target, got %+v", s)
	}
}
