package config

import (
	"bytes"
	"strings"
	"testing"
)

func TestDefault(t *testing.T) {
	cfg := Default()
	if cfg.Host != "127.0.0.1" {
		t.Fatalf("expected default host 127.0.0.1, got %q", cfg.Host)
	}
	if cfg.Port != 8080 {
		t.Fatalf("expected default port 8080, got %d", cfg.Port)
	}
	if cfg.DBPath != "./data/sapling.db" {
		t.Fatalf("expected default db path ./data/sapling.db, got %q", cfg.DBPath)
	}
	if !cfg.VulnEnabled() {
		t.Fatal("expected VulnEnabled() to be true by default")
	}
	if cfg.Addr() != "127.0.0.1:8080" {
		t.Fatalf("expected Addr() 127.0.0.1:8080, got %q", cfg.Addr())
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("expected default config to be valid, got error: %v", err)
	}
}

func TestIsLoopbackHost(t *testing.T) {
	cases := []struct {
		host string
		want bool
	}{
		{"127.0.0.1", true},
		{"127.0.0.2", true},
		{"localhost", true},
		{"LOCALHOST", true},
		{" 127.0.0.1 ", true},
		{"::1", true},
		{"[::1]", true},
		{"0.0.0.0", false},
		{"::", false},
		{"", false},
		{"   ", false},
		{"192.168.1.10", false},
		{"10.0.0.1", false},
		{"example.com", false},
	}

	for _, tc := range cases {
		t.Run(tc.host, func(t *testing.T) {
			if got := IsLoopbackHost(tc.host); got != tc.want {
				t.Errorf("IsLoopbackHost(%q) = %v, want %v", tc.host, got, tc.want)
			}
		})
	}
}

func TestValidate_LoopbackGuardAndBounds(t *testing.T) {
	cases := []struct {
		name    string
		mutate  func(*Config)
		wantErr string
	}{
		{
			name:   "localhost allowed",
			mutate: func(c *Config) { c.Host = "localhost" },
		},
		{
			name:   "ipv6 loopback allowed",
			mutate: func(c *Config) { c.Host = "::1" },
		},
		{
			name:   "port 0 allowed for ephemeral tests",
			mutate: func(c *Config) { c.Port = 0 },
		},
		{
			name:    "0.0.0.0 refused by default",
			mutate:  func(c *Config) { c.Host = "0.0.0.0" },
			wantErr: "non-loopback",
		},
		{
			name:    "empty host refused by default",
			mutate:  func(c *Config) { c.Host = "" },
			wantErr: "non-loopback",
		},
		{
			name:    "ipv6 unspecified refused by default",
			mutate:  func(c *Config) { c.Host = "::" },
			wantErr: "non-loopback",
		},
		{
			name:    "LAN IP refused by default",
			mutate:  func(c *Config) { c.Host = "192.168.1.50" },
			wantErr: "non-loopback",
		},
		{
			name: "0.0.0.0 allowed with explicit override",
			mutate: func(c *Config) {
				c.Host = "0.0.0.0"
				c.AllowNonLocalhost = true
			},
		},
		{
			name:    "negative port rejected",
			mutate:  func(c *Config) { c.Port = -1 },
			wantErr: "invalid port",
		},
		{
			name:    "port above 65535 rejected",
			mutate:  func(c *Config) { c.Port = 70000 },
			wantErr: "invalid port",
		},
		{
			name:    "empty db path rejected",
			mutate:  func(c *Config) { c.DBPath = "  " },
			wantErr: "database path",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := Default()
			tc.mutate(&cfg)
			err := cfg.Validate()
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.wantErr)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("expected error containing %q, got %q", tc.wantErr, err.Error())
			}
		})
	}
}

func TestLoad_PrecedenceAndFlags(t *testing.T) {
	env := map[string]string{
		"SAPLING_HOST":        "localhost",
		"SAPLING_PORT":        "9090",
		"SAPLING_DB":          "./custom.db",
		"SAPLING_SECURE_ONLY": "true",
	}
	getenv := func(k string) string { return env[k] }

	var stderr bytes.Buffer
	cfg, err := Load("test", []string{"--port", "0", "--host", "::1"}, getenv, &stderr)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.Host != "::1" {
		t.Errorf("expected flag host ::1 to override env, got %q", cfg.Host)
	}
	if cfg.Port != 0 {
		t.Errorf("expected flag port 0 to override env, got %d", cfg.Port)
	}
	if cfg.Addr() != "[::1]:0" {
		t.Errorf("expected Addr() [::1]:0, got %q", cfg.Addr())
	}
	if cfg.DBPath != "./custom.db" {
		t.Errorf("expected env DB path ./custom.db, got %q", cfg.DBPath)
	}
	if !cfg.SecureOnly || cfg.VulnEnabled() {
		t.Errorf("expected env SAPLING_SECURE_ONLY=true to set SecureOnly=true")
	}
}

func TestLoad_Errors(t *testing.T) {
	cases := []struct {
		name string
		args []string
		env  map[string]string
	}{
		{
			name: "non-loopback flag rejected",
			args: []string{"--host", "0.0.0.0"},
		},
		{
			name: "invalid env port",
			env:  map[string]string{"SAPLING_PORT": "notanumber"},
		},
		{
			name: "invalid env bool",
			env:  map[string]string{"SAPLING_SECURE_ONLY": "maybe"},
		},
		{
			name: "unexpected positional arg",
			args: []string{"extra"},
		},
		{
			name: "unknown flag",
			args: []string{"--bogus"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var stderr bytes.Buffer
			getenv := func(k string) string { return tc.env[k] }
			if _, err := Load("test", tc.args, getenv, &stderr); err == nil {
				t.Fatalf("expected error for case %q, got nil", tc.name)
			}
		})
	}
}
