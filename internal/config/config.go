package config

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
)

const (
	DefaultHost   = "127.0.0.1"
	DefaultPort   = 8080
	DefaultDBPath = "./data/sapling.db"
)

// Config holds runtime configuration for the Sapling CLI and HTTP server.
type Config struct {
	Host              string
	Port              int
	DBPath            string
	SecureOnly        bool
	AllowNonLocalhost bool
}

// Default returns a Config populated with safe default values.
func Default() Config {
	return Config{
		Host:   DefaultHost,
		Port:   DefaultPort,
		DBPath: DefaultDBPath,
	}
}

// Addr returns the host:port address suitable for net.Listen.
func (c Config) Addr() string {
	return net.JoinHostPort(c.Host, strconv.Itoa(c.Port))
}

// VulnEnabled reports whether intentionally vulnerable routes are enabled.
func (c Config) VulnEnabled() bool {
	return !c.SecureOnly
}

// IsLoopbackHost reports whether host resolves strictly to a loopback address
// ("localhost" or a loopback IP such as 127.0.0.1 or ::1).
// Empty hosts (which bind all interfaces) and unspecified addresses (0.0.0.0, ::)
// return false.
func IsLoopbackHost(host string) bool {
	h := strings.TrimSpace(host)
	if strings.HasPrefix(h, "[") && strings.HasSuffix(h, "]") {
		h = h[1 : len(h)-1]
	}
	if h == "" {
		return false
	}
	if strings.EqualFold(h, "localhost") {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

// Validate verifies configuration bounds and enforces the loopback safety guard.
func (c Config) Validate() error {
	if c.Port < 0 || c.Port > 65535 {
		return fmt.Errorf("invalid port %d: must be between 0 and 65535", c.Port)
	}
	if strings.TrimSpace(c.DBPath) == "" {
		return errors.New("database path must not be empty")
	}
	if !c.AllowNonLocalhost && !IsLoopbackHost(c.Host) {
		return fmt.Errorf(
			"refusing to bind to non-loopback host %q: Sapling serves intentionally vulnerable endpoints; "+
				"bind to 127.0.0.1, localhost, or ::1, or pass --allow-non-localhost to override",
			c.Host,
		)
	}
	return nil
}

// Load parses command-line flags on top of environment variable defaults and
// validates the resulting configuration.
// Precedence: CLI flags > environment variables > built-in defaults.
func Load(name string, args []string, getenv func(string) string, stderr io.Writer) (Config, error) {
	cfg, err := fromEnv(getenv)
	if err != nil {
		return Config{}, err
	}

	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	if stderr != nil {
		fs.SetOutput(stderr)
	}
	fs.StringVar(&cfg.Host, "host", cfg.Host, "Host/interface to bind (loopback only unless --allow-non-localhost is set)")
	fs.IntVar(&cfg.Port, "port", cfg.Port, "TCP port to listen on (0 selects an ephemeral port)")
	fs.StringVar(&cfg.DBPath, "db", cfg.DBPath, "Path to SQLite database file")
	fs.BoolVar(&cfg.SecureOnly, "secure-only", cfg.SecureOnly, "Disable all vulnerable /unsafe_*.php and /vuln/* endpoints")
	fs.BoolVar(&cfg.AllowNonLocalhost, "allow-non-localhost", cfg.AllowNonLocalhost, "Allow binding to a non-loopback host (unsafe)")

	if err := fs.Parse(args); err != nil {
		return Config{}, err
	}
	if fs.NArg() > 0 {
		return Config{}, fmt.Errorf("unexpected positional arguments: %s", strings.Join(fs.Args(), " "))
	}

	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

func fromEnv(getenv func(string) string) (Config, error) {
	cfg := Default()
	if getenv == nil {
		return cfg, nil
	}

	if v := strings.TrimSpace(getenv("SAPLING_HOST")); v != "" {
		cfg.Host = v
	}
	if v := strings.TrimSpace(getenv("SAPLING_PORT")); v != "" {
		p, err := strconv.Atoi(v)
		if err != nil {
			return Config{}, fmt.Errorf("invalid SAPLING_PORT %q: %w", v, err)
		}
		cfg.Port = p
	}
	if v := strings.TrimSpace(getenv("SAPLING_DB")); v != "" {
		cfg.DBPath = v
	}
	if v := strings.TrimSpace(getenv("SAPLING_SECURE_ONLY")); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return Config{}, fmt.Errorf("invalid SAPLING_SECURE_ONLY %q: %w", v, err)
		}
		cfg.SecureOnly = b
	}
	if v := strings.TrimSpace(getenv("SAPLING_ALLOW_NON_LOCALHOST")); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return Config{}, fmt.Errorf("invalid SAPLING_ALLOW_NON_LOCALHOST %q: %w", v, err)
		}
		cfg.AllowNonLocalhost = b
	}

	return cfg, nil
}
