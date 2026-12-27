// Command release builds the downloadable Sapling programs for every supported
// system into dist/, with a SHA256SUMS file. Run it from the repository root:
//
//	go run ./scripts/release -version v0.1.0
package main

import (
	"crypto/sha256"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

const outDir = "dist"

var targets = []struct{ os, arch string }{
	{"windows", "amd64"},
	{"linux", "amd64"},
	{"linux", "arm64"},
	{"darwin", "arm64"},
	{"darwin", "amd64"},
}

func main() {
	version := flag.String("version", "dev", "version shown by \"sapling version\"")
	flag.Parse()
	if err := build(*version); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func build(version string) error {
	if strings.ContainsAny(version, " \t'\"") {
		return fmt.Errorf("invalid version %q", version)
	}
	commit := "none"
	if out, err := exec.Command("git", "rev-parse", "--short", "HEAD").Output(); err == nil {
		commit = strings.TrimSpace(string(out))
	}
	ldflags := fmt.Sprintf("-s -w -X main.version=%s -X main.commit=%s -X main.date=%s",
		strings.TrimPrefix(version, "v"), commit, time.Now().UTC().Format("2006-01-02"))

	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return err
	}
	var sums strings.Builder
	for _, t := range targets {
		name := fmt.Sprintf("sapling-%s-%s", t.os, t.arch)
		if t.os == "windows" {
			name += ".exe"
		}
		path := filepath.Join(outDir, name)

		cmd := exec.Command("go", "build", "-trimpath", "-ldflags", ldflags, "-o", path, ".")
		cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS="+t.os, "GOARCH="+t.arch)
		cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
		if err := cmd.Run(); err != nil {
			return fmt.Errorf("build %s: %w", name, err)
		}

		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		fmt.Fprintf(&sums, "%x  %s\n", sha256.Sum256(data), name)
		fmt.Printf("built %s (%.1f MB)\n", path, float64(len(data))/(1<<20))
	}
	return os.WriteFile(filepath.Join(outDir, "SHA256SUMS"), []byte(sums.String()), 0o644)
}
