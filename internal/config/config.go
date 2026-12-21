package config

import (
	"encoding/json"
	"os"
	"path/filepath"
)

type Config struct {
	TelemetryEnabled bool `json:"telemetry_enabled"`
	FirstRunSeen     bool `json:"first_run_seen"`
}

func Dir() string {
	h, _ := os.UserHomeDir()
	return filepath.Join(h, ".redactr")
}

// Migrate moves the legacy ~/.redactr-community dir to ~/.redactr once. Idempotent.
func Migrate() {
	h, err := os.UserHomeDir()
	if err != nil {
		return
	}
	old := filepath.Join(h, ".redactr-community")
	new := filepath.Join(h, ".redactr")
	if _, err := os.Stat(new); err == nil {
		return
	} // new exists, nothing to do
	if _, err := os.Stat(old); err == nil {
		_ = os.Rename(old, new)
	}
}
func path() string { return filepath.Join(Dir(), "config.json") }

// AllowPath is the user allowlist file (extra MITM hosts).
func AllowPath() string { return filepath.Join(Dir(), "allow.txt") }

// CAPath and CAKeyPath are redactr's own CA certificate and private key files.
func CAPath() string    { return filepath.Join(Dir(), "ca.pem") }
func CAKeyPath() string { return filepath.Join(Dir(), "ca.key") }

// ProxyStatePath stores the snapshot of prior system-proxy settings (for revert).
func ProxyStatePath() string { return filepath.Join(Dir(), "proxy-state.json") }

// LogPath is the proxy daemon log file.
func LogPath() string { return filepath.Join(Dir(), "proxy.log") }

// DaemonPath stores the running daemon's pid/port.
func DaemonPath() string { return filepath.Join(Dir(), "daemon.json") }

func Load() Config {
	var c Config
	b, err := os.ReadFile(path())
	if err == nil {
		_ = json.Unmarshal(b, &c)
	}
	return c
}
func Save(c Config) error {
	if err := EnsureDir(); err != nil {
		return err
	}
	b, _ := json.MarshalIndent(c, "", "  ")
	if err := os.WriteFile(path(), b, 0o600); err != nil {
		return err
	}
	return os.Chmod(path(), 0o600) // WriteFile keeps the mode of an existing file
}

// EnsureDir creates the config dir with mode 0700 and tightens an existing one.
func EnsureDir() error {
	if err := os.MkdirAll(Dir(), 0o700); err != nil {
		return err
	}
	// Chmod follows a symlink: a linked dir may be shared, so leave it alone.
	if fi, err := os.Lstat(Dir()); err == nil && fi.Mode()&os.ModeSymlink != 0 {
		return nil
	}
	return os.Chmod(Dir(), 0o700)
}

// Tighten makes the config dir private and the state, log and key files
// readable by the owner only. It is best effort: it never fails the caller,
// and it skips files that do not exist. It repairs installs made by older versions.
func Tighten() {
	if _, err := os.UserHomeDir(); err != nil {
		return // Dir() would be a relative path
	}
	if EnsureDir() != nil {
		return
	}
	for _, p := range []string{path(), LogPath(), DaemonPath(), ProxyStatePath(), CAKeyPath()} {
		_ = os.Chmod(p, 0o600)
	}
}
