package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestMigrate(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	old := filepath.Join(home, ".redactr-community")
	if err := os.MkdirAll(old, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(old, "ca.pem"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	Migrate()
	if _, err := os.Stat(filepath.Join(home, ".redactr", "ca.pem")); err != nil {
		t.Fatalf("expected migrated file at ~/.redactr/ca.pem: %v", err)
	}
}

func mode(t *testing.T, p string) os.FileMode {
	t.Helper()
	fi, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	return fi.Mode().Perm()
}

func TestSaveUsesPrivateModes(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	if err := Save(Config{FirstRunSeen: true}); err != nil {
		t.Fatal(err)
	}
	if m := mode(t, Dir()); m != 0o700 {
		t.Errorf("dir mode %o, want 700", m)
	}
	if m := mode(t, path()); m != 0o600 {
		t.Errorf("config mode %o, want 600", m)
	}
}

func TestTightenFixesExistingInstall(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	if err := os.MkdirAll(Dir(), 0o755); err != nil {
		t.Fatal(err)
	}
	files := []string{"config.json", "proxy.log", "daemon.json", "proxy-state.json", "ca.key"}
	for _, f := range files {
		if err := os.WriteFile(filepath.Join(Dir(), f), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(Dir(), 0o755); err != nil {
		t.Fatal(err)
	}
	Tighten() // also must not fail when some files are missing
	if m := mode(t, Dir()); m != 0o700 {
		t.Errorf("dir mode %o, want 700", m)
	}
	for _, f := range files {
		if m := mode(t, filepath.Join(Dir(), f)); m != 0o600 {
			t.Errorf("%s mode %o, want 600", f, m)
		}
	}
}

func TestTightenSkipsSymlinkedDir(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	shared := filepath.Join(t.TempDir(), "shared")
	if err := os.Mkdir(shared, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(shared, filepath.Join(home, ".redactr")); err != nil {
		t.Skip("symlink:", err)
	}
	Tighten()
	if fi, _ := os.Stat(shared); fi.Mode().Perm() != 0o755 {
		t.Errorf("shared dir mode changed to %v", fi.Mode().Perm())
	}
}
