package filescan_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/redactrai/redactr-community/internal/filescan"
	"github.com/redactrai/redactr-community/internal/scanner"
)

func TestRedactTree_neverTouchesGitOrSymlinks(t *testing.T) {
	tmp := t.TempDir()
	outside := filepath.Join(t.TempDir(), "outside.env")
	const secret = "DB_PASSWORD=sup3rs3cretval123\n"
	write := func(p string) {
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(secret), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	gitFile, env := filepath.Join(tmp, ".git", "config"), filepath.Join(tmp, ".env")
	write(gitFile)
	write(env)
	write(outside)
	if err := os.Symlink(outside, filepath.Join(tmp, "link.env")); err != nil {
		t.Skip("symlinks unavailable")
	}

	total, err := filescan.RedactTree(tmp, scanner.New(), func(string, int) {})
	if err != nil {
		t.Fatal(err)
	}
	if total != 1 {
		t.Errorf("want 1 redaction, got %d", total)
	}
	for _, p := range []string{gitFile, outside} {
		if b, _ := os.ReadFile(p); string(b) != secret {
			t.Errorf("%s was rewritten: %q", p, b)
		}
	}
	if b, _ := os.ReadFile(env); strings.Contains(string(b), "sup3rs3cretval123") {
		t.Errorf(".env not redacted: %q", b)
	}
}

// A link that the user names as the root is followed, and reported by that name.
func TestScanAndRedact_symlinkRoot(t *testing.T) {
	const secret = "DB_PASSWORD=sup3rs3cretval123\n"
	real := t.TempDir()
	env := filepath.Join(real, ".env")
	if err := os.WriteFile(env, []byte(secret), 0o644); err != nil {
		t.Fatal(err)
	}
	links := t.TempDir()
	dirLink, fileLink := filepath.Join(links, "dir"), filepath.Join(links, "file.env")
	if err := os.Symlink(real, dirLink); err != nil {
		t.Skip("symlinks unavailable")
	}
	if err := os.Symlink(env, fileLink); err != nil {
		t.Fatal(err)
	}
	for root, want := range map[string]string{dirLink: filepath.Join(dirLink, ".env"), fileLink: fileLink} {
		found, err := filescan.Scan(root, scanner.New())
		if err != nil || len(found) == 0 || found[0].Path != want {
			t.Errorf("scan %s: %v %v, want findings in %s", root, found, err, want)
		}
		if err := os.WriteFile(env, []byte(secret), 0o644); err != nil {
			t.Fatal(err)
		}
		n, err := filescan.RedactTree(root, scanner.New(), func(string, int) {})
		if b, _ := os.ReadFile(env); err != nil || n != 1 || strings.Contains(string(b), "sup3rs3cretval123") {
			t.Errorf("redact %s: n=%d err=%v %q", root, n, err, b)
		}
		if err := os.WriteFile(env, []byte(secret), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}
