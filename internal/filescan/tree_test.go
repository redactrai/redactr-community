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

	total, err := filescan.RedactTree(tmp, scanner.New(), func(string, int) {}, func(string, int) {})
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
		n, err := filescan.RedactTree(root, scanner.New(), func(string, int) {}, func(string, int) {})
		if b, _ := os.ReadFile(env); err != nil || n != 1 || strings.Contains(string(b), "sup3rs3cretval123") {
			t.Errorf("redact %s: n=%d err=%v %q", root, n, err, b)
		}
		if err := os.WriteFile(env, []byte(secret), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

// Lock files hold checksums that a rewrite breaks. Scan still reports them.
func TestRedactTree_keepsLockFiles(t *testing.T) {
	const secret = "DB_PASSWORD=sup3rs3cretval123\n"
	tmp := t.TempDir()
	locks := []string{"go.sum", "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "Cargo.lock"}
	for _, name := range locks {
		if err := os.WriteFile(filepath.Join(tmp, name), []byte(secret), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	roots := []string{tmp, filepath.Join(tmp, "go.sum")} // a named lock file too
	for _, root := range roots {
		n, err := filescan.RedactTree(root, scanner.New(), func(string, int) {}, func(string, int) {})
		if err != nil || n != 0 {
			t.Errorf("redact %s: n=%d err=%v", root, n, err)
		}
	}
	for _, name := range locks {
		if b, _ := os.ReadFile(filepath.Join(tmp, name)); string(b) != secret {
			t.Errorf("%s was rewritten: %q", name, b)
		}
	}
	if found, err := filescan.Scan(tmp, scanner.New()); err != nil || len(found) < len(locks) {
		t.Errorf("scan must report lock files: %v %v", found, err)
	}
}

func TestScan_lineNumbersAndManyFindings(t *testing.T) {
	p := filepath.Join(t.TempDir(), "big.env")
	const lines = 1 << 14
	if err := os.WriteFile(p, []byte(strings.Repeat("token=Ab1000000001\n", lines)), 0o644); err != nil {
		t.Fatal(err)
	}
	found, err := filescan.Scan(p, scanner.New())
	if err != nil || len(found) == 0 {
		t.Fatal(len(found), err)
	}
	perLine := map[int]int{}
	for _, f := range found {
		perLine[f.Line]++
	}
	if len(perLine) != lines || perLine[1] == 0 || perLine[lines] != perLine[1] {
		t.Errorf("wrong line numbers: %d lines, first %d, last %d", len(perLine), perLine[1], perLine[lines])
	}
}

// A lock file that holds a secret is reported, also when it is the root.
func TestRedactTree_reportsSkippedLockFiles(t *testing.T) {
	const secret = "DB_PASSWORD=sup3rs3cretval123\n"
	tmp := t.TempDir()
	locks := []string{"go.sum", "poetry.lock", "composer.lock", "Gemfile.lock"}
	for _, name := range locks {
		if err := os.WriteFile(filepath.Join(tmp, name), []byte(secret), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// A checksum alone is no reason to report.
	sum := "example.com/m v1.0.0 h1:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=\n"
	if err := os.WriteFile(filepath.Join(tmp, "yarn.lock"), []byte(sum), 0o644); err != nil {
		t.Fatal(err)
	}
	for root, want := range map[string]int{tmp: len(locks), filepath.Join(tmp, "go.sum"): 1} {
		var skipped []string
		n, err := filescan.RedactTree(root, scanner.New(), func(string, int) {}, func(path string, found int) {
			if found > 0 {
				skipped = append(skipped, filepath.Base(path))
			}
		})
		if err != nil || n != 0 || len(skipped) != want {
			t.Errorf("redact %s: n=%d err=%v skipped=%v, want %d", root, n, err, skipped, want)
		}
	}
	for _, name := range locks {
		if b, _ := os.ReadFile(filepath.Join(tmp, name)); string(b) != secret {
			t.Errorf("%s was rewritten: %q", name, b)
		}
	}
}
