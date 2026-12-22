package filescan_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/redactrai/redactr-community/internal/filescan"
	"github.com/redactrai/redactr-community/internal/scanner"
)

// With IncludeVendor a link into vendor leads to text that the walk reads.
func TestScan_linkIntoVendorWithIncludeVendor(t *testing.T) {
	dir := t.TempDir()
	put(t, filepath.Join(dir, "vendor", "a.env"), []byte(skipSecret))
	if err := os.Symlink(filepath.Join("vendor", "a.env"), filepath.Join(dir, "ln.env")); err != nil {
		t.Skip("no symlinks")
	}
	for include, wantWarn := range map[bool]bool{true: false, false: true} {
		warned := false
		_, err := filescan.ScanWith(dir, scanner.New(), func(string) { warned = true }, filescan.Options{IncludeVendor: include})
		if err != nil || warned != wantWarn {
			t.Errorf("IncludeVendor=%v: warned=%v want %v err=%v", include, warned, wantWarn, err)
		}
	}
}

// A submodule keeps its config and hooks in .git/modules/<name>: they can hold
// a remote URL with a token or a hook script. Its objects stay unread.
func TestScan_gitModulesConfigAndHooks(t *testing.T) {
	dir := t.TempDir()
	m := filepath.Join(dir, ".git", "modules", "sub")
	put(t, filepath.Join(m, "HEAD"), []byte("ref: refs/heads/main\n"))
	put(t, filepath.Join(m, "config"), []byte(skipSecret))
	put(t, filepath.Join(m, "hooks", "pre-push"), []byte(skipSecret))
	put(t, filepath.Join(m, "hooks", "pre-commit.sample"), []byte(skipSecret))
	put(t, filepath.Join(m, "objects", "ab", "cd"), []byte(skipSecret))
	put(t, filepath.Join(m, "objects", "config"), []byte(skipSecret))
	put(t, filepath.Join(m, "info", "exclude"), []byte(skipSecret))
	got, err := filescan.Scan(dir, scanner.New(), func(string) {})
	if err != nil {
		t.Fatal(err)
	}
	names := map[string]bool{}
	for _, f := range got {
		rel, _ := filepath.Rel(dir, f.Path)
		names[filepath.ToSlash(rel)] = true
	}
	want := map[string]bool{".git/modules/sub/config": true, ".git/modules/sub/hooks/pre-push": true}
	if len(names) != len(want) {
		t.Errorf("findings=%v want %v", names, want)
	}
	for n := range want {
		if !names[n] {
			t.Errorf("missing %s", n)
		}
	}
}
