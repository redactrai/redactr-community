package filescan_test

import (
	"path/filepath"
	"testing"

	"github.com/redactrai/redactr-community/internal/filescan"
	"github.com/redactrai/redactr-community/internal/scanner"
)

// A user without a password in a remote URL is not a credential.
func TestScan_gitConfigUserOnlyURLIsNotAFinding(t *testing.T) {
	for _, url := range []string{"ssh://git@github.com/acme/repo.git", "https://alice@example.com/x.git"} {
		dir := t.TempDir()
		put(t, filepath.Join(dir, ".git", "config"), []byte("[remote \"origin\"]\n\turl = "+url+"\n"))
		got, err := filescan.Scan(dir, scanner.New(), func(string) {})
		if err != nil || len(got) != 0 {
			t.Errorf("%s: findings=%v err=%v", url, got, err)
		}
	}
}

// A file in .git that is not scanned is reported as skipped.
func TestScan_gitOtherFileNamedFileReportsSkip(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, ".git", "COMMIT_EDITMSG")
	put(t, f, []byte("mail leak@example.com\n"))
	var n int
	_, err := filescan.ScanWith(f, scanner.New(), func(string) {}, filescan.Options{Skipped: func(class, path string) { n++ }})
	if err != nil {
		t.Fatal(err)
	}
	if n == 0 {
		t.Error("no skip reported for .git/COMMIT_EDITMSG")
	}
}
