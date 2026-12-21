package filescan_test

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/redactrai/redactr-community/internal/filescan"
	"github.com/redactrai/redactr-community/internal/scanner"
)

// A file that cannot be read is an error; a big text file (a warning) and a binary file are not.
func TestTable_NotInspectedIsReported(t *testing.T) {
	const secret = "DB_PASSWORD=sup3rs3cretval123\n"
	big := strings.Repeat("x\n", 3<<20)
	for name, c := range map[string]struct {
		content string
		mode    os.FileMode
		fails   bool
	}{
		"big text":   {secret + big, 0o644, false}, // a warning through link
		"big binary": {"\x00" + big, 0o644, false},
		"unreadable": {secret, 0, true},
		"small":      {secret, 0o644, false},
	} {
		if c.mode == 0 && (runtime.GOOS == "windows" || os.Getuid() == 0) {
			continue
		}
		dir := t.TempDir()
		for file, content := range map[string]string{"a": c.content, "z.env": secret} {
			if err := os.WriteFile(filepath.Join(dir, file), []byte(content), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.Chmod(filepath.Join(dir, "a"), c.mode); err != nil {
			t.Fatal(err)
		}
		found, err := filescan.Scan(dir, scanner.New(), func(string) {})
		if (err != nil) != c.fails || len(found) == 0 {
			t.Errorf("%s: scan: %d findings, err %v", name, len(found), err)
		}
		n, err := filescan.RedactTree(dir, scanner.New(), func(string, int) {}, func(string, int) {}, func(string) {})
		if (err != nil) != c.fails || n == 0 {
			t.Errorf("%s: redact: n=%d err %v", name, n, err)
		}
	}
}

func TestTable_MissingRoot(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing")
	if _, err := filescan.Scan(missing, scanner.New(), func(string) {}); err == nil {
		t.Error("scan of a missing root succeeded")
	}
	if _, err := filescan.RedactTree(missing, scanner.New(), func(string, int) {}, func(string, int) {}, func(string) {}); err == nil {
		t.Error("redact of a missing root succeeded")
	}
	if _, err := filescan.Scan(t.TempDir(), scanner.New(), func(string) {}); err != nil {
		t.Errorf("scan of an empty folder: %v", err)
	}
}
