package filescan

import (
	"io/fs"
	"os"
	"path/filepath"
	"sort"

	"github.com/redactrai/redactr-community/internal/scanner"
)

// Finding is one secret found in a file.
type Finding struct {
	Path  string
	Line  int
	Label string
}

const maxFileSize = 5 << 20 // 5 MB

// skipDir reports directories we never descend into.
func skipDir(name string) bool {
	switch name {
	case ".git", "node_modules", "vendor", ".redactr", ".redactr-community":
		return true
	}
	return false
}

// looksBinary reports whether b appears to be binary (contains a NUL in the head).
func looksBinary(b []byte) bool {
	n := len(b)
	if n > 8000 {
		n = 8000
	}
	for _, c := range b[:n] {
		if c == 0 {
			return true
		}
	}
	return false
}

// lineBreaks returns the byte offset of every newline in s. A search in it gives
// the line of an offset without reading the file again for each finding.
func lineBreaks(s string) []int {
	var out []int
	for i := 0; i < len(s); i++ {
		if s[i] == '\n' {
			out = append(out, i)
		}
	}
	return out
}

// isLockFile reports generated files whose checksums a rewrite would break.
func isLockFile(path string) bool {
	switch filepath.Base(path) {
	case "go.sum", "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "Cargo.lock",
		"poetry.lock", "composer.lock", "Gemfile.lock":
		return true
	}
	return false
}

// walk calls fn for every text file under root that is safe to read and rewrite.
// It skips VCS and dependency folders, symlinks, big files and binary files.
// The root itself may be a link: the user named it. An error from fn stops the walk.
func walk(root string, fn func(path string, b []byte, mode fs.FileMode) error) error {
	real, err := filepath.EvalSymlinks(root)
	if err != nil {
		real = root // WalkDir deals with a root it cannot read
	}
	return filepath.WalkDir(real, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil // skip unreadable entries
		}
		if d.IsDir() {
			if path != real && skipDir(d.Name()) {
				return fs.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil // a symlink could point outside root
		}
		info, err := d.Info()
		if err != nil || info.Size() == 0 || info.Size() > maxFileSize {
			return nil
		}
		b, err := os.ReadFile(path)
		if err != nil || looksBinary(b) {
			return nil
		}
		if rel, err := filepath.Rel(real, path); err == nil {
			path = filepath.Join(root, rel) // report under the name given
		}
		return fn(path, b, info.Mode())
	})
}

// Scan walks root (file or dir) and returns all findings. sc is the shared scanner.
func Scan(root string, sc *scanner.RegexScanner) ([]Finding, error) {
	var out []Finding
	err := walk(root, func(path string, b []byte, _ fs.FileMode) error {
		text := string(b)
		res, err := sc.Scan(text)
		if err != nil {
			return err
		}
		breaks := lineBreaks(text)
		for _, f := range res.Findings {
			out = append(out, Finding{Path: path, Line: sort.SearchInts(breaks, f.Start) + 1, Label: f.Label})
		}
		return nil
	})
	return out, err
}

// RedactTree rewrites every file under root that holds a secret. It returns the
// number of redactions and calls report for each changed file. Lock files stay
// unchanged; skipped is called for each one that holds a secret. The first
// error stops the walk.
func RedactTree(root string, sc *scanner.RegexScanner, report, skipped func(path string, n int)) (int, error) {
	total := 0
	err := walk(root, func(path string, b []byte, mode fs.FileMode) error {
		if isLockFile(path) {
			if n := countSecrets(sc, string(b)); n > 0 {
				skipped(path, n)
			}
			return nil
		}
		n, err := redactBytes(path, b, mode, sc)
		if err == nil && n > 0 {
			total += n
			report(path, n)
		}
		return err
	})
	return total, err
}

// countSecrets counts the findings in a lock file. It leaves out entropy
// findings: every checksum is one.
func countSecrets(sc *scanner.RegexScanner, text string) int {
	n := 0
	for _, sp := range sc.Spans(text) {
		if sp.Label != "HIGH-ENTROPY" {
			n++
		}
	}
	return n
}

// RedactFile rewrites path in place with secrets redacted. Returns count redacted.
// It leaves lock files unchanged; Scan still reports them.
func RedactFile(path string, sc *scanner.RegexScanner) (int, error) {
	if isLockFile(path) {
		return 0, nil
	}
	info, err := os.Stat(path)
	if err != nil {
		return 0, err
	}
	b, err := os.ReadFile(path)
	if err != nil || looksBinary(b) {
		return 0, err
	}
	return redactBytes(path, b, info.Mode(), sc)
}

// redactBytes writes the redacted form of b to path, if it holds a secret.
func redactBytes(path string, b []byte, mode fs.FileMode, sc *scanner.RegexScanner) (int, error) {
	red, n, err := sc.Redact(string(b))
	if err != nil || n == 0 {
		return 0, err
	}
	return n, os.WriteFile(path, []byte(red), mode)
}
