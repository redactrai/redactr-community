package filescan

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"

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
		"poetry.lock", "composer.lock", "Gemfile.lock", "npm-shrinkwrap.json",
		"uv.lock", "Pipfile.lock", "bun.lock", "go.work.sum",
		"Podfile.lock", "flake.lock", ".terraform.lock.hcl", "mix.lock", "pubspec.lock":
		return true
	}
	return false
}

// textFile is one file that walk found.
type textFile struct {
	path string // under the name the user gave, for reports
	real string // the file that was read, and so the one to write
	data []byte
	mode fs.FileMode
}

// linkCovered reports whether the link at path hides no text from a walk of
// root: it leads to something inside root and outside the skipped folders, or to
// what the walk never reads, such as a binary file or a device.
func linkCovered(root, path string) bool {
	resolve := func(p string) (string, error) {
		abs, err := filepath.Abs(p)
		if err != nil {
			return "", err
		}
		return filepath.EvalSymlinks(abs)
	}
	base, err := resolve(root)
	if err != nil {
		return false
	}
	target, err := resolve(path)
	if err != nil {
		return false
	}
	info, err := os.Stat(target)
	if err != nil {
		return false
	}
	if !info.IsDir() {
		if !info.Mode().IsRegular() {
			return true
		}
		if head, err := readHead(target); err == nil && looksBinary(head) {
			return true
		}
	}
	rel, err := filepath.Rel(base, target)
	if err != nil || !filepath.IsLocal(rel) {
		return false
	}
	if !info.IsDir() {
		rel = filepath.Dir(rel)
	}
	return !slices.ContainsFunc(strings.Split(rel, string(filepath.Separator)), skipDir)
}

// walk calls fn for every text file under root that is safe to read and rewrite.
// It skips VCS and dependency folders, symlinks and binary files.
// The root itself may be a link: the user named it. An error from fn stops the
// walk; failed is called for each file or folder that cannot be read, and for
// each text file that is too big to inspect. link is called with the name of each
// symlink that leads to text the walk does not read.
func walk(root string, fn func(textFile) error, failed func(error), link func(string)) error {
	real, err := filepath.EvalSymlinks(root)
	if err != nil {
		real = root // WalkDir deals with a root it cannot read
	}
	// Join cleans "link/.." away, which can turn a name into that of another
	// file. Then the files are reported by their real names.
	name := root
	if cleaned, err := filepath.EvalSymlinks(filepath.Clean(root)); err != nil || cleaned != real {
		name = real
	}
	return filepath.WalkDir(real, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			failed(err)
			return nil
		}
		if d.IsDir() {
			if path != real && skipDir(d.Name()) {
				return fs.SkipDir
			}
			return nil
		}
		shown := path
		if rel, err := filepath.Rel(real, path); err == nil {
			shown = filepath.Join(name, rel) // report under the name given
		}
		if !d.Type().IsRegular() {
			// A symlink is not followed: it could point outside root.
			if d.Type()&fs.ModeSymlink != 0 && !linkCovered(real, path) {
				link(shown)
			}
			return nil
		}
		info, err := d.Info()
		if err != nil {
			failed(err)
			return nil
		}
		if info.Size() == 0 {
			return nil
		}
		if info.Size() > maxFileSize {
			switch head, err := readHead(path); {
			case err != nil:
				failed(err)
			case !looksBinary(head):
				failed(fmt.Errorf("%s: larger than %d MB: not inspected", shown, maxFileSize>>20))
			}
			return nil
		}
		b, err := os.ReadFile(path)
		if err != nil {
			failed(err)
			return nil
		}
		if looksBinary(b) {
			return nil
		}
		return fn(textFile{path: shown, real: path, data: b, mode: info.Mode()})
	})
}

// readHead returns the bytes that looksBinary reads.
func readHead(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, 8000))
}

// Scan walks root (file or dir) and returns all findings. sc is the shared
// scanner. A file that cannot be inspected does not stop the walk: the error
// names each one, and the findings of the other files are returned with it.
// Symlinks are not followed; link is called for each one whose text is not read,
// which is no error.
func Scan(root string, sc *scanner.RegexScanner, link func(path string)) ([]Finding, error) {
	var out []Finding
	var failures []error
	failed := func(err error) { failures = append(failures, err) }
	err := walk(root, func(file textFile) error {
		text := string(file.data)
		res, err := sc.Scan(text)
		if err != nil {
			return err
		}
		breaks := lineBreaks(text)
		for _, f := range res.Findings {
			out = append(out, Finding{Path: file.path, Line: sort.SearchInts(breaks, f.Start) + 1, Label: f.Label})
		}
		return nil
	}, failed, link)
	return out, errors.Join(append(failures, err)...)
}

// RedactTree rewrites every file under root that holds a secret. It returns the
// number of redactions and calls report for each changed file. Lock files stay
// unchanged; skipped is called for each one that holds a secret. A file that
// cannot be read or written does not stop the walk: the error names each one.
// Symlinks are never written through; link is called as in Scan.
func RedactTree(root string, sc *scanner.RegexScanner, report, skipped func(path string, n int), link func(path string)) (int, error) {
	total := 0
	var failures []error
	failed := func(err error) { failures = append(failures, err) }
	err := walk(root, func(f textFile) error {
		if isLockFile(f.real) {
			if n := countSecrets(sc, string(f.data)); n > 0 {
				skipped(f.path, n)
			}
			return nil
		}
		n, err := redactBytes(f.real, f.data, f.mode, sc)
		if err != nil {
			failed(err)
		} else if n > 0 {
			total += n
			report(f.path, n)
		}
		return nil
	}, failed, link)
	return total, errors.Join(append(failures, err)...)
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
	if real, err := filepath.EvalSymlinks(path); err == nil && isLockFile(real) || isLockFile(path) {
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
