package filescan

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"unicode/utf16"

	"github.com/redactrai/redactr-community/internal/scanner"
)

// Finding is one secret found in a file.
type Finding struct {
	Path  string
	Line  int
	Label string
}

const maxFileSize = 5 << 20 // 5 MB

// Classes of paths that a walk does not read. A caller gets them through
// Options.Skipped, so that nothing is skipped in silence.
const (
	ClassGit = ".git (only config files and hooks are scanned)"
	// ClassGitSkipped is used when the walk may rewrite files: it reads no .git file.
	ClassGitSkipped  = ".git (not scanned or rewritten)"
	ClassVendor      = "vendor folder"
	ClassDeps        = "node_modules or redactr folder"
	ClassBinary      = "binary file (NUL byte in the first 8000 bytes)"
	classNone        = ""
	gitDir           = ".git"
	maxHeadForBinary = 8000
)

// Options changes a walk. The zero value is the default.
type Options struct {
	// IncludeVendor reads vendor folders, which are skipped by default.
	IncludeVendor bool
	// Skipped is called with the class and the path of each thing the walk
	// does not read. It may be nil.
	Skipped func(class, path string)
}

func (o Options) skipped(class, path string) {
	if o.Skipped != nil {
		o.Skipped(class, path)
	}
}

// skipClass returns the class of a directory that the walk does not enter, or "".
func skipClass(name string, o Options) string {
	switch name {
	case ".git":
		return ClassGit
	case "vendor":
		if o.IncludeVendor {
			return classNone
		}
		return ClassVendor
	case "node_modules", ".redactr", ".redactr-community":
		return ClassDeps
	}
	return classNone
}

// utf16BOM returns the byte order of a UTF-16 file: 1 little endian, 2 big
// endian, 0 when b has no UTF-16 byte order mark.
func utf16BOM(b []byte) int {
	switch {
	case len(b) >= 4 && b[0] == 0xFF && b[1] == 0xFE && b[2] == 0 && b[3] == 0:
		return 0 // UTF-32 little endian: not UTF-16, and a NUL marks it binary
	case len(b) >= 2 && b[0] == 0xFF && b[1] == 0xFE:
		return 1
	case len(b) >= 2 && b[0] == 0xFE && b[1] == 0xFF:
		return 2
	}
	return 0
}

// decodeUTF16 converts a UTF-16 file with a byte order mark to UTF-8.
func decodeUTF16(b []byte, order int) []byte {
	b = b[2:]
	units := make([]uint16, 0, len(b)/2)
	for i := 0; i+1 < len(b); i += 2 {
		if order == 1 {
			units = append(units, uint16(b[i])|uint16(b[i+1])<<8)
		} else {
			units = append(units, uint16(b[i])<<8|uint16(b[i+1]))
		}
	}
	return []byte(string(utf16.Decode(units)))
}

// encodeUTF16 is the reverse of decodeUTF16: it writes the mark again.
func encodeUTF16(s string, order int) []byte {
	units := utf16.Encode([]rune(s))
	out := make([]byte, 0, 2+2*len(units))
	if order == 1 {
		out = append(out, 0xFF, 0xFE)
	} else {
		out = append(out, 0xFE, 0xFF)
	}
	for _, u := range units {
		if order == 1 {
			out = append(out, byte(u), byte(u>>8))
		} else {
			out = append(out, byte(u>>8), byte(u))
		}
	}
	return out
}

// decodeText returns the text of a file: UTF-16 is decoded (raw keeps the file
// bytes and order its byte order), other data is returned as it is. ok is false
// for a binary file.
func decodeText(b []byte) (text, raw []byte, order int, ok bool) {
	if order = utf16BOM(b); order != 0 {
		return decodeUTF16(b, order), b, order, true
	}
	return b, nil, 0, !looksBinary(b)
}

// isBinary reports whether the head of a file is binary. UTF-16 text has NUL
// bytes by design and is text.
func isBinary(head []byte) bool { return utf16BOM(head) == 0 && looksBinary(head) }

// gitBulkDir names the folders in a git folder (the .git folder or one of its
// .git/modules/<name> folders) that hold no config or hook.
var gitBulkDir = map[string]bool{"objects": true, "refs": true, "logs": true, "lfs": true}

// gitBulkPath reports whether path is a bulk folder of the .git folder gitRoot
// or of a submodule folder below gitRoot/modules. A git folder holds a HEAD file.
func gitBulkPath(gitRoot, path string) bool {
	if !gitBulkDir[filepath.Base(path)] {
		return false
	}
	parent := filepath.Dir(path)
	if parent == gitRoot {
		return true
	}
	if rel, err := filepath.Rel(filepath.Join(gitRoot, "modules"), parent); err != nil || !filepath.IsLocal(rel) {
		return false
	}
	_, err := os.Stat(filepath.Join(parent, "HEAD"))
	return err == nil
}

// gitAncestor returns the nearest .git folder above path.
func gitAncestor(path string) string {
	for p := path; ; p = filepath.Dir(p) {
		if filepath.Base(p) == gitDir {
			return p
		}
		if filepath.Dir(p) == p {
			return ""
		}
	}
}

// inGitDir reports whether a path has a .git folder in it.
func inGitDir(path string) bool {
	for _, part := range strings.Split(filepath.ToSlash(path), "/") {
		if part == gitDir {
			return true
		}
	}
	return false
}

// gitFileScanned reports whether a file inside a .git folder is read: the
// config files (they can hold a token in a remote URL) and the hooks.
func gitFileScanned(path string) bool {
	base := filepath.Base(path)
	if base == "config" || base == "config.worktree" {
		return true
	}
	return filepath.Base(filepath.Dir(path)) == "hooks" && !strings.HasSuffix(base, ".sample")
}

// looksBinary reports whether b appears to be binary (contains a NUL in the head).
func looksBinary(b []byte) bool {
	n := len(b)
	if n > maxHeadForBinary {
		n = maxHeadForBinary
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
	path  string // under the name the user gave, for reports
	real  string // the file that was read, and so the one to write
	data  []byte
	mode  fs.FileMode
	inGit bool   // the file is in a .git folder
	utf16 int    // byte order of the file when data was decoded from UTF-16, else 0
	raw   []byte // the bytes read, kept only for a UTF-16 file
}

// linkCovered reports whether the link at path hides no text from a walk of
// root: it leads to something inside root and outside the skipped folders, or to
// what the walk never reads, such as a binary file or a device.
func linkCovered(root, path string, opts Options) bool {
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
		if head, err := readHead(target); err == nil && isBinary(head) {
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
	return !slices.ContainsFunc(strings.Split(rel, string(filepath.Separator)), func(name string) bool {
		return skipClass(name, opts) != classNone
	})
}

// walk calls fn for every text file under root that is safe to read and rewrite.
// It skips VCS and dependency folders, symlinks and binary files.
// The root itself may be a link: the user named it. An error from fn stops the
// walk; failed is called for each file or folder that cannot be read. link is called with the name of each symlink
// that leads to text the walk does not read, and of each text file that is too big.
func walk(root string, opts Options, scanGit bool, fn func(textFile) error, failed func(error), link func(string)) error {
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
	gitRoot := "" // the .git folder that the walk is in, if any
	if !scanGit && inGitDir(real) {
		// The user named a .git folder, or a path inside it, as the root.
		opts.skipped(ClassGitSkipped, name)
		return nil
	}
	if filepath.Base(real) == gitDir {
		opts.skipped(ClassGit, name)
		gitRoot = real
	} else if inGitDir(real) {
		gitRoot = gitAncestor(real) // a path inside .git: the same file rules apply
	}
	return filepath.WalkDir(real, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			failed(err)
			return nil
		}
		if d.IsDir() {
			if path != real {
				if gitRoot != "" && path != gitRoot && gitBulkPath(gitRoot, path) {
					return fs.SkipDir // objects and refs hold nothing that is scanned
				}
				if class := skipClass(d.Name(), opts); class != classNone {
					if d.Name() == gitDir && !scanGit {
						class = ClassGitSkipped
					}
					opts.skipped(class, path)
					if d.Name() == gitDir && scanGit {
						gitRoot = path // read its config files and hooks, not its objects
						return nil
					}
					return fs.SkipDir
				}
			}
			return nil
		}
		inGit := gitRoot != "" && strings.HasPrefix(path, gitRoot+string(filepath.Separator))
		if inGit && !gitFileScanned(path) {
			if path == real { // the user named this file: say it is not read
				opts.skipped(ClassGit, name)
			}
			return nil
		}
		shown := path
		if rel, err := filepath.Rel(real, path); err == nil {
			shown = filepath.Join(name, rel) // report under the name given
		}
		if !d.Type().IsRegular() {
			// A symlink is not followed: it could point outside root.
			if d.Type()&fs.ModeSymlink != 0 && !linkCovered(real, path, opts) {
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
			case isBinary(head):
				opts.skipped(ClassBinary, shown)
			default:
				link(shown) // a warning, as for a symlink
			}
			return nil
		}
		b, err := os.ReadFile(path)
		if err != nil {
			failed(err)
			return nil
		}
		b, raw, order, ok := decodeText(b)
		if !ok {
			opts.skipped(ClassBinary, shown)
			return nil
		}
		return fn(textFile{path: shown, real: path, data: b, mode: info.Mode(), utf16: order, raw: raw, inGit: inGit})
	})
}

// readHead returns the bytes that looksBinary reads.
func readHead(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, maxHeadForBinary))
}

// Scan walks root (file or dir) and returns all findings. sc is the shared
// scanner. A file that cannot be inspected does not stop the walk: the error
// names each one, and the findings of the other files are returned with it.
// Symlinks are not followed; link is called for each one whose text is not read,
// which is no error.
func Scan(root string, sc *scanner.RegexScanner, link func(path string)) ([]Finding, error) {
	return ScanWith(root, sc, link, Options{})
}

// urlUserinfoBefore matches the text before a span that sits in the userinfo
// part of a scheme://user[:pass]@host token.
var urlUserinfoBefore = regexp.MustCompile(`[A-Za-z][A-Za-z0-9+.-]*://[^\s/@]*$`)

// inURLUserinfo reports whether the text before start ends inside URL userinfo.
func inURLUserinfo(text string, start int) bool {
	line := text[strings.LastIndexByte(text[:start], '\n')+1 : start] // userinfo never spans lines
	return urlUserinfoBefore.MatchString(line)
}

// urlUserinfo returns the userinfo of the URL that holds the span at start:
// the text from "://" to the first "@" at or after start.
func urlUserinfo(text string, start int) string {
	ls := strings.LastIndexByte(text[:start], '\n') + 1
	head := text[ls:start]
	i := strings.LastIndex(head, "://")
	if i < 0 {
		return ""
	}
	rest := text[start:]
	if j := strings.IndexAny(rest, "@\n"); j >= 0 && rest[j] == '@' {
		return head[i+3:] + rest[:j]
	}
	return head[i+3:]
}

// credentialSpan reports a span in s that is not an address: a token, a key.
func credentialSpan(sc *scanner.RegexScanner, s string) bool {
	for _, sp := range sc.Spans(s) {
		if sp.Label != "EMAIL" {
			return true
		}
	}
	return false
}

// ScanWith is Scan with options. It also reads the config files and the hooks
// inside .git folders.
func ScanWith(root string, sc *scanner.RegexScanner, link func(path string), opts Options) ([]Finding, error) {
	var out []Finding
	var failures []error
	failed := func(err error) { failures = append(failures, err) }
	err := walk(root, opts, true, func(file textFile) error {
		text := string(file.data)
		breaks := lineBreaks(text)
		// Merged spans: one secret is one finding, as --redact counts it.
		for _, sp := range sc.Spans(text) {
			label := sp.Label
			if file.inGit && label == "EMAIL" {
				// A user name alone is not a credential: it needs a password or a
				// userinfo that is itself a credential.
				if !inURLUserinfo(text, sp.Start) {
					continue // git stores the user's own address in config: no finding
				}
				if ui := urlUserinfo(text, sp.Start); !strings.Contains(ui, ":") && !credentialSpan(sc, ui) {
					continue
				}
				label = "URL-CREDENTIAL" // user[:pass]@host in a remote URL, not an address
			}
			out = append(out, Finding{Path: file.path, Line: sort.SearchInts(breaks, sp.Start) + 1, Label: label})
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
	return RedactTreeWith(root, sc, report, skipped, link, Options{})
}

// RedactTreeWith is RedactTree with options. It never rewrites a file in .git.
func RedactTreeWith(root string, sc *scanner.RegexScanner, report, skipped func(path string, n int), link func(path string), opts Options) (int, error) {
	total := 0
	var failures []error
	failed := func(err error) { failures = append(failures, err) }
	err := walk(root, opts, false, func(f textFile) error {
		if isLockFile(f.real) {
			if n := countSecrets(sc, string(f.data)); n > 0 {
				skipped(f.path, n)
			}
			return nil
		}
		n, err := redactBytes(f.real, f.data, f.raw, f.mode, f.utf16, sc)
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
	if err != nil {
		return 0, err
	}
	b, raw, order, ok := decodeText(b)
	if !ok {
		return 0, nil
	}
	return redactBytes(path, b, raw, info.Mode(), order, sc)
}

// redactBytes writes the redacted form of b to path, if it holds a secret.
// order is the UTF-16 byte order b was decoded from, or 0: the file keeps its encoding.
func redactBytes(path string, b, raw []byte, mode fs.FileMode, order int, sc *scanner.RegexScanner) (int, error) {
	red, n, err := sc.Redact(string(b))
	if err != nil || n == 0 {
		return 0, err
	}
	out := []byte(red)
	if order != 0 {
		// Write back only a file that decodes without loss: an odd trailing byte
		// or a lone surrogate would change bytes other than the secret.
		if cur, err := os.ReadFile(path); err != nil || !bytes.Equal(cur, raw) || !bytes.Equal(encodeUTF16(string(b), order), raw) {
			return 0, fmt.Errorf("%s: UTF-16 file does not round-trip: not redacted", path)
		}
		out = encodeUTF16(red, order)
	}
	return n, os.WriteFile(path, out, mode)
}
