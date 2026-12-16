package filescan_test

import (
	"os"
	"path/filepath"
	"runtime"
	"slices"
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

	total, err := filescan.RedactTree(tmp, scanner.New(), func(string, int) {}, func(string, int) {}, func(string) {})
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
		found, err := filescan.Scan(root, scanner.New(), func(string) {})
		if err != nil || len(found) == 0 || found[0].Path != want {
			t.Errorf("scan %s: %v %v, want findings in %s", root, found, err, want)
		}
		if err := os.WriteFile(env, []byte(secret), 0o644); err != nil {
			t.Fatal(err)
		}
		n, err := filescan.RedactTree(root, scanner.New(), func(string, int) {}, func(string, int) {}, func(string) {})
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
	locks := []string{"go.sum", "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "Cargo.lock",
		"npm-shrinkwrap.json", "uv.lock", "Pipfile.lock", "bun.lock", "go.work.sum"}
	for _, name := range locks {
		if err := os.WriteFile(filepath.Join(tmp, name), []byte(secret), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	roots := []string{tmp, filepath.Join(tmp, "go.sum")} // a named lock file too
	for _, root := range roots {
		n, err := filescan.RedactTree(root, scanner.New(), func(string, int) {}, func(string, int) {}, func(string) {})
		if err != nil || n != 0 {
			t.Errorf("redact %s: n=%d err=%v", root, n, err)
		}
	}
	for _, name := range locks {
		if b, _ := os.ReadFile(filepath.Join(tmp, name)); string(b) != secret {
			t.Errorf("%s was rewritten: %q", name, b)
		}
	}
	if found, err := filescan.Scan(tmp, scanner.New(), func(string) {}); err != nil || len(found) < len(locks) {
		t.Errorf("scan must report lock files: %v %v", found, err)
	}
}

func TestScan_lineNumbersAndManyFindings(t *testing.T) {
	p := filepath.Join(t.TempDir(), "big.env")
	const lines = 1 << 14
	if err := os.WriteFile(p, []byte(strings.Repeat("token=Ab1000000001\n", lines)), 0o644); err != nil {
		t.Fatal(err)
	}
	found, err := filescan.Scan(p, scanner.New(), func(string) {})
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
	locks := []string{"go.sum", "poetry.lock", "composer.lock", "Gemfile.lock",
		"Podfile.lock", "flake.lock", ".terraform.lock.hcl", "mix.lock", "pubspec.lock"}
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
		}, func(string) {})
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

// "link/.." is the parent of the link's target: the file that was read is the
// one to write.
func TestRedactTree_writesTheFileItRead(t *testing.T) {
	const secret = "DB_PASSWORD=sup3rs3cretval123\n"
	base, other := t.TempDir(), t.TempDir()
	mustWrite := func(p, s string) {
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	real, decoy := filepath.Join(other, "proj", ".env"), filepath.Join(base, "proj", ".env")
	mustWrite(real, secret)
	mustWrite(decoy, "keep me\n")
	mustWrite(filepath.Join(other, "sub", "x"), "x")
	if err := os.Symlink(filepath.Join(other, "sub"), filepath.Join(base, "link")); err != nil {
		t.Skip("symlinks unavailable")
	}
	sep := string(filepath.Separator)
	dir := base + sep + "link" + sep + ".." + sep + "proj" // Join would clean it
	for _, root := range []string{dir, dir + sep + ".env"} {
		mustWrite(real, secret)
		n, err := filescan.RedactTree(root, scanner.New(), func(string, int) {}, func(string, int) {}, func(string) {})
		if b, _ := os.ReadFile(real); err != nil || n != 1 || strings.Contains(string(b), "sup3rs3cretval123") {
			t.Errorf("redact %s: n=%d err=%v %q", root, n, err, b)
		}
		mustWrite(real, secret)
		if n, err = filescan.RedactFile(root, scanner.New()); root != dir && (err != nil || n != 1) {
			t.Errorf("RedactFile %s: n=%d err=%v", root, n, err)
		}
		if b, _ := os.ReadFile(decoy); string(b) != "keep me\n" {
			t.Errorf("another file was written: %q", b)
		}
	}
}

// One file that cannot be read or written does not stop the others.
func TestRedactTree_continuesAfterAFailure(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("file modes do not stop this user")
	}
	const secret = "DB_PASSWORD=sup3rs3cretval123\n"
	tmp := t.TempDir()
	for name, mode := range map[string]os.FileMode{"a.env": 0o400, "b.env": 0o000, "z.env": 0o600} {
		if err := os.WriteFile(filepath.Join(tmp, name), []byte(secret), mode); err != nil {
			t.Fatal(err)
		}
	}
	locked := filepath.Join(tmp, "c")
	if err := os.Mkdir(locked, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(locked, 0o755) })
	n, err := filescan.RedactTree(tmp, scanner.New(), func(string, int) {}, func(string, int) {}, func(string) {})
	if n != 1 {
		t.Errorf("redactions = %d, want 1", n)
	}
	for _, name := range []string{"a.env", "b.env", "c"} {
		if err == nil || !strings.Contains(err.Error(), filepath.Join(tmp, name)) {
			t.Errorf("error does not name %s: %v", name, err)
		}
	}
	if b, _ := os.ReadFile(filepath.Join(tmp, "z.env")); strings.Contains(string(b), "sup3rs3cretval123") {
		t.Error("z.env was not redacted")
	}
}

// A report names the file that holds the secret, and a link hides no lock file.
func TestRedactTree_namesAndLinks(t *testing.T) {
	const secret = "DB_PASSWORD=sup3rs3cretval123\n"
	base, other := t.TempDir(), t.TempDir()
	if err := os.Mkdir(filepath.Join(other, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{".env", "go.sum"} {
		if err := os.WriteFile(filepath.Join(other, name), []byte(secret), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(filepath.Join(other, "sub"), filepath.Join(base, "link")); err != nil {
		t.Skip("symlinks unavailable")
	}
	lock := filepath.Join(base, "innocent.env")
	if err := os.Symlink(filepath.Join(other, "go.sum"), lock); err != nil {
		t.Fatal(err)
	}
	found, err := filescan.Scan(base+string(filepath.Separator)+"link"+string(filepath.Separator)+"..", scanner.New(), func(string) {})
	if err != nil || len(found) == 0 {
		t.Fatal(found, err)
	}
	for _, f := range found {
		if b, err := os.ReadFile(f.Path); err != nil || !strings.Contains(string(b), "sup3rs3cretval123") {
			t.Errorf("report names %s: %v", f.Path, err)
		}
	}
	for _, redact := range []func() (int, error){
		func() (int, error) {
			return filescan.RedactTree(lock, scanner.New(), func(string, int) {}, func(string, int) {}, func(string) {})
		},
		func() (int, error) { return filescan.RedactFile(lock, scanner.New()) },
	} {
		if n, err := redact(); n != 0 || err != nil {
			t.Errorf("lock file through a link: n=%d err=%v", n, err)
		}
	}
}

// A link that leads to what the scan does not read is named. One that leads to a
// scanned file or to a binary one is not. A link is no error.
func TestScan_namesSkippedLinks(t *testing.T) {
	root, outside := t.TempDir(), t.TempDir()
	for _, p := range []string{filepath.Join(outside, "o.env"), filepath.Join(root, "node_modules", "m.env"), filepath.Join(root, "sub", "in.env")} {
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("DB_PASSWORD=sup3rs3cretval123\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	link := func(target, name string) {
		if err := os.Symlink(target, filepath.Join(root, name)); err != nil {
			t.Skip("symlinks unavailable")
		}
	}
	link(filepath.Join(root, "sub", "in.env"), "file-in")
	link("sub", "dir-in")
	bin := filepath.Join(outside, "python")
	if err := os.WriteFile(bin, []byte("\x7fELF\x00\x00"), 0o755); err != nil {
		t.Fatal(err)
	}
	link(bin, "binary-out")
	link(os.DevNull, "device-out")
	var named []string
	note := func(path string) { named = append(named, path) }
	found, err := filescan.Scan(root, scanner.New(), note)
	if err != nil || len(found) == 0 || len(named) != 0 {
		t.Fatalf("silent links: %v %v %v", found, named, err)
	}
	link(filepath.Join(outside, "o.env"), "file-out")
	link(outside, "dir-out")
	link(filepath.Join("node_modules", "m.env"), "skipped-file")
	link("node_modules", "skipped-dir")
	link("gone", "broken")
	_, err = filescan.Scan(root, scanner.New(), note)
	want := []string{}
	for _, name := range []string{"broken", "dir-out", "file-out", "skipped-dir", "skipped-file"} {
		want = append(want, filepath.Join(root, name))
	}
	slices.Sort(named)
	if err != nil || !slices.Equal(named, want) {
		t.Errorf("named %v, want %v (err %v)", named, want, err)
	}
}

// Redact mode names a link that leads out of the root; a target inside the root
// is redacted by the walk, so its link needs no warning.
func TestRedactTree_symlinks(t *testing.T) {
	const secret = "DB_PASSWORD=sup3rs3cretval123\n"
	root, outside := t.TempDir(), filepath.Join(t.TempDir(), ".env")
	inside := filepath.Join(root, "config.env")
	for _, p := range []string{outside, inside} {
		if err := os.WriteFile(p, []byte(secret), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	link := filepath.Join(root, ".env")
	if err := os.Symlink(outside, link); err != nil {
		t.Skip("symlinks unavailable")
	}
	if err := os.Symlink(inside, filepath.Join(root, "in.env")); err != nil {
		t.Fatal(err)
	}
	var links []string
	n, err := filescan.RedactTree(root, scanner.New(), func(string, int) {}, func(string, int) {},
		func(p string) { links = append(links, p) })
	if err != nil || n != 1 || len(links) != 1 || links[0] != link {
		t.Errorf("n=%d err=%v links=%v", n, err, links)
	}
	if b, _ := os.ReadFile(outside); string(b) != secret {
		t.Errorf("outside file was rewritten: %q", b)
	}
	if b, _ := os.ReadFile(inside); strings.Contains(string(b), "sup3rs3cretval123") {
		t.Errorf("inside target not redacted: %q", b)
	}
}
