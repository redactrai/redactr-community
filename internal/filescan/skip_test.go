package filescan_test

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
	"unicode/utf16"

	"github.com/redactrai/redactr-community/internal/filescan"
	"github.com/redactrai/redactr-community/internal/scanner"
)

const skipSecret = "DB_PASSWORD=sup3rs3cretval123\n"

func put(t *testing.T, p string, b []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, b, 0o644); err != nil {
		t.Fatal(err)
	}
}

func utf16File(s string, be bool) []byte {
	out := []byte{0xFF, 0xFE}
	if be {
		out = []byte{0xFE, 0xFF}
	}
	for _, u := range utf16.Encode([]rune(s)) {
		if be {
			out = binary.BigEndian.AppendUint16(out, u)
		} else {
			out = binary.LittleEndian.AppendUint16(out, u)
		}
	}
	return out
}

type skips map[string][]string

func (s skips) add(class, path string) { s[class] = append(s[class], path) }

func TestScan_utf16Decoded(t *testing.T) {
	for _, be := range []bool{false, true} {
		dir := t.TempDir()
		put(t, filepath.Join(dir, "a.env"), utf16File("x\n"+skipSecret, be))
		got, err := filescan.Scan(dir, scanner.New(), func(string) {})
		if err != nil || len(got) != 1 || got[0].Line != 2 {
			t.Errorf("be=%v: findings=%v err=%v", be, got, err)
		}
	}
}

func TestRedactTree_utf16KeepsEncoding(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "a.env")
	put(t, p, utf16File(skipSecret, false))
	n, err := filescan.RedactTree(dir, scanner.New(), func(string, int) {}, func(string, int) {}, func(string) {})
	if err != nil || n != 1 {
		t.Fatalf("n=%d err=%v", n, err)
	}
	b, _ := os.ReadFile(p)
	if len(b) < 2 || b[0] != 0xFF || b[1] != 0xFE {
		t.Fatalf("BOM lost: % x", b[:4])
	}
	again, _ := filescan.Scan(dir, scanner.New(), func(string) {})
	if len(again) != 0 {
		t.Errorf("secret still found after redaction: %v", again)
	}
}

func TestScan_gitConfigScannedObjectsNot(t *testing.T) {
	dir := t.TempDir()
	put(t, filepath.Join(dir, ".git", "config"), []byte(skipSecret))
	put(t, filepath.Join(dir, ".git", "objects", "ab", "cd"), []byte(skipSecret))
	sk := skips{}
	got, err := filescan.ScanWith(dir, scanner.New(), func(string) {}, filescan.Options{Skipped: sk.add})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || filepath.Base(got[0].Path) != "config" {
		t.Errorf("findings=%v", got)
	}
	if len(sk[filescan.ClassGit]) == 0 {
		t.Errorf(".git partial scan not reported: %v", sk)
	}
}

func TestScan_vendorSkippedReportedAndOptIn(t *testing.T) {
	dir := t.TempDir()
	put(t, filepath.Join(dir, "vendor", "x.env"), []byte(skipSecret))
	sk := skips{}
	got, _ := filescan.ScanWith(dir, scanner.New(), func(string) {}, filescan.Options{Skipped: sk.add})
	if len(got) != 0 || len(sk[filescan.ClassVendor]) != 1 {
		t.Errorf("default: findings=%v skips=%v", got, sk)
	}
	sk = skips{}
	got, _ = filescan.ScanWith(dir, scanner.New(), func(string) {}, filescan.Options{IncludeVendor: true, Skipped: sk.add})
	if len(got) != 1 || len(sk[filescan.ClassVendor]) != 0 {
		t.Errorf("opt-in: findings=%v skips=%v", got, sk)
	}
}

func TestScan_binaryReported(t *testing.T) {
	dir := t.TempDir()
	put(t, filepath.Join(dir, "early.txt"), append([]byte("ab\x00"), []byte(skipSecret)...))
	sk := skips{}
	_, _ = filescan.ScanWith(dir, scanner.New(), func(string) {}, filescan.Options{Skipped: sk.add})
	if len(sk[filescan.ClassBinary]) != 1 {
		t.Errorf("binary skip not reported: %v", sk)
	}
}

func TestRedactTree_gitStillNotRewrittenButReported(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, ".git", "config")
	put(t, cfg, []byte(skipSecret))
	sk := skips{}
	n, _ := filescan.RedactTreeWith(dir, scanner.New(), func(string, int) {}, func(string, int) {}, func(string) {}, filescan.Options{Skipped: sk.add})
	if b, _ := os.ReadFile(cfg); n != 0 || string(b) != skipSecret {
		t.Errorf("git config rewritten: n=%d %q", n, b)
	}
	if len(sk[filescan.ClassGitSkipped]) == 0 {
		t.Errorf(".git skip not reported: %v", sk)
	}
}

func TestScan_gitFolderAsRoot(t *testing.T) {
	dir := filepath.Join(t.TempDir(), ".git")
	put(t, filepath.Join(dir, "config"), []byte(skipSecret))
	put(t, filepath.Join(dir, "logs", "HEAD"), []byte(skipSecret))
	got, _ := filescan.Scan(dir, scanner.New(), func(string) {})
	if len(got) != 1 {
		t.Errorf("findings=%v", got)
	}
}

// The own address in .git/config must not fail every scan.
func TestScan_gitConfigEmailIsNotAFinding(t *testing.T) {
	dir := t.TempDir()
	put(t, filepath.Join(dir, ".git", "config"), []byte("[user]\n\temail = someone@example.com\n"))
	got, _ := filescan.Scan(dir, scanner.New(), func(string) {})
	if len(got) != 0 {
		t.Errorf("findings=%v", got)
	}
}

func TestScan_oversizeBinaryReported(t *testing.T) {
	dir := t.TempDir()
	big := make([]byte, 6<<20)
	copy(big, []byte("ELF\x00\x01\x02"))
	put(t, filepath.Join(dir, "dump.bin"), big)
	put(t, filepath.Join(dir, "small.bin"), append([]byte("ab\x00"), make([]byte, 97)...))
	sk := skips{}
	_, _ = filescan.ScanWith(dir, scanner.New(), func(string) {}, filescan.Options{Skipped: sk.add})
	if len(sk[filescan.ClassBinary]) != 2 {
		t.Fatalf("binary skips = %v, want dump.bin and small.bin", sk[filescan.ClassBinary])
	}
}
