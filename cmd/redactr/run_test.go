package main

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/redactrai/redactr-community/internal/testutil"
)

// Separate arguments reach the program as they are; one string is a shell line.
func TestRunShellCommandKeepsArguments(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses a POSIX shell")
	}
	t.Setenv("SHELL", "/bin/sh")
	out := filepath.Join(t.TempDir(), "out")
	want := "two  words 'quoted' $HOME;\n"
	for _, args := range [][]string{
		{"sh", "-c", `printf '%s\n' "$1" > "$0"`, out, "two  words 'quoted' $HOME;"},
		{`printf '%s\n' "two  words 'quoted' \$HOME;" > ` + out},
	} {
		_ = os.Remove(out)
		runShellCommand(os.Environ(), args...)
		if b, _ := os.ReadFile(out); string(b) != want {
			t.Errorf("%q wrote %q, want %q", args, b, want)
		}
	}
}

// A PATH given to the command also decides which program it names.
func TestRunShellCommandUsesNewPath(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses a POSIX shell script")
	}
	old, dir := t.TempDir(), t.TempDir()
	for d, script := range map[string]string{old: "#!/bin/sh\nexit 3\n", dir: "#!/bin/sh\nexit 7\n"} {
		if err := os.WriteFile(filepath.Join(d, "redactr-tool"), []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	path := old + string(os.PathListSeparator) + os.Getenv("PATH")
	t.Setenv("PATH", path)
	if code := runShellCommand(append(os.Environ(), "PATH="+dir), "redactr-tool", "x"); code != 7 {
		t.Errorf("new PATH: exit %d, want 7", code)
	}
	if got := os.Getenv("PATH"); got != path {
		t.Errorf("own PATH changed to %q", got)
	}
	if code := runShellCommand(os.Environ(), "redactr-tool", "x"); code != 3 {
		t.Errorf("own PATH: exit %d, want 3", code)
	}
}

// A link that is not read is a warning, not a failure, and the result says so.
func TestRunScanWarnsOnSkippedLinks(t *testing.T) {
	root, outside := t.TempDir(), t.TempDir()
	if err := os.Symlink(outside, filepath.Join(root, "out")); err != nil {
		t.Skip("symlinks unavailable")
	}
	out := testutil.CaptureStderr(t, func() { runScan([]string{root}) }) // a failure would end the test binary
	for _, want := range []string{"warning: " + filepath.Join(root, "out") + ":", "no secrets found; 1 item(s) not read."} {
		if !strings.Contains(out, want) {
			t.Errorf("output %q lacks %q", out, want)
		}
	}
}

// A text file over the size limit is a warning, not a failure.
func TestRunScanWarnsOnBigFile(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "big.txt"), []byte(strings.Repeat("hello world\n", 6<<20/12)), 0o600); err != nil {
		t.Fatal(err)
	}
	out := testutil.CaptureStderr(t, func() { runScan([]string{root}) }) // a failure would end the test binary
	if !strings.Contains(out, "warning: ") || !strings.Contains(out, "larger than") {
		t.Errorf("output %q lacks the warning", out)
	}
}
