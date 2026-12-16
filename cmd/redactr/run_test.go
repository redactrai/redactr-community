package main

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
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
