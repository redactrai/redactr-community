package main

import (
	"os"
	"reflect"
	"runtime"
	"testing"
)

func TestRunShellCommandExitCode(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses a POSIX shell")
	}
	t.Setenv("SHELL", "/bin/sh")
	for line, want := range map[string]int{"true": 0, "exit 3": 3, "kill -9 $$": 1} {
		if got := runShellCommand(os.Environ(), line); got != want {
			t.Errorf("%q: exit code %d, want %d", line, got, want)
		}
	}
	if got := runShellCommand(os.Environ(), "/no/such/program", "x"); got != 127 {
		t.Errorf("missing program: exit code %d, want 127", got)
	}
}

func TestSplitEnv(t *testing.T) {
	for _, c := range []struct{ args, env, rest []string }{
		{[]string{"FOO=1", "B_2=", "claude", "X=1"}, []string{"FOO=1", "B_2="}, []string{"claude", "X=1"}},
		{[]string{"claude", "--a=b"}, []string{}, []string{"claude", "--a=b"}},
		// Not assignments: a shell line, a flag, a path.
		{[]string{"FOO=1 claude"}, []string{}, []string{"FOO=1 claude"}},
		{[]string{"--x=1"}, []string{}, []string{"--x=1"}},
		{[]string{"./a=b"}, []string{}, []string{"./a=b"}},
	} {
		env, rest := splitEnv(c.args)
		if !reflect.DeepEqual(env, c.env) || !reflect.DeepEqual(rest, c.rest) {
			t.Errorf("splitEnv(%q) = %q, %q", c.args, env, rest)
		}
	}
}
