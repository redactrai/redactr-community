package main

import "testing"

func TestDefaultShell(t *testing.T) {
	for _, c := range []struct{ goos, env, sh, flag string }{
		{"darwin", "/bin/zsh", "/bin/zsh", "-c"},
		{"linux", "", "/bin/sh", "-c"},
		{"windows", "", "cmd", "/C"},
		{"windows", "/usr/bin/bash", "/usr/bin/bash", "-c"},
	} {
		if sh, flag := defaultShell(c.goos, c.env); sh != c.sh || flag != c.flag {
			t.Errorf("%s %q: got %s %s", c.goos, c.env, sh, flag)
		}
	}
}
