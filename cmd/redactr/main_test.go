package main

import (
	"io"
	"net/http"
	"strings"
	"testing"
)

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

func TestProbeResult(t *testing.T) {
	for _, tc := range []struct {
		name   string
		code   int
		status string
		body   string
		want   []string
	}{
		{"intercepted", 404, "clean", "", []string{"intercepted ✓", "clean"}},
		{"upstream 502", 502, "clean", "bad gateway", []string{"intercepted ✓"}},
		{"proxy 502", 502, "", "redactr: cannot verify: unknown authority\nhint\n", []string{"FAILED", "502", "unknown authority"}},
		{"no header", 200, "", "", []string{"header absent"}},
	} {
		resp := &http.Response{StatusCode: tc.code, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(tc.body))}
		if tc.status != "" {
			resp.Header.Set("X-Redactr-Status", tc.status)
		}
		got := probeResult(resp)
		for _, want := range tc.want {
			if !strings.Contains(got, want) {
				t.Errorf("%s: want %q in %q", tc.name, want, got)
			}
		}
	}
}
