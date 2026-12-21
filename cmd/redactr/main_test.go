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

func TestListenAddr(t *testing.T) {
	for _, c := range []struct {
		args []string
		want string
	}{
		{nil, "127.0.0.1:5002"},
		{[]string{"--listen", "0.0.0.0:6000"}, "0.0.0.0:6000"},
		{[]string{"--listen=[::1]:7"}, "[::1]:7"},
	} {
		if got, err := listenAddr(c.args); err != nil || got != c.want {
			t.Errorf("%q: got %q, %v, want %q", c.args, got, err, c.want)
		}
	}
	// A typo must not start the service on the default address.
	for _, args := range [][]string{{"--port", "1"}, {"0.0.0.0:6000"}, {"--listen"}, {"--listen", ""}} {
		if got, err := listenAddr(args); err == nil {
			t.Errorf("%q: got %q, want an error", args, got)
		}
	}
}

func TestIsLoopback(t *testing.T) {
	for addr, want := range map[string]bool{
		"127.0.0.1:1": true, "localhost:1": true, "[::1]:1": true,
		"0.0.0.0:1": false, ":1": false, "[::]:1": false, "192.168.1.2:1": false, "nonsense": false,
	} {
		if got := isLoopback(addr); got != want {
			t.Errorf("isLoopback(%q) = %v", addr, got)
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
