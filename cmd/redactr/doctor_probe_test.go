package main

import (
	"strings"
	"testing"
)

func TestKeyExchangeLineSkipsWithProxy(t *testing.T) {
	probe := func(string) string { t.Fatal("probe must not run when HTTPS_PROXY is set"); return "" }
	for _, name := range []string{"HTTPS_PROXY", "https_proxy"} {
		t.Run(name, func(t *testing.T) {
			t.Setenv("HTTPS_PROXY", "")
			t.Setenv("https_proxy", "")
			t.Setenv(name, "http://127.0.0.1:8080")
			if got := keyExchangeLine(probe); got != "upstream key exchange: skipped (HTTPS_PROXY is set)" {
				t.Errorf("got %q", got)
			}
		})
	}
	t.Setenv("HTTPS_PROXY", "")
	t.Setenv("https_proxy", "")
	got := keyExchangeLine(func(string) string { return "X25519" })
	if !strings.Contains(got, "client-side check") || !strings.HasSuffix(got, "X25519") {
		t.Errorf("got %q", got)
	}
}
