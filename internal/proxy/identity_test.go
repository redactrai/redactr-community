package proxy_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/redactrai/redactr-community/internal/proxy"
)

// Another program on the port must never be mistaken for the redacting proxy.
func TestIsRedactr(t *testing.T) {
	u := startProxy(t)
	if !proxy.IsRedactr(u.Host) {
		t.Error("our own proxy was not recognised")
	}
	other := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(other.Close)
	if proxy.IsRedactr(strings.TrimPrefix(other.URL, "http://")) {
		t.Error("an unrelated server was accepted as the proxy")
	}
}

func TestE2E_UninspectedIsNotClean(t *testing.T) {
	proxyURL := startProxy(t)
	upstream := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	t.Cleanup(upstream.Close)
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}}
	resp, err := client.Post(upstream.URL, "application/octet-stream", strings.NewReader("password=hunter2hunter2"))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if got := resp.Header.Get("X-Redactr-Status"); got != "passthrough" {
		t.Errorf("status = %q, want passthrough", got)
	}
}

// The proxy process decides strict mode, so its identity answer must say it.
func TestProbe_reportsMode(t *testing.T) {
	for env, want := range map[string]bool{"": false, "1": true} {
		t.Setenv("REDACTR_STRICT", env)
		u := startProxy(t)
		if found, strict := proxy.Probe(u.Host); !found || strict != want {
			t.Errorf("REDACTR_STRICT=%q: found %v, strict %v", env, found, strict)
		}
	}
}
