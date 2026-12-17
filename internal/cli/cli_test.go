package cli

import (
	"slices"
	"strings"
	"testing"

	"github.com/redactrai/redactr-community/internal/proxy"
)

func TestTelemetryBannerMentionsOptInAndAnonymous(t *testing.T) {
	b := strings.ToLower(TelemetryBanner())
	for _, want := range []string{"opt-in", "anonymous", "telemetry on"} {
		if !strings.Contains(b, want) {
			t.Errorf("banner missing %q", want)
		}
	}
}

// Inherited NO_PROXY entries stay, except those that would bypass the proxy.
func TestProxyEnv_keepsInheritedNoProxy(t *testing.T) {
	allow := proxy.NewAllowlist(append([]string{"llm.corp.example"}, proxy.DefaultAllowHosts...))
	env := ProxyEnv("a", "c", []string{
		"NO_PROXY=*,.corp.internal,10.0.0.0/8,anthropic.com,.openai.com,*.googleapis.com,API.ANTHROPIC.COM:443",
		"no_proxy=llm.corp.example,x.githubcopilot.com,com,db.local, localhost",
	}, allow)
	const want = "localhost,127.0.0.1,::1,.corp.internal,10.0.0.0/8,db.local"
	for _, name := range []string{"NO_PROXY=", "no_proxy="} {
		if !slices.Contains(env, name+want) {
			t.Errorf("want %s%s; got %v", name, want, env)
		}
	}
}

// An allow-listed loopback name must go through the proxy.
func TestProxyEnv_allowedLoopbackIsNotExempt(t *testing.T) {
	allow := proxy.NewAllowlist(append([]string{"localhost"}, proxy.DefaultAllowHosts...))
	env := ProxyEnv("a", "c", []string{"NO_PROXY=localhost"}, allow)
	if want := "NO_PROXY=127.0.0.1,::1"; !slices.Contains(env, want) {
		t.Errorf("want %s; got %v", want, env)
	}
}

func TestProxyEnv_allowedIPv6LoopbackIsNotExempt(t *testing.T) {
	for _, entry := range []string{"::1", "[::1]", "[::1]:4000"} {
		allow := proxy.NewAllowlist(append([]string{entry}, proxy.DefaultAllowHosts...))
		env := ProxyEnv("a", "c", nil, allow)
		if want := "NO_PROXY=localhost,127.0.0.1"; !slices.Contains(env, want) {
			t.Errorf("allow %q: want %s; got %v", entry, want, env)
		}
	}
}

func TestProxyEnv(t *testing.T) {
	env := ProxyEnv("http://127.0.0.1:8080", "/home/u/.redactr-community/ca.pem", nil, proxy.NewAllowlist(proxy.DefaultAllowHosts))
	joined := strings.Join(env, "\n")
	for _, want := range []string{
		"HTTPS_PROXY=http://127.0.0.1:8080",
		"HTTP_PROXY=http://127.0.0.1:8080",
		"NODE_EXTRA_CA_CERTS=/home/u/.redactr-community/ca.pem",
		"SSL_CERT_FILE=/home/u/.redactr-community/ca.pem",
		"SSL_CERT_DIR=",
		"https_proxy=http://127.0.0.1:8080",
		"http_proxy=http://127.0.0.1:8080",
		"NO_PROXY=localhost,127.0.0.1,::1",
		"no_proxy=localhost,127.0.0.1,::1",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("ProxyEnv missing %q; got %v", want, env)
		}
	}
}
