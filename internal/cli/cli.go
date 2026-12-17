package cli

import (
	"fmt"
	"os"
	"runtime"
	"slices"
	"strings"

	"github.com/redactrai/redactr-community/internal/config"
	"github.com/redactrai/redactr-community/internal/proxy"
)

func TelemetryBanner() string {
	return `── redactr ───────────────────────────────────────────────────
 Anonymous, opt-in telemetry is OFF by default.
 If you enable it, we send only a random session id, the app
 version, and your OS — never your code, traffic, redacted
 values, or IP. It helps us see how many people use the tool.
 Enable:  redactr telemetry on
 Status:  redactr telemetry status
────────────────────────────────────────────────────────────`
}

func TrustInstructions(caPath string) string {
	switch runtime.GOOS {
	case "darwin":
		return "Trust the CA:\n  sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain " + caPath
	case "linux":
		return "Trust the CA: copy " + caPath + " into /usr/local/share/ca-certificates/ and run `sudo update-ca-certificates`"
	default:
		return "Trust the CA: import " + caPath + " into your system's Trusted Root store."
	}
}

// ProxyEnv returns the environment additions that route a child process's HTTPS
// traffic through the local proxy and let common runtimes trust the local CA.
// env is the child's environment so far. Its NO_PROXY entries stay, except those
// that would send provider traffic around the proxy. Some tools read the
// lowercase names only.
func ProxyEnv(addr, caPath string, env []string, allow *proxy.Allowlist) []string {
	local := noProxy(env, allow)
	return []string{
		"HTTPS_PROXY=" + addr,
		"HTTP_PROXY=" + addr,
		"https_proxy=" + addr,
		"http_proxy=" + addr,
		"NO_PROXY=" + local,
		"no_proxy=" + local,
		"NODE_EXTRA_CA_CERTS=" + caPath, // Node-based tools (e.g. Claude Code) trust the local CA
		"SSL_CERT_FILE=" + caPath,       // Rust/reqwest (e.g. codex) and others read this
		"SSL_CERT_DIR=",                 // empty -> force use of SSL_CERT_FILE only
	}
}

// noProxy merges loopback with the entries of every NO_PROXY spelling in env,
// without those that would exempt an allow-listed host.
func noProxy(env []string, allow *proxy.Allowlist) string {
	entries := []string{"localhost", "127.0.0.1", "::1"}
	for _, kv := range env {
		name, value, _ := strings.Cut(kv, "=")
		if strings.EqualFold(name, "NO_PROXY") {
			entries = append(entries, strings.Split(value, ",")...)
		}
	}
	var out []string
	for _, e := range entries {
		if e = strings.TrimSpace(e); e != "" && !allow.Exempts(e) && !slices.Contains(out, e) {
			out = append(out, e)
		}
	}
	return strings.Join(out, ",")
}

// SetTelemetry persists the consent flag.
func SetTelemetry(on bool) error {
	c := config.Load()
	c.TelemetryEnabled = on
	return config.Save(c)
}

// MaybeShowFirstRun prints the banner once.
func MaybeShowFirstRun() {
	c := config.Load()
	if !c.FirstRunSeen {
		fmt.Fprintln(os.Stderr, TelemetryBanner())
		c.FirstRunSeen = true
		_ = config.Save(c)
	}
}
