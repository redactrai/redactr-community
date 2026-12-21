package proxy

import (
	"bufio"
	"net"
	"os"
	"strings"
)

// DefaultAllowHosts are the AI-provider hosts MITM-decrypted by default.
// Everything else is tunnelled untouched. Extend via ~/.redactr/allow.txt
// or with: redactr allow <host>
// NOTE: antigravity's exact endpoints are unconfirmed (see plan Task 7).
var DefaultAllowHosts = []string{
	"api.anthropic.com",
	"api.openai.com",
	"chatgpt.com",
	"*.githubcopilot.com",
	"copilot-proxy.githubusercontent.com",
	"generativelanguage.googleapis.com",
	"cloudcode-pa.googleapis.com",
}

type Allowlist struct{ patterns []string }

func NewAllowlist(hosts []string) *Allowlist {
	ps := make([]string, 0, len(hosts))
	for _, h := range hosts {
		h = strings.TrimSpace(strings.ToLower(h))
		if h != "" && !strings.HasPrefix(h, "#") {
			ps = append(ps, hostOnly(h))
		}
	}
	return &Allowlist{patterns: ps}
}

// hostOnly drops the port and the brackets of an IPv6 address. A bare IPv6
// address has no port, so its last colon is part of the host.
func hostOnly(hostport string) string {
	h := strings.ToLower(hostport)
	if host, _, err := net.SplitHostPort(h); err == nil {
		h = host
	} else if strings.HasPrefix(h, "[") && strings.HasSuffix(h, "]") {
		h = h[1 : len(h)-1]
	}
	return strings.TrimSuffix(h, ".") // "api.openai.com." is the same host
}

func (a *Allowlist) Match(hostport string) bool {
	host := hostOnly(hostport)
	for _, p := range a.patterns {
		if strings.HasPrefix(p, "*.") {
			if host == p[2:] || strings.HasSuffix(host, p[1:]) {
				return true
			}
		} else if host == p {
			return true
		}
	}
	return false
}

// Exempts reports whether a NO_PROXY entry would send traffic for an
// allow-listed host around the proxy: "*", such a host, or a domain above one.
func (a *Allowlist) Exempts(entry string) bool {
	e := strings.TrimPrefix(strings.TrimPrefix(hostOnly(strings.TrimSpace(entry)), "*"), ".")
	if strings.TrimSpace(entry) == "*" || a.Match(e) {
		return true
	}
	for _, p := range a.patterns {
		if strings.HasSuffix("."+strings.TrimPrefix(p, "*."), "."+e) {
			return true
		}
	}
	return false
}

// LoadAllowlist returns defaults plus any user entries in path (one host/line).
func LoadAllowlist(path string) *Allowlist {
	hosts := append([]string(nil), DefaultAllowHosts...)
	if f, err := os.Open(path); err == nil {
		defer f.Close()
		s := bufio.NewScanner(f)
		for s.Scan() {
			hosts = append(hosts, s.Text())
		}
	}
	return NewAllowlist(hosts)
}
