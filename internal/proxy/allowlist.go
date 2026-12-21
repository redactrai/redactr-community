package proxy

import (
	"bufio"
	"net"
	"os"
	"regexp"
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
	"api.mistral.ai",
	"api.groq.com",
	"openrouter.ai",
	"api.x.ai",
	"api.deepseek.com",
	"api.cohere.com",
	"api.together.xyz",
	"api.perplexity.ai",
	"claude.ai",
	"*.openai.azure.com",
	"bedrock-runtime.*.amazonaws.com",
	"bedrock-runtime-fips.*.amazonaws.com",
	"bedrock-agent-runtime.*.amazonaws.com",
	"*-aiplatform.googleapis.com",
	"aiplatform.googleapis.com",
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
		if matchOne(p, host) {
			return true
		}
	}
	return false
}

// matchOne matches one host against one pattern: a host, "*.suffix" or a glob.
func matchOne(p, host string) bool {
	switch {
	case p == "*":
		return false // a lone wildcard matches nothing
	case strings.Count(p, "*") > 1:
		return globHost(p, host)
	case strings.HasPrefix(p, "*."):
		return host == p[2:] || strings.HasSuffix(host, p[1:])
	case strings.Contains(p, "*"):
		return globHost(p, host)
	}
	return host == p
}

// globHost matches a pattern with a wildcard that is not the "*." prefix, for
// example "bedrock-runtime.*.amazonaws.com". The pattern and the host must have
// the same number of labels. A "*" stands for text inside one label only, and
// must match at least one character.
func globHost(pattern, host string) bool {
	pl, hl := strings.Split(pattern, "."), strings.Split(host, ".")
	if len(pl) != len(hl) {
		return false
	}
	for i := range pl {
		if !strings.Contains(pl[i], "*") {
			if pl[i] != hl[i] {
				return false
			}
			continue
		}
		pre, suf, _ := strings.Cut(pl[i], "*")
		if len(hl[i]) <= len(pre)+len(suf) || !strings.HasPrefix(hl[i], pre) || !strings.HasSuffix(hl[i], suf) {
			return false
		}
	}
	return true
}

// Exempts reports whether a NO_PROXY entry would send traffic for an
// allow-listed host around the proxy: "*", such a host, or a domain above one.
// A glob pattern such as bedrock-runtime.*.amazonaws.com is exempt only when the
// entry is a domain above all of it (amazonaws.com) or one of its hosts: a
// concrete host such as s3.amazonaws.com is not.
func (a *Allowlist) Exempts(entry string) bool {
	e := strings.TrimPrefix(strings.TrimPrefix(hostOnly(strings.TrimSpace(entry)), "*"), ".")
	if strings.TrimSpace(entry) == "*" {
		return true
	}
	for _, p := range a.patterns {
		if p == "*" {
			continue
		}
		if matchOne(p, e) {
			return true
		}
		base := p
		if strings.HasPrefix(p, "*.") && strings.Count(p, "*") == 1 {
			base = p[2:]
		}
		if !strings.Contains(base, "*") {
			if strings.HasSuffix("."+base, "."+e) {
				return true
			}
			continue
		}
		// A glob: the entry must cover the tail of the pattern. Where it
		// reaches a glob label it must give a label that the glob accepts and
		// that looks like a region (us-east-1): then some host of the pattern
		// ends with "."+entry. A service name such as s3 does not count.
		pl, el := strings.Split(base, "."), strings.Split(e, ".")
		if len(el) > len(pl) {
			continue
		}
		if tailCovered(pl[len(pl)-len(el):], el) {
			return true
		}
	}
	return false
}

var regionLabel = regexp.MustCompile(`^[a-z]{2,}(-[a-z]+)+-\d+$`)

// tailCovered reports whether the entry labels el cover the pattern labels tail
// (equal length): fixed labels are equal, glob labels hold a region.
func tailCovered(tail, el []string) bool {
	for i, t := range tail {
		if !strings.Contains(t, "*") {
			if t != el[i] {
				return false
			}
			continue
		}
		if t == "*" && !regionLabel.MatchString(el[i]) {
			return false
		}
		pre, suf, _ := strings.Cut(t, "*")
		if len(el[i]) <= len(pre)+len(suf) || !strings.HasPrefix(el[i], pre) || !strings.HasSuffix(el[i], suf) {
			return false
		}
	}
	return true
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
