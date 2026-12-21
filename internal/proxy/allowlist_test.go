package proxy

import "testing"

func TestAllowlist_Match(t *testing.T) {
	a := NewAllowlist([]string{"api.anthropic.com", "*.githubcopilot.com"})
	cases := map[string]bool{
		"api.anthropic.com:443":               true,
		"api.anthropic.com":                   true,
		"copilot.githubcopilot.com:443":       true,
		"api.githubcopilot.com:443":           true,
		"example.com:443":                     false,
		"evil-api.anthropic.com.evil.com:443": false,
	}
	for host, want := range cases {
		if got := a.Match(host); got != want {
			t.Errorf("Match(%q)=%v want %v", host, got, want)
		}
	}
}

func TestAllowlistMatchesTrailingDot(t *testing.T) {
	if !NewAllowlist(DefaultAllowHosts).Match("api.openai.com.:443") {
		t.Error("a fully qualified name must match")
	}
}

func TestHostOnly(t *testing.T) {
	cases := map[string]string{
		"::1":                 "::1",
		"[::1]":               "::1",
		"[::1]:4000":          "::1",
		"localhost:4000":      "localhost",
		"127.0.0.1":           "127.0.0.1",
		"api.openai.com.:443": "api.openai.com",
		"*.githubcopilot.com": "*.githubcopilot.com",
	}
	for in, want := range cases {
		if got := hostOnly(in); got != want {
			t.Errorf("hostOnly(%q)=%q want %q", in, got, want)
		}
	}
}

// Every spelling given to `redactr allow` must work for every spelling on the wire.
func TestAllowlistLoopbackForms(t *testing.T) {
	forms := map[string][]string{
		"::1":            {"::1", "[::1]", "[::1]:4000"},
		"[::1]":          {"::1", "[::1]", "[::1]:4000"},
		"[::1]:4000":     {"::1", "[::1]", "[::1]:4000"},
		"localhost:4000": {"localhost", "localhost:4000"},
		"127.0.0.1":      {"127.0.0.1", "127.0.0.1:4000"},
	}
	for entry, hosts := range forms {
		a := NewAllowlist([]string{entry})
		for _, h := range hosts {
			if !a.Match(h) {
				t.Errorf("allow %q: Match(%q)=false", entry, h)
			}
			if !a.Exempts(h) {
				t.Errorf("allow %q: Exempts(%q)=false", entry, h)
			}
		}
	}
}

func TestDefaultAllowHostsProviders(t *testing.T) {
	a := NewAllowlist(DefaultAllowHosts)
	for _, h := range []string{
		"api.mistral.ai:443", "api.groq.com", "openrouter.ai", "api.x.ai", "api.deepseek.com",
		"api.cohere.com", "api.together.xyz", "api.perplexity.ai", "claude.ai",
		"myres.openai.azure.com", "bedrock-runtime.us-east-1.amazonaws.com",
		"us-central1-aiplatform.googleapis.com:443", "aiplatform.googleapis.com",
		"bedrock-runtime-fips.us-gov-west-1.amazonaws.com", "bedrock-agent-runtime.us-east-1.amazonaws.com",
	} {
		if !a.Match(h) {
			t.Errorf("Match(%q)=false, want true", h)
		}
	}
	for _, h := range []string{
		"evil-api.mistral.ai.example.com", "xapi.groq.com", "openrouter.ai.evil.com",
		"notclaude.ai", "openai.azure.com.evil.com",
		"bedrock-runtime.us-east-1.amazonaws.com.evil.com", "bedrock-runtime.amazonaws.com",
		"bedrock-runtime.a.b.amazonaws.com", "evil.amazonaws.com",
		"us-central1-aiplatform.googleapis.com.evil.com", "aiplatform.googleapis.com.evil.com",
		"-aiplatform.googleapis.com",
	} {
		if a.Match(h) {
			t.Errorf("Match(%q)=true, want false", h)
		}
	}
}

// A pattern with several wildcards goes through the glob matcher.
func TestAllowlistMultiWildcard(t *testing.T) {
	a := NewAllowlist([]string{"*.foo.*.com"})
	if !a.Match("a.foo.b.com") || a.Match("foo.b.com") || a.Match("a.foo.b.org") || a.Match("x.a.foo.b.com") {
		t.Error("multi-wildcard pattern matches wrongly")
	}
}

// A concrete host does not exempt a wildcard pattern it does not contain; a
// domain above the whole pattern does.
func TestAllowlistExemptsGlob(t *testing.T) {
	a := NewAllowlist(DefaultAllowHosts)
	for _, e := range []string{"s3.amazonaws.com", "ec2.amazonaws.com", "*.s3.amazonaws.com", "localhost", "example.com"} {
		if a.Exempts(e) {
			t.Errorf("Exempts(%q)=true, want false", e)
		}
	}
	for _, e := range []string{"amazonaws.com", ".amazonaws.com", "*.amazonaws.com", "com", "bedrock-runtime.us-east-1.amazonaws.com", "api.openai.com", "openai.com"} {
		if !a.Exempts(e) {
			t.Errorf("Exempts(%q)=false, want true", e)
		}
	}
}

// NO_PROXY suffix semantics: a region domain covers the Bedrock host in it.
func TestAllowlistExemptsRegionDomain(t *testing.T) {
	a := NewAllowlist(DefaultAllowHosts)
	for e, want := range map[string]bool{
		"us-east-1.amazonaws.com":                 true,
		"eu-central-1.amazonaws.com":              true,
		"s3.amazonaws.com":                        false,
		"amazonaws.com":                           true,
		"googleapis.com":                          true,
		"bedrock-runtime.us-east-1.amazonaws.com": true,
		"us-central1-aiplatform.googleapis.com":   true,
		"eastus.openai.azure.com":                 true,
		"azure.com":                               true,
		"s3.us-east-1.amazonaws.com":              false,
	} {
		if got := a.Exempts(e); got != want {
			t.Errorf("Exempts(%q)=%v, want %v", e, got, want)
		}
	}
}
