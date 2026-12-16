package proxy

import (
	"strings"
	"testing"
)

func toolInput(input string) string {
	return `{"messages":[{"role":"assistant","content":[{"type":"tool_use","id":"a","name":"x","input":` + input + `}]}]}`
}

// A keyword rule covers the whole value, also when the value has its own finding
// or contains spaces.
func TestHandleBody_KeyedValueIsRedactedWhole(t *testing.T) {
	for input, leaks := range map[string][]string{
		`{"password":"hunter2 10.0.0.1"}`:           {"hunter2", "10.0.0.1"},
		`{"password":"correct horse battery"}`:      {"correct", "horse", "battery"},
		`{"clientSecret":"abc def ghi jkl"}`:        {"abc", "ghi"},
		`{"api_key":["zebra one two","yak three"]}`: {"zebra", "yak"},
	} {
		out := redactBody(t, toolInput(input))
		for _, leak := range leaks {
			if strings.Contains(out, leak) {
				t.Errorf("%s: %q leaked: %s", input, leak, out)
			}
		}
	}
}

// A key that only resembles a credential name must not take the whole value.
func TestHandleBody_KeyedNonSecretsUnchanged(t *testing.T) {
	for _, input := range []string{
		`{"tokenizer":"split on white space"}`,
		`{"max_tokens":"128000"}`,
		`{"token_type":"Bearer"}`,
		`{"password":"${DB_PASSWORD}"}`,
		`{"password":"null"}`,
		`{"secret":"[REDACTED-PASSWORD]"}`,
		`{"path":"internal/proxy/proxy.go"}`,
	} {
		body := toolInput(input)
		if out := redactBody(t, body); out != body {
			t.Errorf("%s was rewritten: %s", input, out)
		}
	}
}
