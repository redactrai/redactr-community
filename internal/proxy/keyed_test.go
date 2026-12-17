package proxy

import (
	"strings"
	"testing"
)

func toolInput(input string) string {
	return `{"messages":[{"role":"assistant","content":[{"type":"tool_use","id":"a","name":"x","input":` + input + `}]}]}`
}

// The member name gives the keyword rules their context. As in text, they take
// one word only.
func TestHandleBody_KeyedValue(t *testing.T) {
	out := redactBody(t, toolInput(`{"password":"correct horse battery"}`))
	if strings.Contains(out, "correct") || !strings.Contains(out, "horse battery") {
		t.Errorf("got %s", out)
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
