package proxy

import (
	"net/http"
	"strings"
	"testing"

	"github.com/redactrai/redactr-community/internal/scanner"
)

func TestModelListsAreNotRedacted(t *testing.T) {
	h := newBodyHandler(scanner.New())
	for _, in := range []string{
		`{"model":"gpt-4o","messages":[],"fallbacks":["claude-sonnet-4-5-20250929","gpt-4o-2024-08-06"]}`,
		`{"models":["anthropic/claude-sonnet-4.5","openai/gpt-4o-2024-08-06","google/gemini-2.5-pro-preview-05-06"]}`,
		`{"fallback_models":["claude-sonnet-4-5-20250929"],"allowed_models":["gpt-4o-2024-08-06"],"model_list":["gpt-4o-2024-08-06"]}`,
	} {
		out, n, _ := h.inspect(http.Header{"Content-Type": {"application/json"}}, []byte(in))
		if n != 0 || string(out) != in {
			t.Errorf("changed: %s -> %s", in, out)
		}
	}
	in := `{"models":["gpt-4o","AKIAIOSFODNN7EXAMPLE"]}`
	out, n, _ := h.inspect(http.Header{"Content-Type": {"application/json"}}, []byte(in))
	if n == 0 || strings.Contains(string(out), "AKIAIOSFODNN7EXAMPLE") {
		t.Errorf("credential kept: %s", out)
	}
}

func TestFakeMediaKeepsValidUTF8Head(t *testing.T) {
	h := newBodyHandler(scanner.New())
	for _, c := range []struct{ in, want string }{
		{"ID3 tags notes: my key AKIAIOSFODNN7EXAMPLE ok", "ID3 tags notes: my key [REDACTED-AWS-ACCESS-KEY] ok"},
		{"%PDF export failed, key AKIAIOSFODNN7EXAMPLE", "%PDF export failed, key [REDACTED-AWS-ACCESS-KEY]"},
	} {
		out, _, _ := h.inspect(http.Header{"Content-Type": {"text/plain"}}, []byte(c.in))
		if string(out) != c.want {
			t.Errorf("got %q want %q", out, c.want)
		}
	}
}
