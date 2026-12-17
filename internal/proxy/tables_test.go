package proxy

import (
	"strings"
	"testing"

	"github.com/redactrai/redactr-community/internal/scanner"
)

// Base64 media in tool input and output stays; anything else there is scanned.
func TestTable_ToolPayloads(t *testing.T) {
	const key = "AKIAIOSFODNN7EXAMPLE"
	media := "iVBORw0KGgoAAAA" + strings.Repeat("A", 49) + "AIza" + strings.Repeat("b", 35) + "AAA"
	parts := []string{
		`{"mimeType":"image/png","data":"@@"}`,
		`{"mime_type":"image/png","data":"@@"}`,
		`{"type":"base64","media_type":"image/png","data":"@@"}`,
		`{"format":"wav","data":"@@"}`,
		`{"image":{"format":"png","source":{"bytes":"@@"}}}`,
		`{"content":[{"type":"image","data":"@@","mimeType":"image/png"}]}`,
	}
	var bodies []string
	for _, p := range parts {
		bodies = append(bodies,
			`{"messages":[{"role":"assistant","content":[{"type":"tool_use","input":`+p+`}]}]}`,
			`{"contents":[{"parts":[{"functionResponse":{"response":`+p+`}}]}]}`,
			`{"input":[{"type":"mcp_call","output":`+p+`}]}`,
		)
	}
	bodies = append(bodies, `{"messages":[{"role":"user","content":[{"image":{"format":"png","source":{"bytes":"@@"}}}]}]}`)
	for _, body := range bodies {
		in := strings.Replace(body, "@@", media, 1)
		if out := redactBody(t, in); out != in {
			t.Errorf("payload was rewritten: %s", out)
		}
		for _, secret := range []string{key, "my key is " + key} {
			if out := redactBody(t, strings.Replace(body, "@@", secret, 1)); strings.Contains(out, key) {
				t.Errorf("leaked: %s", out)
			}
		}
	}
	// Without a mark, the name "bytes" or "data" hides nothing. A value that is
	// not whole-string base64 is scanned (base64 is opaque under any key).
	for _, p := range []string{`{"bytes":"@@"}`, `{"data":"@@"}`} {
		body := `{"messages":[{"role":"assistant","content":[{"type":"tool_use","input":` + p + `}]}]}`
		if out := redactBody(t, strings.Replace(body, "@@", media+"!", 1)); !strings.Contains(out, "[REDACTED-") {
			t.Errorf("unmarked value was not scanned: %s", out)
		}
	}
}

// Every JSON root is inspected.
func TestTable_JSONRoots(t *testing.T) {
	const key = "AKIAIOSFODNN7EXAMPLE"
	for _, body := range []string{
		`["` + key + `"]`, `"` + key + `"`, `4111111111111111`, `[{"name":"` + key + `"}]`, "{\"prompt\":\"" + key + "\"}\n42", `[{"role":"user","content":"` + key + `"}]`,
	} {
		out, _, err := newBodyHandler(scanner.New()).handleBody([]byte(body))
		if err != nil || strings.Contains(string(out), key) || strings.Contains(string(out), "4111111111111111") {
			t.Errorf("leaked: %s", out)
		}
	}
	for _, body := range []string{`["hello"]`, `[]`, `"hello"`, `[1,2]`, `true`, `null`} {
		if out := redactBody(t, body); out != body {
			t.Errorf("rewritten: %s -> %s", body, out)
		}
	}
	h := newBodyHandler(findFunc(fakeFind))
	out, _, err := h.handleBody([]byte("{\"prompt\":\"hi\"}\n[\"SECRET\"]"))
	if err != nil || strings.Contains(string(out), `["SECRET"]`) {
		t.Errorf("JSON Lines array: %s %v", out, err)
	}
}
