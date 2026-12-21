package proxy

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"testing"

	"github.com/redactrai/redactr-community/internal/scanner"
)

func redactBody(t *testing.T, body string) string {
	t.Helper()
	out, _, err := newBodyHandler(scanner.New()).handleBody([]byte(body))
	if err != nil {
		t.Fatal(err)
	}
	if !json.Valid(out) {
		t.Fatalf("output is not valid JSON: %s", out)
	}
	return string(out)
}

func userMsg(t *testing.T, content string) string {
	return string(buildBody(t, content))
}

// The decoded string differs from the raw JSON bytes: the secret must still go.
func TestHandleBody_EscapedSecrets(t *testing.T) {
	for name, c := range map[string]struct{ content, secret string }{
		"multi-line key": {"-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA0Z3\n-----END RSA PRIVATE KEY-----", "MIIEowIBAAKCAQEA0Z3"},
		"backslash":      {`password=ab\cdEF12gh`, `cdEF12gh`},
		"html chars":     {`password=ab<cd>EF&12gh`, `EF&12gh`},
		"quote":          {`say "my key" AKIAIOSFODNN7EXAMPLE`, `AKIAIOSFODNN7EXAMPLE`},
	} {
		out := redactBody(t, userMsg(t, c.content))
		if strings.Contains(out, c.secret) {
			t.Errorf("%s: leaked: %s", name, out)
		}
	}
}

func TestHandleBody_OverlapIsDeterministic(t *testing.T) {
	body := userMsg(t, "DATABASE_URL=postgres://admin:Zq8wXv2LmT@db.internal:5432/app")
	for i := 0; i < 300; i++ {
		if out := redactBody(t, body); strings.Contains(out, "Zq8wXv2LmT") {
			t.Fatalf("leaked on run %d: %s", i, out)
		}
	}
}

// A secret typed by the user must not cause edits inside tool definitions. Only
// real credentials in a definition are redacted (see the audit tests); an email
// or a high-entropy string there stays.
func TestHandleBody_NoEditOutsideContent(t *testing.T) {
	tools := `"tools":[{"name":"x","input_schema":{"type":"object","description":"e.g. a.b@example.com f3Kq9zR2pX7wL4mN8vC1bH6tY0sD5gJ2aE4uI9o"}}]`
	out := redactBody(t, `{`+tools+`,"messages":[{"role":"user","content":"AKIAIOSFODNN7EXAMPLE"}]}`)
	if !strings.Contains(out, tools) {
		t.Errorf("tool definition was rewritten: %s", out)
	}
}

// Both are redacted by the EMAIL rule. Every "@@" leaf is user data; every "##"
// leaf is provider data that must survive.
const (
	canary     = "canary.user@example.com"
	keepCanary = "keep.user@example.org"
	// payload stands for inline binary data.
	payload = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg=="
)

var formats = map[string]string{
	"anthropic": `{"model":"m","system":[{"type":"text","text":"@@"}],"messages":[
		{"role":"user","content":"@@"},
		{"role":"assistant","content":[{"type":"thinking","thinking":"##","signature":"##"},
			{"type":"redacted_thinking","data":"##"},
			{"type":"tool_use","id":"##","name":"##","input":{"command":"@@","nested":{"list":["@@"],"type":"@@","id":"@@"}}}]},
		{"role":"user","content":[{"type":"tool_result","tool_use_id":"##","content":[{"type":"text","text":"@@"}]},
			{"type":"document","title":"@@","context":"@@","source":{"type":"text","media_type":"text/plain","data":"@@"}},
			{"type":"image","source":{"type":"base64","media_type":"image/png","data":"` + payload + `"}}]}]}`,
	"openai-chat": `{"messages":[{"role":"system","content":"@@"},
		{"role":"assistant","content":null,"tool_calls":[{"id":"##","type":"function","function":{"name":"##","arguments":"{\"cmd\":\"@@\"}"}}],"function_call":{"name":"##","arguments":"{\"q\":\"@@\"}"}},
		{"role":"tool","tool_call_id":"##","content":"@@"}]}`,
	"openai-responses": `{"instructions":"@@","input":[{"role":"user","content":[{"type":"input_text","text":"@@"}]},
		{"type":"reasoning","id":"##","encrypted_content":"##"},
		{"type":"function_call","call_id":"##","name":"##","arguments":"{\"cmd\":\"@@\"}"},
		{"type":"function_call_output","call_id":"##","output":"@@"},
		{"type":"local_shell_call","call_id":"##","action":{"type":"exec","command":["@@"]}},
		{"type":"custom_tool_call","call_id":"##","input":"@@"}]}`,
	"gemini": `{"systemInstruction":{"parts":[{"text":"@@"}]},"contents":[{"role":"user","parts":[{"text":"@@"},
		{"functionCall":{"name":"##","args":{"q":"@@"}}},
		{"functionResponse":{"name":"##","response":{"out":"@@"}}},
		{"inlineData":{"mimeType":"image/png","data":"` + payload + `"}}]}]}`,
	"code-assist": `{"model":"m","request":{"contents":[{"role":"user","parts":[{"text":"@@"}]}]}}`,
	"batch":       `{"requests":[{"custom_id":"##","params":{"system":"@@","messages":[{"role":"user","content":"@@"}]}}]}`,
}

func TestHandleBody_AllFormatsCovered(t *testing.T) {
	names := make([]string, 0, len(formats))
	for n := range formats {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, name := range names {
		in := strings.NewReplacer("@@", canary, "##", keepCanary).Replace(formats[name])
		out := redactBody(t, in)
		if n := strings.Count(out, canary); n != 0 {
			t.Errorf("%s: %d canaries leaked:\n%s", name, n, out)
		}
		if got, want := strings.Count(out, keepCanary), strings.Count(in, keepCanary); got != want {
			t.Errorf("%s: structural values changed (%d -> %d):\n%s", name, want, got, out)
		}
		if got := strings.Count(out, "[REDACTED-EMAIL]"); got != strings.Count(formats[name], "@@") {
			t.Errorf("%s: %s placeholders, want %d", name, fmt.Sprint(got), strings.Count(formats[name], "@@"))
		}
	}
}

// A value in tool input has no keyword of its own; its member name supplies it.
func TestHandleBody_ToolInputKeyContext(t *testing.T) {
	out := redactBody(t, `{"messages":[{"role":"assistant","content":[{"type":"tool_use","id":"a","name":"x","input":{"password":"hunter2x","path":"internal/proxy/proxy.go"}}]}]}`)
	if strings.Contains(out, "hunter2x") || !strings.Contains(out, "internal/proxy/proxy.go") {
		t.Errorf("got %s", out)
	}
}

// Opaque reasoning blobs are signed or encrypted: any edit breaks the request.
func TestHandleBody_OpaqueReasoningUntouched(t *testing.T) {
	const opaque = "f3Kq9zR2pX7wL4mN8vC1bH6tY0sD5gJ2aE4uI9o"
	body := `{"messages":[{"role":"assistant","content":"ok","reasoning_opaque":"` + opaque + `",` +
		`"reasoning_details":[{"type":"reasoning.encrypted","data":"` + opaque + `"},` +
		`{"type":"reasoning.text","text":"` + opaque + `","signature":"x"}]}]}`
	if out := redactBody(t, body); out != body {
		t.Errorf("opaque blob was rewritten:\n%s", out)
	}
}

// Only a real base64 payload is skipped, not every string with that prefix.
func TestHandleBody_DataURL(t *testing.T) {
	const key = "AKIAIOSFODNN7EXAMPLE"
	for _, content := range []string{
		"data:x;base64, " + key,
		"data:x;base64,abcd " + key,
		"data:text/plain;base64,\n" + key + " is my key",
		"data:text/plain;charset=utf-8;base64," + key + "AB",
	} {
		if out := redactBody(t, userMsg(t, content)); strings.Contains(out, key) {
			t.Errorf("leaked: %q -> %s", content, out)
		}
	}
	// A real PNG that holds a key-like run in a chunk stays opaque. A payload
	// that only starts like a PNG is scanned (see the audit tests).
	real := pngWithRun(t, "AAAA"+key+"AAAA")
	for _, content := range []string{
		"data:image/png;base64," + real,
		"data:image/png;base64," + strings.Replace(real[:60], real[30:34], real[30:34]+"\r\n", 1) + real[60:],
	} {
		body := userMsg(t, content)
		if out := redactBody(t, body); out != body {
			t.Errorf("base64 payload was rewritten: %s", out)
		}
	}
}

func TestHandleBody_ProviderIDMembersKept(t *testing.T) {
	const id = "a1B2c3D4e5F6g7H8i9J0k1L2"
	pre := `{"model":"m","messages":[{"role":"user","content":"hi"}],"guardrailConfig":{"guardrailIdentifier":"`
	if got := redactBody(t, pre+id+`"}}`); !strings.Contains(got, id) {
		t.Fatalf("guardrailIdentifier was redacted: %s", got)
	}
	got := redactBody(t, pre+`AKIAIOSFODNN7EXAMPLE"}}`)
	if strings.Contains(got, "AKIAIOSFODNN7EXAMPLE") {
		t.Fatalf("credential in guardrailIdentifier leaked: %s", got)
	}
}
