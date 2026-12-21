package proxy

import (
	"strings"
	"testing"
)

// Opaque provider identifiers inside content look like secrets to the entropy
// rule. Editing one makes the provider reject the whole request.
func TestHandleBody_OpaqueFieldsUnchanged(t *testing.T) {
	const opaque = "f3Kq9zR2pX7wL4mN8vC1bH6tY0sD5gJ2aE4uI9o"
	body := `{"messages":[{"role":"assistant","content":[
		{"type":"text","text":"ok","citations":[{"type":"web_search_result_location","encrypted_index":"` + opaque + `"}]},
		{"type":"tool_use","id":"` + opaque + `","name":"x","input":{},"caller":{"type":"code_execution","tool_id":"` + opaque + `"}},
		{"type":"mcp_tool_use","id":"a","name":"x","server_name":"` + opaque + `","input":{}}]}]}`
	if out := redactBody(t, body); out != body {
		t.Errorf("opaque field was rewritten:\n%s", out)
	}
}

// Identifiers and binary results that the provider checks byte for byte.
func TestHandleBody_ProviderReferencesUnchanged(t *testing.T) {
	const c = "keep.user@example.org"
	body := `{"input":[{"type":"code_interpreter_call","container_id":"` + c + `"},
		{"type":"mcp_approval_response","approval_request_id":"` + c + `","approve":true},
		{"type":"image_generation_call","id":"a","result":"` + payload + `"},
		{"role":"user","content":[{"type":"tool_reference","tool_name":"` + c + `"},{"type":"input_file","file_url":"https://host.example/a.pdf"}]}]}`
	if out := redactBody(t, body); out != body {
		t.Errorf("reference was rewritten:\n%s", out)
	}
}

func TestHandleBody_MoreContentFields(t *testing.T) {
	for name, body := range map[string]string{
		"prediction":   `{"prediction":{"type":"content","content":"@@"}}`,
		"count tokens": `{"generateContentRequest":{"model":"m","contents":[{"parts":[{"text":"@@"}]}],"systemInstruction":{"parts":[{"text":"@@"}]}}}`,
		"count snake":  `{"generate_content_request":{"contents":[{"parts":[{"text":"@@"}]}]}}`,
		"suffix":       `{"prompt":"a","suffix":"@@"}`,
		"embed":        `{"model":"m","content":{"parts":[{"text":"@@"}]}}`,
		"batch embed":  `{"requests":[{"model":"m","content":{"parts":[{"text":"@@"}]}}]}`,
		"gemini batch": `{"batch":{"display_name":"d","input_config":{"requests":{"requests":[{"request":{"contents":[{"parts":[{"text":"@@"}]}]}}]}}}}`,
		"camel batch":  `{"batch":{"inputConfig":{"requests":{"requests":[{"request":{"contents":[{"parts":[{"text":"@@"}]}]}}]}}}}`,
		// Free-form containers: their member names are the user's, not the API's.
		"prompt variables": `{"prompt":{"id":"p","variables":{"name":"@@","url":"@@","id":"@@"}}}`,
		"object output":    `{"input":[{"type":"x_call_output","output":{"name":"@@","url":"@@","list":[{"id":"@@"}]}}]}`,
		"attributes":       `{"input":[{"type":"file_search_call","results":[{"attributes":{"name":"@@","format":"@@"}}]}]}`,
	} {
		if out := redactBody(t, strings.ReplaceAll(body, "@@", canary)); strings.Contains(out, canary) {
			t.Errorf("%s: leaked: %s", name, out)
		}
	}
}

func TestHandleBody_TypedPartsInFreeContainers(t *testing.T) {
	const opaque = "file-f3Kq9zR2pX7wL4mN8vC1bH6tY0sD5gJ2"
	body := `{"prompt":{"id":"p","variables":{"doc":{"type":"input_file","file_id":"` + opaque + `"}}},
		"input":[{"type":"computer_call_output","output":{"type":"computer_screenshot","file_id":"` + opaque + `"}}]}`
	if out := redactBody(t, body); out != body {
		t.Errorf("file id was rewritten:\n%s", out)
	}
}

// Only an audio object's "data" is binary. A "format" member alone says nothing.
func TestHandleBody_FormatDoesNotHideData(t *testing.T) {
	out := redactBody(t, `{"messages":[{"role":"user","content":[{"type":"x","format":"csv","data":"`+canary+`"}]}]}`)
	if strings.Contains(out, canary) {
		t.Errorf("leaked: %s", out)
	}
	audio := `{"messages":[{"role":"user","content":[{"type":"input_audio","input_audio":{"format":"wav","data":"` + payload + `"}}]}]}`
	if out := redactBody(t, audio); out != audio {
		t.Errorf("audio was rewritten: %s", out)
	}
}
