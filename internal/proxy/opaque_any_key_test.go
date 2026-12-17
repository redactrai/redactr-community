package proxy

import (
	"encoding/base64"
	"strings"
	"testing"
)

// A whole-string base64 value under any key is opaque media (Ollama images,
// llama.cpp multimodal_data). A base64 that decodes to a credential is not.
func TestHandleBody_Base64UnderAnyKey(t *testing.T) {
	img := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("\x89PNG\x00\xff\xfe\x01binary", 20)))
	for name, body := range map[string]string{
		"ollama images":  `{"model":"m","messages":[{"role":"user","content":"hi","images":["` + img + `"]}]}`,
		"multimodal":     `{"prompt":"x","multimodal_data":["` + img + `"]}`,
		"unlisted key":   `{"messages":[{"role":"user","content":[{"type":"x","blob":"` + img + `"}]}]}`,
		"tool input key": `{"messages":[{"role":"user","content":[{"type":"tool_use","input":{"pic":"` + img + `"}}]}]}`,
	} {
		if out := redactBody(t, body); out != body {
			t.Errorf("%s was rewritten: %s", name, out)
		}
	}
	secret := base64.StdEncoding.EncodeToString([]byte("password=Zq8wXv2LmT9k; key=AKIAIOSFODNN7EXAMPLE; pad pad pad pad"))
	body := `{"messages":[{"role":"user","content":"hi","images":["` + secret + `"]}]}`
	if out := redactBody(t, body); strings.Contains(out, secret) {
		t.Errorf("encoded credential leaked: %s", out)
	}
}
