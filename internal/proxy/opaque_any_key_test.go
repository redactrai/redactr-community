package proxy

import (
	"encoding/base64"
	"strings"
	"testing"
)

// A whole-string base64 value under any key is opaque media (Ollama images,
// llama.cpp multimodal_data). A base64 that decodes to a credential is not.
func TestHandleBody_Base64UnderAnyKey(t *testing.T) {
	img := base64.StdEncoding.EncodeToString(append([]byte("\x89PNG\r\n\x1a\n"), strings.Repeat("\x00\xff\xfe\x01binary", 150)...))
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

// Random keys of any encoding stay redacted under key names and in plain text.
func TestHandleBody_RandomKeysNotOpaque(t *testing.T) {
	rnd := func(n int) []byte {
		b := make([]byte, n)
		for i := range b {
			b[i] = byte(i*131+n*7+i*i*17) ^ byte(i>>1*29)
		}
		return b
	}
	var keys []string
	for _, n := range []int{48, 64, 96} {
		keys = append(keys, base64.StdEncoding.EncodeToString(rnd(n)))
	}
	keys = append(keys, "9f2c4e7a1b8d3056f2a9c4e7b1d83065e9f2c4a7b1d8306f5e9a2c4b7d1830f", "Zq8wXv2LmT9kPb4NcR7sYd1HgJ5eFa3UoW6iVt0QxB2nMlKzAyCuDrEj")
	for _, k := range keys {
		for _, name := range []string{"api_key", "secret", "key", "value", "token", "password", "content"} {
			for shape, body := range map[string]string{
				"tool_use": `{"messages":[{"role":"user","content":[{"type":"tool_use","input":{"` + name + `":"` + k + `"}}]}]}`,
				"result":   `{"messages":[{"role":"user","content":[{"type":"tool_result","content":"` + k + `","` + name + `":"` + k + `"}]}]}`,
				"user":     `{"messages":[{"role":"user","content":"` + k + `"}]}`,
			} {
				if out := redactBody(t, body); strings.Contains(out, k) {
					t.Errorf("%s/%s leaked %s: %s", shape, name, k[:8], out)
				}
			}
		}
	}
}

func TestHandleBody_LargeImageUntouched(t *testing.T) {
	img := base64.StdEncoding.EncodeToString(append([]byte("\x89PNG\r\n\x1a\n"), strings.Repeat("\x00\xff\xfe\x01binary-image", 150)...))
	for _, body := range []string{
		`{"messages":[{"role":"user","content":"hi","images":["` + img + `"]}]}`,
		`{"messages":[{"role":"user","content":[{"type":"tool_use","input":{"pic":"` + img + `"}}]}]}`,
	} {
		if out := redactBody(t, body); out != body {
			t.Errorf("image rewritten: %.200s", out)
		}
	}
}

// Round 12: only media is opaque. Long keys and non-media data URLs are scanned.
func TestHandleBody_OnlyMediaIsOpaque(t *testing.T) {
	der := base64.StdEncoding.EncodeToString([]byte("\x30\x82\x04\xa4" + strings.Repeat("\x02\x01\x00\x9a\xb3\xc4\xd5\x11\x77", 150)))
	hex := strings.Repeat("9f2c4e7a1b8d3056", 75)
	for name, body := range map[string]string{
		"private_key": `{"messages":[{"role":"user","content":[{"type":"tool_use","input":{"private_key":"` + der + `"}}]}]}`,
		"pfx":         `{"messages":[{"role":"user","content":[{"type":"tool_use","input":{"pfx":"` + hex + `"}}]}]}`,
		"result":      `{"messages":[{"role":"user","content":[{"type":"tool_result","content":"` + der + `"}]}]}`,
		"user":        `{"messages":[{"role":"user","content":"` + hex + `"}]}`,
		"text url":    `{"messages":[{"role":"user","content":"data:text/plain;base64,` + der + `"}]}`,
		"json url":    `{"messages":[{"role":"user","content":"data:application/json;base64,` + der + `"}]}`,
	} {
		in := body
		if out := redactBody(t, in); out == in {
			t.Errorf("%s was not scanned", name)
		}
	}
	png := base64.StdEncoding.EncodeToString(append([]byte("\x89PNG\r\n\x1a\n"), []byte(strings.Repeat("\x00\xffabc", 120))...))
	for name, body := range map[string]string{
		"small images":  `{"messages":[{"role":"user","content":"x","images":["` + png + `"]}]}`,
		"multimodal":    `{"prompt":"x","multimodal_data":["` + png + `"]}`,
		"magic unkeyed": `{"messages":[{"role":"user","content":[{"type":"x","blob":"` + png + `"}]}]}`,
		"image data":    `{"messages":[{"role":"user","content":"data:image/png;base64,` + png + `"}]}`,
	} {
		if out := redactBody(t, body); out != body {
			t.Errorf("%s was rewritten: %.150s", name, out)
		}
	}
}
