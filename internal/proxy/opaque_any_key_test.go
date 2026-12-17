package proxy

import (
	"encoding/base64"
	"strings"
	"testing"
)

// Only a whole-string base64 that starts with media magic bytes is opaque.
// Member names and media types decide nothing.
func TestHandleBody_OpaqueMediaTable(t *testing.T) {
	b64 := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	png := func(n int) string { return b64("\x89PNG\r\n\x1a\n" + strings.Repeat("\x00\xff\xfe\x01bin", n)) }
	der := b64("\x30\x82\x04\xa4" + strings.Repeat("\x02\x01\x00\x9a\xb3\xc4\xd5\x11\x77", 150))
	hex := strings.Repeat("9f2c4e7a1b8d3056", 75)
	csv := b64("user,password\nbob,Zq8wXv2LmT9k\nkey,AKIAIOSFODNN7EXAMPLE\n")
	msg := func(content string) string { return `{"messages":[{"role":"user","content":` + content + `}]}` }
	use := func(in string) string { return msg(`[{"type":"tool_use","input":` + in + `}]`) }
	for name, c := range map[string]struct {
		body string
		keep bool
	}{
		"ollama 3KB image":      {`{"messages":[{"role":"user","content":"hi","images":["` + png(450) + `"]}]}`, true},
		"600 byte png":          {`{"messages":[{"role":"user","content":"hi","images":["` + png(100) + `"]}]}`, true},
		"multimodal_data":       {`{"prompt":"x","multimodal_data":["` + png(100) + `"]}`, true},
		"png under any key":     {use(`{"blob":"` + png(100) + `"}`), true},
		"png data url":          {msg(`"data:image/png;base64,` + png(100) + `"`), true},
		"png in image_url":      {msg(`[{"type":"image_url","image_url":{"url":"data:image/png;base64,` + png(100) + `"}}]`), true},
		"hex under data":        {use(`{"data":"` + hex + `"}`), false},
		"der under image":       {use(`{"image":"` + der + `"}`), false},
		"der under bytes":       {use(`{"bytes":"` + der + `"}`), false},
		"der private_key":       {use(`{"private_key":"` + der + `"}`), false},
		"hex pfx":               {use(`{"pfx":"` + hex + `"}`), false},
		"hex tool result":       {msg(`[{"type":"tool_result","content":"` + hex + `"}]`), false},
		"hex user text":         {msg(`"` + hex + `"`), false},
		"csv under inlineData":  {msg(`[{"inlineData":{"mimeType":"text/csv","data":"` + csv + `"}}]`), false},
		"text data url":         {msg(`"data:text/plain;base64,` + der + `"`), false},
		"json data url":         {msg(`"data:application/json;base64,` + der + `"`), false},
		"text url in image_url": {msg(`[{"type":"image_url","image_url":{"url":"data:text/plain;base64,` + csv + `"}}]`), false},
	} {
		out := redactBody(t, c.body)
		if c.keep && out != c.body {
			t.Errorf("%s was rewritten: %.200s", name, out)
		}
		if !c.keep && out == c.body {
			t.Errorf("%s was not scanned", name)
		}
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
		for _, name := range []string{"api_key", "secret", "key", "value", "token", "password", "content", "data", "bytes", "image"} {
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
