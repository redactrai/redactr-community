package proxy

import (
	"strings"
	"testing"
)

// An exempt member name does not hide a credential or free text.
func TestHandleBody_ExemptNamesDoNotHideSecrets(t *testing.T) {
	const pw, key = "Zq8wXv2LmT", "AKIAIOSFODNN7EXAMPLE"
	part := func(p string) string { return `{"messages":[{"role":"user","content":[` + p + `]}]}` }
	for name, c := range map[string]struct{ body, secret string }{
		"source url":        {part(`{"type":"document","source":{"type":"url","url":"https://u:` + pw + `@host.example/a"}}`), pw},
		"image_url string":  {part(`{"type":"input_image","image_url":"https://u:` + pw + `@host.example/a.png"}`), pw},
		"image_url object":  {part(`{"type":"image_url","image_url":{"url":"https://u:` + pw + `@host.example/a.png"}}`), pw},
		"file_uri":          {part(`{"fileData":{"fileUri":"https://host.example/f?access_token=` + pw + `"}}`), pw},
		"string parameters": {part(`{"type":"x","parameters":"the key is ` + key + `"}`), key},
		"string schema":     {part(`{"type":"x","schema":"the key is ` + key + `"}`), key},
		"text format":       {part(`{"type":"x","format":"the key is ` + key + `"}`), key},
		"token format":      {part(`{"type":"x","format":"` + key + `"}`), key},
	} {
		if out := redactBody(t, c.body); strings.Contains(out, c.secret) {
			t.Errorf("%s: leaked: %s", name, out)
		}
	}
}
