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
		"file_uri":          {part(`{"fileData":{"fileUri":"https://u:` + pw + `@host.example/f"}}`), pw},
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

// Ciphertext and signatures of the provider return to it byte for byte: no rule
// runs on them.
func TestHandleBody_OpaqueFields(t *testing.T) {
	const blob = "EpYBCkYIAxgCKkBnR3vQ9xT2mLq8ZsW4yHc7NfJd1PaUoVb5KeXi6gT0rM+AKz/w"
	for _, name := range []string{"encrypted_stdout", "encrypted_content", "encrypted_index", "encrypted_new", "signature", "thoughtSignature", "thought_signature", "reasoning_opaque"} {
		body := `{"messages":[{"role":"user","content":[{"type":"x","` + name + `":"` + blob + `"}]}]}`
		for _, value := range []string{blob, "AKIAIOSFODNN7EXAMPLE", "password=hunter2hunter2"} {
			in := strings.Replace(body, blob, value, 1)
			if out := redactBody(t, in); out != in {
				t.Errorf("%s was rewritten: %s", name, out)
			}
		}
	}
}

// Truncated arguments are not JSON: the whole string is scanned.
func TestHandleBody_TruncatedArguments(t *testing.T) {
	const key = "AKIAIOSFODNN7EXAMPLE"
	for _, args := range []string{`{}{\"k\":\"` + key, `{\"a\":1} [\"` + key + `\"`} {
		body := `{"messages":[{"role":"assistant","content":[{"type":"function","arguments":"` + args + `"}]}]}`
		if out := redactBody(t, body); strings.Contains(out, key) {
			t.Errorf("leaked: %s", out)
		}
	}
}

// A binary hint does not hide a value that is not an encoded payload.
func TestHandleBody_DataMustBeBase64(t *testing.T) {
	const key = "AKIAIOSFODNN7EXAMPLE" // only letters and digits
	blob := strings.Repeat("iVBORw0KGgoAAAANSUhEUg", 4)
	for name, part := range map[string]string{
		"mimeType":  `{"inlineData":{"mimeType":"text/plain","data":"@@"}}`,
		"mime_type": `{"inline_data":{"mime_type":"text/plain","data":"@@"}}`,
		"format":    `{"type":"input_audio","input_audio":{"format":"wav","data":"@@"}}`,
		"base64":    `{"type":"document","source":{"type":"base64","data":"@@"}}`,
		"result":    `{"type":"image_generation_call","result":"@@"}`,
	} {
		body := `{"messages":[{"role":"user","content":[` + part + `]}]}`
		for _, secret := range []string{key, "my key is " + key, strings.Repeat("A", 70) + " " + key} {
			if out := redactBody(t, strings.Replace(body, "@@", secret, 1)); strings.Contains(out, key) {
				t.Errorf("%s: leaked: %s", name, out)
			}
		}
		for _, payload := range []string{blob, strings.Repeat("_9j_4AAQSkZJRgAB", 20)} {
			in := strings.Replace(body, "@@", payload, 1)
			if out := redactBody(t, in); out != in {
				t.Errorf("%s: payload was rewritten: %s", name, out)
			}
		}
	}
}

// Random base64 holds runs that look like keys. A rewrite breaks the media.
func TestHandleBody_PayloadIsNeverRewritten(t *testing.T) {
	data := "iVBORw0KGgoAAAA" + strings.Repeat("A", 49) + "AIza" + strings.Repeat("b", 35) + "AAA"
	body := `{"messages":[{"role":"user","content":[{"inlineData":{"mimeType":"image/png","data":"` + data + `"}}]}]}`
	if out := redactBody(t, body); out != body {
		t.Errorf("payload was rewritten: %s", out)
	}
}

// A fetchable URL keeps its query: a signed URL breaks if one parameter changes.
func TestHandleBody_SignedURLsKeepQuery(t *testing.T) {
	const pw = "Zq8wXv2LmT"
	for _, u := range []string{
		"https://b.s3.amazonaws.com/a.png?X-Amz-Signature=0123abcd4567ef89&X-Amz-Credential=x",
		"https://acct.blob.core.windows.net/c/a.png?sv=2022&sig=Zq8wXv2LmTq8ZsW4yHc7NfJd1PaUo%3D",
		"https://host.example/f?access_token=" + pw,
		"https://host.example/f?token=" + pw,
	} {
		in := `{"messages":[{"role":"user","content":[{"type":"image_url","image_url":{"url":"` + u + `"}}]}]}`
		if out := redactBody(t, in); out != in {
			t.Errorf("rewritten: %s", out)
		}
	}
	in := `{"messages":[{"role":"user","content":[{"type":"image_url","image_url":{"url":"https://u:` + pw + `@h.example/a.png?sig=abc"}}]}]}`
	if out := redactBody(t, in); strings.Contains(out, pw) || !strings.Contains(out, "?sig=abc") {
		t.Errorf("userinfo password: %s", out)
	}
}

// A later "@" in the path, query or fragment must not hide the userinfo password.
func TestHandleBody_UserinfoWithLaterAt(t *testing.T) {
	const pw = "Zq8wXv2LmT"
	for _, u := range []string{
		"https://u:" + pw + "@h.com/avatars/@bob/a.png",
		"https://u:" + pw + "@h.com/a.png?owner=bob@corp.com",
		"https://user:" + pw + "@registry.example.com/@scope/pkg/-/pkg.tgz",
		"postgres://u:" + pw + "@h/db",
	} {
		in := `{"messages":[{"role":"user","content":[{"type":"image_url","image_url":{"url":"` + u + `"}}]}]}`
		out := redactBody(t, in)
		if strings.Contains(out, pw) {
			t.Errorf("password kept: %s", out)
		}
		if i := strings.IndexAny(u[strings.Index(u, "@"):], "/"); i >= 0 {
			if tail := u[strings.Index(u, "@")+i:]; !strings.Contains(out, tail) {
				t.Errorf("path changed: %s", out)
			}
		}
	}
}
