package proxy

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"fmt"
	"strings"
	"testing"
	"time"
)

// Only a whole-string base64 that validates as a known media format (or a declared type with no readable text run) is opaque.
// Member names and media types decide nothing.
func TestHandleBody_OpaqueMediaTable(t *testing.T) {
	b64 := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	png := func(n int) string {
		return base64.StdEncoding.EncodeToString(makePNG([]byte(strings.Repeat("\x00\xff\xfe\x01bin", n))))
	}
	der := b64("\x30\x82\x04\xa4" + strings.Repeat("\x02\x01\x00\x9a\xb3\xc4\xd5\x11\x77", 150))
	hex := strings.Repeat("9f2c4e7a1b8d3056", 75)
	csv := b64("user,password\nbob,Zq8wXv2LmT9k\nkey,AKIAIOSFODNN7EXAMPLE\n")
	pad := func() string {
		b := make([]byte, 600)
		x := uint32(12345)
		for i := range b {
			x = x*1664525 + 1013904223
			b[i] = byte(x >> 24)
		}
		return string(b)
	}()
	mp3 := b64("\xff\xf3\x90\x64" + pad) // 24 kHz MPEG-2 layer III, no ID3
	ole := b64("\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + pad)
	var gz, zp bytes.Buffer
	w := gzip.NewWriter(&gz)
	w.Write([]byte(strings.Repeat(".env: AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\n", 20)))
	w.Close()
	zw := zip.NewWriter(&zp)
	f, _ := zw.Create("secrets.txt")
	f.Write([]byte(strings.Repeat("password=Zq8wXv2LmT9kPb4N\n", 30)))
	zw.Close()
	tgz, zipb := base64.StdEncoding.EncodeToString(gz.Bytes()), base64.StdEncoding.EncodeToString(zp.Bytes())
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
		"mp3 no id3 declared":   {msg(`[{"inlineData":{"mimeType":"audio/mpeg","data":"` + mp3 + `"}}]`), true},
		"mp3 no id3 undeclared": {use(`{"blob":"` + mp3 + `"}`), false},
		"ole doc magic":         {use(`{"blob":"` + ole + `"}`), true},
		"ole data url":          {msg(`"data:application/msword;base64,` + ole + `"`), true},
		"zip declared docx":     {msg(`[{"inlineData":{"mimeType":"application/vnd.openxmlformats-officedocument.wordprocessingml.document","data":"` + zipb + strings.Repeat("AAAA", 70) + `"}}]`), true},
		"png declared only":     {msg(`[{"inlineData":{"mimeType":"image/png","data":"` + b64(pad+pad) + `"}}]`), true},
		"tar gz base64":         {msg(`[{"type":"tool_result","content":"` + tgz + `"}]`), false},
		"tar gz under data":     {use(`{"data":"` + tgz + `"}`), false},
		"zip undeclared":        {use(`{"data":"` + zipb + `"}`), false},
		"zip text declared":     {msg(`[{"inlineData":{"mimeType":"text/csv","data":"` + zipb + `"}}]`), false},
		"hex declared png":      {msg(`[{"inlineData":{"mimeType":"text/plain","data":"` + hex + `"}}]`), false},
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

// Provider pointers are ids: no rule runs on them. A bare MPEG sync is no proof of media.
func TestHandleBody_PointersAndSyncTokens(t *testing.T) {
	ptr := `{"messages":[{"role":"user","content":{"content_type":"multimodal_text","parts":[{"content_type":"image_asset_pointer","asset_pointer":"file-service://file-Zq8wXv2LmT9kPb4NcR7sYd1H","size_bytes":1}]}}]}`
	if out := redactBody(t, ptr); out != ptr {
		t.Errorf("pointer was rewritten: %s", out)
	}
	tok := `{"messages":[{"role":"user","content":"__mainK9x2Lq8ZsW4yHc7NfJd1PaUoVb5KeXi6gT0rMzAq3Wd9Yh2"}]}`
	if out := redactBody(t, tok); out == tok {
		t.Errorf("sync-like token was not scanned")
	}
}

// A bare audio or image format names media, as in OpenAI input_audio.
func TestHandleBody_BareFormatDeclaresMedia(t *testing.T) {
	raw := make([]byte, 6000)
	x := uint32(99)
	for i := range raw {
		x = x*1664525 + 1013904223
		raw[i] = byte(x >> 24)
	}
	raw[0], raw[1] = 0xff, 0xfb
	data := base64.StdEncoding.EncodeToString(raw)
	for format, keep := range map[string]bool{"mp3": true, "wav": true, "png": true, "docx": true, "text": false, "json": false, "csv": false, "": false} {
		fmtMember := ""
		if format != "" {
			fmtMember = `"format":"` + format + `",`
		}
		body := `{"messages":[{"role":"user","content":[{"type":"input_audio","input_audio":{` + fmtMember + `"data":"` + data + `"}}]}]}`
		if out := redactBody(t, body); (out == body) != keep {
			t.Errorf("format %q: kept=%v, want %v", format, out == body, keep)
		}
	}
}

// An object with many string members is scanned in linear time.
func TestHandleBody_ManyMembersIsFast(t *testing.T) {
	var b strings.Builder
	b.WriteString(`{"messages":[{"role":"user","content":[{"type":"tool_use","input":{`)
	for i := 0; i < 30000; i++ {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, `"k%d":"v%d"`, i, i)
	}
	b.WriteString(`,"key":"AKIAIOSFODNN7EXAMPLE"}}]}]}`)
	start := time.Now()
	out := redactBody(t, b.String())
	if d := time.Since(start); d > manyMembersBound {
		t.Errorf("took %v", d)
	}
	if strings.Contains(out, "AKIAIOSFODNN7EXAMPLE") || !strings.Contains(out, `"k29999":"v29999"`) {
		t.Errorf("result changed")
	}
}
