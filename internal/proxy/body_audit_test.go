package proxy

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"hash/crc32"
	"image"
	"image/color"
	"image/gif"
	"image/jpeg"
	"image/png"
	"strings"
	"testing"
)

const auditKey = "AKIAIOSFODNN7EXAMPLE"

// F3: members outside the old fixed list must be scanned.
func TestAudit_F3_UnscannedMembers(t *testing.T) {
	cases := map[string]string{
		"tools.description":      `{"model":"x","messages":[],"tools":[{"name":"t","description":"use key ` + auditKey + `","input_schema":{"type":"object"}}]}`,
		"metadata.user_id":       `{"model":"x","messages":[],"metadata":{"user_id":"` + auditKey + `"}}`,
		"stop_sequences":         `{"model":"x","messages":[],"stop_sequences":["` + auditKey + `"]}`,
		"user":                   `{"model":"x","messages":[],"user":"bob@example.com"}`,
		"tool_use.name":          `{"messages":[{"role":"assistant","content":[{"type":"tool_use","id":"1","name":"` + auditKey + `","input":{}}]}]}`,
		"text with name key":     `{"messages":[{"role":"user","content":[{"type":"text","text":"hi","name":"` + auditKey + `"}]}]}`,
		"openai tools fn":        `{"messages":[],"tools":[{"type":"function","function":{"name":"f","description":"` + auditKey + `"}}]}`,
		"top-level other":        `{"model":"x","extra_body":{"note":"` + auditKey + `"},"messages":[]}`,
		"messages[].other":       `{"messages":[{"role":"user","content":"hi","metadata":"` + auditKey + `"}]}`,
		"role field":             `{"messages":[{"role":"` + auditKey + `","content":"hi"}]}`,
		"gemini tools":           `{"contents":[],"tools":[{"functionDeclarations":[{"name":"f","description":"` + auditKey + `"}]}]}`,
		"openai response_format": `{"input":"hi","response_format":{"type":"json_schema","json_schema":{"name":"n","description":"` + auditKey + `"}}}`,
	}
	for name, body := range cases {
		out := redactBody(t, body)
		if strings.Contains(out, auditKey) || strings.Contains(out, "bob@example.com") {
			t.Errorf("%s: leaked: %s", name, out)
		}
	}
}

// F3 false-positive guard: a realistic request with a long tool schema keeps
// every byte, and control members (model, ids) stay unscanned.
func TestAudit_F3_RealisticRequestUnchanged(t *testing.T) {
	props := make([]string, 0, 60)
	for i := 0; i < 60; i++ {
		props = append(props, `"param_`+string(rune('a'+i%26))+strings.Repeat("x", i%7)+`":{"type":"string","description":"The value of the setting. Use ISO 3166 codes such as US-CA, or a path like /var/lib/app/config.d/`+strings.Repeat("segment", i%4+1)+`.","pattern":"^[A-Za-z0-9_-]{8,64}$","enum":["alpha-beta-gamma","delta","claude-sonnet-4-5-20250929"],"format":"uri","default":"https://api.example.com/v1/items?units=metric&page=2"}`)
	}
	body := `{"model":"claude-sonnet-4-5-20250929","max_tokens":1024,"anthropic_version":"2023-06-01","service_tier":"auto",` +
		`"metadata":{"flag":"on"},"tool_choice":{"type":"tool","name":"search_items"},` +
		`"thinking":{"type":"enabled","budget_tokens":2048},` +
		`"tools":[{"name":"search_items","description":"Search the catalog. Returns up to 50 items. See https://docs.example.com/api/search#filters for the filter syntax.",` +
		`"input_schema":{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"object","properties":{` + strings.Join(props, ",") + `},"required":["param_a"]},"cache_control":{"type":"ephemeral"}}],` +
		`"messages":[{"role":"user","name":"alice","content":"find items"},{"role":"assistant","content":[{"type":"tool_use","id":"toolu_01A09q90qw90lq917835lq9","name":"search_items","input":{"q":"x"}}]}]}`
	if out := redactBody(t, body); out != body {
		t.Errorf("realistic request was rewritten:\n%s", out)
	}
}

// F4: the proxy and Go's JSON decoder must agree on duplicate keys, or scan.
func TestAudit_F4_DuplicateKeys(t *testing.T) {
	for name, body := range map[string]string{
		"thinking then text": `{"messages":[{"role":"user","content":[{"type":"thinking","type":"text","text":"` + auditKey + `"}]}]}`,
		"text then thinking": `{"messages":[{"role":"user","content":[{"type":"text","type":"thinking","text":"` + auditKey + `"}]}]}`,
		"dup messages":       `{"messages":[{"role":"user","content":"` + auditKey + `"}],"messages":[{"role":"user","content":"ok"}]}`,
		"dup input_ type":    `{"input":[{"type":"input_text","type":"x","text":"` + auditKey + `"}]}`,
	} {
		if out := redactBody(t, body); strings.Contains(out, auditKey) {
			t.Errorf("%s: leaked: %s", name, out)
		}
	}
}

func testImages(t *testing.T) map[string][]byte {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, 40, 40))
	for x := 0; x < 40; x++ {
		for y := 0; y < 40; y++ {
			img.Set(x, y, color.RGBA{uint8(x * 6), uint8(y * 6), uint8(x * y), 255})
		}
	}
	var p, j, g bytes.Buffer
	if err := png.Encode(&p, img); err != nil {
		t.Fatal(err)
	}
	if err := jpeg.Encode(&j, img, nil); err != nil {
		t.Fatal(err)
	}
	if err := gif.Encode(&g, img, nil); err != nil {
		t.Fatal(err)
	}
	return map[string][]byte{"image/png": p.Bytes(), "image/jpeg": j.Bytes(), "image/gif": g.Bytes()}
}

// F5: real media stays opaque, fake media is scanned.
func TestAudit_F5_RealMediaStaysOpaque(t *testing.T) {
	for mime, raw := range testImages(t) {
		b64 := base64.StdEncoding.EncodeToString(raw)
		for name, body := range map[string]string{
			"declared": `{"messages":[{"role":"user","content":[{"type":"image","source":{"type":"base64","media_type":"` + mime + `","data":"` + b64 + `"}}]}]}`,
			"content":  `{"messages":[{"role":"user","content":"` + b64 + `"}]}`,
			"dataurl":  `{"messages":[{"role":"user","content":[{"type":"image_url","image_url":{"url":"data:` + mime + `;base64,` + b64 + `"}}]}]}`,
		} {
			if out := redactBody(t, body); out != body {
				t.Errorf("%s %s: real media was rewritten", mime, name)
			}
		}
	}
}

func TestAudit_F5_FakeMediaIsScanned(t *testing.T) {
	sec := strings.Repeat("config AWS key "+auditKey+"\n", 20)
	enc := func(b []byte) string { return base64.StdEncoding.EncodeToString(b) }
	text := enc([]byte(sec))
	pngPrefix := enc(append([]byte("\x89PNG\r\n\x1a\n"), sec...))
	pngTail := enc(append(append([]byte{}, testImages(t)["image/png"]...), sec...))
	jpgPrefix := enc(append([]byte("\xff\xd8\xff\xe0"), sec...))
	for name, body := range map[string]string{
		"declared png, text":    `{"messages":[{"role":"user","content":[{"type":"image","source":{"type":"base64","media_type":"image/png","data":"` + text + `"}}]}]}`,
		"png magic + text":      `{"messages":[{"role":"user","content":"` + pngPrefix + `"}]}`,
		"png magic + text decl": `{"messages":[{"role":"user","content":[{"type":"image","source":{"type":"base64","media_type":"image/png","data":"` + pngPrefix + `"}}]}]}`,
		"jpeg magic + text":     `{"messages":[{"role":"user","content":"` + jpgPrefix + `"}]}`,
		"png then text tail":    `{"messages":[{"role":"user","content":"` + pngTail + `"}]}`,
		"data url, text":        `{"messages":[{"role":"user","content":[{"type":"image_url","image_url":{"url":"data:image/png;base64,` + text + `"}}]}]}`,
		"input_audio, text":     `{"messages":[{"role":"user","content":[{"type":"input_audio","input_audio":{"format":"wav","data":"` + text + `"}}]}]}`,
	} {
		out := redactBody(t, body)
		if out == body {
			t.Errorf("%s: fake media was not scanned (body unchanged)", name)
		}
	}
}

// makePNG builds a valid PNG (signature, IHDR, one private chunk, IEND, all with
// correct CRCs). The private chunk holds a leading pad byte and then extra, so
// that extra starts on a base64 character boundary in the encoded file.
func makePNG(extra []byte) []byte {
	chunk := func(typ string, data []byte) []byte {
		b := make([]byte, 4, 12+len(data))
		binary.BigEndian.PutUint32(b, uint32(len(data)))
		b = append(b, typ...)
		b = append(b, data...)
		return binary.BigEndian.AppendUint32(b, crc32.ChecksumIEEE(b[4:]))
	}
	ihdr := []byte{0, 0, 0, 1, 0, 0, 0, 1, 8, 0, 0, 0, 0}
	out := []byte("\x89PNG\r\n\x1a\n")
	out = append(out, chunk("IHDR", ihdr)...)
	out = append(out, chunk("prVt", append([]byte{0}, extra...))...)
	return append(out, chunk("IEND", nil)...)
}

// pngWithRun returns a valid base64 PNG whose text contains run verbatim. run
// must be valid base64 without padding and a multiple of 4 characters long.
func pngWithRun(t *testing.T, run string) string {
	t.Helper()
	raw, err := base64.StdEncoding.DecodeString(run)
	if err != nil {
		t.Fatal(err)
	}
	s := base64.StdEncoding.EncodeToString(makePNG(raw))
	if !strings.Contains(s, run) {
		t.Fatalf("run is not aligned in %s", s)
	}
	return s
}

// realJPEG returns a valid base64 JPEG.
func realJPEG(t *testing.T) string {
	t.Helper()
	return base64.StdEncoding.EncodeToString(testImages(t)["image/jpeg"])
}
