package proxy

import (
	"bytes"
	"encoding/base64"
	"mime/multipart"
	"net/http"
	"strings"
	"testing"

	"github.com/redactrai/redactr-community/internal/scanner"
)

// A real container is media whatever the label says: curl -d @img.png sends a
// form-urlencoded label, and a scan would corrupt the file.
func TestRealMediaUnderTextLabels(t *testing.T) {
	h := newBodyHandler(scanner.New())
	for name, raw := range realMediaFixtures() {
		raw = finishFixture(name, raw)
		for _, ct := range []string{"text/plain", "application/json", "application/x-www-form-urlencoded", ""} {
			out, n, _ := h.inspect(http.Header{"Content-Type": {ct}}, raw)
			if n != 0 || !bytes.Equal(out, raw) {
				t.Errorf("%s under %q changed: n=%d", name, ct, n)
			}
		}
		// A part with a transfer encoding and a text label.
		var buf bytes.Buffer
		mw := multipart.NewWriter(&buf)
		w, _ := mw.CreatePart(map[string][]string{"Content-Type": {"text/plain"}, "Content-Transfer-Encoding": {"base64"}})
		w.Write([]byte(base64.StdEncoding.EncodeToString(raw)))
		mw.Close()
		mh := http.Header{"Content-Type": {"multipart/form-data; boundary=" + mw.Boundary()}}
		if mout, mn, _ := h.inspect(mh, buf.Bytes()); mn != 0 || !bytes.Equal(mout, buf.Bytes()) {
			t.Errorf("%s in text/plain base64 part changed: n=%d", name, mn)
		}
	}
}

// UTF-8 text that starts with a magic is text: high bytes are not binary.
func TestUTF8TextWithMagicIsScanned(t *testing.T) {
	h := newBodyHandler(scanner.New())
	tail := " tag notes für Müller, mail alice.smith@example.com key AKIAIOSFODNN7EXAMPLE"
	for _, magic := range []string{"ID3", "%PDF-1.4", "OggS", "GIF89a", "fLaC", "GIF8"} {
		raw := []byte(magic + tail)
		if !fakeMediaText(raw) {
			t.Errorf("%s: not seen as text", magic)
		}
		out, n, _ := h.inspect(http.Header{"Content-Type": {"application/octet-stream"}}, raw)
		if n == 0 || strings.Contains(string(out), "AKIAIOSFODNN7EXAMPLE") {
			t.Errorf("%s: not scanned: n=%d", magic, n)
		}
	}
}

// An all-ASCII structurally valid PDF is real: it is not fake text.
func TestASCIIValidPDFIsNotFake(t *testing.T) {
	raw := []byte("%PDF-1.4\n1 0 obj << /Title (mail alice@example.com) >> endobj\ntrailer << >>\n%%EOF\n")
	if !validMedia(raw, false) || fakeMediaText(raw) {
		t.Fatal("valid ASCII PDF must be media, not fake text")
	}
	h := newBodyHandler(scanner.New())
	out, n, _ := h.inspect(http.Header{"Content-Type": {"application/octet-stream"}}, raw)
	if n != 0 || !bytes.Equal(out, raw) {
		t.Errorf("ASCII PDF changed: n=%d", n)
	}
}

// Trailing padding after %%EOF is common: the tail window is wide.
func TestPDFWithPaddingAfterEOF(t *testing.T) {
	raw := append([]byte("%PDF-1.7\n%\xe2\xe3\xcf\xd3\nmail alice@example.com\n1 0 obj << >> endobj\ntrailer << >>\n%%EOF\n"), bytes.Repeat([]byte{0}, 3000)...)
	if !validMedia(raw, false) {
		t.Fatal("PDF with padding must be valid")
	}
	body := `{"messages":[{"role":"user","content":[{"type":"document","source":{"type":"base64","media_type":"application/pdf","data":"` +
		base64.StdEncoding.EncodeToString(raw) + `"}}]}]}`
	if out := redactBody(t, body); out != body {
		t.Errorf("padded PDF was rewritten")
	}
}

// The OpenAI top-level "user" holds an end-user id: an id-shaped value passes,
// an email or a credential in its place is still redacted.
func TestOpenAIUserIDPasses(t *testing.T) {
	const id = "f3Kq9zR2pX7wL4mN8vC1bH6tY0sD5gJ2aE4uI9o"
	in := `{"model":"x","user":"` + id + `","messages":[{"role":"user","content":"hi"}]}`
	if out := redactBody(t, in); out != in {
		t.Errorf("id was rewritten: %s", out)
	}
	for _, secret := range []string{"leak@example.com", "AKIAIOSFODNN7EXAMPLE"} {
		out := redactBody(t, `{"model":"x","user":"`+secret+`","messages":[]}`)
		if strings.Contains(out, secret) {
			t.Errorf("%s leaked: %s", secret, out)
		}
	}
}

// A bare query token has no "=": it is a value with an empty key.
func TestScanQueryBareToken(t *testing.T) {
	h := newBodyHandler(scanner.New())
	req, _ := http.NewRequest("GET", "https://api.example.com/v1/x?AKIAIOSFODNN7EXAMPLE&a=b", nil)
	if n := h.scanRequestMeta(req); n == 0 || strings.Contains(req.URL.RawQuery, "AKIAIOSFODNN7EXAMPLE") {
		t.Errorf("bare token kept: n=%d %s", n, req.URL.RawQuery)
	}
	if !strings.Contains(req.URL.RawQuery, "a=b") {
		t.Errorf("other pair changed: %s", req.URL.RawQuery)
	}
}
