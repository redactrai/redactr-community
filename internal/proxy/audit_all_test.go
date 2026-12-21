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
	raw := append([]byte("%PDF-1.7\n%\xe2\xe3\xcf\xd3\nmail alice@example.com\n%%EOF\n"), bytes.Repeat([]byte{0}, 3000)...)
	if !validMedia(raw, false) {
		t.Fatal("PDF with padding must be valid")
	}
	body := `{"messages":[{"role":"user","content":[{"type":"document","source":{"type":"base64","media_type":"application/pdf","data":"` +
		base64.StdEncoding.EncodeToString(raw) + `"}}]}]}`
	if out := redactBody(t, body); out != body {
		t.Errorf("padded PDF was rewritten")
	}
}
