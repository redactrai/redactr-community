package proxy

import (
	"bytes"
	"net/http"
	"testing"

	"github.com/redactrai/redactr-community/internal/scanner"
)

// A binary body under a text-like label (curl -d @backup.tar.gz) must not be
// stamped clean: it is incomplete, and the bytes pass unchanged.
func TestBinaryUnderTextLabelsIsIncomplete(t *testing.T) {
	h := newBodyHandler(scanner.New())
	raw := []byte{0x1f, 0x8b, 0x00, 0xff, 0xfe, 0x80, 0x81, 0x00, 0x01, 0x02, 0x90, 0xc3, 0x28}
	for _, ct := range []string{
		"application/x-www-form-urlencoded", "text/plain", "text/csv", "application/xml",
		"application/yaml", "application/json", "application/x-ndjson", "",
	} {
		out, n, err := h.inspect(http.Header{"Content-Type": {ct}}, raw)
		if n != 0 || !bytes.Equal(out, raw) {
			t.Errorf("%q: body changed: n=%d", ct, n)
		}
		if err == nil {
			t.Errorf("%q: binary body reported complete (would be stamped clean)", ct)
		}
	}
}

// Invalid UTF-8 with no NUL under a text label is incomplete too, and a valid
// form body or JSON under a form label stays clean.
func TestInvalidUTF8NoNULUnderTextLabels(t *testing.T) {
	h := newBodyHandler(scanner.New())
	raw := []byte{0x80, 0x81, 0xfe, 0xff, 0x90, 0xc3, 0x28, 0x41}
	for _, ct := range []string{"application/x-www-form-urlencoded", "text/plain", "application/xml"} {
		out, n, err := h.inspect(http.Header{"Content-Type": {ct}}, raw)
		if n != 0 || !bytes.Equal(out, raw) || err == nil {
			t.Errorf("%q: n=%d err=%v same=%v", ct, n, err, bytes.Equal(out, raw))
		}
	}
	form := http.Header{"Content-Type": {"application/x-www-form-urlencoded"}}
	for _, ok := range []string{"a=1&b=hello%20world", `{"a":"b"}`} {
		if _, _, err := h.inspect(form, []byte(ok)); err != nil {
			t.Errorf("valid body %q reported incomplete: %v", ok, err)
		}
	}
}
