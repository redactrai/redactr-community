package proxy

import (
	"bytes"
	"net/http"
	"strings"
	"testing"

	"github.com/redactrai/redactr-community/internal/scanner"
)

// An object or array under a token-like member (format, detail, ...) is
// scanned for credentials, not skipped.
func TestTokenMembersScanObjects(t *testing.T) {
	h := newBodyHandler(scanner.New())
	for name, in := range map[string]string{
		"object": `{"messages":[{"role":"user","content":[{"type":"text","format":{"note":"key AKIAIOSFODNN7EXAMPLE"},"text":"hi"}]}]}`,
		"result": `{"messages":[{"role":"user","content":[{"type":"tool_result","content":[{"format":{"note":"key AKIAIOSFODNN7EXAMPLE"}}]}]}]}`,
		"array":  `{"messages":[{"role":"user","content":[{"type":"text","detail":["key AKIAIOSFODNN7EXAMPLE"],"text":"hi"}]}]}`,
	} {
		out, n, _ := h.inspect(http.Header{"Content-Type": {"application/json"}}, []byte(in))
		if n == 0 || strings.Contains(string(out), "AKIAIOSFODNN7EXAMPLE") {
			t.Errorf("%s: leaked or unchanged: n=%d %s", name, n, out)
		}
	}
	// Plain values stay untouched.
	in := `{"messages":[{"role":"user","content":[{"type":"text","format":{"kind":"png"},"text":"hi"}]}]}`
	out, n, _ := h.inspect(http.Header{"Content-Type": {"application/json"}}, []byte(in))
	if n != 0 || string(out) != in {
		t.Errorf("plain value changed: n=%d %s", n, out)
	}
}

func utf32bytes(s string, be, bom bool) []byte {
	var out []byte
	put := func(c rune) {
		b := []byte{byte(c), byte(c >> 8), byte(c >> 16), byte(c >> 24)}
		if be {
			b = []byte{b[3], b[2], b[1], b[0]}
		}
		out = append(out, b...)
	}
	if bom {
		put(0xFEFF)
	}
	for _, c := range s {
		put(c)
	}
	return out
}

func TestUTF32WithBOMIsDecoded(t *testing.T) {
	h := newBodyHandler(scanner.New())
	for _, be := range []bool{false, true} {
		raw := utf32bytes("key AKIAIOSFODNN7EXAMPLE", be, true)
		out, n, _ := h.inspect(http.Header{"Content-Type": {"text/plain"}}, raw)
		if n == 0 || bytes.Contains(out, utf32bytes("AKIAIOSFODNN7EXAMPLE", be, false)) {
			t.Errorf("be=%v: leaked: n=%d", be, n)
		}
		if !bytes.HasPrefix(out, utf32bytes("", be, true)) || len(out)%4 != 0 {
			t.Errorf("be=%v: output not UTF-32 with BOM: %q", be, out)
		}
	}
}

// NUL-spaced text with no BOM and no decoder is not stamped clean.
func TestNULTextWithoutDecoderIsNotClean(t *testing.T) {
	h := newBodyHandler(scanner.New())
	raw := utf32bytes("key AKIAIOSFODNN7EXAMPLE", false, false) // no BOM, no charset
	_, n, err := h.inspect(http.Header{"Content-Type": {"text/plain"}}, raw)
	if n == 0 && err == nil {
		t.Errorf("NUL-heavy text body would be stamped clean")
	}
}
