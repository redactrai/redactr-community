package proxy

import (
	"bytes"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/redactrai/redactr-community/internal/scanner"
)

func TestJSONUnderFormLabelStaysJSON(t *testing.T) {
	h := newBodyHandler(scanner.New())
	in := `{"messages":[{"role":"user","content":"a=b AKIAIOSFODNN7EXAMPLE"}]}`
	out, n, _ := h.inspect(http.Header{"Content-Type": {"application/x-www-form-urlencoded"}}, []byte(in))
	if n == 0 || !json.Valid(out) || strings.Contains(string(out), "AKIAIOSFODNN7EXAMPLE") || strings.Contains(string(out), "%") {
		t.Errorf("n=%d out=%s", n, out)
	}
}

func TestMultipartWithMalformedParamKeepsBoundary(t *testing.T) {
	h := newBodyHandler(scanner.New())
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	_ = mw.SetBoundary("abc")
	w, _ := mw.CreateFormField("note")
	w.Write([]byte("key AKIAIOSFODNN7EXAMPLE"))
	mw.Close()
	out, n, _ := h.inspect(http.Header{"Content-Type": {"multipart/form-data; boundary=abc; foo"}}, buf.Bytes())
	if n == 0 || strings.Contains(string(out), "AKIAIOSFODNN7EXAMPLE") {
		t.Errorf("n=%d out=%s", n, out)
	}
}

func TestSigV4OnlyOnAWSHosts(t *testing.T) {
	mk := func(raw string) *http.Request {
		u, _ := url.Parse(raw)
		r := &http.Request{Method: "POST", URL: u, Host: u.Host, Header: http.Header{}}
		r.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential=x, Signature=y")
		return r
	}
	for host, want := range map[string]bool{
		"https://bedrock-runtime.us-east-1.amazonaws.com/x":      true,
		"https://bedrock-agent-runtime.eu-west-1.amazonaws.com/": true,
		"https://bedrock-runtime-fips.us-east-1.amazonaws.com/":  true,
		"https://bedrock-runtime.us-east-1.amazonaws.com:443/x":  true,
		"https://amazonaws.com/x":                                true,
		"https://api.openai.com/x":                               false,
		"https://evilamazonaws.com/x":                            false,
		"https://amazonaws.com.evil.example/x":                   false,
	} {
		if got := sigV4Signed(mk(host)); got != want {
			t.Errorf("%s: got %v want %v", host, got, want)
		}
	}
	// The Host header must not switch inspection off.
	r := mk("https://api.openai.com/x")
	r.Host = "bedrock-runtime.us-east-1.amazonaws.com"
	if sigV4Signed(r) {
		t.Error("spoofed Host header skipped inspection")
	}
}
