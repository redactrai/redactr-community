package proxy

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/redactrai/redactr-community/internal/scanner"
)

// Opaque ids and metadata must reach the provider unchanged.
func TestReview_IdsAndMetadataUnchanged(t *testing.T) {
	uid := "user_" + strings.Repeat("9f2c4e7a", 8) + "_account_5b1c0f7e-1d2a-4c3b-8e9f-0a1b2c3d4e5f_session_7a6b5c4d-3e2f-4a1b-9c8d-7e6f5a4b3c2d"
	for _, body := range []string{
		`{"model":"claude-sonnet-4-5-20250929","metadata":{"user_id":"` + uid + `"},"messages":[{"role":"user","content":"hi"}]}`,
		`{"assistant_id":"asst_Zq8wXv2LmT9kPd4Rt7Yb","thread_id":"thread_Zq8wXv2LmT9kPd4Rt7Yb","messages":[]}`,
		`{"custom_id":"req-Zq8wXv2LmT9kPd4Rt7Yb","body":{"model":"gpt-4o-2024-08-06","messages":[{"role":"user","content":"hi"}]}}`,
	} {
		if out := redactBody(t, body); out != body {
			t.Errorf("rewritten:\n in: %s\nout: %s", body, out)
		}
	}
}

// A credential in a tool definition is still redacted.
func TestReview_ToolCredentialRedacted(t *testing.T) {
	out := redactBody(t, `{"tools":[{"name":"x","description":"e.g. AKIAIOSFODNN7EXAMPLE"}],"messages":[]}`)
	if strings.Contains(out, "AKIAIOSFODNN7EXAMPLE") {
		t.Errorf("credential kept: %s", out)
	}
}

func TestReview_MultipartPartialFailureKeepsRedactions(t *testing.T) {
	h := newBodyHandler(scanner.New())
	body := "--b\r\nContent-Type: text/plain\r\n\r\nAKIAIOSFODNN7EXAMPLE\r\n" +
		"--b\r\nContent-Type: text/plain\r\nContent-Encoding: compress\r\n\r\nxx\r\n--b--\r\n"
	hdr := http.Header{"Content-Type": {"multipart/form-data; boundary=b"}}
	out, n, err := h.inspect(hdr, []byte(body))
	if n == 0 || err == nil {
		t.Fatalf("want redaction and an incomplete error, got n=%d err=%v", n, err)
	}
	if strings.Contains(string(out), "AKIAIOSFODNN7EXAMPLE") {
		t.Errorf("secret forwarded: %s", out)
	}
}

func TestReview_TransferEncodedPartDecodedAndRedacted(t *testing.T) {
	h := newBodyHandler(scanner.New())
	body := "--b\r\nContent-Type: text/plain\r\nContent-Transfer-Encoding: base64\r\n\r\nQUtJQUlPU0ZPRE5ON0VYQU1QTEU=\r\n--b--\r\n"
	hdr := http.Header{"Content-Type": {"multipart/form-data; boundary=b"}}
	out, n, err := h.inspect(hdr, []byte(body))
	if n == 0 || err != nil || strings.Contains(string(out), "QUtJQUlPU0ZPRE5ON0VYQU1QTEU=") {
		t.Errorf("n=%d err=%v %s", n, err, out)
	}
	if _, _, err := h.inspect(hdr, []byte(strings.Replace(body, "QUtJ", "!!!!", 1))); err == nil {
		t.Error("an undecodable part must be reported")
	}
}

func TestReview_MetadataPIIScannedIdsKept(t *testing.T) {
	out := redactBody(t, `{"metadata":{"customer":"jane.doe@corp-example.com","user_id":"user_9f2c4e7a1b8d3056_session_ab12"}}`)
	if strings.Contains(out, "jane.doe@corp-example.com") || !strings.Contains(out, "user_9f2c4e7a1b8d3056_session_ab12") {
		t.Errorf("out: %s", out)
	}
}

func TestReview_ReplacementCharsetRejected(t *testing.T) {
	h := newBodyHandler(scanner.New())
	for _, cs := range []string{"iso-2022-kr", "hz-gb-2312", "replacement"} {
		hdr := http.Header{"Content-Type": {"text/plain; charset=" + cs}}
		if _, _, err := h.inspect(hdr, []byte("password=hunter2hunter2 AKIAIOSFODNN7EXAMPLE")); err == nil {
			t.Errorf("charset %s: want an error, got none", cs)
		}
	}
}

func TestReview_TruncatedJSONWithHitIsIncomplete(t *testing.T) {
	h := newBodyHandler(scanner.New())
	hdr := http.Header{"Content-Type": {"application/json"}}
	out, n, err := h.inspect(hdr, []byte(`{"messages":[{"content":"AKIAIOSFODNN7EXAMPLE `))
	if n == 0 || err == nil || strings.Contains(string(out), "AKIAIOSFODNN7EXAMPLE") {
		t.Errorf("n=%d err=%v out=%s", n, err, out)
	}
}

func TestReview_SignedURLAndJWTHeadersUntouched(t *testing.T) {
	h := newBodyHandler(scanner.New())
	jwt := "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
	u, _ := url.Parse("https://x.example/AKIAIOSFODNN7EXAMPLE/o?X-Amz-Signature=abc&id_token=" + jwt)
	req := &http.Request{URL: u, Header: http.Header{
		"X-Amzn-Oidc-Data": {jwt}, "Authorization": {"Bearer " + jwt},
	}}
	want := u.String()
	if n := h.scanRequestMeta(req); n != 0 {
		t.Errorf("redactions: %d", n)
	}
	if u.String() != want || req.Header.Get("X-Amzn-Oidc-Data") != jwt || req.Header.Get("Authorization") != "Bearer "+jwt {
		t.Errorf("request changed: %s %v", u, req.Header)
	}
}

func TestReview_InvalidLegacyBytesStillRedacted(t *testing.T) {
	h := newBodyHandler(scanner.New())
	hdr := http.Header{"Content-Type": {"text/plain; charset=shift_jis"}}
	out, n, err := h.inspect(hdr, []byte("AKIAIOSFODNN7EXAMPLE \xff"))
	if n == 0 || err == nil || strings.Contains(string(out), "AKIAIOSFODNN7EXAMPLE") {
		t.Errorf("n=%d err=%v out=%q", n, err, out)
	}
}

func TestReview_MetadataKeywordKeyStillScanned(t *testing.T) {
	out := redactBody(t, `{"metadata":{"password":"correcthorse1"}}`)
	if strings.Contains(out, "correcthorse1") {
		t.Errorf("out: %s", out)
	}
}

func TestReview_OAuthAndOctetStream(t *testing.T) {
	tok := "sk-ant-ort01-Zq8wXv2LmT9kPd4Rt7YbHn3Js6Fc"
	body := `{"grant_type":"refresh_token","refresh_token":"` + tok + `","client_secret":"Zq8wXv2LmT9kPd4Rt7YbHn3J"}`
	if out := redactBody(t, body); out != body {
		t.Errorf("oauth body rewritten: %s", out)
	}
	h := newBodyHandler(scanner.New())
	form, n, err := h.inspect(http.Header{"Content-Type": {"application/x-www-form-urlencoded"}}, []byte("grant_type=refresh_token&refresh_token="+tok))
	if n != 0 || err != nil || !strings.Contains(string(form), tok) {
		t.Errorf("form: n=%d err=%v %s", n, err, form)
	}
	mp := "--b\r\nContent-Disposition: form-data; name=f; filename=.env\r\nContent-Type: application/octet-stream\r\n\r\nAWS=AKIAIOSFODNN7EXAMPLE\r\n--b--\r\n"
	out, n, err := h.inspect(http.Header{"Content-Type": {"multipart/form-data; boundary=b"}}, []byte(mp))
	if n == 0 || strings.Contains(string(out), "AKIAIOSFODNN7EXAMPLE") {
		t.Errorf("octet-stream text part: n=%d err=%v %s", n, err, out)
	}
}

func TestReview_UnlistedHostKeepsLoginBody(t *testing.T) {
	h := newBodyHandler(scanner.New())
	body := `{"username":"a","password":"hunter2hunter2"}`
	out, n, err := h.inspectJSON(http.Header{"Content-Type": {"application/json"}}, []byte(body))
	if err != nil || n != 0 || string(out) != body {
		t.Errorf("n=%d err=%v %s", n, err, out)
	}
}

func TestReview_ExemptsGlobTail(t *testing.T) {
	a := LoadAllowlist("/nonexistent")
	for _, p := range a.patterns {
		if strings.Contains(p, "bedrock-runtime.*") && !a.Exempts("amazonaws.com") {
			t.Errorf("pattern %s: NO_PROXY domain above the glob not recognised", p)
		}
	}
}

func TestReview_FormOAuthAndBadEscapes(t *testing.T) {
	h := newBodyHandler(scanner.New())
	jwt := "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
	form := http.Header{"Content-Type": {"application/x-www-form-urlencoded"}}
	for _, body := range []string{"assertion=" + jwt, "refresh_token=Zq8wXv2LmT9kPd4Rt7Yb%zz", "id_token=" + jwt} {
		if out, n, _ := h.inspect(form, []byte(body)); n != 0 || string(out) != body {
			t.Errorf("%q rewritten: %s", body, out)
		}
	}
	out, n, _ := h.inspect(form, []byte("password=hunter2hunter2%"))
	if n == 0 || strings.Contains(string(out), "hunter2hunter2") {
		t.Errorf("bad escape hides a keyed secret: n=%d %s", n, out)
	}
}

func TestReview_CamelCaseIdInMetadata(t *testing.T) {
	body := `{"metadata":{"requestId":"9f8a7b6c5d4e3f2a1b0c"}}`
	if out := redactBody(t, body); out != body {
		t.Errorf("rewritten: %s", out)
	}
}

func TestReview_FormFreeTextAndJSONAssertion(t *testing.T) {
	h := newBodyHandler(scanner.New())
	form := http.Header{"Content-Type": {"application/x-www-form-urlencoded"}}
	out, n, _ := h.inspect(form, []byte("deploy with AKIAIOSFODNN7EXAMPLE now"))
	if n == 0 || strings.Contains(string(out), "AKIAIOSFODNN7EXAMPLE") {
		t.Errorf("free text in a form: n=%d %s", n, out)
	}
	jwt := "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
	body := `{"assertion":"` + jwt + `","Refresh_Token":"Zq8wXv2LmT9kPd4Rt7Yb"}`
	if got := redactBody(t, body); got != body {
		t.Errorf("rewritten: %s", got)
	}
}

// Auth values for a tool server go through unchanged.
func TestReview_McpAuthTokenUnchanged(t *testing.T) {
	jwt := "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dBjftJeZ4CVPmB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	body := `{"mcp_servers":[{"type":"url","url":"https://mcp.example","authorization_token":"` + jwt + `"}],"messages":[]}`
	if out := redactBody(t, body); out != body {
		t.Errorf("auth token rewritten: %s", out)
	}
}

func TestReview_LoneWildcardMatchesNothing(t *testing.T) {
	a := &Allowlist{patterns: []string{"*"}}
	if a.Match("localhost:8080") {
		t.Error("a lone * must match nothing")
	}
}

// Text under a binary label is scanned.
func TestReview_TextUnderBinaryLabelScanned(t *testing.T) {
	h := newBodyHandler(scanner.New())
	body := "--b\r\nContent-Type: image/png\r\n\r\nAWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\r\n--b--\r\n"
	hdr := http.Header{"Content-Type": {"multipart/form-data; boundary=b"}}
	out, n, _ := h.inspect(hdr, []byte(body))
	if n == 0 || strings.Contains(string(out), "wJalrXUtnFEMI") {
		t.Errorf("secret under image/png label forwarded: n=%d %s", n, out)
	}
}

func TestReview_IdSuffixAndFileMembersUnchanged(t *testing.T) {
	body := `{"training_file":"file-AbC123xYz789QrStUvWx","conversation_id":"conv_Zq8wXv2LmT9kPd4Rt7Yb","fine_tuned_model":"ft:gpt-4o-mini:acme::AbC123xYz789","messages":[]}`
	if out := redactBody(t, body); out != body {
		t.Errorf("rewritten: %s", out)
	}
}

func TestReview_Utf8BOMJSONStillStructured(t *testing.T) {
	h := newBodyHandler(scanner.New())
	body := "\xef\xbb\xbf" + `{"model":"claude-sonnet-4-5-20250929","messages":[{"role":"user","content":"key AKIAIOSFODNN7EXAMPLE"}]}`
	hdr := http.Header{"Content-Type": {"application/json"}}
	out, n, err := h.inspect(hdr, []byte(body))
	if err != nil || n == 0 || !strings.HasPrefix(string(out), "\xef\xbb\xbf") || strings.Contains(string(out), "AKIAIOSFODNN7EXAMPLE") {
		t.Errorf("n=%d err=%v out=%q", n, err, out)
	}
}

func TestReview_ShortEncoderTagInVideoIsMedia(t *testing.T) {
	raw := append([]byte("\x00\x00\x00\x18ftypmp42\x00\x00\x00\x00mp42isom"), []byte(strings.Repeat("x264 - core 164 r3095 options: cabac=1 ref=3 ", 3))...)
	raw = append(raw, 0xff, 0x00, 0x81)
	if !validMedia(raw, true) {
		t.Error("an mp4 with a short encoder tag must stay media")
	}
}

func TestMultipartReaderErrorKeepsEarlierRedactions(t *testing.T) {
	h := newBodyHandler(scanner.New())
	hdr := http.Header{"Content-Type": {"multipart/form-data; boundary=b"}}
	first := "--b\r\nContent-Type: text/plain\r\n\r\nAKIAIOSFODNN7EXAMPLE\r\n"
	cases := map[string]string{
		"malformed header": "--b\r\nnot a header line\r\n\r\nxx\r\n--b--\r\n",
		"truncated part":   "--b\r\nContent-Type: text/plain\r\n\r\nxx",
	}
	for name, tail := range cases {
		out, n, err := h.inspect(hdr, []byte(first+tail))
		if n == 0 || err == nil {
			t.Fatalf("%s: want redaction and an error, got n=%d err=%v", name, n, err)
		}
		s := string(out)
		if strings.Contains(s, "AKIAIOSFODNN7EXAMPLE") {
			t.Errorf("%s: secret forwarded: %q", name, s)
		}
		if !strings.HasSuffix(s, "\r\n"+tail) {
			t.Errorf("%s: the failing tail must stay as sent: %q", name, s)
		}
		if !strings.HasPrefix(s, "--b\r\nContent-Type: text/plain\r\n\r\n") {
			t.Errorf("%s: structure changed: %q", name, s)
		}
	}
}

func TestMultipartReaderErrorInFirstPartPassesUnchanged(t *testing.T) {
	h := newBodyHandler(scanner.New())
	hdr := http.Header{"Content-Type": {"multipart/form-data; boundary=b"}}
	for _, body := range []string{
		"--b\r\nnot a header line\r\n\r\nxx\r\n--b--\r\n",
		"--b\r\nContent-Type: text/plain\r\n\r\nxx",
	} {
		out, n, err := h.inspect(hdr, []byte(body))
		if n != 0 || err == nil || string(out) != body {
			t.Errorf("n=%d err=%v out=%q", n, err, out)
		}
	}
}
