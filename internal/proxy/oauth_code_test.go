package proxy

import (
	"net/http"
	"strings"
	"testing"

	"github.com/redactrai/redactr-community/internal/scanner"
)

const oauthCode = "4/0AbCdEfGhIjKlMnOpQrStUvWxYz0123456789abcdefGHIJKLmnop"

func TestOAuthCodeUnchangedJSONAndForm(t *testing.T) {
	verifier := "dBjftJeZ4CVPmB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	for name, body := range map[string]string{
		"grant_type":   `{"grant_type":"authorization_code","code":"` + oauthCode + `"}`,
		"verifier":     `{"code":"` + oauthCode + `","code_verifier":"` + verifier + `"}`,
		"redirect_uri": `{"code":"` + oauthCode + `","redirect_uri":"http://localhost/cb"}`,
		"code_last":    `{"grant_type":"authorization_code","code_verifier":"` + verifier + `","code":"` + oauthCode + `"}`,
	} {
		if out := redactBody(t, body); out != body {
			t.Errorf("json %s rewritten: %s", name, out)
		}
	}
	h := newBodyHandler(scanner.New())
	form := http.Header{"Content-Type": {"application/x-www-form-urlencoded"}}
	fb := "code=" + oauthCode + "&grant_type=authorization_code"
	if out, n, _ := h.inspect(form, []byte(fb)); n != 0 || string(out) != fb {
		t.Errorf("form rewritten: n=%d %s", n, out)
	}
}

func TestOAuthCodeStillRedactsCredentials(t *testing.T) {
	h := newBodyHandler(scanner.New())
	body := `{"grant_type":"authorization_code","code":"AKIAIOSFODNN7EXAMPLE"}`
	if out := redactBody(t, body); strings.Contains(out, "AKIAIOSFODNN7EXAMPLE") {
		t.Errorf("json credential kept: %s", out)
	}
	form := http.Header{"Content-Type": {"application/x-www-form-urlencoded"}}
	out, n, _ := h.inspect(form, []byte("grant_type=authorization_code&code=AKIAIOSFODNN7EXAMPLE"))
	if n == 0 || strings.Contains(string(out), "AKIAIOSFODNN7EXAMPLE") {
		t.Errorf("form credential kept: n=%d %s", n, out)
	}
}

// Without an OAuth exchange, "code" is ordinary content and is scanned in full.
func TestCodeMemberWithoutOAuthIsScanned(t *testing.T) {
	body := `{"messages":[{"role":"user","content":"x"}],"code":"` + oauthCode + `"}`
	if out := redactBody(t, body); strings.Contains(out, oauthCode) {
		t.Errorf("plain code member kept: %s", out)
	}
	h := newBodyHandler(scanner.New())
	form := http.Header{"Content-Type": {"application/x-www-form-urlencoded"}}
	out, n, _ := h.inspect(form, []byte("code="+oauthCode))
	if n == 0 || strings.Contains(string(out), oauthCode) {
		t.Errorf("plain form code kept: n=%d %s", n, out)
	}
}

// code_challenge and state are public or opaque values; report the behaviour.
func TestOAuthChallengeAndState(t *testing.T) {
	ch := "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
	body := `{"grant_type":"authorization_code","code_challenge":"` + ch + `","state":"` + ch + `"}`
	if out := redactBody(t, body); out != body {
		t.Errorf("rewritten: %s", out)
	}
}

func TestOAuthChallengeAndStateForm(t *testing.T) {
	ch := "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
	h := newBodyHandler(scanner.New())
	form := http.Header{"Content-Type": {"application/x-www-form-urlencoded"}}
	fb := "grant_type=authorization_code&code_challenge=" + ch + "&state=" + ch
	if out, n, _ := h.inspect(form, []byte(fb)); n != 0 || string(out) != fb {
		t.Errorf("form rewritten: n=%d %s", n, out)
	}
}
