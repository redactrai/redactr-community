package scanner

import (
	"regexp"
	"strings"
	"testing"
)

func TestAllPatternsCompile(t *testing.T) {
	for _, p := range DefaultPatterns() {
		if _, err := regexp.Compile(p.Pattern); err != nil {
			t.Errorf("rule %s never runs: %v", p.Name, err)
		}
	}
}

func TestRedact_LeakCases(t *testing.T) {
	cases := []struct{ name, in, secret string }{
		{"postgresql scheme", "DATABASE_URL=postgresql://admin:Zq8wXv2LmT@db.internal:5432/app", "Zq8wXv2LmT"},
		{"mongodb srv", "uri mongodb+srv://admin:Zq8wXv2LmT@cluster0.example.net/db", "Zq8wXv2LmT"},
		{"json password", `{"password": "hunter2hunter2"}`, "hunter2hunter2"},
		{"DB_PASS", "DB_PASS=Zq8wXv2LmT", "Zq8wXv2LmT"},
		{"http userinfo", "git remote add o https://bot:Zq8wXv2LmT@git.example.com/r.git", "Zq8wXv2LmT"},
		{"url query token", "GET https://api.example.com/v1?access_token=Zq8wXv2LmT99 HTTP/1.1", "Zq8wXv2LmT99"},
		{"password prose", "the password is Zq8wXv2LmT for now", "Zq8wXv2LmT"},
		{"registration id", "student number: AB123456", "AB123456"},
		{"iban grouped", "IBAN NL91 ABNA 0417 1643 00 please", "0417 1643 00"},
		{"iban grouped german", "DE89 3704 0044 0532 0130 00", "0532 0130 00"},
		{"bsn", "BSN: 111222333", "111222333"},
		{"bsn dutch word", "mijn burgerservicenummer is 111222333.", "111222333"},
		{"encrypted private key", "-----BEGIN ENCRYPTED PRIVATE KEY-----\nMIIabc\n-----END ENCRYPTED PRIVATE KEY-----", "MIIabc"},
		{"truncated private key", "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n", "MIIEowIBAAKCAQEA"},
		{"aws secret with slashes, no keyword", "use wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY now", "bPxRfiCYEXAMPLEKEY"},
	}
	s := New()
	for _, c := range cases {
		out, _, err := s.Redact(c.in)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(out, c.secret) {
			t.Errorf("%s: leaked, out=%q", c.name, out)
		}
	}
}

func TestRedact_LeavesCodeAlone(t *testing.T) {
	s := New()
	for _, in := range []string{
		"open internal/proxy/proxy.go and /Users/dev/Projects/redactr-community/cmd/redactr/main.go",
		"commit 1777c39a0b1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e is the base",
		"request 550e8400-e29b-41d4-a716-446655440000 failed",
		"func TestHandleBody_PreservesToolSchemas(t *testing.T)",
		"the password is required",
		"BSN: 111222334",
		"see https://pkg.go.dev/regexp/syntax for details",
	} {
		out, _, err := s.Redact(in)
		if err != nil {
			t.Fatal(err)
		}
		if out != in {
			t.Errorf("false positive: %q -> %q", in, out)
		}
	}
}

func TestRedact_JSONStaysValidAndIsStable(t *testing.T) {
	s := New()
	out, _, _ := s.Redact(`{"password": "hunter2hunter2", "n": 1}`)
	if want := `{"password": "[REDACTED-GENERIC-SECRET]", "n": 1}`; out != want {
		t.Errorf("got  %s\nwant %s", out, want)
	}
	again, n, _ := s.Redact(out)
	if n != 0 || again != out {
		t.Errorf("second pass changed text: n=%d %s", n, again)
	}
}

// Code that only quotes a BEGIN header must not lose the text after it.
func TestRedact_QuotedKeyHeaderKeepsRest(t *testing.T) {
	s := New()
	for _, in := range []string{
		"const h = \"-----BEGIN RSA PRIVATE KEY-----\"\nfunc parse(s string) error {\n\treturn nil\n}",
		"if strings.HasPrefix(s, `-----BEGIN PRIVATE KEY-----`) {\n\treturn parseKey(s)\n}",
		"// -----BEGIN PRIVATE KEY-----\n\treturn parseKey(s)\n",
		`x := "-----BEGIN PRIVATE KEY-----\n" + body + footer`,
	} {
		out, _, err := s.Redact(in)
		if err != nil {
			t.Fatal(err)
		}
		for _, keep := range []string{"func parse", "return parseKey(s)", "+ body + footer"} {
			if strings.Contains(in, keep) && !strings.Contains(out, keep) {
				t.Errorf("%q was deleted: %q -> %q", keep, in, out)
			}
		}
	}
}

func TestRedact_TruncatedKeys(t *testing.T) {
	const body, tail = "MIIEowIBAAKCAQEA0Z3VS5JJcds3xfn", "kWx7Pq2"
	s := New()
	for name, in := range map[string]string{
		"lines":     "-----BEGIN RSA PRIVATE KEY-----\n" + body + "\n" + tail,
		"crlf":      "-----BEGIN RSA PRIVATE KEY-----\r\n" + body + "\r\n" + tail + "\r\n",
		"encrypted": "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,AB12\n\n" + body + "\n" + tail,
		"indented":  "  key: |\n    -----BEGIN PRIVATE KEY-----\n    " + body + "\n    " + tail + "\nnext: 1",
		"env":       `KEY="-----BEGIN PRIVATE KEY-----\n` + body + `\n` + tail,
	} {
		out, _, err := s.Redact(in)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(out, body) || strings.Contains(out, tail) {
			t.Errorf("%s: leaked: %q", name, out)
		}
	}
}

func TestRedact_HexAndUUIDKeys(t *testing.T) {
	const hex = "9f2c4a7e1b8d3f6a0c5e9b2d7f4a1c8e3b6d0f5a"
	const uuid = "7f3d9a2c-4b8e-41f6-9c0d-5a2e8b1f6c3d"
	s := New()
	for _, secret := range []string{hex, uuid} {
		for _, in := range []string{secret, "key: " + secret, "use " + secret + " to log in", "provider valid " + secret,
			"the commit is old.\n" + secret} {
			if out, _, _ := s.Redact(in); strings.Contains(out, secret) {
				t.Errorf("leaked: %q", out)
			}
		}
		for _, prefix := range []string{"commit ", "sha: ", "git rev ", "Merge: ", "HEAD is now at ", "parent ",
			"request ", "trace_id=", `"message_id": "`, "build ", `{"id":"`, "https://github.com/a/b/commit/"} {
			if out, _, _ := s.Redact(prefix + secret); out != prefix+secret {
				t.Errorf("identifier redacted: %q -> %q", prefix+secret, out)
			}
		}
	}
}

func TestRedact_RandomRunsAreNotWords(t *testing.T) {
	s := New()
	for _, secret := range []string{"qzkvbnwmxrtplhgfdsjcayue42", "whsec/qzkvbnwm/XRTPLHGFDSJC/ayue42"} {
		if out, _, _ := s.Redact("use " + secret + " now"); strings.Contains(out, secret) {
			t.Errorf("leaked: %q", out)
		}
	}
	for _, in := range []string{
		"src/pkg/httpClient/getElementById2.tsx",
		"/usr/local/lib/python3/dist-packages/strengths",
		"MAX_BUFFER_SIZE_IN_BYTES_V2",
		"DEFAULT_HTTPS_TIMEOUT_MS_2",
		"func TestParseHTTPResponseBodyV2(t)",
		"internal/authentication/internationalization_helpers.go",
	} {
		if out, _, _ := s.Redact(in); out != in {
			t.Errorf("false positive: %q -> %q", in, out)
		}
	}
}

func TestRedact_PasswordWithURLSpecialChars(t *testing.T) {
	s := New()
	for _, in := range []string{
		"postgres://admin:pa<ss>Zq8wXv2LmT@localhost:5432/app",
		"redis://:pa'ss/Zq8wXv2LmT@localhost:6379",
		"https://admin:pa<ss>Zq8wXv2LmT@git.example.com/r.git",
		"https://admin:Zq8wXv2LmT/ss@git.example.com/r.git",
		"https://admin:pa'ss@Zq8wXv2LmT@git.example.com/r.git",
	} {
		if out, _, _ := s.Redact(in); strings.Contains(out, "Zq8wXv2LmT") {
			t.Errorf("leaked: %q -> %q", in, out)
		}
	}
}

func TestRedact_DigitSecretsAndCounts(t *testing.T) {
	s := New()
	for in, secret := range map[string]string{
		"SECRET_KEY=12345678":           "12345678",
		"DJANGO_SECRET_KEY: 4815162342": "4815162342",
		"DB_PASSWORD=90210555":          "90210555",
	} {
		if out, _, _ := s.Redact(in); strings.Contains(out, secret) {
			t.Errorf("leaked: %q -> %q", in, out)
		}
	}
	for _, in := range []string{
		"max_tokens: 128000", "maxTokens: 128000", "input_tokens: 150000", "token_count=123456",
		"token_limit: 200000", "SECRET_SIZE=1048576", "password_len: 128000", "TOKEN_TTL=8640000",
		`"token_type": "Bearer_token"`,
	} {
		if out, _, _ := s.Redact(in); out != in {
			t.Errorf("false positive: %q -> %q", in, out)
		}
	}
}

// A port followed by a path that contains "@" is not user:password.
func TestRedact_PortAndAtPathIsNotCredential(t *testing.T) {
	s := New()
	in := "http://localhost:5173/@vite/client"
	if out, _, _ := s.Redact(in); out != in {
		t.Errorf("false positive: %q -> %q", in, out)
	}
	in = "https://bot:pa/ss9Qz@git.example.com/r.git"
	if out, _, _ := s.Redact(in); strings.Contains(out, "pa/ss9Qz") {
		t.Errorf("leaked: %q -> %q", in, out)
	}
}

// A key, token or secret on the line outweighs the word next to the ID.
func TestRedact_HexAndUUIDNearKeyWords(t *testing.T) {
	const hex = "9f2c4a7e1b8d3f6a0c5e9b2d7f4a1c8e3b6d0f5a"
	const uuid = "7f3d9a2c-4b8e-41f6-9c0d-5a2e8b1f6c3d"
	s := New()
	for _, secret := range []string{hex, uuid} {
		for _, in := range []string{
			"deploy key for the build: " + secret,
			"session key " + secret,
			"apiKey for this request " + secret,
			"TOKEN for session: " + secret,
			"secrets of build " + secret,
			"request " + secret + " is the token",
			// The identifier word must be next to the value.
			"the build uses " + secret,
			"session credential " + secret,
			"APIKey for request " + secret,
			"API_KEY for request " + secret,
			"accesstoken for request " + secret,
			"client_secret for request " + secret,
		} {
			if out, _, _ := s.Redact(in); strings.Contains(out, secret) {
				t.Errorf("leaked: %q -> %q", in, out)
			}
		}
		for _, in := range []string{
			"HEAD is now at " + secret,
			"request " + secret + " failed in keyword search",
			"trace_id=" + secret + " tokenizer timeout",
			"keyboard request " + secret,
			`"sha": "` + secret + `"`,
			"the api key is old.\ncommit " + secret,
		} {
			if out, _, _ := s.Redact(in); out != in {
				t.Errorf("identifier redacted: %q -> %q", in, out)
			}
		}
	}
}

// "?" and "#" end the host part of a URL, so they are not part of a user name.
func TestRedact_URLQueryIsNotUserinfo(t *testing.T) {
	s := New()
	for _, in := range []string{
		"https://example.com?from=@alice",
		"https://example.com#section-two@alice",
		"https://example.com:8080?from=@alice",
		"https://example.com:8080#from=@alice",
	} {
		if out, _, _ := s.Redact(in); out != in {
			t.Errorf("false positive: %q -> %q", in, out)
		}
	}
	for _, in := range []string{
		"https://bot:Zq8%3Fw%23Xv2LmT@git.example.com/r.git",
		"https://bot:pa?Zq8wXv2LmT@git.example.com/r.git",
		"https://bot:pa#Zq8wXv2LmT@git.example.com/r.git",
	} {
		if out, _, _ := s.Redact(in); strings.Contains(out, "Zq8wXv2LmT") || strings.Contains(out, "Xv2LmT") {
			t.Errorf("leaked: %q -> %q", in, out)
		}
	}
}

// A password never reaches into a later URL.
func TestRedact_URLPasswordStopsAtNextURL(t *testing.T) {
	s := New()
	for _, in := range []string{
		"http://localhost:3000,http://admin:s3cretpw@10.0.0.5",
		"ORIGINS=http://localhost:3000;https://admin:s3cretpw@db.example.com",
		"http://a:1,http://b:2,https://admin:s3cretpw@db.example.com",
		"https://admin:pa:/s3cretpw@git.example.com/r.git",
		"postgresql+psycopg2://admin:s3cretpw@db:5432/app",
		"mysql+pymysql://admin:s3cretpw@db/app",
		"url = mysql+mysqldb://admin:s3cretpw@db/app",
		"postgres+asyncpg://admin:s3cretpw@db/app",
	} {
		if out, _, _ := s.Redact(in); strings.Contains(out, "s3cretpw") {
			t.Errorf("leaked: %q -> %q", in, out)
		}
	}
	for _, in := range []string{
		"http://localhost:3000,http://localhost:5173/@vite/client",
		"http://localhost:3000,https://example.com?from=@alice",
		"pip install git+https://github.com/o/r.git",
		"the postgresql+psycopg2 and mysql+pymysql drivers",
	} {
		if out, _, _ := s.Redact(in); out != in {
			t.Errorf("false positive: %q -> %q", in, out)
		}
	}
}
