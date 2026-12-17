package scanner

import (
	"math/rand/v2"
	"strings"
	"testing"
)

const (
	hex40 = "9f2c4a7e1b8d3f6a0c5e9b2d7f4a1c8e3b6d0f5a"
	uuid4 = "7f3d9a2c-4b8e-41f6-9c0d-5a2e8b1f6c3d"
)

// The reviewer examples. Each input maps to the secret that must go.
var mustRedact = map[string]string{
	// Assignments, as on main.
	"SECRET_KEY=12345678":             "12345678",
	"TOKEN=correcthorse":              "correcthorse",
	"token: correcthorsebattery":      "correcthorsebattery",
	"x-auth-token: correcthorse":      "correcthorse",
	"MYSQL_PWD:\n  S3cretPassw0rd!":   "S3cretPassw0rd!",
	"password:\n  ab12":               "ab12",
	"token:\n  correcthorse":          "correcthorse",
	"DB_PASSWORD=${VAR:-hunter2secr}": "hunter2secr",
	"password=$ecretPa55hunter2":      "ecretPa55hunter2",
	"PGPASSWORD=s3cretpw psql mydb":   "s3cretpw",
	// Hex and UUID values near a key or a login.
	"session=" + hex40:                                        hex40,
	"session=" + uuid4:                                        uuid4,
	"session_id=" + hex40:                                     hex40,
	"sessionId: " + uuid4:                                     uuid4,
	"Cookie: id=" + hex40:                                     hex40,
	"cookie: a=1; request=" + hex40:                           hex40,
	"auth_request_id=" + hex40:                                hex40,
	`{"session":{"user":"bob","id":"` + hex40 + `"}}`:         hex40,
	"use " + hex40 + " to log in":                             hex40,
	"apiKey for this request " + uuid4:                        uuid4,
	"the build uses " + hex40:                                 hex40,
	"use qzkvbnwmxrtplhgfdsjcayue42 now":                      "qzkvbnwmxrtplhgfdsjcayue42",
	"use nLUSHkcygZgdcRntSNBQ now":                            "nLUSHkcygZgdcRntSNBQ",
	"use wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY now":        "bPxRfiCYEXAMPLEKEY",
	"postgres://admin:pa<ss>Zq8wXv2LmT@localhost:5432/app":    "Zq8wXv2LmT",
	"redis://longtoken99@host":                                "longtoken99",
	"https://bot:Zq8wXv2LmT@git.example.com/r.git":            "Zq8wXv2LmT",
	"https://bot:pa'ss)Zq8wXv2LmT@localhost:5432":             "Zq8wXv2LmT",
	"https://bot:pa?Zq8wXv2LmT@git.example.com/r.git":         "Zq8wXv2LmT",
	"https://ghp_Zq8wXv2LmT99aa@localhost/repository":         "Zq8wXv2LmT",
	"ORIGINS=http://a:3000;https://admin:s3cretpw@db.example": "s3cretpw",
	"GET https://h.example/v1?access_token=Zq8wXv2LmT99":      "Zq8wXv2LmT99",
	// BSN, IBAN and private keys.
	"BSN: 111222333":                         "111222333",
	"mijn burgerservicenummer is 111222333.": "111222333",
	"IBAN NL91 ABNA 0417 1643 00 please":     "0417 1643 00",
	"DE89 3704 0044 0532 0130 00":            "0532 0130 00",
	"-----BEGIN ENCRYPTED PRIVATE KEY-----\nMIIabc\n-----END ENCRYPTED PRIVATE KEY-----": "MIIabc",
	"-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n":                                "MIIEowIBAAKCAQEA",
	"-----BEGIN RSA PRIVATE KEY-----\r\nMIIEowIBAAKCAQEA\r\nkWx7Pq2\r\n":                 "kWx7Pq2",
	`KEY="-----BEGIN PRIVATE KEY-----\nMIIEowIBAAKCAQEA\nkWx7Pq2`:                        "kWx7Pq2",
}

// Inputs that must come out unchanged.
var mustKeep = []string{
	// Code, paths and identifiers.
	"open internal/proxy/proxy.go and /Users/dev/Projects/redactr-community/cmd/redactr/main.go",
	"commit " + hex40 + " is the base",
	"HEAD is now at " + hex40,
	"request " + uuid4 + " failed in keyword search",
	`"sha": "` + hex40 + `"`,
	"func TestHandleBody_PreservesToolSchemas(t)",
	"internal/authentication/internationalization_helpers.go",
	"calculateMonthlySubscriptionPrice",
	// Rules that never ran on main.
	"the password is required",
	"The password is case-sensitive.",
	"see https://pkg.go.dev/regexp/syntax for details",
	// A port, path, query or template slot is not a URL password.
	"http://localhost:5173/@vite/client",
	"https://example.com:8080?from=@alice",
	"['http://localhost:5173','bob@x']",
	`"http://%s:%d/users/@me"`,
	`f"http://{host}:{port}/users/@me"`,
	"`http://localhost:${this.port}/@vite/client`",
	"git+ssh://git@build/x/y.git",
	"`Get \"http://user:***@dummy.faketld/\": dummy impl`",
	// Invalid BSN, and code that only quotes a key header.
	"BSN: 111222334",
	"// -----BEGIN PRIVATE KEY-----\n\treturn parseKey(s)\n",
	"session expired yesterday",
}

func TestReviewerExamples(t *testing.T) {
	s := New()
	for in, secret := range mustRedact {
		if out, _, _ := s.Redact(in); strings.Contains(out, secret) {
			t.Errorf("leaked: %q -> %q", in, out)
		}
	}
	for _, in := range mustKeep {
		if out, _, _ := s.Redact(in); out != in {
			t.Errorf("rewritten: %q -> %q", in, out)
		}
	}
}

func TestKeyedValues(t *testing.T) {
	s := New()
	// The keyword rules of main: of a value with spaces, only the first word.
	for value, end := range map[string]int{"correcthorse": 12, "correct horse battery": 7} {
		if sp := s.SpansKeyed("password", value); len(sp) != 1 || sp[0].End != end {
			t.Errorf("SpansKeyed(password, %q) = %v", value, sp)
		}
	}
	for key, value := range map[string]string{
		"pwd": "/Users/alex/code/app", "max_tokens": "128000", "token_type": "Bearer", "password": "${DB_PASSWORD}",
	} {
		if sp := s.SpansKeyed(key, value); len(sp) != 0 {
			t.Errorf("SpansKeyed(%q, %q) = %v", key, value, sp)
		}
	}
}

// Random letters and digits must not pass as code.
func TestRandomTokensAreNotCode(t *testing.T) {
	const letters = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
	const maxSkipped = 40 // of 20,000
	for _, alphabet := range []string{letters, letters[:26] + "0123456789"} {
		for _, n := range []int{20, 32} {
			r := rand.New(rand.NewPCG(1, 2))
			skipped, all, b := 0, 0, make([]byte, n)
			for all < 20000 {
				for i := range b {
					b[i] = alphabet[r.IntN(len(alphabet))]
				}
				if isHighEntropy(b) {
					all++
					if looksLikeCode(string(b), 0, n) {
						skipped++
					}
				}
			}
			if skipped > maxSkipped {
				t.Errorf("%d: %d of %d skipped", n, skipped, all)
			}
		}
	}
}

// A password built of words and a number is not code; a path or a name is.
func TestWordBuiltPasswords(t *testing.T) {
	s := New()
	for _, pw := range []string{"Correct-Horse-Battery-Staple-42", "Summer-Holiday-Paris-2024", "Summer_Holiday_Paris_2024"} {
		for _, text := range []string{pw, `{"db_pass": "` + pw + `"}`} {
			if got, _, _ := s.Redact(text); strings.Contains(got, pw) {
				t.Errorf("not redacted: %q -> %q", text, got)
			}
		}
	}
	for _, id := range []string{"internal/scanner/entropy_test.go", "getUserAccountSettingsManager", "X-Content-Type-Options-Header"} {
		if got, _, _ := s.Redact("see " + id + " now"); !strings.Contains(got, id) {
			t.Errorf("redacted: %q -> %q", id, got)
		}
	}
}

// A digit run then a delimiter that is not / ? # is password text unless it is
// a port followed by a path or host.
func TestURLPasswordDelimiters(t *testing.T) {
	s := New()
	for in, secret := range map[string]string{
		"http://admin:2024,secret@localhost:8080/x": "2024,secret",
		"http://admin:7777;Sup3r@internal-db/x":     "7777;Sup3r",
		"http://default:1234)abcd@cache:6379":       "1234)abcd",
		"http://u:8080|Passw0rd@host/x":             "8080|Passw0rd",
		"http://u:99999,abc@host/x":                 "99999,abc",
	} {
		if out, _, _ := s.Redact(in); strings.Contains(out, secret) {
			t.Errorf("leaked: %q -> %q", in, out)
		}
	}
}
