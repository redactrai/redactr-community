package scanner

import (
	"strings"
	"testing"
)

// Only a bare reference is no secret. A literal inside one is.
func TestReferencesDoNotHideLiterals(t *testing.T) {
	s := New()
	for _, in := range []string{
		"DB_PASSWORD=${VAR:-hunter2secret}", "password=${DB_PASSWORD-hunter2secret}",
		"password: ${X:=hunter2secret}", "API_TOKEN=${X:-${Y:-hunter2secret}}",
		"DB_PASSWORD=$(hunter2secret)", "password=${X}hunter2secret",
		"DB_PASSWORD=${hunter2 secret}x", "password=$ecretPa55hunter2", "password=$hunter2secret",
	} {
		if out, _, _ := s.Redact(in); strings.Contains(out, "hunter2") {
			t.Errorf("leaked: %q -> %q", in, out)
		}
	}
	for _, in := range []string{
		"DB_PASSWORD=${DB_PASSWORD}", "password: ${{ secrets.DB_PASSWORD }}", "password=${{secrets.PW}};",
		"DB_PASSWORD=$(DB_PASSWORD)", "password=$(cat /run/secrets/pw)", "DB_PASSWORD=${DB_PASSWORD:-}",
		"DB_PASSWORD=${A:-$B}", "DB_PASSWORD=${A:-${B}}", "DB_PASSWORD=${A:?must be set}",
		"SECRET_PATH=${HOME}/secrets/app", "DB_PASSWORD=${USER}:${PASS}",
	} {
		if out, _, _ := s.Redact(in); out != in {
			t.Errorf("reference rewritten: %q -> %q", in, out)
		}
	}
}

// A session or cookie value is a credential, whatever its shape.
func TestSessionValuesAreRedacted(t *testing.T) {
	s := New()
	for _, secret := range []string{"9f86d081884c7d659a2feaa0c55ad015a3bf4f1b", "550e8400-e29b-41d4-a716-446655440000", "Ab12cd34Ef56"} {
		for _, prefix := range []string{
			"session=", "session: ", "session ", "session_id=", "sessionId: ", "SESSIONID=", `"session_id": "`,
			"Cookie: id=", "cookie: trace=", "Set-Cookie: request=", "sid=", "connect.sid=", "PHPSESSID=",
			"JSESSIONID=", "csrf_id=", "auth_session_id=",
		} {
			if out, _, _ := s.Redact(prefix + secret); strings.Contains(out, secret) {
				t.Errorf("leaked: %q", prefix+secret)
			}
		}
	}
}

// A working directory is no password, and a plain word is no token.
func TestPathsAndWordsAreNotSecrets(t *testing.T) {
	s := New()
	for key, value := range map[string]string{
		"pwd": "/Users/alex/code/app", "PWD": "/tmp", "OLDPWD": "/var/log", "cwd_pwd": "~/src/app",
		"token": "identifier", "Token": "string_literal", "TOKEN": "IDENTIFIER",
	} {
		if sp := s.SpansKeyed(key, value); len(sp) != 0 {
			t.Errorf("SpansKeyed(%q, %q) = %v", key, value, sp)
		}
		for _, in := range []string{key + "=" + value, `"` + key + `": "` + value + `"`} {
			if out, _, _ := s.Redact(in); out != in {
				t.Errorf("rewritten: %q -> %q", in, out)
			}
		}
	}
	for key, value := range map[string]string{
		"pwd": "hunter2secret", "db_pwd": "/Tr0ub4dor&3", "password": "/var/log/app",
		"token": "xkqzvbnmtrwp", "api_token": "correcthorse", "secret": "identifier",
	} {
		if sp := s.SpansKeyed(key, value); len(sp) == 0 {
			t.Errorf("SpansKeyed(%q, %q) leaked", key, value)
		}
	}
}

// A session key in tool data marks the whole value; code and names stay.
func TestSessionNames(t *testing.T) {
	s := New()
	for _, key := range []string{"session", "session_id", "sessionId", "sid", "connect.sid", "cookie", "csrfToken", "PHPSESSID"} {
		const value = "Ab12 cd34"
		if sp := s.SpansKeyed(key, value); len(sp) != 1 || sp[0].End-sp[0].Start != len(value) {
			t.Errorf("SpansKeyed(%q) = %v", key, sp)
		}
	}
	if sp := s.SpansKeyed("session", "main"); len(sp) != 0 {
		t.Errorf("a session name was redacted: %v", sp)
	}
	for _, in := range []string{
		"session = requests.Session()", "session = boto3.session.Session()", "session = self.session",
		"session_timeout=36000000", "the session expired yesterday", "inside=abc123def456",
		"session 2024-01-01-0900", "session=$SESSION_ID", "session: ${SESSION_ID}",
	} {
		if out, _, _ := s.Redact(in); out != in {
			t.Errorf("rewritten: %q -> %q", in, out)
		}
	}
}
