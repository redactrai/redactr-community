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
		"DB_PASSWORD=${hunter2 secret}x",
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
	for _, secret := range []string{"9f86d081884c7d659a2feaa0c55ad015a3bf4f1b", "3f8b2c1d-9a7e-4d52-b6c0-e1f4a5987b2d"} {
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
