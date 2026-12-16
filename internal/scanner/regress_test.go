package scanner

import "testing"

func TestDatabaseURLIsRedactedWhole(t *testing.T) {
	for _, in := range []string{
		"postgres://admin@srv:pw@host",
		"redis://longtoken@host",
		"redis://Zq8wXv2LmT99aaBB@cache.example:6379",
	} {
		out, _, err := New().Redact(in)
		if err != nil || out != "[REDACTED-CONNECTION-STRING]" {
			t.Errorf("%q -> %q, %v", in, out, err)
		}
	}
}

// A quote that closes a string does not start a value.
func TestTable_ClosingQuoteIsNotAValue(t *testing.T) {
	checkTables(t, nil, same(
		`print("Enter password:", end="")`,
		`ask("Password:", default="x")`,
		`print("Token:", end="abcdef")`,
		`f("passphrase:", sep="abcdef")`,
		`log("api_key=", value="abcdefgh")`,
	))
}
