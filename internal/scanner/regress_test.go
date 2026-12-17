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

// False positives that a scan of real-looking files found.
func TestTable_CorpusFalsePositives(t *testing.T) {
	checkTables(t, nil, same(
		`S3 = "s3://my-bucket:v1/path@2024"`,
		":57A:SESS\n:59:2023-02-20",
		"<reg:ActivityData1>",
		"case \"pwd\", \"cwd_pwd\":\n\t\treturn x",
	))
}

// A password on the line after its key is redacted.
func TestTable_NextLinePassword(t *testing.T) {
	checkTables(t, map[string]string{
		"pwd:\n  S3cretPassw0rd!":         "S3cretPassw0rd!",
		"MYSQL_PWD:\n  S3cretPassw0rd!":   "S3cretPassw0rd!",
		"password:\n  ab12":               "ab12",
		"password:\r\n  ab12\r\n":         "ab12",
		"password =\n\n  \"ab12\",\n":     "ab12",
		"password:\n  dGVzdA==":           "dGVzdA==",
		"DB_PASSWORD=\nMYSQL_PWD=hunter2": "hunter2",
		"API_KEY=\nACCESS_KEY=Zq8wXv2LmT": "Zq8wXv2LmT",
		"token:\n  correcthorse":          "correcthorse",
		"client_secret:\n  Zq8wXv2LmT":    "Zq8wXv2LmT",
	}, same(
		"DB_PASSWORD=\nDB_HOST=db.internal",
		"GITHUB_TOKEN=\nLOG_LEVEL=info",
		"API_KEY=\nDB_HOST=db.internal",
		"MYSQL_PWD=\nDB_HOST=db.internal",
		"DB_PASSWORD=\r\nDB_HOST=db.internal\r\n",
		"password:\n  secretKeyRef:\n    name: db",
		"case \"pwd\":\n\t\treturn x",
	))
}

// A slot or variable in a URL template is not a secret.
func TestTable_URLTemplates(t *testing.T) {
	checkTables(t, map[string]string{
		"http://bot:Zq8wXv2L/mT@h/x":                       "Zq8wXv2L",
		"postgresql+asyncpg://{user}:Zq8wXv2LmT@{host}/db": "Zq8wXv2LmT",
		"postgres://%s:%s@h/db?password=Zq8wXv2LmT":        "Zq8wXv2LmT",
	}, same(
		`"http://%s:%d/users/@me" % (host, port)`,
		`f"http://{host}:{port}/users/@me"`,
		"`http://localhost:${this.port}/@vite/client`",
		`f"postgresql+asyncpg://{user}:{pw}@{host}/db"`,
		`"postgres://%s:%s@%s:%d/db"`,
		`"postgres://app:${DB_PASSWORD}@db/app"`,
	))
}

// "password is X" needs a digit or a symbol other than a hyphen in X.
func TestTable_SpokenPassword(t *testing.T) {
	checkTables(t, map[string]string{
		"the password is Zq8wXv2LmT":  "Zq8wXv2LmT",
		"the password is hunter!two.": "hunter!two",
	}, same(
		"The password is case-sensitive.",
		"The password is URL-encoded.",
		"The password is hard-coded",
		"The password is auto-generated.",
	))
}
