package scanner

import (
	"math/rand/v2"
	"strings"
	"testing"
)

// checkTables runs the two tables of one rule: the secret must go from every
// "redact" input, and every "keep" text must survive.
func checkTables(t *testing.T, redact, keep map[string]string) {
	t.Helper()
	s := New()
	for in, secret := range redact {
		if out, _, _ := s.Redact(in); strings.Contains(out, secret) {
			t.Errorf("leaked: %q -> %q", in, out)
		}
	}
	for in, want := range keep {
		if out, _, _ := s.Redact(in); !strings.Contains(out, want) {
			t.Errorf("rewritten: %q -> %q", in, out)
		}
	}
}

func same(in ...string) map[string]string {
	m := map[string]string{}
	for _, s := range in {
		m[s] = s
	}
	return m
}

// A word after "token" can be a password, in env, header and code style.
func TestTable_TokenWords(t *testing.T) {
	checkTables(t, map[string]string{
		"TOKEN=correcthorse":                "correcthorse",
		"token: correcthorsebattery":        "correcthorsebattery",
		"x-auth-token: correcthorse":        "correcthorse",
		"X-Token: CorrectHorse":             "CorrectHorse",
		`{"token": "correcthorse"}`:         "correcthorse",
		"export token=correct_horse_staple": "correct_horse_staple",
	}, same("max_tokens: 128000", "token_count=123456", `"token_type": "Bearer_token"`, "token: ${TOKEN}", "token: string"))
	if sp := New().SpansKeyed("token", "correcthorse"); len(sp) == 0 {
		t.Error("SpansKeyed(token) leaked")
	}
}

func TestTable_SessionValues(t *testing.T) {
	checkTables(t, map[string]string{
		"session=Ab12cd34Ef56":                            "Ab12cd34Ef56",
		"sid: 9f86d081884c7d659a2f":                       "9f86d081884c7d659a2f",
		"session_id=550e8400-e29b-41d4-a716-446655440000": "550e8400-e29b",
		"Cookie: id=9f86d081884c7d659a2f":                 "9f86d081884c7d659a2f",
		"JSESSIONID=Ab12cd34Ef56":                         "Ab12cd34Ef56",
		"PHPSESSID=Ab12cd34Ef56":                          "Ab12cd34Ef56",
		"my_session=Ab12cd34Ef56":                         "Ab12cd34Ef56",
		"authSessionId=Ab12cd34Ef56":                      "Ab12cd34Ef56",
		"sessionCookie: Ab12cd34Ef56":                     "Ab12cd34Ef56",
		"connect.sid=s%3AAb12cd34Ef56":                    "Ab12cd34Ef56",
	}, same(
		"session handler2Factory", "the session ISO-8601-format is used", "cookie RFC6265-compliant",
		"session user_1234_profile", "sid S-1-5-21-3623811015",
		"sid=user_profile_v2", "session: handler2Factory", "cookie: MyCookieOptionsV2",
		"assess=Ab12cd34", "possession: Ab12cd34", "ASSESS=Ab12cd34", "Possession=Ab12cd34",
		"session = self.session2", "session=$SESSION_ID",
	))
	s := New()
	for _, key := range []string{"assess", "possession", "Possession"} {
		if sp := s.SpansKeyed(key, "Ab12cd34"); len(sp) != 0 {
			t.Errorf("SpansKeyed(%q) = %v", key, sp)
		}
	}
}

// A URL password does not run past the delimiters around a URL.
func TestTable_URLDelimiters(t *testing.T) {
	keep := map[string]string{}
	for _, url := range []string{"http://localhost:5173", "http://[::1]:3000", "http://example.internal"} {
		for _, in := range []string{
			"['" + url + "','bob@example.com']", "(" + url + ")user@example.com", "<" + url + ">bob@example.com",
			"[" + url + "]bob@example.com", url + ",bob@example.com", url + "';x='@a",
		} {
			keep[in] = url
		}
	}
	keep["http://averylonghostname.example.com,bob@example.com"] = "http://averylonghostname.example.com"
	checkTables(t, map[string]string{
		"https://bot:Zq8wXv2LmT@git.example.com/r.git":    "Zq8wXv2LmT",
		"https://bot:pa'ss)Zq8wXv2LmT@localhost:5432":     "Zq8wXv2LmT",
		"https://bot:12ab,Zq8wXv2LmT@localhost:5432":      "Zq8wXv2LmT",
		"https://ghp_Zq8wXv2LmT99aa@localhost/repository": "Zq8wXv2LmT",
	}, keep)
}

// A commit ID stays unless the key directly before it, or a cookie header,
// names a login.
func TestTable_LoginBeforeID(t *testing.T) {
	const hex = "9f2c4a7e1b8d3f6a0c5e9b2d7f4a1c8e3b6d0f5a"
	redact := map[string]string{}
	for _, p := range []string{"session ", "session_id=", "auth: ", "sessionId: ", `"sid": "`, "Cookie: a=1; request=", "cookie: trace=", "auth_request_id="} {
		redact[p+hex] = hex
	}
	const uuid = "7f3d9a2c-4b8e-41f6-9c0d-5a2e8b1f6c3d"
	redact[`{"session": {"id": "`+uuid+`"}}`] = uuid
	redact[`{"session":{"user":"bob","id":"`+hex+`"}}`] = hex
	redact[`sessions[0].id = "`+uuid+`"`] = uuid
	keep := map[string]string{}
	for _, p := range []string{"auth: merge commit ", "fix session handling, commit ", "session expired for request ", "possession of commit ", "oauth commit "} {
		keep[p+hex] = hex
	}
	checkTables(t, redact, keep)
}

// Real identifiers are code; random letters are not.
func TestTable_WordStructure(t *testing.T) {
	checkTables(t, map[string]string{
		"use nLUSHkcygZgdcRntSNBQ now": "nLUSHkcygZgdcRntSNBQ",
		"use WtiioSBWYYZCZAmyaJlt now": "WtiioSBWYYZCZAmyaJlt",
		"use cqiFCJCMjyzbrkEMOZlt now": "cqiFCJCMjyzbrkEMOZlt",
	}, same(
		"func TestHandleBody_PreservesToolSchemas(t)", "AbstractSingletonProxyFactoryBean", "NewHTTPSConnectionPoolManager",
		"calculateMonthlySubscriptionPrice", "kubectlGetPodsAllNamespaces",
		"TestRunShellCommandKeepsArguments", "getElementsByTagNameNS", "strengthsAndWeaknesses",
		"ErrUnsupportedProtocolScheme", "hasAESGCMHardwareSupport", "cmdKtsIfcInitiatorAft",
		"gccgoCleanPkgpath", "CmdlinePkgLiteral", "internal/authentication/internationalization_helpers.go",
		"/usr/local/lib/python3/dist-packages/strengths",
	))
}

// maxSkipped bounds how many of 20,000 random tokens may pass as code.
const maxSkipped = 40

func TestRandomTokensAreNotCode(t *testing.T) {
	const lower, upper, digits = "abcdefghijklmnopqrstuvwxyz", "ABCDEFGHIJKLMNOPQRSTUVWXYZ", "0123456789"
	for name, alphabet := range map[string]string{
		"letters": lower + upper, "base62": lower + upper + digits, "lower": lower + digits,
	} {
		for _, n := range []int{20, 24, 32, 40} {
			r := rand.New(rand.NewPCG(1, 2))
			skipped, all := 0, 0
			b := make([]byte, n)
			for all < 20000 {
				for i := range b {
					b[i] = alphabet[r.IntN(len(alphabet))]
				}
				if !isHighEntropy(b) {
					continue
				}
				all++
				if looksLikeCode(string(b), 0, n) {
					skipped++
				}
			}
			t.Logf("%s %d: %d of %d skipped", name, n, skipped, all)
			if skipped > maxSkipped {
				t.Errorf("%s %d: %d of %d skipped, want at most %d", name, n, skipped, all, maxSkipped)
			}
		}
	}
}

func TestRandomSessionValuesAreRedacted(t *testing.T) {
	const hex, base62 = "0123456789abcdef", "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	for name, alphabet := range map[string]string{"hex": hex, "base62": base62} {
		for _, n := range []int{8, 16, 32} {
			r := rand.New(rand.NewPCG(1, 2))
			kept, all := 0, 0
			b := make([]byte, n)
			for all < 20000 {
				for i := range b {
					b[i] = alphabet[r.IntN(len(alphabet))]
				}
				if hasDigit(string(b)) == 0 {
					continue
				}
				all++
				if sessionValue(string(b)) == 0 {
					kept++
				}
			}
			if kept > maxSkipped {
				t.Errorf("%s %d: %d of %d not redacted", name, n, kept, all)
			}
		}
	}
}

func TestTable_URLUserinfo(t *testing.T) {
	checkTables(t, map[string]string{
		"redis://:Zq8wXv2L@h:6379":                    "Zq8wXv2L",
		"DSN=postgresql+asyncpg://u:Zq8wXv2L@db/app":  "Zq8wXv2L",
		"ftp://bob:Zq8wXv2L@files.example/x":          "Zq8wXv2L",
		"smtp://bob:Zq8wXv2L@mail:25":                 "Zq8wXv2L",
		"git+ssh://bot:Zq8wXv2L@git.example/r.git":    "Zq8wXv2L",
		"url = 'sftp://bob:pa<ss>Zq8wXv2L@h:22/path'": "Zq8wXv2L",
	}, same(
		`db := "postgres://localhost:5432/db"`,
		"postgres://user@h/db",
		`mongodb://host1:27017,host2:27017/db?replicaSet=rs0`,
		"redis://localhost:6379/0",
		`fmt.Sprintf("amqp://%s", host)`,
		"postgres://localhost:5432/db?owner=@me",
		"postgres://${DB_USER}:${DB_PASS}@db/app",
		"git+ssh://git@build/x/y.git",
		"ws://localhost:5173/@vite/client",
		`fmt.Sprintf("postgres://%s:%s@%s/%s", u, p, h, d)`,
		`f"postgresql://{user}:{pw}@{host}/db"`,
		`f"https://{user}:{self.pw}@{host}"`,
	))
}

func TestTable_QuotedPasswords(t *testing.T) {
	checkTables(t, map[string]string{
		`password = "correct horse battery"`:      "horse battery",
		`{"password": "ab\"cdZq8 efgh"}`:          "efgh",
		`DB_PASSWORD='it is "Zq8wXv" ok'`:         "Zq8wXv",
		`passwd: "it's-Zq8wXv2L"`:                 "Zq8wXv2L",
		`SECRET_KEY = "ab'cd$ef-Zq8wXv2L"`:        "Zq8wXv2L",
		`password="Zq8wXv2L`:                      "Zq8wXv2L",
		`password = "Zq8 wXv" # "note"`:           "wXv",
		`SSH_PASSPHRASE="correct horse battery"`:  "horse battery",
		`{"passphrase": "correct horse battery"}`: "horse battery",
	}, map[string]string{
		`"passwordHint": "Use at least 8 characters"`: "Use at least 8 characters",
		`"passphraseHint": "Use several words"`:       "Use several words",
		`placeholder="Enter your password"`:           "Enter your password",
		`password = "${DB_PASS}"`:                     "${DB_PASS}",
		`password: "$(cat /run/secrets/pw)"`:          "cat /run/secrets/pw",
		`password: "{{ vault_password }}"`:            "{{ vault_password }}",
		`password = ""`:                               `""`,
		`q := "password=" + password + "&user="`:      "+ password +",
		`log("password=", "missing")`:                 `", "missing")`,
		"DB_PASSWORD=abc12345 # rotate monthly":       "# rotate monthly",
		"DB_PASSWORD=abc12345 ./run.sh --verbose":     "./run.sh --verbose",
		// Shell, CI and Dockerfile lines: the command after a value stays.
		"PGPASSWORD=s3cretpw psql mydb":               "psql mydb",
		"  DB_PASSWORD=s3cretpw make test":            "make test",
		"export DB_PASSWORD=s3cretpw && psql mydb":    "&& psql mydb",
		"RUN MYSQL_PASSWORD=s3cretpw mysqladmin ping": "mysqladmin ping",
		"      DB_PASSWORD=s3cretpw pytest tests":     "pytest tests",
		"password = os.Getenv and more words":         "and more words",
	})
}

func TestTable_ChecksumShapes(t *testing.T) {
	const hex40 = "8f4b7f84864484a7bf31766abe9204da3cbe65b3"
	const hex64 = "9b2c28efb0f8b1a7c4a1f3e6d5c4b3a29180706f5e4d3c2b1a09f8e7d6c5b4a3"
	const b64 = "oqVuAfXRKap7fdgcCY5uykM6+R9GqQ8K/uxy9rx7HNQlGYl1kPzQho1wx4JwY8wC"
	keep := same(
		"golang.org/x/exp v0.0.0-20230713183714-613f0c0eb8a1 // indirect",
		"gopkg.in/x v1.2.4-0.20191109021931-daa7c04131f5+incompatible",
		"example.com/m v2.0.0-rc.1.0.20230713183714-613f0c0eb8a1",
		"FROM alpine@sha256:"+hex64,
		"      - uses: actions/checkout@"+hex40+" # v4",
		`<script integrity="sha384-`+b64+`" crossorigin>`,
		"integrity sha256-47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=",
	)
	checkTables(t, map[string]string{
		"value " + hex64:              hex64,
		"value " + hex40:              hex40,
		"user@" + hex40:               hex40,
		"sha384-" + b64 + "Ab1":       b64,
		"sha256-" + b64:               b64,
		"token=" + hex40 + " uses: x": hex40,
	}, keep)
}

func TestTable_NetrcAndCurl(t *testing.T) {
	checkTables(t, map[string]string{
		"machine api.example.com login bob password Zq8wXv2L": "Zq8wXv2L",
		"machine h\n  login bob\n  password Zq8wXv2L\n":       "Zq8wXv2L",
		"default login anonymous password Zq8wXv2L":           "Zq8wXv2L",
		"curl -u bob:Zq8wXv2L https://h":                      "Zq8wXv2L",
		"curl -sSubob:Zq8wXv2L https://h":                     "Zq8wXv2L",
		`curl --user "bob:pa ss Zq8wXv2L" https://h`:          "Zq8wXv2L",
		"curl --user='bob:Zq8wXv2L' https://h":                "Zq8wXv2L",
		`curl -u bob:"pa ss Zq8wXv2L" https://h`:              "Zq8wXv2L",
		"curl 'https://h?a=1&b=2' \\\n  -u bob:Zq8wXv2L":      "Zq8wXv2L",
	}, same(
		"the login form password reset flow",
		"by default login form password reset is on",
		"docker run -u 1000:1000 alpine",
		"curl -s https://h | xargs docker run -u 1000:1000",
		"curl -u bob https://h",
		"curl https://h && docker run -u 1000:1000 alpine",
		`curl -u "$USER:$PASS" https://h`,
		"curl -u bob:${TOKEN} https://h",
	))
}
