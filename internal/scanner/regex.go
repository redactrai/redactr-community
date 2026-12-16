package scanner

import (
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
)

// PatternDef pairs a human-readable label with a regex pattern string.
type PatternDef struct {
	Name    string
	Pattern string
	// Accept, if set, returns how many leading bytes of the match are sensitive
	// (0 rejects the match). Go's regexp has no lookahead, so checks live here.
	Accept func(string) int
	// Literal, if set, is text that every match contains. A text without it is
	// not searched. A rule that ignores case must not use letters here.
	Literal string
	// Skip, if set, rejects a match by the text before the value (the key name).
	Skip func(key, value string) bool
	// Keyed marks a rule that needs a keyword before the value.
	Keyed bool
	// Credential marks a rule that is precise enough for provider fields such as
	// URLs, where the other rules would rewrite ordinary values.
	Credential bool
}

// A named group "v" in a pattern limits the finding to the secret value, so the
// key name and the surrounding quotes survive redaction.
const valueGroup = "v"

// compiledPattern is a PatternDef with its regexp pre-compiled.
type compiledPattern struct {
	name   string
	re     *regexp.Regexp
	group  int
	accept func(string) int
	skip   func(key, value string) bool

	keyed, credential bool
	literal           string
}

// RegexScanner detects sensitive data using regex patterns and a heuristic Shannon-entropy
// pass (still no ML). Entropy findings that overlap a regex finding are suppressed to
// avoid double-reporting the same secret.
type RegexScanner struct {
	patterns []compiledPattern
}

// New returns a RegexScanner loaded with DefaultPatterns().
func New() *RegexScanner {
	defs := DefaultPatterns()
	var compiled []compiledPattern
	for _, p := range defs {
		// A rule that does not compile must fail loudly, never silently vanish.
		re := regexp.MustCompile(p.Pattern)
		group := re.SubexpIndex(valueGroup)
		if group < 0 {
			group = 0
		}
		compiled = append(compiled, compiledPattern{name: p.Name, re: re, group: group, accept: p.Accept, skip: p.Skip, keyed: p.Keyed, credential: p.Credential, literal: p.Literal})
	}
	return &RegexScanner{patterns: compiled}
}

// Parts of a PEM private key. A line break is real, or a literal \n as in env files.
const (
	keyHeader   = `-----BEGIN\s[A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----`
	keyHeaders  = `(?:Proc-Type|DEK-Info|Version|Comment|Charset|MessageID|Hash):`
	keyMetaLine = `\r?\n[ \t]*` + keyHeaders + `[^\r\n]*|(?:\\r)?\\n` + keyHeaders + `[^\\\r\n"]*`
	// Blank lines count only before more key data. A short base64 line must fill
	// its line, or "return x" would count as one.
	keyDataLine = `(?:\r?\n[ \t]*)+(?:[A-Za-z0-9+/=]{32,}|[A-Za-z0-9+/=]+(?:[ \t]*\r?$|["'` + "`" + `]))|(?:(?:\\r)?\\n)+[A-Za-z0-9+/=]+`
)

// What cannot be in a URL user name: the parts of a URL, and the delimiters
// around one in text and code.
const urlUserStop = `\s/:@"?#'(),<>\[\]` + "`"

// A URL password. It never holds "://", so it cannot reach into a later URL.
const urlPass = `(?:[^\s":]|:+(?:/:+)*(?:[^\s":/]|/[^\s":/]))*(?::+(?:/:+)*/?)?`

// Names whose value lets its holder in as a logged-in user.
// The name starts a word (not "assess" or "possession") or a camelCase part.
const sessionName = `(?:(?:\b|_)(?:php|j)?(?:sess(?:ion)?(?:[_-]?id)?|sid|cookie)|(?-i:Sess(?:ion)?(?:I[Dd])?|Cookie)|[cx]srf(?:[_-]?(?:id|token))?)`

// A curl user option, on the same command line or a continued one.
const curlUser = `\bcurl\b(?:\\\r?\n|[^\n|;&]|&[^&\n|;])*?\s(?:-[a-zA-Z]*u[ \t]*|--user[ \t=]+)`

// What a quoted value holds. noSpace is for keys that only contain a secret
// word, whose quoted values are often prose.
const (
	anyText = `\r\n`
	noSpace = `\s`
)

// quoted matches a value of at least n characters up to the same closing quote,
// with escapes. It starts and ends with no space, so that the text between two
// strings in code is not a value.
func quoted(stop string, n int) string {
	one := func(q string) string {
		edge := `(?:\\.|[^` + q + `\\\s])`
		return q + edge + `(?:\\.|[^` + q + `\\` + stop + `]){` + strconv.Itoa(n-2) + `,}` + edge + q
	}
	return one(`"`) + `|` + one(`'`)
}

// DefaultPatterns returns the ~30 built-in regex pattern definitions.
func DefaultPatterns() []PatternDef {
	return []PatternDef{
		{Name: "EMAIL", Pattern: `[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}`, Literal: "@"},

		// SSN: require separators (dashes or spaces) — bare 9-digit numbers cause massive FPs
		{Name: "SSN", Pattern: `\b\d{3}-\d{2}-\d{4}\b`},
		{Name: "SSN", Pattern: `\b\d{3}\s\d{2}\s\d{4}\b`},

		{Name: "CREDIT-CARD", Pattern: `\b\d{4}[\s\-]\d{4}[\s\-]\d{4}[\s\-]\d{4}\b`},

		// Phone: require parens, separators, or + prefix — bare digit runs match financial refs
		{Name: "PHONE", Pattern: `\(\d{3}\)[\s.\-]?\d{3}[\s.\-]?\d{4}`, Literal: "("},
		{Name: "PHONE", Pattern: `\b\d{3}[\-\.]\d{3}[\-\.]\d{4}\b`},
		{Name: "PHONE", Pattern: `\+\d{1,4}[\s\-.]?\(?\d{1,5}\)?[\s\-.]?\d{2,5}[\s\-.]?\d{2,5}[\s\-.]?\d{0,5}`, Literal: "+"},
		{Name: "PHONE", Pattern: `\b0\d{2,4}[\s.\-]\d{3,8}[\s.\-]?\d{0,6}\b`},
		{Name: "PHONE", Pattern: `\b00\d{2,4}[\s.\-]\d{2,5}[\s\-.]?\d{3,5}[\s\-.]?\d{0,5}\b`},

		{Name: "AWS-ACCESS-KEY", Pattern: `AKIA[0-9A-Z]{16}`, Credential: true, Literal: "AKIA"},
		{Name: "AWS-SECRET-KEY", Pattern: `(?i)aws_secret_access_key["']?\s*[=:]\s*["']?(?P<v>[A-Za-z0-9/+=]{40})`, Keyed: true, Credential: true},
		{Name: "GCP-API-KEY", Pattern: `AIza[0-9A-Za-z\-_]{35}`, Credential: true, Literal: "AIza"},
		// Any key type, BEGIN to END.
		{Name: "PRIVATE-KEY", Pattern: `(?s)` + keyHeader + `.*?-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----`, Credential: true, Literal: "-----BEGIN"},
		// A truncated block (no END line): only PEM header lines and base64 lines
		// belong to it, so code that merely quotes the header keeps its text.
		{Name: "PRIVATE-KEY", Pattern: `(?m)` + keyHeader + `(?:` + keyMetaLine + `)*(?:(?:` + keyDataLine + `)(?:` + keyMetaLine + `)*)+`, Accept: trimQuote, Credential: true, Literal: "-----BEGIN"},
		{Name: "JWT", Pattern: `eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_\-]+`, Credential: true, Literal: "eyJ"},
		// A database URL is redacted whole, but only when it holds a password.
		{Name: "CONNECTION-STRING", Pattern: `(?i)(?:mongodb|postgres(?:ql)?|mysql|rediss?|amqps?)(?:\+[a-z0-9_]+)?://[^` + urlUserStop + `]*:` + urlPass + `@[^\s"<>]+`, Accept: connectionString, Credential: true, Literal: "://"},
		// The password in the user info of a URL of any scheme.
		{Name: "URL-CREDENTIAL", Pattern: `(?i)[a-z][a-z0-9+.\-]*://[^` + urlUserStop + `]*:(?P<v>` + urlPass + `)@`, Accept: urlPassword, Credential: true, Literal: "@"},
		{Name: "URL-CREDENTIAL", Pattern: `(?i)https?://(?P<v>[^` + urlUserStop + `]{12,})@`, Credential: true, Literal: "@"},
		{Name: "URL-CREDENTIAL", Pattern: `(?i)[?&](?:access_token|refresh_token|token|api_?key|client_secret|secret|password|sig|signature)=(?P<v>[^&\s"'#]{8,})`, Credential: true, Literal: "="},
		{Name: "GENERIC-SECRET", Pattern: `(?i)(?:secret|token|api_key|apikey)["']?\s*[=:]\s*["']?(?P<v>[A-Za-z0-9/+=\-_]{8,})`, Accept: secretValue, Skip: notSecret, Keyed: true},
		{Name: "GENERIC-SECRET", Pattern: `(?i)(?:password|passwd|passphrase|pwd|_pass\b)["']?\s*[=:]\s*(?P<v>` + quoted(anyText, 4) + `|["']?[^\s'"]{4,})`, Accept: secretValue, Skip: notSecret, Keyed: true},
		// .env-style assignments where the KEY name signals a secret, including
		// prefixes/suffixes (DATABASE_PASSWORD, STRIPE_API_KEY, *_ACCESS_KEY,
		// CLIENT_SECRET, *_TOKEN). Redacts the whole KEY=value so the AI never
		// sees the value when a tool reads your .env/credentials files.
		{Name: "ENV-SECRET", Pattern: `(?i)\b\w*(?:secret|token|api[_-]?key|access[_-]?key|private[_-]?key|client[_-]?secret|passphrase|password|passwd|credential)s?\w*["']?\s*[=:]\s*(?P<v>` + quoted(noSpace, 6) + `|["']?[^\s'"]{6,})`, Accept: secretValue, Skip: notSecret, Keyed: true},
		// An unquoted password of several words on a dotenv line. Words with
		// "-", "." or "/" can be a command, so they end the rule.
		{Name: "GENERIC-SECRET", Pattern: `(?m)^[ \t]*(?:export[ \t]+)?[A-Z0-9_]*(?:PASSWORD|PASSWD|PASSPHRASE|_PASS)=(?P<v>[^\s'"#;&|<>$()]+(?: +[A-Za-z0-9!@%^*+]+)+)[ \t]*(?:#.*)?\r?$`, Accept: secretValue, Keyed: true, Literal: "PASS"},
		// netrc, on one line or several.
		{Name: "PASSWORD", Pattern: `(?m)(?:\bmachine\s+\S+|^[ \t]*default)(?:\s+(?:login|account)\s+\S+)*\s+password\s+(?P<v>\S+)`, Accept: secretValue, Literal: "password"},
		{Name: "PASSWORD", Pattern: curlUser + `"[^":\n]*:(?P<v>(?:\\.|[^"\\\n])+)"`, Accept: secretValue, Credential: true, Literal: "curl"},
		{Name: "PASSWORD", Pattern: curlUser + `'[^':\n]*:(?P<v>[^'\n]+)'`, Accept: secretValue, Credential: true, Literal: "curl"},
		{Name: "PASSWORD", Pattern: curlUser + `[^\s:'"]+:(?P<v>"(?:\\.|[^"\\\n])+"|'[^'\n]+'|[^\s'"]+)`, Accept: secretValue, Credential: true, Literal: "curl"},
		{Name: "SESSION", Pattern: `(?i)` + sessionName + `["']?\s*[=:]\s*["']?(?P<v>[^\s'",;&\[\]{}<>]{8,})`, Accept: sessionValue, Keyed: true},
		{Name: "IP-ADDRESS", Pattern: `\b(?:\d{1,3}\.){3}\d{1,3}\b`},
		// IPv6: full form only (8 groups) — shortened forms match random hex
		{Name: "IPV6-ADDRESS", Pattern: `\b[0-9a-fA-F]{1,4}(?::[0-9a-fA-F]{1,4}){7}\b`},
		{Name: "IPV6-ADDRESS", Pattern: `\b[0-9a-fA-F]{1,4}(?::[0-9a-fA-F]{1,4}){2,7}::[0-9a-fA-F:]*\b`},

		// Passport: require keyword context to avoid matching format codes
		{Name: "PASSPORT", Pattern: `(?i)(?:passport|travel\s+doc(?:ument)?)\s*(?:no|number|#|:)\s*[A-Z]{0,2}\d{6,9}\b`, Keyed: true},

		// Driver license: require keyword context — bare alpha+digit combos match currency amounts
		{Name: "DRIVER-LICENSE", Pattern: `(?i)(?:driver'?s?\s*(?:license|licence|lic)|DL|DMV)\s*(?:no|number|#|:)\s*[A-Z0-9][\-.]?[A-Z0-9]{5,12}\b`, Keyed: true},

		// IBAN: compact form, then the printed form in groups of four (checksum required).
		{Name: "IBAN", Pattern: `\b[A-Z]{2}\d{2}[A-Z0-9]{4}\d{7}[A-Z0-9]{0,16}\b`},
		{Name: "IBAN", Pattern: `\b[A-Z]{2}\d{2}(?: [A-Z0-9]{4}){2,7}(?: [A-Z0-9]{1,4})?`, Accept: groupedIBAN},

		// Dutch citizen service number: keyword context plus the 11-test.
		{Name: "BSN", Pattern: `(?i)\b(?:bsn|burgerservicenummer|sofi-?nummer)\b(?:\s+(?:is|number|nummer|nr\.?))?["']?\s*[:=#]?\s*["']?(?P<v>\d{4}[. ]?\d{2}[. ]?\d{3})\b`, Accept: validBSN, Keyed: true},

		// MAC address (colon, dash, or space separated)
		{Name: "MAC-ADDRESS", Pattern: `\b[0-9a-fA-F]{2}[:\-\s][0-9a-fA-F]{2}[:\-\s][0-9a-fA-F]{2}[:\-\s][0-9a-fA-F]{2}[:\-\s][0-9a-fA-F]{2}[:\-\s][0-9a-fA-F]{2}\b`},

		// IMEI: 15 digits with optional dash separators
		{Name: "IMEI", Pattern: `\b\d{2}-\d{6}-\d{6}-\d{1}\b`},

		// Credit card without separators: 13-19 digits (Visa starts 4, MC starts 5, Amex 34/37)
		{Name: "CREDIT-CARD", Pattern: `\b(?:4\d{12}(?:\d{3})?|5[1-5]\d{14}|3[47]\d{13}|6(?:011|5\d{2})\d{12})\b`},

		// Password: require non-common-word value after keyword
		{Name: "PASSWORD", Pattern: `(?i)\b(?:password|passwd|pwd|passcode|wachtwoord)\s+(?:is|was)\s+["']?(?P<v>[^\s,;"']{4,40})`, Accept: spokenPassword, Keyed: true},

		// Credit card expiration dates
		{Name: "CC-EXPIRY", Pattern: `\b(?:0[1-9]|1[0-2])\/(?:2[0-9]|3[0-9])\b`, Literal: "/"},

		// US bank routing / account numbers with keyword context
		{Name: "BANK-ACCOUNT", Pattern: `(?i)(?:account|acct|routing)\s*(?:no|number|num|#|:)\s*[A-Z]{0,4}\d{6,18}\b`, Keyed: true},

		// Insurance/health plan numbers with keyword context
		{Name: "INSURANCE-ID", Pattern: `(?i)(?:insurance|policy|health\s*plan|member)\s*(?:no|number|id|#|:)\s*[A-Z]{0,3}\d{6,12}\b`, Keyed: true},

		// Student/registration IDs with keyword context — require at least one digit in the value
		{Name: "REGISTRATION-ID", Pattern: `(?i)\b(?:student|registration|reg|enrollment)\s*(?:no|number|id|#|:)\s*[:#]?\s*(?P<v>[A-Z0-9\-]{5,15})\b`, Accept: hasDigit, Keyed: true},
	}
}

// match runs the selected regex rules over text.
func (s *RegexScanner) match(text string, use func(compiledPattern) bool) []Finding {
	var findings []Finding
	for _, p := range s.patterns {
		if !use(p) || !strings.Contains(text, p.literal) {
			continue
		}
		for _, idx := range p.re.FindAllStringSubmatchIndex(text, -1) {
			m := [2]int{idx[2*p.group], idx[2*p.group+1]}
			if m[0] < 0 {
				continue
			}
			// The quotes around a value stay; an unclosed one does too.
			if q := text[m[0]]; m[1]-m[0] > 1 && (q == '"' || q == '\'') {
				m[0]++
				if text[m[1]-1] == q {
					m[1]--
				}
			}
			if p.skip != nil && p.skip(text[idx[0]:m[0]], text[m[0]:m[1]]) {
				continue
			}
			if p.accept != nil {
				n := p.accept(text[m[0]:m[1]])
				if n == 0 {
					continue
				}
				m[1] = m[0] + n
			}
			findings = append(findings, Finding{
				Label:      p.name,
				Value:      text[m[0]:m[1]],
				Start:      m[0],
				End:        m[1],
				Confidence: 1.0,
			})
		}
	}
	return findings
}

// Scan detects all sensitive findings in text and returns a ScanResult.
// It runs all regex patterns first, then appends entropy findings that do not
// overlap any regex finding (byte ranges [Start,End) intersect).
func (s *RegexScanner) Scan(text string) (*ScanResult, error) {
	findings := s.match(text, func(compiledPattern) bool { return true })

	// Append entropy findings that do not overlap any regex finding. Entropy
	// tokens never overlap each other, so only the regex findings count.
	regexSpans := indexIntervals(findings)
	for _, ef := range entropyFindings(text) {
		if regexSpans.maxEnd(ef.End-1) <= ef.Start {
			findings = append(findings, ef)
		}
	}

	// A catch-all finding is dropped only when a specific one covers all of it,
	// so e.g. AWS_ACCESS_KEY_ID=AKIA... keeps the precise AWS-ACCESS-KEY label.
	// A wider catch-all stays: dropping it would leak the rest of the value.
	generic := map[string]bool{"ENV-SECRET": true, "GENERIC-SECRET": true}
	specific := indexIntervals(slices.DeleteFunc(slices.Clone(findings), func(f Finding) bool { return generic[f.Label] }))
	var kept []Finding
	for _, fd := range findings {
		if generic[fd.Label] && specific.maxEnd(fd.Start) >= fd.End {
			continue
		}
		kept = append(kept, fd)
	}

	return &ScanResult{Findings: kept}, nil
}

// intervals answers "how far does anything starting at or before x reach" in
// O(log n). Comparing every pair of findings is quadratic on large inputs.
type intervals struct {
	starts []int // sorted
	ends   []int // ends[i] is the largest End among starts[0..i]
}

func indexIntervals(findings []Finding) intervals {
	sel := make([][2]int, len(findings))
	for i, f := range findings {
		sel[i] = [2]int{f.Start, f.End}
	}
	slices.SortFunc(sel, func(a, b [2]int) int { return a[0] - b[0] })
	iv := intervals{starts: make([]int, len(sel)), ends: make([]int, len(sel))}
	reach := 0
	for i, s := range sel {
		reach = max(reach, s[1])
		iv.starts[i], iv.ends[i] = s[0], reach
	}
	return iv
}

// maxEnd returns the largest End of the intervals that start at or before x,
// or -1 if there is none.
func (iv intervals) maxEnd(x int) int {
	i := sort.SearchInts(iv.starts, x+1)
	if i == 0 {
		return -1
	}
	return iv.ends[i-1]
}
