package scanner

import (
	"regexp"
	"strings"
	"unicode"
)

var (
	// A variable: ${NAME}, a Make $(NAME) or a CI ${{ expression }}.
	referenceRe = regexp.MustCompile(`\$\{\{\s*[\w.\-]+\s*\}\}|\$\{\w+\}|\$\([A-Z_][A-Z0-9_]*\)|\$[A-Z_][A-Z0-9_]*\b`)
	// What may stand between references: separators, or a path after one.
	betweenRefsRe = regexp.MustCompile(`^(?:[:@,;.)}\-]*|(?:/[\w.\-]*)+[,;)}]*)$`)
	// A slot that code fills in: %s, {name} or ${this.name}.
	formatSlotRe = regexp.MustCompile(`^(?:%[a-z]|\$?\{[\w.]*\})$`)
	// The password of a URL.
	userinfoPassRe = regexp.MustCompile(`://[^/\s:@]*:([^/\s"]*)@`)
	// ${NAME:-default} and its sisters. The default is a literal in the file.
	defaultRe = regexp.MustCompile(`^\$\{\w+:?[-=+](.*?)\}?[,;)]*$`)
	// The start of a command or expression that goes on after a space, so no
	// literal is in the match: $(cat file), ${{ secrets.X }}, ${NAME:?message}.
	openRefRe = regexp.MustCompile(`^(?:\$\([\w./\-]+|\$\{\{|\$\{\w+:?\?.*)$`)
)

// bareReference reports whether v only refers to a value kept elsewhere.
func bareReference(v string) bool {
	if openRefRe.MatchString(v) {
		return true
	}
	if m := defaultRe.FindStringSubmatch(v); m != nil {
		return m[1] == "" || secretValue(m[1]) == 0
	}
	loc := referenceRe.FindStringIndex(v)
	if loc == nil || loc[0] != 0 {
		return false
	}
	for _, rest := range referenceRe.Split(v, -1) {
		if !betweenRefsRe.MatchString(rest) {
			return false
		}
	}
	return true
}

// secretValue rejects values that are clearly not secrets: our own
// placeholders, variable references and literals.
func secretValue(v string) int {
	if strings.HasPrefix(v, placeholderPrefix) || bareReference(v) {
		return 0
	}
	switch strings.ToLower(strings.TrimRight(v, ",;.)}")) {
	case "true", "false", "null", "none", "nil", "undefined", "string":
		return 0
	}
	return len(v)
}

var (
	keyNameRe  = regexp.MustCompile(`^\w+`)
	camelRe    = regexp.MustCompile(`([a-z0-9])([A-Z])`)
	countKeyRe = regexp.MustCompile(`tokens$|token_?count$|_(?:limit|size|len|length|count|ttl)$`)
	// An absolute, home or relative directory, as a shell's PWD holds.
	directoryRe = regexp.MustCompile(`^(?:/[a-z]+|(?:~|\.{1,2}|[A-Za-z]:)?(?:[/\\][\w.\- ]*){2,})$`)
)

// notSecret reports an assignment whose key says the value is no secret:
// a number for a count (max_tokens: 128000), a word for a type
// (token_type: Bearer_token) and a directory for pwd.
func notSecret(key, v string) bool {
	name := strings.ToLower(camelRe.ReplaceAllString(keyNameRe.FindString(key), "${1}_${2}"))
	v = strings.TrimRight(v, ",;.)}")
	if strings.HasSuffix(name, "_type") {
		return !strings.ContainsAny(v, "0123456789+/=")
	}
	switch name {
	case "pwd", "oldpwd", "cwd_pwd":
		return directoryRe.MatchString(v)
	}
	return countKeyRe.MatchString(name) && strings.Trim(v, "0123456789,") == ""
}

// A next line that is its own assignment or YAML key, not a value. A final "="
// alone is base64 padding, unless the name is in capitals.
var nextKeyRe = regexp.MustCompile(`^(?:[\w.\-]+(?::$|=[^=])|[A-Z_][A-Z0-9_]*=$)`)

func notNextLineSecret(key, v string) bool { return nextKeyRe.MatchString(v) || notSecret(key, v) }

// slot reports whether v is filled in by code or kept elsewhere.
func slot(v string) bool { return formatSlotRe.MatchString(v) || bareReference(v) }

// connectionString rejects a database URL whose password is a slot or reference.
func connectionString(v string) int {
	if m := userinfoPassRe.FindStringSubmatch(v); m != nil && slot(m[1]) {
		return 0
	}
	return len(v)
}

// trimQuote leaves a closing quote out of a match.
func trimQuote(v string) int { return len(strings.TrimRight(v, "\"'`")) }

// urlPassword rejects "5173/@vite/client" and "8080?from=@a": digits then "/",
// "?" or "#" are a port and a path or query that contains "@", not a password.
// The same holds for digits then a delimiter that ends a URL in text or code.
// A slot or reference before the first "/", "?" or "#" is a port in a template.
func urlPassword(v string) int {
	head := strings.TrimSuffix(v, "@")
	if i := strings.IndexAny(head, "/?#"); i >= 0 {
		head = head[:i]
	}
	if bareReference(v) || slot(head) {
		return 0
	}
	if rest := strings.TrimLeft(v, "0123456789"); len(rest) < len(v) && rest != "" && strings.IndexByte("/?#'`,;|)<>]}", rest[0]) >= 0 {
		return 0
	}
	return len(v)
}

// sessionValue accepts what a session or cookie can be: it has a digit and is
// no reference, call or name made of words.
func sessionValue(v string) int {
	if secretValue(v) == 0 || hasDigit(v) == 0 || strings.ContainsAny(v, "()") || isCodeName(v) {
		return 0
	}
	return len(v)
}

// isCodeName reports whether v reads as a name in code, as handler2Factory and
// user_profile_v2 do: most of its letters and digits are letters of words.
func isCodeName(v string) bool {
	chars, inWords := 0, 0
	for _, r := range v {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			chars++
		}
	}
	for _, run := range letterRunRe.FindAllString(v, -1) {
		if len(run) >= 4 {
			inWords += len(run)
		}
	}
	return inWords >= 8 && inWords*10 >= chars*7 && pronounceable(v) && englishLike(v)
}

// spokenPassword accepts "password is X" only when X has a digit or a symbol
// other than "-", so "case-sensitive" and "URL-encoded" are not passwords.
func spokenPassword(v string) int {
	v = strings.TrimRight(v, ".!?):")
	if len(v) < 4 || strings.HasPrefix(v, placeholderPrefix) {
		return 0
	}
	for _, r := range v {
		if !unicode.IsLetter(r) && r != '-' {
			return len(v)
		}
	}
	return 0
}

func hasDigit(v string) int {
	if strings.ContainsAny(v, "0123456789") {
		return len(v)
	}
	return 0
}

// groupedIBAN returns the length of the longest run of leading groups that
// passes the ISO 13616 mod-97 check (the match may swallow a following word).
func groupedIBAN(v string) int {
	for v != "" {
		if validMod97(strings.ReplaceAll(v, " ", "")) {
			return len(v)
		}
		i := strings.LastIndexByte(v, ' ')
		if i < 0 {
			break
		}
		v = v[:i]
	}
	return 0
}

func validMod97(iban string) bool {
	if len(iban) < 15 || len(iban) > 34 {
		return false
	}
	rem := 0
	for _, r := range iban[4:] + iban[:4] {
		switch {
		case r >= '0' && r <= '9':
			rem = (rem*10 + int(r-'0')) % 97
		case r >= 'A' && r <= 'Z':
			rem = (rem*100 + int(r-'A') + 10) % 97
		default:
			return false
		}
	}
	return rem == 1
}

// validBSN applies the Dutch "elfproef".
func validBSN(v string) int {
	var d []int
	for _, r := range v {
		if r >= '0' && r <= '9' {
			d = append(d, int(r-'0'))
		}
	}
	if len(d) != 9 {
		return 0
	}
	sum := -d[8]
	for i := 0; i < 8; i++ {
		sum += (9 - i) * d[i]
	}
	if sum == 0 || sum%11 != 0 {
		return 0
	}
	return len(v)
}
