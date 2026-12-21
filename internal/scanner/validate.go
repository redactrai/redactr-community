package scanner

import (
	"regexp"
	"strconv"
	"strings"
)

// A slot or variable that code fills in: %s, {name}, $NAME, ${...} or $(...).
var slotRe = regexp.MustCompile(`^(?:%[a-z]|\{[\w.]*\}|\$[A-Z_][A-Z0-9_]*|\$[{(].*)$`)

// secretValue rejects values that are clearly not secrets: our own
// placeholders, variable references and literals.
func secretValue(v string) int {
	if strings.HasPrefix(v, "[REDACTED-") || strings.HasPrefix(v, "${") || strings.HasPrefix(v, "$(") {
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

// trimQuote leaves a closing quote out of a match.
func trimQuote(v string) int { return len(strings.TrimRight(v, "\"'`")) }

// urlPassword rejects "5173/@vite/client" and "8080?from=@a": digits then "/",
// "?" or "#" are a port and a path or query that contains "@", not a password.
// The same holds for digits then a delimiter that ends a URL in text or code.
// A slot or variable before the first "/", "?" or "#" is a port in a template.
func urlPassword(v string) int {
	head := strings.TrimSuffix(v, "@")
	if i := strings.IndexAny(head, "/?#"); i >= 0 {
		head = head[:i]
	}
	// "***" is a password that a program already masked.
	if slotRe.MatchString(head) || strings.Trim(v, "*@") == "" {
		return 0
	}
	if rest := strings.TrimLeft(v, "0123456789"); len(rest) < len(v) && rest != "" && portThenDelimiter(v[:len(v)-len(rest)], rest) {
		return 0
	}
	return len(v)
}

// portThenDelimiter reports digits then rest that read as a port and what ends
// or follows it in a URL. After "/", "?" or "#" anything goes. After another
// delimiter the digits must be a valid port, and the text after the delimiter
// must be a further delimiter or a path, not a word: "2024,secret" is a password.
func portThenDelimiter(digits, rest string) bool {
	if strings.IndexByte("/?#", rest[0]) >= 0 {
		return true
	}
	if strings.IndexByte("'`,;|)<>]}", rest[0]) < 0 || len(digits) > 5 {
		return false
	}
	if port, _ := strconv.Atoi(digits); port > 65535 {
		return false
	}
	follow := strings.TrimSuffix(rest[1:], "@")
	return follow == "" || strings.IndexByte("'\"`,;|)<>]}/ ", follow[0]) >= 0 || strings.Contains(follow, "://")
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
