package scanner

import (
	"regexp"
	"strings"
	"unicode"
)

// secretValue rejects values that are clearly not secrets: our own
// placeholders, variable references and literals.
func secretValue(v string) int {
	if strings.HasPrefix(v, placeholderPrefix) || strings.HasPrefix(v, "${") || strings.HasPrefix(v, "$(") {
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
)

// notSecret reports an assignment whose key says the value is no secret:
// a number for a count (max_tokens: 128000) or a word for a type
// (token_type: Bearer_token).
func notSecret(key, v string) bool {
	name := strings.ToLower(camelRe.ReplaceAllString(keyNameRe.FindString(key), "${1}_${2}"))
	v = strings.TrimRight(v, ",;.)}")
	if strings.HasSuffix(name, "_type") {
		return !strings.ContainsAny(v, "0123456789+/=")
	}
	return countKeyRe.MatchString(name) && strings.Trim(v, "0123456789,") == ""
}

// trimQuote leaves a closing quote out of a match.
func trimQuote(v string) int { return len(strings.TrimRight(v, "\"'`")) }

// urlPassword rejects "5173/@vite/client" and "8080?from=@a": digits then "/",
// "?" or "#" are a port and a path or query that contains "@", not a password.
func urlPassword(v string) int {
	if rest := strings.TrimLeft(v, "0123456789"); len(rest) < len(v) && rest != "" && strings.IndexByte("/?#", rest[0]) >= 0 {
		return 0
	}
	return len(v)
}

// spokenPassword accepts "password is X" only when X does not look like a word.
func spokenPassword(v string) int {
	v = strings.TrimRight(v, ".!?)")
	if len(v) < 4 || strings.HasPrefix(v, placeholderPrefix) {
		return 0
	}
	for i, r := range v {
		if !unicode.IsLetter(r) || (i > 0 && unicode.IsUpper(r)) {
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
