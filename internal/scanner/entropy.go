package scanner

import (
	"math"
	"regexp"
	"strings"
)

const (
	entropyMinLen    = 20
	entropyThreshold = 3.5 // bits/char (Shannon entropy)
)

// shannonEntropy returns the Shannon entropy in bits/char for the given byte slice.
func shannonEntropy(b []byte) float64 {
	if len(b) == 0 {
		return 0
	}
	var freq [256]int
	for _, c := range b {
		freq[c]++
	}
	n := float64(len(b))
	var h float64
	for _, count := range freq {
		if count == 0 {
			continue
		}
		p := float64(count) / n
		h -= p * math.Log2(p)
	}
	return h
}

// entropyFindings tokenizes text into maximal runs of secret-safe characters and
// returns a Finding for each token that looks like a high-entropy secret.
//
// A token is flagged when ALL of:
//   - length ≥ 20 bytes
//   - Shannon entropy ≥ 3.5 bits/char
//   - contains at least 2 of {lowercase letter, uppercase letter, decimal digit}
//   - is NOT composed entirely of decimal digits
//
// Confidence is fixed at 0.6 (heuristic, not definitive).
func entropyFindings(text string) []Finding {
	var findings []Finding

	// Walk the string, extracting maximal runs of chars that appear in secrets.
	// Secret-safe chars: A-Z a-z 0-9 + / _ - = .
	start := -1
	for i := 0; i <= len(text); i++ {
		inSet := false
		if i < len(text) {
			c := text[i]
			inSet = (c >= 'A' && c <= 'Z') ||
				(c >= 'a' && c <= 'z') ||
				(c >= '0' && c <= '9') ||
				c == '+' || c == '/' || c == '_' ||
				c == '-' || c == '=' || c == '.'
		}
		if inSet {
			if start == -1 {
				start = i
			}
		} else {
			if start != -1 {
				end := i
				token := text[start:end]
				if isHighEntropy([]byte(token)) && !looksLikeCode(text, start, end) {
					findings = append(findings, Finding{
						Label:      "HIGH-ENTROPY",
						Value:      token,
						Start:      start,
						End:        end,
						Confidence: 0.6,
					})
				}
				start = -1
			}
		}
	}

	return findings
}

// isHighEntropy returns true when the token meets all entropy heuristic criteria.
func isHighEntropy(tok []byte) bool {
	if len(tok) < entropyMinLen {
		return false
	}

	// Reject pure decimal digit runs (timestamps, IDs, etc.)
	allDigits := true
	for _, c := range tok {
		if c < '0' || c > '9' {
			allDigits = false
			break
		}
	}
	if allDigits {
		return false
	}

	// Check character-class diversity: require at least 2 of {lower, upper, digit}.
	var hasLower, hasUpper, hasDigit bool
	for _, c := range tok {
		switch {
		case c >= 'a' && c <= 'z':
			hasLower = true
		case c >= 'A' && c <= 'Z':
			hasUpper = true
		case c >= '0' && c <= '9':
			hasDigit = true
		}
	}
	classes := 0
	if hasLower {
		classes++
	}
	if hasUpper {
		classes++
	}
	if hasDigit {
		classes++
	}
	if classes < 2 {
		return false
	}

	// Shannon entropy gate.
	return shannonEntropy(tok) >= entropyThreshold
}

var (
	// Shapes of git commit IDs and UUIDs.
	identifierRe = regexp.MustCompile(`\b[0-9a-f]{40}\b|\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b`)
	// One piece of a path or identifier: a word, camelCase, an acronym or a short number.
	wordRe = regexp.MustCompile(`^(?:(?:[a-z]+|[A-Z][a-z]{2,}|Id|Of|To|In|On|Is|At|By)(?:[A-Z][a-z]{2,}|Id|Of|To|In|On|Is|At|By|[A-Z]{2,})*(?:[A-Z]?[0-9]{1,2})?|[A-Z]+[0-9]{0,2}|[a-z]{1,3}[0-9]{1,4}|[0-9]{1,6})$`)
	// The words inside a piece, split at case changes.
	letterRunRe = regexp.MustCompile(`[A-Z]?[a-z]+|[A-Z]+`)
	// A word that names a credential, such as apiKey or accesstoken.
	secretWordRe = regexp.MustCompile(`(?i)(?:key|token|secret)s?$`)
	// A word that names a login: what follows it lets its holder in.
	loginWordRe = regexp.MustCompile(`(?i)(?:session(?:id)?|sessid|cookie)s?$|^(?:sid|csrf|xsrf|auth)$`)
)

// Words that, directly before a hex ID or UUID, show that it is an identifier.
var identifierWords = map[string]bool{
	"commit": true, "commits": true, "sha": true, "rev": true, "merge": true, "merged": true,
	"head": true, "parent": true, "request": true, "trace": true,
	"message": true, "build": true, "id": true,
}

const (
	contextLen       = 40 // bytes on each side of an ID that can name it
	minIdentifierLen = 36 // a UUID; a commit ID is longer
	maxWordLen       = 30
	maxConsonants    = 6 // "strengths" has five in a row
)

// identifierContext reports whether text[start:end] is named as an identifier:
// an identifier word stands directly before it, no key, token or secret is near
// it on the line, and no session or cookie is named before it. Without that, a
// hex string or UUID can be a credential.
func identifierContext(text string, start, end int) bool {
	before := text[max(start-contextLen, 0):start]
	before = before[strings.LastIndexByte(before, '\n')+1:]
	after, _, _ := strings.Cut(text[end:min(end+contextLen, len(text))], "\n")
	// Whole letter runs, matched at the end: APIKey and apikey count, keyword
	// and tokenizer do not.
	for _, w := range strings.FieldsFunc(before+" "+after, func(r rune) bool { return !isASCIILetter(r) }) {
		if secretWordRe.MatchString(w) {
			return false
		}
	}
	for _, w := range letterRunRe.FindAllString(before, -1) { // splits sessionId
		if loginWordRe.MatchString(w) {
			return false
		}
	}
	lead := strings.TrimRight(before, " \t\"'`:=#/([{<")
	if strings.HasSuffix(lead, "HEAD is now at") { // git checkout and reset
		return true
	}
	last := lead[len(strings.TrimRightFunc(lead, isASCIILetter)):]
	words := letterRunRe.FindAllString(last, -1) // splits sessionId
	return len(words) > 0 && identifierWords[strings.ToLower(words[len(words)-1])]
}

func isASCIILetter(r rune) bool {
	return (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z')
}

// pronounceable reports whether the letters of piece can be words. Random
// letter runs are long, lack vowels or pile up consonants.
func pronounceable(piece string) bool {
	for _, run := range letterRunRe.FindAllString(piece, -1) {
		vowels, consonants := 0, 0
		for _, c := range strings.ToLower(run) {
			if strings.ContainsRune("aeiouy", c) {
				vowels, consonants = vowels+1, 0
			} else if consonants++; consonants > maxConsonants {
				return false
			}
		}
		if len(run) > maxWordLen || (len(run) > 10 && vowels*5 < len(run)) {
			return false
		}
	}
	return true
}

// looksLikeCode reports whether every piece of text[start:end] is an ordinary
// word or a named identifier, as in a file path or a function name. Random
// secrets fail this on at least one piece.
func looksLikeCode(text string, start, end int) bool {
	rest := text[start:end]
	if len(rest) >= minIdentifierLen {
		b := []byte(rest)
		for _, m := range identifierRe.FindAllStringIndex(rest, -1) {
			if identifierContext(text, start+m[0], start+m[1]) {
				for i := m[0]; i < m[1]; i++ {
					b[i] = '/' // a separator: nothing left to check
				}
			}
		}
		rest = string(b)
	}
	for piece := range strings.FieldsFuncSeq(rest, func(r rune) bool { return strings.ContainsRune("/._-=+", r) }) {
		if !wordRe.MatchString(piece) || !pronounceable(piece) {
			return false
		}
	}
	return true
}
