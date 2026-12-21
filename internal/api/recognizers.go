package api

import (
	"context"
	"fmt"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// The limits of one request. Over a limit the request fails: a partial result
// would leave text unmasked.
const (
	maxRecognizers = 100
	maxPatterns    = 100
	maxDenyWords   = 1000
	maxMatches     = 100_000
)

var errTooManyMatches = fmt.Errorf("the request gives more than %d matches", maxMatches)

// recognizer is Presidio's PatternRecognizer shape. "context" is ignored.
type recognizer struct {
	Name              string `json:"name"`
	SupportedLanguage string `json:"supported_language"`
	SupportedEntity   string `json:"supported_entity"`
	Patterns          []struct {
		Name  string  `json:"name"`
		Regex string  `json:"regex"`
		Score float64 `json:"score"`
	} `json:"patterns"`
	DenyList []string `json:"deny_list"`
}

// adHocRule is one compiled expression of an entity type.
type adHocRule struct {
	entity string
	re     compiled
	score  float64
}

type adHoc struct {
	patterns []adHocRule
	words    []adHocRule // one rule matches many deny_list words
}

// maxDenyChunk is the largest total size of the deny_list words in one rule, so
// that one rule stays within the limit of a compiled program.
const maxDenyChunk = 5000

// compileAdHoc compiles the recognizers that apply to language. Every regex is
// compiled, also for another language: a bad one must never pass silently.
func compileAdHoc(ctx context.Context, recs []recognizer, language string) (adHoc, error) {
	var a adHoc
	if len(recs) > maxRecognizers {
		return a, fmt.Errorf("more than %d ad-hoc recognizers", maxRecognizers)
	}
	patterns, words := 0, 0
	var entities []string // in order of first use
	denied := map[string][]string{}
	for _, r := range recs {
		patterns += len(r.Patterns)
		words += len(r.DenyList)
		if patterns > maxPatterns {
			return adHoc{}, fmt.Errorf("ad-hoc recognizer %q: more than %d patterns in one request", r.Name, maxPatterns)
		}
		if words > maxDenyWords {
			return adHoc{}, fmt.Errorf("ad-hoc recognizer %q: more than %d deny_list words in one request", r.Name, maxDenyWords)
		}
		applies := r.SupportedLanguage == "" || r.SupportedLanguage == language
		if r.SupportedEntity == "" {
			return adHoc{}, fmt.Errorf("ad-hoc recognizer %q: supported_entity is required", r.Name)
		}
		for _, p := range r.Patterns {
			if err := ctx.Err(); err != nil {
				return adHoc{}, err
			}
			re, err := compileRegex(p.Regex)
			if err != nil {
				return adHoc{}, fmt.Errorf("ad-hoc recognizer %q, pattern %q: unsupported regex: %v", r.Name, p.Name, err)
			}
			if applies {
				a.patterns = append(a.patterns, adHocRule{r.SupportedEntity, re, p.Score})
			}
		}
		for _, w := range r.DenyList {
			if w == "" || !applies {
				continue
			}
			quoted := regexp.QuoteMeta(w)
			if len(quoted) > maxRegexBytes {
				return adHoc{}, fmt.Errorf("ad-hoc recognizer %q: unsupported deny_list word: longer than %d bytes", r.Name, maxRegexBytes)
			}
			if _, ok := denied[r.SupportedEntity]; !ok {
				entities = append(entities, r.SupportedEntity)
			}
			denied[r.SupportedEntity] = append(denied[r.SupportedEntity], quoted)
		}
	}
	// One alternation per entity type, in several rules only when the words are
	// many or long.
	for _, entity := range entities {
		for _, chunk := range chunkWords(denied[entity]) {
			if err := ctx.Err(); err != nil {
				return adHoc{}, err
			}
			re, err := compileExpr(strings.Join(chunk, "|"))
			if err != nil {
				return adHoc{}, fmt.Errorf("ad-hoc deny_list of entity %q: unsupported words: %v", entity, err)
			}
			// The longest word wins at one start, so that a shorter word inside it
			// does not hide it. find still looks for shorter ones at the same start.
			re.re.Longest()
			a.words = append(a.words, adHocRule{entity, re, 1})
		}
	}
	return a, nil
}

// chunkWords splits quoted words into groups of at most maxDenyChunk bytes. A
// word over the limit has a group of its own.
func chunkWords(words []string) [][]string {
	var out [][]string
	size := 0
	for _, w := range words {
		if len(out) == 0 || size+len(w) > maxDenyChunk {
			out, size = append(out, nil), 0
		}
		out[len(out)-1] = append(out[len(out)-1], w)
		size += len(w) + 1
	}
	return out
}

// add appends m to out. It fails when out is already at limit.
func add(out []result, limit int, m result) ([]result, error) {
	if len(out) >= limit {
		return nil, errTooManyMatches
	}
	return append(out, m), nil
}

// find returns the matches in text, with byte offsets, that keep accepts. It
// fails when there are more than limit of them, or when ctx ends.
func (a adHoc) find(ctx context.Context, text string, limit int, keep func(result) bool) ([]result, error) {
	unicodeWords := false
	for _, r := range text {
		if r > unicode.MaxASCII && isWordRune(r) {
			unicodeWords = true
			break
		}
	}
	var out []result
	var err error
	for _, p := range a.patterns {
		matches, err := p.re.findAll(ctx, text, unicodeWords, limit-len(out)+1)
		if err != nil {
			return nil, err
		}
		for _, m := range matches {
			if x := (result{p.entity, m[0], m[1], p.score}); keep(x) {
				if out, err = add(out, limit, x); err != nil {
					return nil, err
				}
			}
		}
	}
	for _, w := range a.words {
		for pos := 0; pos < len(text); {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			m := w.re.re.FindStringIndex(text[pos:])
			if m == nil {
				break
			}
			start, end := pos+m[0], pos+m[1]
			// The rule found the longest word at start. If that word is part of a
			// longer one, a shorter word at the same start can still be whole.
			for {
				if wholeWord(text, start, end) {
					if x := (result{w.entity, start, end, w.score}); keep(x) {
						if out, err = add(out, limit, x); err != nil {
							return nil, err
						}
					}
					break
				}
				_, size := utf8.DecodeLastRuneInString(text[start:end])
				shorter := w.re.re.FindStringIndex(text[start : end-size])
				if shorter == nil || shorter[0] != 0 {
					break
				}
				end = start + shorter[1]
			}
			// Continue one character later: a rejected match can overlap a good one.
			_, size := utf8.DecodeRuneInString(text[start:])
			pos = start + size
		}
	}
	return out, nil
}

// wholeWord reports that no word character touches text[start:end].
func wholeWord(text string, start, end int) bool {
	before, n := utf8.DecodeLastRuneInString(text[:start])
	if n > 0 && isWordRune(before) {
		return false
	}
	after, n := utf8.DecodeRuneInString(text[end:])
	return n == 0 || !isWordRune(after)
}
