package api

import (
	"context"
	"fmt"
	"regexp"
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

type adHocPattern struct {
	entity string
	re     compiled
	score  float64
}

type adHocWord struct {
	entity string
	re     compiled
}

type adHoc struct {
	patterns []adHocPattern
	words    []adHocWord
}

// compileAdHoc compiles the recognizers that apply to language. Every regex is
// compiled, also for another language: a bad one must never pass silently.
func compileAdHoc(ctx context.Context, recs []recognizer, language string) (adHoc, error) {
	var a adHoc
	if len(recs) > maxRecognizers {
		return a, fmt.Errorf("more than %d ad-hoc recognizers", maxRecognizers)
	}
	patterns, words := 0, 0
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
				a.patterns = append(a.patterns, adHocPattern{r.SupportedEntity, re, p.Score})
			}
		}
		for _, w := range r.DenyList {
			if err := ctx.Err(); err != nil {
				return adHoc{}, err
			}
			if w == "" || !applies {
				continue
			}
			re, err := compileRegex(regexp.QuoteMeta(w))
			if err != nil {
				return adHoc{}, fmt.Errorf("ad-hoc recognizer %q: unsupported deny_list word: %v", r.Name, err)
			}
			a.words = append(a.words, adHocWord{r.SupportedEntity, re})
		}
	}
	return a, nil
}

// find returns the matches in text, with byte offsets. It fails when there are
// more than limit, or when ctx ends.
func (a adHoc) find(ctx context.Context, text string, limit int) ([]result, error) {
	unicodeWords := false
	for _, r := range text {
		if r > unicode.MaxASCII && isWordRune(r) {
			unicodeWords = true
			break
		}
	}
	var out []result
	for _, p := range a.patterns {
		matches, err := p.re.findAll(ctx, text, unicodeWords, limit-len(out)+1)
		if err != nil {
			return nil, err
		}
		if len(matches) > limit-len(out) {
			return nil, errTooManyMatches
		}
		for _, m := range matches {
			out = append(out, result{p.entity, m[0], m[1], p.score})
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
			if wholeWord(text, start, end) {
				if len(out) >= limit {
					return nil, errTooManyMatches
				}
				out = append(out, result{w.entity, start, end, 1})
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
