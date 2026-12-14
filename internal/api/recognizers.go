package api

import (
	"fmt"
	"regexp"
	"unicode"
	"unicode/utf8"
)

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
	re     *regexp.Regexp
	score  float64
}

type adHocWord struct {
	entity string
	re     *regexp.Regexp
}

type adHoc struct {
	patterns []adHocPattern
	words    []adHocWord
}

// compileAdHoc compiles the recognizers that apply to language. Every regex is
// compiled, also for another language: a bad one must never pass silently.
func compileAdHoc(recs []recognizer, language string) (adHoc, error) {
	var a adHoc
	for _, r := range recs {
		applies := r.SupportedLanguage == "" || r.SupportedLanguage == language
		if r.SupportedEntity == "" {
			return adHoc{}, fmt.Errorf("ad-hoc recognizer %q: supported_entity is required", r.Name)
		}
		for _, p := range r.Patterns {
			re, err := regexp.Compile("(?ims)" + p.Regex)
			if err != nil {
				return adHoc{}, fmt.Errorf("ad-hoc recognizer %q, pattern %q: unsupported regex: %v", r.Name, p.Name, err)
			}
			if applies {
				a.patterns = append(a.patterns, adHocPattern{r.SupportedEntity, re, p.Score})
			}
		}
		for _, w := range r.DenyList {
			if w == "" || !applies {
				continue
			}
			re, err := regexp.Compile("(?i)" + regexp.QuoteMeta(w))
			if err != nil {
				return adHoc{}, fmt.Errorf("ad-hoc recognizer %q: unsupported deny_list word: %v", r.Name, err)
			}
			a.words = append(a.words, adHocWord{r.SupportedEntity, re})
		}
	}
	return a, nil
}

// find returns the matches in text, with byte offsets.
func (a adHoc) find(text string) []result {
	var out []result
	for _, p := range a.patterns {
		for _, m := range p.re.FindAllStringIndex(text, -1) {
			if m[0] < m[1] {
				out = append(out, result{p.entity, m[0], m[1], p.score})
			}
		}
	}
	for _, w := range a.words {
		for pos := 0; pos < len(text); {
			m := w.re.FindStringIndex(text[pos:])
			if m == nil {
				break
			}
			start, end := pos+m[0], pos+m[1]
			if wholeWord(text, start, end) {
				out = append(out, result{w.entity, start, end, 1})
			}
			// Continue one character later: a rejected match can overlap a good one.
			_, size := utf8.DecodeRuneInString(text[start:])
			pos = start + size
		}
	}
	return out
}

// wholeWord reports that no word character touches text[start:end]. The regexp
// \b knows only ASCII, so it cannot do this.
func wholeWord(text string, start, end int) bool {
	before, n := utf8.DecodeLastRuneInString(text[:start])
	if n > 0 && isWordRune(before) {
		return false
	}
	after, n := utf8.DecodeRuneInString(text[end:])
	return n == 0 || !isWordRune(after)
}

func isWordRune(r rune) bool {
	return r == '_' || unicode.IsLetter(r) || unicode.IsNumber(r) || unicode.IsMark(r)
}
