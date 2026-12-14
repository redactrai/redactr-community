package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/redactrai/redactr-community/internal/detect"
)

func adHocBody(text string, patterns ...string) string {
	type p struct {
		Regex string  `json:"regex"`
		Score float64 `json:"score"`
	}
	ps := make([]p, len(patterns))
	for i, re := range patterns {
		ps[i] = p{re, 1}
	}
	b, _ := json.Marshal(map[string]any{
		"text": text, "language": "en",
		"ad_hoc_recognizers": []any{map[string]any{"name": "rec", "supported_entity": "X", "patterns": ps}},
	})
	return string(b)
}

// matched returns the substrings of text that the service reports for pattern.
func matched(t *testing.T, pattern, text string) []string {
	t.Helper()
	body := analyze(t, New(fake{}), adHocBody(text, pattern), 200, "")
	var res []result
	if err := json.Unmarshal([]byte(body), &res); err != nil {
		t.Fatalf("%s: %v: %.300s", pattern, err, body)
	}
	runes := []rune(text)
	out := []string{}
	for _, r := range res {
		out = append(out, string(runes[r.Start:r.End]))
	}
	return out
}

// The expected values are what Python's regex module (Presidio) returns with
// IGNORECASE | MULTILINE | DOTALL, without the empty matches.
func TestAdHocRegex_LikePython(t *testing.T) {
	for _, c := range []struct {
		pattern, text string
		want          []string
	}{
		{`klant-\w+`, "klant-Zoë.", []string{"klant-Zoë"}},
		{`klant-\w+`, "klant-Zoë ‿x", []string{"klant-Zoë"}},
		{`\d{3}\s\d{3}`, "123 456", []string{"123 456"}},
		{`\d+`, "n=١٢٣", []string{"١٢٣"}},
		{`a\s+b`, "a\v 　b", []string{"a\v 　b"}},
		{`\bÉmile\b`, "hi Émile!", []string{"Émile"}},
		{`\bÉmile\b`, "xÉmile Émiles émile", []string{"émile"}},
		{`\b\d{3}\b`, "é123 123é 123 ²456", []string{"123", "456"}},
		{`\b\w+\b`, "Zoë, ñu", []string{"Zoë", "ñu"}},
		{`\Bmile`, "Émile mile", []string{"mile"}},
		{`é\b|é`, "éé", []string{"é", "é"}},
		{`\bab|b`, "éab ab", []string{"b", "ab"}},
		{`\b\w*`, "ë é", []string{"ë", "é"}},
		{`^\bé+$`, "x\néé\ny", []string{"éé"}},
		{`ID-\d{,6}`, "ID-1234567", []string{"ID-123456"}},
		{`a{,}b`, "aaab", []string{"aaab"}},
		{`x\{,3}`, "x{,3}", []string{"x{,3}"}},
		{`[{,3}]+`, "{,3}", []string{"{,3}"}},
		{`[\w.]+@x`, "zoë.ß@x", []string{"zoë.ß@x"}},
		{`[^\W\d]+`, "ab1Zoë_2", []string{"ab", "Zoë_"}},
		{`[\W]+`, "é, ö", []string{", "}},
		{`[^\w]+`, "é, ö", []string{", "}},
		{`\W+`, "é, ö", []string{", "}},
		{`[\s\d]+`, "a ١b", []string{" ١"}},
		{`[^\s]+`, "é ö", []string{"é", "ö"}},
		{`[\S]+`, "é ö", []string{"é", "ö"}},
		{`\S+`, "é ö", []string{"é", "ö"}},
		{`\D+`, "١é1", []string{"é"}},
		{`[\D]+`, "١é1", []string{"é"}},
		{`[\d-z]+`, "a1-z", []string{"1-z"}},
		{`[]\w]+`, " ]é ", []string{"]é"}},
		{`ab\Z`, "ab\nab", []string{"ab"}},
		{`ali`, "ALİ alI", []string{"ALİ", "alI"}},
		{`[a-z]+`, "aİıſ", []string{"aİ", "ſ"}},
		{`.i`, "Ékıiμİ", []string{"ıi", "μİ"}},
		{`[^i]{2}`, "bİıσσ", []string{"ıσ"}},
		{`[İ]+`, "IiİI", []string{"iİ"}},
		{`x[ŞİĞ]`, "xi xI xş", []string{"xi", "xş"}},
		{`(?-i:i)i`, "iİ iI", []string{"iİ", "iI"}},
		{`\x49+`, "iIı", []string{"iIı"}},
		{`(?P<id>i)\p{Lu}`, "İĸ", []string{"İĸ"}},
		{`[\p{Ll}]\P{Lt}`, "𝐚1", []string{"𝐚1"}},
		{`[\p{Lt}]+`, "ßĸ1", []string{"ßĸ"}},
		{`[\p{Lt}1]+`, "ǄßĸA1", []string{"Ǆ", "1"}},
		{`[a-]+`, "a-İ", []string{"a-"}},
		{`\w\d\b`, "\U00010d40\U00010d41 ", []string{"\U00010d40\U00010d41"}},
		{`[\W\d]|I`, "aI1", []string{"I", "1"}},
		{`z*`, "azzb", []string{"zz"}},
		{`|a`, "aa", []string{"a", "a"}},
	} {
		if got := matched(t, c.pattern, c.text); !slices.Equal(got, c.want) {
			t.Errorf("%q on %q = %q, want %q", c.pattern, c.text, got, c.want)
		}
	}
}

func TestAdHocRegex_Rejected(t *testing.T) {
	for _, p := range []string{`[[:alpha:]]`, `[a[:digit:]]`, `\Qa\E`, `[\B]`, `[^İ]`, `(?=a)`, `a++`, `\`, `[a`,
		strings.Repeat("a", maxRegexBytes+1), strings.Repeat("a{1000}", 20), "[" + strings.Repeat(`\W`, 500) + "]"} {
		body := analyze(t, New(fake{}), adHocBody("abc", p), 400, "")
		assertError(t, body, `"rec"`)
	}
}

// The matcher for Unicode \b must agree with Go's regexp where \b plays no part.
func TestFindVM_AgreesWithStdlib(t *testing.T) {
	texts := []string{"", "a", "aaa bab\nab", "xx ab abab b\n\naab", "ë a ë"}
	for _, p := range []string{`a`, `a+`, `a+?b`, `ab|a`, `a|ab`, `(a|b)*b`, `^a`, `b$`, `\Aa`, `a.b`, `[^a]+`, `(?:ab)+?`, `x*ab`} {
		c, err := compileRegex(p)
		if err != nil {
			t.Fatal(err)
		}
		std := regexp.MustCompile("(?ims)" + p)
		for _, text := range texts {
			want := std.FindAllStringIndex(text, -1)
			got, err := c.findVM(context.Background(), text, 1000)
			if err != nil || fmt.Sprint(got) != fmt.Sprint(want) {
				t.Errorf("%q on %q = %v (%v), want %v", p, text, got, err, want)
			}
		}
	}
}

func TestAdHocDenyList_Unicode(t *testing.T) {
	analyze(t, New(fake{}), `{"text":"ALİ ½ali","language":"en","ad_hoc_recognizers":[{"name":"d","supported_entity":"D","deny_list":["ali"]}]}`, 200,
		`[{"entity_type":"D","start":0,"end":3,"score":1},{"entity_type":"D","start":5,"end":8,"score":1}]`)
}

func TestLimits_Recognizers(t *testing.T) {
	rec := func(n int, r string) string {
		return `{"text":"abc","language":"en","ad_hoc_recognizers":[` + strings.TrimSuffix(strings.Repeat(r+",", n), ",") + `]}`
	}
	empty := `{"name":"r","supported_entity":"X"}`
	analyze(t, New(fake{}), rec(maxRecognizers, empty), 200, "")
	assertError(t, analyze(t, New(fake{}), rec(maxRecognizers+1, empty), 400, ""), "recognizers")

	many := slices.Repeat([]string{"q"}, maxPatterns+1)
	analyze(t, New(fake{}), adHocBody("abc", many[1:]...), 200, "")
	assertError(t, analyze(t, New(fake{}), adHocBody("abc", many...), 400, ""), "patterns")

	words := `{"name":"r","supported_entity":"X","deny_list":[` + strings.Repeat(`"q",`, maxDenyWords) + `"q"]}`
	assertError(t, analyze(t, New(fake{}), rec(1, words), 400, ""), "deny_list")
}

func TestLimits_Matches(t *testing.T) {
	at, over := strings.Repeat("é ", maxMatches), strings.Repeat("é ", maxMatches+1)
	for _, p := range []string{`é`, `\bé\b`, `é?`} {
		analyze(t, New(fake{}), adHocBody(at, p), 200, "")
		assertError(t, analyze(t, New(fake{}), adHocBody(over, p), 422, ""), "matches")
	}
	// Patterns and the deny list share the limit.
	assertError(t, analyze(t, New(fake{}), adHocBody(at, "é", " "), 422, ""), "matches")
	deny := `{"text":"` + over + `","language":"en","ad_hoc_recognizers":[{"name":"d","supported_entity":"D","deny_list":["é"]}]}`
	assertError(t, analyze(t, New(fake{}), deny, 422, ""), "matches")
	// Detector findings count too.
	h := New(fake{findings: slices.Repeat([]detect.Finding{span(0, 1, "X", 1)}, maxMatches+1)})
	assertError(t, analyze(t, h, `{"text":"a","language":"en"}`, 422, ""), "matches")
}

func TestLimits_EmptyMatchesAreNotStored(t *testing.T) {
	text := strings.Repeat("a", 4<<20)
	var before, after runtime.MemStats
	body := adHocBody(text, `z*`)
	runtime.ReadMemStats(&before)
	analyze(t, New(fake{}), body, 200, `[]`)
	runtime.ReadMemStats(&after)
	if used := after.TotalAlloc - before.TotalAlloc; used > 20*uint64(utf8.RuneCountInString(text)) {
		t.Errorf("allocated %d MB for a %d MB text", used>>20, len(text)>>20)
	}
}

func TestCancelledContextStopsMatching(t *testing.T) {
	a, err := compileAdHoc(context.Background(), []recognizer{{SupportedEntity: "X", DenyList: []string{"a"}}}, "en")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := a.find(ctx, "a", 10); err != context.Canceled {
		t.Errorf("deny list: err = %v", err)
	}
	c, err := compileRegex(`\bé`)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.findVM(ctx, strings.Repeat("é", 1<<16), 10); err != context.Canceled {
		t.Errorf("vm: err = %v", err)
	}
}

type slow struct {
	running, peak atomic.Int32
	release       chan struct{}
}

func (s *slow) Detect(context.Context, string, string) ([]detect.Finding, error) {
	n := s.running.Add(1)
	for p := s.peak.Load(); n > p && !s.peak.CompareAndSwap(p, n); p = s.peak.Load() {
	}
	<-s.release
	s.running.Add(-1)
	return nil, nil
}

func TestAnalyze_ConcurrencyLimit(t *testing.T) {
	d := &slow{release: make(chan struct{})}
	h := New(d)
	limit := runtime.GOMAXPROCS(0)
	done := make(chan int)
	serve := func(ctx context.Context) {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequestWithContext(ctx, http.MethodPost, "/analyze", strings.NewReader(`{"text":"a","language":"en"}`)))
		done <- rec.Code
	}
	for range limit + 3 {
		go serve(context.Background())
	}
	for d.running.Load() < int32(limit) {
		time.Sleep(time.Millisecond)
	}
	// A cancelled request leaves the queue.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	go serve(ctx)
	if code := <-done; code != http.StatusServiceUnavailable {
		t.Errorf("cancelled request: status %d", code)
	}
	close(d.release)
	for range limit + 3 {
		if code := <-done; code != 200 {
			t.Errorf("status %d", code)
		}
	}
	if p := d.peak.Load(); p != int32(limit) {
		t.Errorf("peak = %d, want %d", p, limit)
	}
}
