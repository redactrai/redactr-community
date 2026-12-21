package api

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/redactrai/redactr-community/internal/detect"
)

// full returns a server whose only slot is taken, and a short wait for a slot.
func full(d detect.Detector) (*server, http.Handler) {
	s := newServer(d)
	s.slots = make(chan struct{}, 1)
	s.slots <- struct{}{}
	s.slotWait = 20 * time.Millisecond
	return s, s.handler()
}

func TestAnonymize_OutputTooLarge(t *testing.T) {
	big := strings.Repeat("x", 1<<20)
	// 11 spans that do not touch: 11 MB of text and 11 MB of item text from a small body.
	var parts []string
	for i := range 11 {
		parts = append(parts, `{"entity_type":"A","start":`+strconv.Itoa(2*i)+`,"end":`+strconv.Itoa(2*i+1)+`}`)
	}
	body := `{"text":"` + strings.Repeat("a ", 11) + `","analyzer_results":[` + strings.Join(parts, ",") +
		`],"anonymizers":{"DEFAULT":{"type":"replace","new_value":"` + big + `"}}}`
	assertError(t, postAnon(t, body, 413, ""), "20 MB")

	// 9 spans (9 MB of text, 9 MB of item text) stay under the limit.
	body = `{"text":"` + strings.Repeat("a ", 9) + `","analyzer_results":[` + strings.Join(parts[:9], ",") +
		`],"anonymizers":{"DEFAULT":{"type":"replace","new_value":"` + big + `"}}}`
	postAnon(t, body, 200, "")
}

func TestSlot_AnonymizeAndAnalyze(t *testing.T) {
	_, h := full(fake{})
	for _, path := range []string{"/analyze", "/anonymize"} {
		assertError(t, call(t, h, http.MethodPost, path, `{"text":"a","language":"en","analyzer_results":[]}`, 503, ""), "")
	}
}

func TestSlot_TakenAfterTheBodyIsRead(t *testing.T) {
	_, h := full(fake{})
	for _, path := range []string{"/analyze", "/anonymize"} {
		call(t, h, http.MethodPost, path, `not json`, 400, "")
		call(t, h, http.MethodGet, path, ``, 405, "")
	}
}

func TestBusy_HasRetryAfter(t *testing.T) {
	_, h := full(fake{})
	req := httptest.NewRequest(http.MethodPost, "/analyze", strings.NewReader(`{"text":"a","language":"en"}`))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 503 || rec.Header().Get("Retry-After") != "1" {
		t.Errorf("code %d, Retry-After %q", rec.Code, rec.Header().Get("Retry-After"))
	}
}

// A request that stalls its body must not hold the only slot.
func TestSlot_StalledBodyDoesNotBlock(t *testing.T) {
	s := newServer(fake{})
	s.slots = make(chan struct{}, 1)
	s.slotWait = 50 * time.Millisecond
	s.bodyDeadline = 300 * time.Millisecond
	srv := httptest.NewServer(s.handler())
	defer srv.Close()

	pr, pw := io.Pipe()
	defer pw.Close()
	stalled := make(chan int, 1)
	go func() {
		resp, err := http.Post(srv.URL+"/analyze", "application/json", pr)
		if err != nil {
			stalled <- -1
			return
		}
		resp.Body.Close()
		stalled <- resp.StatusCode
	}()
	go pw.Write([]byte(`{"text":`))
	time.Sleep(100 * time.Millisecond)

	resp, err := http.Post(srv.URL+"/analyze", "application/json", strings.NewReader(`{"text":"a","language":"en"}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Errorf("second request: status %d, want 200", resp.StatusCode)
	}
	if code := <-stalled; code != 400 {
		t.Errorf("stalled request: status %d, want 400", code)
	}
}

func TestAnonymize_FinalSizeCounts(t *testing.T) {
	big := strings.Repeat("x", 1<<20)
	// 8 replace spans of 1 MB come first. The running size passes 20 MB, but a
	// redact span then removes 14 MB: the final text and its items are 16 MB.
	var parts []string
	for i := range 8 {
		parts = append(parts, `{"entity_type":"A","start":`+strconv.Itoa(2*i)+`,"end":`+strconv.Itoa(2*i+1)+`}`)
	}
	parts = append(parts, `{"entity_type":"B","start":16,"end":`+strconv.Itoa(16+14<<20)+`}`)
	body := `{"text":"` + strings.Repeat("a ", 8) + strings.Repeat("b", 14<<20) + `","analyzer_results":[` + strings.Join(parts, ",") +
		`],"anonymizers":{"A":{"type":"replace","new_value":"` + big + `"},"B":{"type":"redact"}}}`
	postAnon(t, body, 200, "")
}

func TestSlot_CancelledClientLeavesTheQueue(t *testing.T) {
	s, h := full(fake{})
	s.slotWait = time.Minute
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	req := httptest.NewRequestWithContext(ctx, http.MethodPost, "/anonymize", strings.NewReader(`{}`))
	do(t, h, req, 503, "application/json", "")
}

func TestSlot_AnonymizeFreesTheSlot(t *testing.T) {
	s := newServer(fake{})
	s.slots = make(chan struct{}, 1)
	h := s.handler()
	for range 3 {
		postAnonOn(t, h, `{"text":"a","analyzer_results":[]}`, 200)
	}
}

func postAnonOn(t *testing.T, h http.Handler, body string, code int) {
	t.Helper()
	call(t, h, http.MethodPost, "/anonymize", body, code, "")
}

// blocker waits until its context ends.
type blocker struct{}

func (blocker) Detect(ctx context.Context, _, _ string) ([]detect.Finding, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

func TestAnalyze_TimeBudget(t *testing.T) {
	s := newServer(blocker{})
	s.timeout = 20 * time.Millisecond
	body := call(t, s.handler(), http.MethodPost, "/analyze", `{"text":"abc","language":"en"}`, 503, "")
	assertError(t, body, "time")
	if defaultTimeout != 30*time.Second {
		t.Errorf("defaultTimeout = %v", defaultTimeout)
	}
}

func TestRuneStarts_ASCIIHasNoTable(t *testing.T) {
	x := runeStarts("abc é")
	if x.starts == nil || x.len() != 5 || x.byteAt(5) != 6 {
		t.Fatalf("non-ASCII: %+v", x)
	}
	a := runeStarts("abc")
	if a.starts != nil || a.len() != 3 || a.byteAt(2) != 2 || a.cpFloor(1) != 1 || a.cpCeil(3) != 3 {
		t.Fatalf("ASCII: %+v", a)
	}
	if e := runeStarts(""); e.starts != nil || e.len() != 0 {
		t.Fatalf("empty: %+v", e)
	}
}

func TestSupportedEntities(t *testing.T) {
	var got []string
	body := call(t, regex(), http.MethodGet, "/supportedentities", "", 200, "")
	if err := json.Unmarshal([]byte(body), &got); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"EMAIL_ADDRESS", "IP_ADDRESS", "US_SSN", "NL_BSN", "HIGH_ENTROPY", "CREDIT_CARD"} {
		if !slices.Contains(got, want) {
			t.Errorf("missing %s in %v", want, got)
		}
	}
	for _, not := range []string{"PERSON", "LOCATION", "ORGANIZATION", "DATE_TIME", "NRP", "US_ITIN"} {
		if slices.Contains(got, not) {
			t.Errorf("%s is listed but not detected", not)
		}
	}
	if !slices.IsSorted(got) || len(slices.Compact(slices.Clone(got))) != len(got) {
		t.Errorf("not sorted and unique: %v", got)
	}
	assertError(t, call(t, regex(), http.MethodPost, "/supportedentities", "", 405, ""), "")
}

// Every label that the scanner can give must be listed.
func TestSupportedEntities_CoverTheScanner(t *testing.T) {
	src, err := os.ReadFile("../scanner/regex.go")
	if err != nil {
		t.Fatal(err)
	}
	labels := []string{"HIGH-ENTROPY"} // from entropy.go
	for _, m := range regexp.MustCompile(`Name: "([A-Z0-9-]+)"`).FindAllSubmatch(src, -1) {
		labels = append(labels, string(m[1]))
	}
	if len(labels) < 20 {
		t.Fatalf("found only %d labels", len(labels))
	}
	for _, label := range labels {
		if !slices.Contains(supportedEntities, EntityName(label)) {
			t.Errorf("%s is not listed", label)
		}
	}
}

// denyReference is the one-regex-per-word search that the service used before:
// every word alone, case-insensitive, whole words only.
func denyReference(t *testing.T, words []string, text string) []result {
	t.Helper()
	var out []result
	for _, w := range words {
		c, err := compileRegex(regexp.QuoteMeta(w))
		if err != nil {
			t.Fatal(err)
		}
		for pos := 0; pos < len(text); {
			m := c.re.FindStringIndex(text[pos:])
			if m == nil {
				break
			}
			start, end := pos+m[0], pos+m[1]
			if wholeWord(text, start, end) {
				out = append(out, result{"D", start, end, 1})
			}
			_, size := utf8.DecodeRuneInString(text[start:])
			pos = start + size
		}
	}
	return out
}

func TestDenyList_SameAsOneRegexPerWord(t *testing.T) {
	words := []string{"foo", "foobar", "foo-bar", "a b", "a", "ali", "é", "İ", "x.y", "(c)", "ß", "ǆ", "a b c"}
	texts := []string{
		"", "foo", "foobar", "foo-barx foo-bar foobarx", "xfoo foo xfoo", "a b c a b ab a", "A B C",
		"ALİ ali Ali ½ali ıli", "é É éé e é.", "x.y xzy x.y.", "(c) (C)c", "ß SS ss ẞ", "ǆ ǅ Ǆ", "foo\nfoo\tfoo_foo foo9",
		"日本 foo 日本foo", "i İ ı I",
	}
	var recs []recognizer
	recs = append(recs, recognizer{Name: "d", SupportedEntity: "D", DenyList: words})
	a, err := compileAdHoc(context.Background(), recs, "en")
	if err != nil {
		t.Fatal(err)
	}
	if len(a.words) != 1 {
		t.Errorf("got %d word rules for one entity, want 1", len(a.words))
	}
	for _, text := range texts {
		got, err := a.find(context.Background(), text, maxMatches, keepAll)
		if err != nil {
			t.Fatal(err)
		}
		want := denyReference(t, words, text)
		if g, w := dropContained(got), dropContained(want); !slices.Equal(g, w) {
			t.Errorf("%q:\n got %v\nwant %v", text, g, w)
		}
	}
}

func TestDenyList_ManyWordsOfOneEntityStayWithinTheProgramLimit(t *testing.T) {
	var words []string
	for i := range maxDenyWords {
		words = append(words, strings.Repeat("w", 40)+strconv.Itoa(i))
	}
	a, err := compileAdHoc(context.Background(), []recognizer{{SupportedEntity: "D", DenyList: words}}, "en")
	if err != nil {
		t.Fatal(err)
	}
	got, err := a.find(context.Background(), "x "+words[999]+" "+words[0]+" y", maxMatches, keepAll)
	if err != nil || len(got) != 2 {
		t.Fatalf("got %v, %v", got, err)
	}
}

func keepAll(result) bool { return true }
