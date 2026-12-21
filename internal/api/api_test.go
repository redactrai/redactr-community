package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/redactrai/redactr-community/internal/detect"
	"github.com/redactrai/redactr-community/internal/scanner"
)

type fake struct {
	findings []detect.Finding
	err      error
}

func (f fake) Detect(context.Context, string, string) ([]detect.Finding, error) {
	return f.findings, f.err
}

func span(start, end int, label string, score float64) detect.Finding {
	return detect.Finding{Start: start, End: end, Label: label, Score: score}
}

func regex() http.Handler { return New(detect.Regex(scanner.New())) }

// do serves one request and checks status, content type and the exact body.
// An empty wantBody skips the body check. It returns the body.
func do(t *testing.T, h http.Handler, req *http.Request, wantCode int, wantType, wantBody string) string {
	t.Helper()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	got := rec.Body.String()
	if rec.Code != wantCode {
		t.Errorf("status = %d, want %d; body %.300s", rec.Code, wantCode, got)
	}
	if ct := rec.Header().Get("Content-Type"); ct != wantType {
		t.Errorf("Content-Type = %q, want %q", ct, wantType)
	}
	if wantBody != "" && got != wantBody {
		t.Errorf("body = %s\nwant   %s", got, wantBody)
	}
	return got
}

// call sends one JSON request with do.
func call(t *testing.T, h http.Handler, method, path, body string, wantCode int, wantBody string) string {
	t.Helper()
	return do(t, h, httptest.NewRequest(method, path, strings.NewReader(body)), wantCode, "application/json", wantBody)
}

func analyze(t *testing.T, h http.Handler, body string, wantCode int, wantBody string) string {
	t.Helper()
	return call(t, h, http.MethodPost, "/analyze", body, wantCode, wantBody)
}

func assertError(t *testing.T, body, contains string) {
	t.Helper()
	var e struct {
		Error string `json:"error"`
	}
	if err := json.Unmarshal([]byte(body), &e); err != nil || e.Error == "" {
		t.Fatalf("not an error body: %.300s", body)
	}
	if !strings.Contains(e.Error, contains) {
		t.Fatalf("error %q does not contain %q", e.Error, contains)
	}
}

func TestEntityName(t *testing.T) {
	for label, want := range map[string]string{
		"EMAIL": "EMAIL_ADDRESS", "PHONE": "PHONE_NUMBER", "CREDIT-CARD": "CREDIT_CARD",
		"IBAN": "IBAN_CODE", "IP-ADDRESS": "IP_ADDRESS", "IPV6-ADDRESS": "IP_ADDRESS",
		"SSN": "US_SSN", "BSN": "NL_BSN", "PASSPORT": "US_PASSPORT",
		"DRIVER-LICENSE": "US_DRIVER_LICENSE", "BANK-ACCOUNT": "US_BANK_NUMBER",
		"PERSON": "PERSON", "LOCATION": "LOCATION", "ORGANIZATION": "ORGANIZATION",
		"DATE_TIME": "DATE_TIME", "AWS-ACCESS-KEY": "AWS_ACCESS_KEY", "HIGH-ENTROPY": "HIGH_ENTROPY",
	} {
		if got := EntityName(label); got != want {
			t.Errorf("EntityName(%q) = %q, want %q", label, got, want)
		}
	}
}

func TestAnalyze_Email(t *testing.T) {
	analyze(t, regex(), `{"text":"mail a@b.co","language":"en"}`, 200,
		`[{"entity_type":"EMAIL_ADDRESS","start":5,"end":11,"score":1}]`)
}

func TestAnalyze_CodePointOffsets(t *testing.T) {
	analyze(t, regex(), `{"text":"Zoë 🎉 a@b.co","language":"nl"}`, 200,
		`[{"entity_type":"EMAIL_ADDRESS","start":6,"end":12,"score":1}]`)
	// The same characters as raw UTF-8 bytes.
	analyze(t, regex(), "{\"text\":\"Zoë \U0001F389 a@b.co\",\"language\":\"nl\"}", 200,
		`[{"entity_type":"EMAIL_ADDRESS","start":6,"end":12,"score":1}]`)
}

func TestAnalyze_EntitiesFilterKeepsOverlapped(t *testing.T) {
	analyze(t, regex(), `{"text":"postgres://u@example.com/db","language":"en","entities":["EMAIL_ADDRESS"]}`, 200,
		`[{"entity_type":"EMAIL_ADDRESS","start":11,"end":24,"score":1}]`)
}

func TestAnalyze_UnfilteredKeepsOverlapsOfOtherTypes(t *testing.T) {
	h := New(fake{findings: []detect.Finding{span(2, 5, "EMAIL", 1), span(0, 9, "CONNECTION-STRING", 1)}})
	want := `[{"entity_type":"CONNECTION_STRING","start":0,"end":9,"score":1},{"entity_type":"EMAIL_ADDRESS","start":2,"end":5,"score":1}]`
	analyze(t, h, `{"text":"123456789","language":"en"}`, 200, want)
	analyze(t, h, `{"text":"123456789","language":"en","entities":[]}`, 200, want)
}

func TestAnalyze_DropsContainedSameType(t *testing.T) {
	h := New(fake{findings: []detect.Finding{
		span(2, 4, "IP-ADDRESS", 1),
		span(0, 6, "IPV6-ADDRESS", 1), // contains the first; same entity name
		span(0, 6, "IP-ADDRESS", 1),   // exact duplicate: one must stay
		span(4, 9, "IP-ADDRESS", 1),   // partial overlap: stays
	}})
	analyze(t, h, `{"text":"123456789","language":"en"}`, 200,
		`[{"entity_type":"IP_ADDRESS","start":0,"end":6,"score":1},{"entity_type":"IP_ADDRESS","start":4,"end":9,"score":1}]`)
}

func TestAnalyze_UnknownEntityIsNotAnError(t *testing.T) {
	analyze(t, regex(), `{"text":"mail a@b.co","language":"en","entities":["NOPE"]}`, 200, `[]`)
}

func TestAnalyze_ScoreThreshold(t *testing.T) {
	h := New(fake{findings: []detect.Finding{span(0, 1, "HIGH-ENTROPY", 0.6), span(2, 3, "EMAIL", 1)}})
	analyze(t, h, `{"text":"abc","language":"en","score_threshold":0.7}`, 200,
		`[{"entity_type":"EMAIL_ADDRESS","start":2,"end":3,"score":1}]`)
	// A score equal to the threshold stays.
	analyze(t, h, `{"text":"abc","language":"en","score_threshold":0.6}`, 200,
		`[{"entity_type":"HIGH_ENTROPY","start":0,"end":1,"score":0.6},{"entity_type":"EMAIL_ADDRESS","start":2,"end":3,"score":1}]`)
}

func TestAnalyze_AdHoc(t *testing.T) {
	recognizers := `[
	 {"name":"ids","supported_language":"nl","supported_entity":"CUSTOMER_ID",
	  "patterns":[{"name":"p","regex":"^klant-\\d+$","score":0.4}],"context":["klant"]},
	 {"name":"names","supported_entity":"PERSON","deny_list":["zoë","a.b"]},
	 {"name":"other","supported_language":"de","supported_entity":"GERMAN","deny_list":["klant"]}
	]`
	// Line 2 tests (?m) and (?i). "Zoëy", "ézoë" and "axb" are not whole words.
	text := `x\nKLANT-42\nZOË Zoëy ézoë axb (a.b)`
	analyze(t, New(fake{}), `{"text":"`+text+`","language":"nl","ad_hoc_recognizers":`+recognizers+`}`, 200,
		`[{"entity_type":"CUSTOMER_ID","start":2,"end":10,"score":0.4},`+
			`{"entity_type":"PERSON","start":11,"end":14,"score":1},`+
			`{"entity_type":"PERSON","start":30,"end":33,"score":1}]`)
}

func TestAnalyze_AdHocDenyListRetriesAfterRejectedMatch(t *testing.T) {
	// The first "a-a" starts inside a word; the second one overlaps it and is whole.
	analyze(t, New(fake{}), `{"text":"xa-a-a","language":"en","ad_hoc_recognizers":[{"name":"d","supported_entity":"D","deny_list":["a-a",""]}]}`, 200,
		`[{"entity_type":"D","start":3,"end":6,"score":1}]`)
}

func TestAnalyze_AdHocFilteredByEntities(t *testing.T) {
	analyze(t, New(fake{}), `{"text":"abc","language":"en","entities":["X"],"ad_hoc_recognizers":[{"name":"d","supported_entity":"Y","deny_list":["abc"]}]}`, 200, `[]`)
}

func TestAnalyze_BadAdHocRegex(t *testing.T) {
	// Also a 400 when the recognizer is for another language, or the text is empty.
	for _, req := range []string{`"text":"abc","language":"en"`, `"text":"abc","language":"nl"`, `"text":"","language":"en"`} {
		body := analyze(t, regex(), `{`+req+`,"ad_hoc_recognizers":[{"name":"lookahead-rec","supported_language":"en","supported_entity":"X","patterns":[{"name":"p","regex":"(?=x)","score":1}]}]}`, 400, "")
		assertError(t, body, "lookahead-rec")
	}
}

func TestAnalyze_AdHocWithoutEntity(t *testing.T) {
	body := analyze(t, regex(), `{"text":"abc","language":"en","ad_hoc_recognizers":[{"name":"noent","deny_list":["abc"]}]}`, 400, "")
	assertError(t, body, "noent")
}

func TestAnalyze_BadRequests(t *testing.T) {
	h := regex()
	for _, body := range []string{
		`{"text":"a@b.co"}`, `{"text":"a@b.co","language":""}`, `{"language":"en"}`,
		`{"text":null,"language":"en"}`, `not json`, `null`, ``,
		`{"text":"a","language":"en"} trailing`, `{"text":["a"],"language":"en"}`,
	} {
		assertError(t, analyze(t, h, body, 400, ""), "")
	}
	assertError(t, call(t, h, http.MethodGet, "/analyze", "", 405, ""), "")

	big := `{"language":"en","text":"` + strings.Repeat("a", 21<<20) + `"}`
	assertError(t, analyze(t, h, big, 413, ""), "")
	// Without a Content-Length the limit still applies.
	req := httptest.NewRequest(http.MethodPost, "/analyze", strings.NewReader(big))
	req.ContentLength = -1
	do(t, h, req, 413, "application/json", "")

	analyze(t, h, `{"text":"","language":"en"}`, 200, `[]`)
}

func TestAnalyze_DetectorError(t *testing.T) {
	body := analyze(t, New(fake{err: errors.New("model missing")}), `{"text":"abc","language":"en"}`, 500, "")
	assertError(t, body, "model missing")
}

func TestAnalyze_DetectorBadOffsets(t *testing.T) {
	for _, f := range []detect.Finding{span(-1, 2, "X", 1), span(2, 1, "X", 1), span(0, 4, "X", 1)} {
		body := analyze(t, New(fake{findings: []detect.Finding{f}}), `{"text":"abc","language":"en"}`, 500, "")
		assertError(t, body, "offset")
	}
}

func TestAnalyze_OffsetInsideRuneCoversTheRune(t *testing.T) {
	// "éé" is 4 bytes; 1..3 cuts both characters.
	analyze(t, New(fake{findings: []detect.Finding{span(1, 3, "X", 1)}}), `{"text":"éé","language":"en"}`, 200,
		`[{"entity_type":"X","start":0,"end":2,"score":1}]`)
}

func TestHealth(t *testing.T) {
	do(t, regex(), httptest.NewRequest(http.MethodGet, "/health", nil), 200, "text/plain; charset=utf-8", "Redactr service is up\n")
}

func TestAnalyze_KeepsContainedWithHigherScore(t *testing.T) {
	// A sure finding must not vanish into a weaker, wider one: a score
	// threshold on the caller's side would then drop both.
	h := New(fake{findings: []detect.Finding{
		span(0, 9, "X", 0.6),
		span(1, 8, "X", 0.5), // lower: dropped
		span(2, 6, "X", 1),   // higher than every container: stays
		span(3, 5, "X", 1),   // equal to the one above: dropped
		span(3, 4, "X", 0.6), // lower than a container: dropped
	}})
	analyze(t, h, `{"text":"123456789","language":"en"}`, 200,
		`[{"entity_type":"X","start":0,"end":9,"score":0.6},{"entity_type":"X","start":2,"end":6,"score":1}]`)
}

// The limit on matches applies after the entities and score filters.
func TestAnalyze_MatchLimitAfterFilters(t *testing.T) {
	var f []detect.Finding
	for range maxMatches + 50000 {
		f = append(f, span(0, 1, "PHONE", 1))
	}
	for i := range 40 {
		f = append(f, span(i, i+1, "EMAIL", 1))
	}
	text := strings.Repeat("a", 40)
	body := analyze(t, New(fake{findings: f}), `{"text":"`+text+`","language":"en","entities":["EMAIL_ADDRESS"]}`, 200, "")
	var res []result
	if err := json.Unmarshal([]byte(body), &res); err != nil || len(res) != 40 {
		t.Fatalf("got %d results, err %v", len(res), err)
	}
	// The same for ad-hoc matches.
	rec := `{"name":"r","supported_entity":"X","patterns":[{"regex":"b","score":1}]}`
	rec2 := `{"name":"e","supported_entity":"Y","patterns":[{"regex":"c","score":1}]}`
	big := strings.Repeat("b", maxMatches+10) + "cc"
	body = analyze(t, New(fake{}), `{"text":"`+big+`","language":"en","entities":["Y"],"ad_hoc_recognizers":[`+rec+`,`+rec2+`]}`, 200, "")
	if err := json.Unmarshal([]byte(body), &res); err != nil || len(res) != 2 {
		t.Fatalf("ad hoc: got %d results, err %v", len(res), err)
	}
}
