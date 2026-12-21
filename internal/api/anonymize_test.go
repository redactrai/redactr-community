package api

import (
	"net/http"
	"testing"
)

func postAnon(t *testing.T, body string, wantCode int, wantBody string) string {
	t.Helper()
	return call(t, New(fake{}), http.MethodPost, "/anonymize", body, wantCode, wantBody)
}

func TestAnonymize_Default(t *testing.T) {
	postAnon(t, `{"text":"mail a@b.co now","analyzer_results":[{"entity_type":"EMAIL_ADDRESS","start":5,"end":11,"score":1,"analysis_explanation":null,"recognition_metadata":{}}]}`, 200,
		`{"text":"mail <EMAIL_ADDRESS> now","items":[{"entity_type":"EMAIL_ADDRESS","start":5,"end":20,"operator":"replace","text":"<EMAIL_ADDRESS>"}]}`)
}

func TestAnonymize_UnicodeUnsortedOverlap(t *testing.T) {
	// Code points: Z0 o1 ë2 _3 🎉4 _5 then "0123456789" at 6..16, _16, ë17, 18 is the end.
	// The later span comes first. A(6..9) and B(8..14) merge: B is wider.
	postAnon(t, `{"text":"Zoë 🎉 0123456789 ë","analyzer_results":[
	 {"entity_type":"LAST","start":17,"end":18},
	 {"entity_type":"A","start":6,"end":9},
	 {"entity_type":"B","start":8,"end":14},
	 {"entity_type":"TOUCH","start":14,"end":16}]}`, 200,
		"{\"text\":\"Zoë \U0001F389 <B><TOUCH> <LAST>\",\"items\":["+
			`{"entity_type":"B","start":6,"end":9,"operator":"replace","text":"<B>"},`+
			`{"entity_type":"TOUCH","start":9,"end":16,"operator":"replace","text":"<TOUCH>"},`+
			`{"entity_type":"LAST","start":17,"end":23,"operator":"replace","text":"<LAST>"}]}`)
}

func TestAnonymize_OverlapTypeTieBreak(t *testing.T) {
	// Equal widths: the higher score wins, then the earlier start.
	postAnon(t, `{"text":"abcdef","analyzer_results":[{"entity_type":"A","start":0,"end":3,"score":0.5},{"entity_type":"B","start":2,"end":5,"score":0.9}]}`, 200,
		`{"text":"<B>f","items":[{"entity_type":"B","start":0,"end":3,"operator":"replace","text":"<B>"}]}`)
	postAnon(t, `{"text":"abcdef","analyzer_results":[{"entity_type":"B","start":2,"end":5,"score":1},{"entity_type":"A","start":0,"end":3,"score":1}]}`, 200,
		`{"text":"<A>f","items":[{"entity_type":"A","start":0,"end":3,"operator":"replace","text":"<A>"}]}`)
}

func TestAnonymize_Operators(t *testing.T) {
	const req = `{"text":"a b c","analyzer_results":[{"entity_type":"X","start":0,"end":1},{"entity_type":"Y","start":2,"end":3},{"entity_type":"Z","start":4,"end":5}],"anonymizers":`
	postAnon(t, req+`{"X":{"type":"replace","new_value":"ëë"},"Y":{"type":"redact"}}}`, 200,
		"{\"text\":\"ëë  <Z>\",\"items\":["+
			"{\"entity_type\":\"X\",\"start\":0,\"end\":2,\"operator\":\"replace\",\"text\":\"ëë\"},"+
			`{"entity_type":"Y","start":3,"end":3,"operator":"redact","text":""},`+
			`{"entity_type":"Z","start":4,"end":7,"operator":"replace","text":"<Z>"}]}`)
	// DEFAULT applies where no type key exists. An empty new_value means <TYPE>.
	postAnon(t, req+`{"DEFAULT":{"type":"redact"},"Y":{"type":"replace","new_value":""}}}`, 200,
		`{"text":" <Y> ","items":[{"entity_type":"X","start":0,"end":0,"operator":"redact","text":""},`+
			`{"entity_type":"Y","start":1,"end":4,"operator":"replace","text":"<Y>"},`+
			`{"entity_type":"Z","start":5,"end":5,"operator":"redact","text":""}]}`)
	// An unknown operator is a 400, also when no result uses it.
	for _, a := range []string{`{"X":{"type":"mask"}}`, `{"UNUSED":{"type":"hash"}}`, `{"DEFAULT":{}}`} {
		assertError(t, postAnon(t, req+a+`}`, 400, ""), "operator")
	}
}

func TestAnonymize_BadOffsets(t *testing.T) {
	for _, r := range []string{
		`{"entity_type":"X","start":-1,"end":2}`,
		`{"entity_type":"X","start":2,"end":1}`,
		`{"entity_type":"X","start":0,"end":4}`, // past the end; the text is 6 bytes
		`{"entity_type":"X","start":4,"end":4}`,
		`{"entity_type":"X","end":1}`,
		`{"entity_type":"X","start":0}`,
		`{"start":0,"end":1}`,
		`null`,
	} {
		body := postAnon(t, `{"text":"ëëë","analyzer_results":[`+r+`]}`, 400, "")
		assertError(t, body, "analyzer_results")
	}
}

func TestAnonymize_NoResults(t *testing.T) {
	postAnon(t, `{"text":"hello","analyzer_results":[]}`, 200, `{"text":"hello","items":[]}`)
	postAnon(t, `{"text":"","analyzer_results":[]}`, 200, `{"text":"","items":[]}`)
	// An empty span covers nothing and is skipped.
	postAnon(t, `{"text":"hello","analyzer_results":[{"entity_type":"X","start":2,"end":2}]}`, 200, `{"text":"hello","items":[]}`)
}

func TestAnonymize_BadRequests(t *testing.T) {
	for _, body := range []string{`{"analyzer_results":[]}`, `{"text":"a"}`, `{"text":"a","analyzer_results":null}`, `x`} {
		assertError(t, postAnon(t, body, 400, ""), "")
	}
	assertError(t, call(t, New(fake{}), http.MethodGet, "/anonymize", "", 405, ""), "")
}
