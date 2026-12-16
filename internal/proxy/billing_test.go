package proxy

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/redactrai/redactr-community/internal/scanner"
)

// TestHandleBody_PreservesBillingBlock is the regression test for the real bug:
// re-serializing the body reordered JSON keys and broke Anthropic's recognition
// of Claude Code's first system block (x-anthropic-billing-header), producing
//
//	400 x-anthropic-billing-header is a reserved keyword and may not be used in
//	the system prompt.
//
// With surgical byte-replacement, the billing block stays byte-identical (keys in
// the original {type,text} order) while the user-message email is still redacted.
// It fails if handleBody ever goes back to re-marshalling the whole body.
func TestHandleBody_PreservesBillingBlock(t *testing.T) {
	const billing = `{"type":"text","text":"x-anthropic-billing-header: cc_version=2.1.183.ea1; cc_entrypoint=cli; cch=1238c;"}`
	body := []byte(`{"model":"claude-haiku-4-5-20251001","messages":[{"role":"user","content":[{"type":"text","text":"can you see my email rguha@something.com"}]}],"system":[` +
		billing + `,{"type":"text","text":"You are Claude Code."}],"tools":[]}`)

	h := newBodyHandler(scannerFind(scanner.New()))
	out, n, err := h.handleBody(body)
	if err != nil {
		t.Fatal(err)
	}
	if n == 0 {
		t.Fatal("expected the email to be redacted")
	}
	s := string(out)
	if !strings.Contains(s, billing) {
		t.Errorf("billing system block was altered (key order/bytes changed):\n%s", s)
	}
	if strings.Contains(s, "rguha@something.com") {
		t.Errorf("email was not redacted:\n%s", s)
	}
	var p map[string]interface{}
	if err := json.Unmarshal(out, &p); err != nil {
		t.Fatalf("output is not valid JSON: %v", err)
	}
}

// The billing exemption covers only a whole marker value in the top-level
// "system". The same prefix anywhere else is user content.
func TestHandleBody_BillingPrefixElsewhereIsRedacted(t *testing.T) {
	const email = "rguha@something.com"
	const v = `"x-anthropic-billing-header: ` + email + `"`
	const marker = `"x-anthropic-billing-header: cc_version=2.1.183; cch=1238c;`
	cases := map[string]string{
		"message string":      `{"messages":[{"role":"user","content":` + v + `}]}`,
		"message text block":  `{"messages":[{"role":"user","content":[{"type":"text","text":` + v + `}]}]}`,
		"tool result":         `{"messages":[{"role":"user","content":[{"type":"tool_result","tool_use_id":"t","content":` + v + `}]}]}`,
		"tool input":          `{"messages":[{"role":"assistant","content":[{"type":"tool_use","id":"t","name":"n","input":{"a":` + v + `}}]}]}`,
		"prompt":              `{"prompt":` + v + `}`,
		"nested system":       `{"requests":[{"params":{"system":` + v + `}}]}`,
		"system string":       `{"system":` + v + `}`,
		"system block":        `{"system":[{"type":"text","text":` + v + `}]}`,
		"appended after pair": `{"system":` + marker + ` ` + email + `"}`,
		"appended new line":   `{"system":[{"type":"text","text":` + marker + `\n` + email + `"}]}`,
	}
	h := newBodyHandler(scannerFind(scanner.New()))
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			out, _, err := h.handleBody([]byte(body))
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(out), email) {
				t.Errorf("email was not redacted:\n%s", out)
			}
		})
	}
}

// A marker the scanner would flag shows that the exemption still applies.
func TestHandleBody_BillingMarkerInSystemUnchanged(t *testing.T) {
	const marker = `"x-anthropic-billing-header: cc_version=2.1.183.ea1; cc_entrypoint=cli; cch=1238c;"`
	find := func(s string) []scanner.Span {
		if i := strings.Index(s, "cch="); i >= 0 {
			return []scanner.Span{{Start: i, End: len(s), Label: "TEST"}}
		}
		return nil
	}
	h := newBodyHandler(find)
	for _, body := range []string{
		`{"system":` + marker + `}`,
		`{"system":[{"type":"text","text":` + marker + `}]}`,
	} {
		out, n, err := h.handleBody([]byte(body))
		if err != nil {
			t.Fatal(err)
		}
		if n != 0 || string(out) != body {
			t.Errorf("marker was altered: %s", out)
		}
	}
}
