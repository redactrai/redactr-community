package api

import (
	"cmp"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"unicode/utf8"
)

type operator struct {
	Type     string `json:"type"`
	NewValue string `json:"new_value"`
}

type anonymizeRequest struct {
	Text *string `json:"text"`
	// Other analyzer fields are ignored.
	AnalyzerResults []struct {
		EntityType string  `json:"entity_type"`
		Start      *int    `json:"start"`
		End        *int    `json:"end"`
		Score      float64 `json:"score"`
	} `json:"analyzer_results"`
	Anonymizers map[string]operator `json:"anonymizers"`
}

type item struct {
	EntityType string `json:"entity_type"`
	Start      int    `json:"start"` // code point offsets in the output text
	End        int    `json:"end"`
	Operator   string `json:"operator"`
	Text       string `json:"text"`
}

type anonymizeResponse struct {
	Text  string `json:"text"`
	Items []item `json:"items"`
}

func (s *server) anonymize(w http.ResponseWriter, r *http.Request) {
	var req anonymizeRequest
	if !readJSON(w, r, &req, s.bodyDeadline) {
		return
	}
	release, ok := s.acquire(w, r)
	if !ok {
		return
	}
	defer release()
	if req.Text == nil {
		writeError(w, http.StatusBadRequest, "text is required")
		return
	}
	if req.AnalyzerResults == nil {
		writeError(w, http.StatusBadRequest, "analyzer_results is required")
		return
	}
	for key, op := range req.Anonymizers {
		if op.Type != "replace" && op.Type != "redact" {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("anonymizers %q: unsupported operator %q (use replace or redact)", key, op.Type))
			return
		}
	}

	text := *req.Text
	length := utf8.RuneCountInString(text)
	spans := make([]result, 0, len(req.AnalyzerResults))
	for i, a := range req.AnalyzerResults {
		if a.EntityType == "" || a.Start == nil || a.End == nil {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("analyzer_results[%d]: entity_type, start and end are required", i))
			return
		}
		if *a.Start < 0 || *a.Start > *a.End || *a.End > length {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("analyzer_results[%d]: offsets are out of range", i))
			return
		}
		if *a.Start < *a.End {
			spans = append(spans, result{a.EntityType, *a.Start, *a.End, a.Score})
		}
	}

	// The response size is known before it is built: a new_value that is repeated
	// for many spans can be far larger than the request. The cap is on the final
	// text plus the item texts. As /analyze does, fail instead of returning part
	// of the result.
	index := runeStarts(text)
	merged := union(spans)
	reps := make([]replacement, len(merged))
	size := len(text)
	for i, sp := range merged {
		reps[i].kind, reps[i].text = apply(req.Anonymizers, sp.EntityType)
		size += 2*len(reps[i].text) - (index.byteAt(sp.End) - index.byteAt(sp.Start))
	}
	if size > maxBody {
		writeError(w, http.StatusRequestEntityTooLarge, "the anonymized text is larger than 20 MB")
		return
	}

	var out strings.Builder
	out.Grow(size)
	items := make([]item, 0, len(merged))
	done := 0    // code points of the input already copied
	written := 0 // code points of the output
	for i, sp := range merged {
		before := text[index.byteAt(done):index.byteAt(sp.Start)]
		out.WriteString(before)
		written += utf8.RuneCountInString(before)

		n := utf8.RuneCountInString(reps[i].text)
		out.WriteString(reps[i].text)
		items = append(items, item{sp.EntityType, written, written + n, reps[i].kind, reps[i].text})
		written += n
		done = sp.End
	}
	out.WriteString(text[index.byteAt(done):])
	release() // before the response goes to a possibly slow client
	writeJSON(w, http.StatusOK, anonymizeResponse{Text: out.String(), Items: items})
}

type replacement struct{ kind, text string }

// union merges overlapping spans and sorts them. A merged span takes the type of
// its widest member; on equal width, the higher score, then the earlier start.
func union(spans []result) []result {
	slices.SortFunc(spans, func(a, b result) int {
		return cmp.Or(
			cmp.Compare(a.Start, b.Start),
			cmp.Compare(b.End, a.End),
			cmp.Compare(b.Score, a.Score),
			cmp.Compare(a.EntityType, b.EntityType),
		)
	})
	var out []result
	var width int // of the member that gives the last span its type
	for _, s := range spans {
		w := s.End - s.Start
		if len(out) == 0 || s.Start >= out[len(out)-1].End {
			out = append(out, s)
			width = w
			continue
		}
		last := &out[len(out)-1]
		last.End = max(last.End, s.End)
		if w > width || (w == width && s.Score > last.Score) {
			last.EntityType, last.Score, width = s.EntityType, s.Score, w
		}
	}
	return out
}

// apply returns the operator name and the replacement for an entity type.
func apply(ops map[string]operator, entity string) (string, string) {
	op, ok := ops[entity]
	if !ok {
		op = ops["DEFAULT"]
	}
	switch {
	case op.Type == "redact":
		return "redact", ""
	case op.NewValue != "":
		return "replace", op.NewValue
	}
	return "replace", "<" + entity + ">"
}
