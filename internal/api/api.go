// Package api serves Presidio's analyzer and anonymizer HTTP API on top of a
// Redactr detector. Request text is never logged.
package api

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"

	"github.com/redactrai/redactr-community/internal/detect"
)

// maxBody is the largest request body that the service accepts.
const maxBody = 20 << 20

// New returns the handler for /analyze, /anonymize and /health.
func New(d detect.Detector) http.Handler {
	s := &server{detector: d}
	mux := http.NewServeMux()
	mux.HandleFunc("/analyze", s.analyze)
	mux.HandleFunc("/anonymize", anonymize)
	mux.HandleFunc("/health", health)
	return mux
}

type server struct{ detector detect.Detector }

type analyzeRequest struct {
	Text             *string      `json:"text"`
	Language         string       `json:"language"`
	Entities         []string     `json:"entities"`
	ScoreThreshold   float64      `json:"score_threshold"`
	AdHocRecognizers []recognizer `json:"ad_hoc_recognizers"`
}

// result is one analyzer result. Start and End are byte offsets until the
// response is built, and code point offsets in the response.
type result struct {
	EntityType string  `json:"entity_type"`
	Start      int     `json:"start"`
	End        int     `json:"end"`
	Score      float64 `json:"score"`
}

func (s *server) analyze(w http.ResponseWriter, r *http.Request) {
	var req analyzeRequest
	if !readJSON(w, r, &req) {
		return
	}
	if req.Text == nil {
		writeError(w, http.StatusBadRequest, "text is required")
		return
	}
	if req.Language == "" {
		writeError(w, http.StatusBadRequest, "language is required")
		return
	}
	custom, err := compileAdHoc(req.AdHocRecognizers, req.Language)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	text := *req.Text
	if text == "" {
		writeJSON(w, http.StatusOK, []result{})
		return
	}

	findings, err := s.detector.Detect(r.Context(), text, req.Language)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "detection failed: "+err.Error())
		return
	}
	all := make([]result, 0, len(findings))
	for _, f := range findings {
		if f.Start < 0 || f.Start > f.End || f.End > len(text) {
			writeError(w, http.StatusInternalServerError, "detection failed: detector returned an offset out of range")
			return
		}
		all = append(all, result{EntityName(f.Label), f.Start, f.End, f.Score})
	}
	all = append(all, custom.find(text)...)

	all = slices.DeleteFunc(all, func(x result) bool {
		return x.Score < req.ScoreThreshold ||
			(len(req.Entities) > 0 && !slices.Contains(req.Entities, x.EntityType))
	})
	all = dropContained(all)

	starts := runeStarts(text)
	for i := range all {
		// An offset inside a character widens the span to the whole character.
		start, exact := slices.BinarySearch(starts, all[i].Start)
		if !exact {
			start--
		}
		end, _ := slices.BinarySearch(starts, all[i].End)
		all[i].Start, all[i].End = start, end
	}
	writeJSON(w, http.StatusOK, all)
}

// dropContained sorts by start and drops each result that lies inside another
// result of the same type, unless its score is higher than that of every such
// container. Of identical spans, the highest score stays.
func dropContained(all []result) []result {
	slices.SortFunc(all, func(a, b result) int {
		return cmp.Or(
			cmp.Compare(a.Start, b.Start),
			cmp.Compare(b.End, a.End),
			cmp.Compare(a.EntityType, b.EntityType),
			cmp.Compare(b.Score, a.Score),
		)
	})
	// Per type, the kept results that can still contain a later one. Results of
	// one score share an entry, so a list is as long as the number of scores.
	open := map[string][]result{}
	return slices.DeleteFunc(all, func(x result) bool {
		kept := slices.DeleteFunc(open[x.EntityType], func(k result) bool { return k.End <= x.Start })
		if slices.ContainsFunc(kept, func(k result) bool { return k.End >= x.End && k.Score >= x.Score }) {
			open[x.EntityType] = kept
			return true
		}
		kept = slices.DeleteFunc(kept, func(k result) bool { return k.End <= x.End && k.Score <= x.Score })
		open[x.EntityType] = append(kept, x)
		return false
	})
}

// runeStarts returns the byte offset of each code point, then len(text). The
// index in this list is the code point offset.
func runeStarts(text string) []int {
	starts := make([]int, 0, len(text)+1)
	for i := range text {
		starts = append(starts, i)
	}
	return append(starts, len(text))
}

func health(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeError(w, http.StatusMethodNotAllowed, "use GET")
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = io.WriteString(w, "Redactr service is up\n")
}

// readJSON decodes a POST body into v. On failure it writes the error response
// and returns false.
func readJSON(w http.ResponseWriter, r *http.Request, v any) bool {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeError(w, http.StatusMethodNotAllowed, "use POST")
		return false
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBody))
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			writeError(w, http.StatusRequestEntityTooLarge, "request body is larger than 20 MB")
		} else {
			writeError(w, http.StatusBadRequest, "cannot read the request body")
		}
		return false
	}
	// The decoder error is not returned: it can quote the request.
	if json.Unmarshal(body, v) != nil {
		writeError(w, http.StatusBadRequest, "request body is not valid JSON for this endpoint")
		return false
	}
	return true
}

func writeError(w http.ResponseWriter, code int, message string) {
	writeJSON(w, code, map[string]string{"error": message})
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false) // keep "<EMAIL_ADDRESS>" readable
	if err := enc.Encode(v); err != nil {
		code = http.StatusInternalServerError
		buf.Reset()
		buf.WriteString(`{"error":"cannot encode the response"}`)
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_, _ = w.Write(bytes.TrimSuffix(buf.Bytes(), []byte("\n")))
}
