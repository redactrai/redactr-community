// Package api serves Presidio's analyzer and anonymizer HTTP API on top of a
// Redactr detector. Request text is never logged.
package api

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"runtime"
	"slices"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/redactrai/redactr-community/internal/detect"
)

var (
	errCancelled = errors.New("the request was cancelled")
	errTimeout   = errors.New("the request took longer than its time budget")
	errBusy      = errors.New("the service is busy")
)

const (
	// maxBody is the largest request body that the service accepts, and the
	// largest text that /anonymize returns.
	maxBody = 20 << 20
	// defaultTimeout is the time that one analysis may take once it has a slot.
	defaultTimeout = 30 * time.Second
	// defaultSlotWait is the time that a request waits for a slot.
	defaultSlotWait = 30 * time.Second
	// defaultBodyDeadline is the time that a client has to send the request body.
	defaultBodyDeadline = 30 * time.Second
)

// New returns the handler for /analyze, /anonymize, /supportedentities and /health.
func New(d detect.Detector) http.Handler { return newServer(d).handler() }

func newServer(d detect.Detector) *server {
	return &server{
		detector: d,
		slots:    make(chan struct{}, runtime.GOMAXPROCS(0)),
		timeout:  defaultTimeout,
		slotWait: defaultSlotWait,

		bodyDeadline: defaultBodyDeadline,
	}
}

func (s *server) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/analyze", s.analyze)
	mux.HandleFunc("/anonymize", s.anonymize)
	mux.HandleFunc("/supportedentities", supportedEntitiesHandler)
	mux.HandleFunc("/health", health)
	return mux
}

type server struct {
	detector detect.Detector
	slots    chan struct{} // one per /analyze or /anonymize request at work
	timeout  time.Duration // for the analysis of one request
	slotWait time.Duration // for a free slot

	bodyDeadline time.Duration // for the client to send the request body
}

// acquire waits for a slot, after the request body is read. On timeout or when
// the client leaves, it writes a 503 and returns false. The release function
// can be called more than once.
func (s *server) acquire(w http.ResponseWriter, r *http.Request) (release func(), ok bool) {
	ctx, cancel := context.WithTimeout(r.Context(), s.slotWait)
	defer cancel()
	// A select picks at random, so a cancelled request is checked first.
	if _, err := cancelled(ctx); err == nil {
		select {
		case s.slots <- struct{}{}:
			var once sync.Once
			return func() { once.Do(func() { <-s.slots }) }, true
		case <-ctx.Done():
		}
	}
	err := errBusy
	if r.Context().Err() != nil {
		err = errCancelled
	}
	writeError(w, http.StatusServiceUnavailable, err.Error())
	return nil, false
}

// cancelled reports, as a 503 and an error, that ctx has ended. When ctx is
// still open, the error is nil.
func cancelled(ctx context.Context) (int, error) {
	switch {
	case ctx.Err() == nil:
		return 0, nil
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		return http.StatusServiceUnavailable, errTimeout
	}
	return http.StatusServiceUnavailable, errCancelled
}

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
	if !readJSON(w, r, &req, s.bodyDeadline) {
		return
	}
	release, ok := s.acquire(w, r)
	if !ok {
		return
	}
	defer release()
	results, code, err := s.run(r.Context(), req)
	release() // before the response goes to a possibly slow client
	if err != nil {
		writeError(w, code, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, results)
}

// run does the work of one /analyze request, within its time budget. The caller
// holds a slot. On failure it returns the status code and the error.
func (s *server) run(ctx context.Context, req analyzeRequest) ([]result, int, error) {
	ctx, stop := context.WithTimeout(ctx, s.timeout)
	defer stop()
	if req.Text == nil {
		return nil, http.StatusBadRequest, errors.New("text is required")
	}
	if req.Language == "" {
		return nil, http.StatusBadRequest, errors.New("language is required")
	}
	custom, err := compileAdHoc(ctx, req.AdHocRecognizers, req.Language)
	if code, stopped := cancelled(ctx); stopped != nil {
		return nil, code, stopped
	}
	if err != nil {
		return nil, http.StatusBadRequest, err
	}
	text := *req.Text
	if text == "" {
		return []result{}, http.StatusOK, nil
	}

	findings, err := s.detector.Detect(ctx, text, req.Language)
	if code, stopped := cancelled(ctx); stopped != nil {
		return nil, code, stopped
	}
	if err != nil {
		return nil, http.StatusInternalServerError, fmt.Errorf("detection failed: %w", err)
	}
	// The limit on matches counts the results that stay after these filters.
	keep := func(x result) bool {
		return x.Score >= req.ScoreThreshold &&
			(len(req.Entities) == 0 || slices.Contains(req.Entities, x.EntityType))
	}
	all := []result{}
	for _, f := range findings {
		if f.Start < 0 || f.Start > f.End || f.End > len(text) {
			return nil, http.StatusInternalServerError, errors.New("detection failed: detector returned an offset out of range")
		}
		if x := (result{EntityName(f.Label), f.Start, f.End, f.Score}); keep(x) {
			if all = append(all, x); len(all) > maxMatches {
				return nil, http.StatusUnprocessableEntity, errTooManyMatches
			}
		}
	}
	matches, err := custom.find(ctx, text, maxMatches-len(all), keep)
	switch {
	case errors.Is(err, errTooManyMatches):
		return nil, http.StatusUnprocessableEntity, err
	case err != nil:
		code, stopped := cancelled(ctx)
		if stopped == nil {
			stopped = err
			code = http.StatusInternalServerError
		}
		return nil, code, stopped
	}
	all = append(all, matches...)

	all = dropContained(all)

	index := runeStarts(text)
	for i := range all {
		// An offset inside a character widens the span to the whole character.
		all[i].Start, all[i].End = index.cpFloor(all[i].Start), index.cpCeil(all[i].End)
	}
	return all, http.StatusOK, nil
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

// runeIndex converts between byte offsets and code point offsets of one text.
type runeIndex struct {
	starts []int32 // byte offset of each code point, then len(text); nil for ASCII
	n      int     // code points
}

// runeStarts indexes text. A pure ASCII text has no table: its offsets are equal.
func runeStarts(text string) runeIndex {
	n := utf8.RuneCountInString(text)
	if n == len(text) {
		return runeIndex{n: n}
	}
	// Offsets fit in an int32: a text is at most maxBody bytes.
	starts := make([]int32, 0, n+1)
	for i := range text {
		starts = append(starts, int32(i))
	}
	return runeIndex{append(starts, int32(len(text))), n}
}

// len returns the number of code points.
func (x runeIndex) len() int { return x.n }

// byteAt returns the byte offset of code point cp.
func (x runeIndex) byteAt(cp int) int {
	if x.starts == nil {
		return cp
	}
	return int(x.starts[cp])
}

// cpFloor returns the code point that holds byte offset b.
func (x runeIndex) cpFloor(b int) int {
	if x.starts == nil {
		return b
	}
	cp, exact := slices.BinarySearch(x.starts, int32(b))
	if !exact {
		cp--
	}
	return cp
}

// cpCeil returns the first code point that starts at or after byte offset b.
func (x runeIndex) cpCeil(b int) int {
	if x.starts == nil {
		return b
	}
	cp, _ := slices.BinarySearch(x.starts, int32(b))
	return cp
}

func health(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeError(w, http.StatusMethodNotAllowed, "use GET")
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = io.WriteString(w, "Redactr service is up\n")
}

// readJSON decodes a POST body into v. The client has the given time to send the
// body. On failure it writes the error response and returns false.
func readJSON(w http.ResponseWriter, r *http.Request, v any, deadline time.Duration) bool {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeError(w, http.StatusMethodNotAllowed, "use POST")
		return false
	}
	rc := http.NewResponseController(w)
	// An error means the server does not support deadlines: read without one.
	_ = rc.SetReadDeadline(time.Now().Add(deadline))
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBody))
	_ = rc.SetReadDeadline(time.Time{})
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
	if code == http.StatusServiceUnavailable {
		w.Header().Set("Retry-After", "1")
	}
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
