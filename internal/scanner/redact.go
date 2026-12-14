package scanner

import (
	"sort"
	"strings"
)

// Span is one region of a text to redact. Offsets are bytes.
type Span struct {
	Start, End int
	Label      string
}

// Placeholder is the text that replaces the span.
func (s Span) Placeholder() string { return "[REDACTED-" + s.Label + "]" }

// Spans returns the regions of text to redact, sorted and non-overlapping.
// Overlapping findings merge into their union, so no part of a match survives.
// The label of the widest finding wins.
func (s *RegexScanner) Spans(text string) []Span {
	res, err := s.Scan(text)
	if err != nil {
		return nil
	}
	f := res.Findings
	sort.SliceStable(f, func(i, j int) bool {
		if f[i].Start != f[j].Start {
			return f[i].Start < f[j].Start
		}
		return f[i].End > f[j].End
	})
	var out []Span
	widest := 0
	for _, fd := range f {
		if n := len(out); n > 0 && fd.Start < out[n-1].End {
			if fd.End > out[n-1].End {
				out[n-1].End = fd.End
			}
			if w := fd.End - fd.Start; w > widest {
				widest, out[n-1].Label = w, fd.Label
			}
			continue
		}
		out = append(out, Span{Start: fd.Start, End: fd.End, Label: fd.Label})
		widest = fd.End - fd.Start
	}
	return out
}

// Apply replaces the spans (as returned by Spans) with their placeholders.
func Apply(text string, spans []Span) string {
	var b strings.Builder
	last := 0
	for _, sp := range spans {
		b.WriteString(text[last:sp.Start])
		b.WriteString(sp.Placeholder())
		last = sp.End
	}
	b.WriteString(text[last:])
	return b.String()
}

// Redact replaces detected findings with [REDACTED-<LABEL>] and returns the
// redacted text and the count applied.
func (s *RegexScanner) Redact(text string) (string, int, error) {
	spans := s.Spans(text)
	if len(spans) == 0 {
		return text, 0, nil
	}
	return Apply(text, spans), len(spans), nil
}
