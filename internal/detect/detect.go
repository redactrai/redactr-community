// Package detect is the common interface of the sensitive-data detectors.
package detect

import (
	"context"

	"github.com/redactrai/redactr-community/internal/scanner"
)

// Finding is one detected span.
type Finding struct {
	Start, End int     // byte offsets in the input
	Label      string  // Redactr label, e.g. "EMAIL", "BSN", "PERSON"
	Score      float64 // 0..1
}

// Detector finds sensitive spans in a text. An error means that the text was
// not checked; it never means that nothing was found.
type Detector interface {
	Detect(ctx context.Context, text, language string) ([]Finding, error)
}

type regexDetector struct{ s *scanner.RegexScanner }

// Regex adapts the rule scanner to Detector. The rules ignore the language.
func Regex(s *scanner.RegexScanner) Detector { return regexDetector{s} }

func (d regexDetector) Detect(ctx context.Context, text, _ string) ([]Finding, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	res, err := d.s.Scan(text)
	if err != nil {
		return nil, err
	}
	out := make([]Finding, 0, len(res.Findings))
	for _, f := range res.Findings {
		out = append(out, Finding{Start: f.Start, End: f.End, Label: f.Label, Score: f.Confidence})
	}
	return out, nil
}

type combined []Detector

// Combine runs the detectors in order and concatenates their findings. The
// first error wins and discards all findings.
func Combine(d ...Detector) Detector { return combined(d) }

func (c combined) Detect(ctx context.Context, text, language string) ([]Finding, error) {
	var out []Finding
	for _, d := range c {
		f, err := d.Detect(ctx, text, language)
		if err != nil {
			return nil, err
		}
		out = append(out, f...)
	}
	return out, nil
}
