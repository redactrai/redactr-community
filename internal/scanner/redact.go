package scanner

import (
	"regexp"
	"sort"
	"strings"
)

// Span is one region of a text to redact. Offsets are bytes.
type Span struct {
	Start, End int
	Label      string
}

// placeholderPrefix starts every placeholder; rules use it to skip our own.
const placeholderPrefix = "[REDACTED-"

// Placeholder is the text that replaces the span.
func (s Span) Placeholder() string { return placeholderPrefix + s.Label + "]" }

// Spans returns the regions of text to redact, sorted and non-overlapping.
func (s *RegexScanner) Spans(text string) []Span {
	res, err := s.Scan(text)
	if err != nil {
		return nil
	}
	return merge(toSpans(res.Findings))
}

// CredentialSpans is Spans with only the credential rules. It is for values that
// the provider reads, such as URLs.
func (s *RegexScanner) CredentialSpans(text string) []Span {
	return merge(toSpans(s.match(text, func(p compiledPattern) bool { return p.credential })))
}

// SpansKeyed is Spans for a value that has a name, such as a member of tool
// input. The name gives the keyword rules their context, and a name of a
// credential marks the whole value.
func (s *RegexScanner) SpansKeyed(key, value string) []Span {
	spans := s.Spans(value)
	prefix := key + "="
	joined := prefix + value
	for _, f := range s.match(joined, func(p compiledPattern) bool { return p.keyed }) {
		if f.End > len(prefix) {
			spans = append(spans, Span{Start: max(f.Start-len(prefix), 0), End: f.End - len(prefix), Label: f.Label})
		}
	}
	if label := credentialKey(key, value); label != "" {
		spans = append(spans, Span{Start: 0, End: len(value), Label: label})
	}
	return merge(spans)
}

var credentialKeyRe = regexp.MustCompile(`(?:password|passwd|pwd|passphrase|passcode|_pass|secret|token|api_?key|access_?key|private_?key|credential)$`)

var sessionKeyRe = regexp.MustCompile(`(?i)` + sessionName + `$`)

// credentialKey returns the label for a value whose whole name says that it is a
// credential, or "" if it does not.
func credentialKey(key, value string) string {
	name := strings.ToLower(camelRe.ReplaceAllString(key, "${1}_${2}"))
	name = strings.NewReplacer("-", "_", ".", "_").Replace(name)
	if sessionKeyRe.MatchString(name) && len(value) >= 4 && sessionValue(value) > 0 {
		return "SESSION"
	}
	if !credentialKeyRe.MatchString(name) || len(value) < 4 || secretValue(value) == 0 || notSecret(key, value) {
		return ""
	}
	if strings.HasSuffix(name, "password") || strings.HasSuffix(name, "passwd") || strings.HasSuffix(name, "pwd") {
		return "PASSWORD"
	}
	return "ENV-SECRET"
}

func toSpans(findings []Finding) []Span {
	out := make([]Span, len(findings))
	for i, f := range findings {
		out[i] = Span{Start: f.Start, End: f.End, Label: f.Label}
	}
	return out
}

// merge sorts spans and joins overlapping ones into their union, so no part of a
// match survives. The label of the widest span wins.
func merge(spans []Span) []Span {
	sort.SliceStable(spans, func(i, j int) bool {
		if spans[i].Start != spans[j].Start {
			return spans[i].Start < spans[j].Start
		}
		return spans[i].End > spans[j].End
	})
	var out []Span
	widest := 0
	for _, sp := range spans {
		if n := len(out); n > 0 && sp.Start < out[n-1].End {
			if sp.End > out[n-1].End {
				out[n-1].End = sp.End
			}
			if w := sp.End - sp.Start; w > widest {
				widest, out[n-1].Label = w, sp.Label
			}
			continue
		}
		out = append(out, sp)
		widest = sp.End - sp.Start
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
