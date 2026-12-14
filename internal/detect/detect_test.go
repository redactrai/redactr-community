package detect

import (
	"context"
	"errors"
	"testing"

	"github.com/redactrai/redactr-community/internal/scanner"
)

type fake struct {
	findings []Finding
	err      error
}

func (f fake) Detect(context.Context, string, string) ([]Finding, error) {
	return f.findings, f.err
}

func TestRegex_ReturnsByteOffsetsAndScore(t *testing.T) {
	text := "é a@b.co"
	got, err := Regex(scanner.New()).Detect(context.Background(), text, "en")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 {
		t.Fatalf("got %d findings, want 1: %+v", len(got), got)
	}
	f := got[0]
	if f.Label != "EMAIL" || f.Score != 1.0 || text[f.Start:f.End] != "a@b.co" {
		t.Fatalf("got %+v", f)
	}
}

func TestRegex_CancelledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	got, err := Regex(scanner.New()).Detect(ctx, "a@b.co", "en")
	if !errors.Is(err, context.Canceled) || got != nil {
		t.Fatalf("got %+v, %v", got, err)
	}
}

func TestCombine_Concatenates(t *testing.T) {
	a := fake{findings: []Finding{{Label: "A"}}}
	b := fake{findings: []Finding{{Label: "B"}}}
	got, err := Combine(a, b).Detect(context.Background(), "x", "en")
	if err != nil || len(got) != 2 || got[0].Label != "A" || got[1].Label != "B" {
		t.Fatalf("got %+v, %v", got, err)
	}
}

func TestCombine_ErrorWins(t *testing.T) {
	boom := errors.New("boom")
	ok := fake{findings: []Finding{{Label: "A"}}}
	got, err := Combine(ok, fake{err: boom}).Detect(context.Background(), "x", "en")
	if !errors.Is(err, boom) {
		t.Fatalf("err = %v", err)
	}
	if got != nil {
		t.Fatalf("findings = %+v, want nil", got)
	}
}
