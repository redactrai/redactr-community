package detect

import (
	"context"
	"errors"
	"testing"

	"github.com/redactrai/redactr-community/internal/scanner"
)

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
