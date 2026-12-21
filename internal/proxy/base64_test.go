package proxy

import (
	"encoding/base64"
	"testing"
)

// isBase64 must agree with the decoders it replaces.
func TestIsBase64MatchesDecoder(t *testing.T) {
	alphabet := []string{"A", "=", "\n", " ", "-"}
	cases := []string{""}
	for from, n := 0, 0; n < 6; n++ {
		to := len(cases)
		for _, s := range cases[from:to] {
			for _, c := range alphabet {
				cases = append(cases, s+c)
			}
		}
		from = to
	}
	for _, s := range cases {
		_, std := base64.StdEncoding.DecodeString(s)
		_, raw := base64.RawStdEncoding.DecodeString(s)
		if want := std == nil || raw == nil; isBase64(s) != want {
			t.Errorf("isBase64(%q) = %v, decoder %v", s, !want, want)
		}
	}
}
