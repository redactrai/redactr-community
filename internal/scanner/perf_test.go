package scanner

import (
	"strings"
	"testing"
	"time"
)

// Many findings in one text must not cost quadratic time. The bound is generous:
// it holds under -race on a slow machine, and a quadratic pass misses it widely.
func TestRedact_ManyFindingsStaysFast(t *testing.T) {
	for name, line := range map[string]string{
		"catch-all":        "token=Ab1000000001\n",
		"entropy and rule": "ip 10.0.0.1 f3Kq9zR2pX7wL4mN8vC1bH6tY0sD5gJ2aE4uI9o\n",
	} {
		in := strings.Repeat(line, 1<<20/len(line))
		s := New()
		start := time.Now()
		if _, n, err := s.Redact(in); err != nil || n == 0 {
			t.Fatalf("%s: n=%d err=%v", name, n, err)
		}
		d := time.Since(start)
		t.Logf("%s: %v", name, d)
		if d > perfBound {
			t.Errorf("%s: 1 MB took %v, want under %v", name, d, perfBound)
		}
	}
}
