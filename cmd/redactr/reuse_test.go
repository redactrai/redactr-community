package main

import "testing"

// A strict caller must not get a proxy that passes uninspected requests on.
func TestCheckReuse(t *testing.T) {
	for _, c := range []struct{ found, proxyStrict, wantStrict, ok bool }{
		{found: false, ok: false},
		{found: true, ok: true},
		{found: true, proxyStrict: true, ok: true},
		{found: true, proxyStrict: true, wantStrict: true, ok: true},
		{found: true, wantStrict: true, ok: false},
	} {
		if err := checkReuse(c.found, c.proxyStrict, c.wantStrict); (err == nil) != c.ok {
			t.Errorf("%+v: %v", c, err)
		}
	}
}
