package main

import "testing"

func TestListenAddr(t *testing.T) {
	for _, c := range []struct {
		args []string
		want string
	}{
		{nil, "127.0.0.1:5002"},
		{[]string{"--listen", "0.0.0.0:6000"}, "0.0.0.0:6000"},
		{[]string{"--listen=[::1]:7"}, "[::1]:7"},
	} {
		if got, err := listenAddr(c.args); err != nil || got != c.want {
			t.Errorf("%q: got %q, %v, want %q", c.args, got, err, c.want)
		}
	}
	// A typo must not start the service on the default address.
	for _, args := range [][]string{{"--port", "1"}, {"0.0.0.0:6000"}, {"--listen"}, {"--listen", ""}} {
		if got, err := listenAddr(args); err == nil {
			t.Errorf("%q: got %q, want an error", args, got)
		}
	}
}

func TestIsLoopback(t *testing.T) {
	for addr, want := range map[string]bool{
		"127.0.0.1:1": true, "localhost:1": true, "[::1]:1": true,
		"0.0.0.0:1": false, ":1": false, "[::]:1": false, "192.168.1.2:1": false, "nonsense": false,
	} {
		if got := isLoopback(addr); got != want {
			t.Errorf("isLoopback(%q) = %v", addr, got)
		}
	}
}
