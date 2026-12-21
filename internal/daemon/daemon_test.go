package daemon

import (
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/redactrai/redactr-community/internal/config"
)

// Start runs os.Args[0] as the daemon. In a test that is this test binary, which
// must not run the tests again.
func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == "__daemon" {
		os.Exit(1)
	}
	os.Exit(m.Run())
}

// foreignPort serves a program that is not Redactr and returns its port.
func foreignPort(t *testing.T) int {
	t.Helper()
	t.Setenv("HOME", t.TempDir())
	t.Setenv("USERPROFILE", os.Getenv("HOME"))
	srv := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(srv.Close)
	return srv.Listener.Addr().(*net.TCPAddr).Port
}

func TestIsRunning_foreignListener(t *testing.T) {
	port := foreignPort(t)
	b, _ := json.Marshal(Info{PID: os.Getpid(), Port: port})
	if err := os.MkdirAll(config.Dir(), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(config.DaemonPath(), b, 0o644); err != nil {
		t.Fatal(err)
	}
	if up, _ := IsRunning(); up {
		t.Error("another program on the port was taken for the daemon")
	}
}

func TestStart_foreignListener(t *testing.T) {
	port := foreignPort(t)
	began := time.Now()
	if err := Start(port); err == nil {
		t.Error("Start accepted a port that another program uses")
	}
	if time.Since(began) > 2*time.Second {
		t.Error("Start waited instead of failing at once")
	}
	if _, err := os.Stat(config.DaemonPath()); err == nil {
		t.Error("a pid file was written")
	}
}

// A live daemon that does not identify itself is not "not running".
func TestNotRunningReason(t *testing.T) {
	port := foreignPort(t)
	for _, c := range []struct {
		info *Info
		old  bool
	}{
		{&Info{PID: os.Getpid(), Port: port}, true},
		{&Info{PID: 0, Port: port}, false},
		{nil, false},
	} {
		if got := c.info.Unidentified(); got != c.old {
			t.Errorf("%+v: Unidentified() = %v", c.info, got)
		}
	}
	if err := os.MkdirAll(config.Dir(), 0o755); err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(Info{PID: os.Getpid(), Port: port})
	if err := os.WriteFile(config.DaemonPath(), b, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := Start(port); err == nil || !strings.Contains(err.Error(), "redactr disable") {
		t.Errorf("Start: %v, want advice to restart the older daemon", err)
	}
}
