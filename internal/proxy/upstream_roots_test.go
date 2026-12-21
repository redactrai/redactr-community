package proxy

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/redactrai/redactr-community/internal/testutil"
)

// A failed system pool load must not leave the extra CA as the only root.
func TestUpstreamTLSConfigSystemPoolError(t *testing.T) {
	_, pemPath := testutil.GenCA(t, t.TempDir())
	t.Setenv("HOME", t.TempDir())
	t.Setenv("SSL_CERT_FILE", pemPath)
	t.Setenv("NODE_EXTRA_CA_CERTS", "")

	old := systemCertPool
	systemCertPool = func() (*x509.CertPool, error) { return nil, errors.New("no system pool") }
	defer func() { systemCertPool = old }()

	var cfg *tls.Config
	out := testutil.CaptureStderr(t, func() { cfg = upstreamTLSConfig() })

	if cfg.RootCAs != nil {
		t.Error("want nil RootCAs (Go default verification), got a custom pool")
	}
	if n := strings.Count(out, "warning"); n != 1 {
		t.Errorf("want one warning, got %d in %q", n, out)
	}
	if !strings.Contains(out, pemPath) {
		t.Errorf("warning should name the file, got %q", out)
	}
}

// TestUpstreamCurvePreferences pins the key exchange groups, so that a change
// of the Go default or of GODEBUG cannot drop the post-quantum hybrid.
func TestUpstreamCurvePreferences(t *testing.T) {
	got := upstreamTLSConfig().CurvePreferences
	want := []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256, tls.CurveP384}
	if !slices.Equal(got, want) {
		t.Errorf("CurvePreferences = %v, want %v", got, want)
	}
}
