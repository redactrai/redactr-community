package proxy

import (
	"crypto/x509"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/redactrai/redactr-community/internal/certgen"
)

// A failed system pool load must not leave the extra CA as the only root.
func TestUpstreamTLSConfigSystemPoolError(t *testing.T) {
	dir := t.TempDir()
	pemPath := filepath.Join(dir, "extra.pem")
	if _, err := certgen.GenerateCA(pemPath, filepath.Join(dir, "extra.key")); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", t.TempDir())
	t.Setenv("SSL_CERT_FILE", pemPath)
	t.Setenv("NODE_EXTRA_CA_CERTS", "")

	old := systemCertPool
	systemCertPool = func() (*x509.CertPool, error) { return nil, errors.New("no system pool") }
	defer func() { systemCertPool = old }()

	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	oldErr := os.Stderr
	os.Stderr = w
	cfg := upstreamTLSConfig()
	os.Stderr = oldErr
	w.Close()
	out, _ := io.ReadAll(r)

	if cfg.RootCAs != nil {
		t.Error("want nil RootCAs (Go default verification), got a custom pool")
	}
	if n := strings.Count(string(out), "warning"); n != 1 {
		t.Errorf("want one warning, got %d in %q", n, out)
	}
	if !strings.Contains(string(out), pemPath) {
		t.Errorf("warning should name the file, got %q", out)
	}
}
