package proxy_test

// upstream_pqc_test.go proves that the proxy offers a post-quantum hybrid key
// exchange to upstream servers and still works with classical-only servers.

import (
	"crypto/tls"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"testing"
)

// curveServer starts a TLS server limited to curves. It reports the curve of
// each connection in the X-Curve reply header.
func curveServer(t *testing.T, curves []tls.CurveID) *httptest.Server {
	t.Helper()
	issuer, _ := newCA(t)
	cert, err := issuer.IssueCert("localhost")
	if err != nil {
		t.Fatal(err)
	}
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Curve", strconv.Itoa(int(r.TLS.CurveID)))
		w.WriteHeader(http.StatusTeapot)
	}))
	s.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, CurvePreferences: curves}
	s.StartTLS()
	t.Cleanup(s.Close)
	return s
}

func TestUpstreamKeyExchange(t *testing.T) {
	cases := []struct {
		name   string
		curves []tls.CurveID
		want   tls.CurveID
	}{
		{"hybrid post-quantum", []tls.CurveID{tls.X25519MLKEM768, tls.X25519}, tls.X25519MLKEM768},
		{"classical only", []tls.CurveID{tls.X25519}, tls.X25519},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := curveServer(t, tc.curves)
			// Trust the server's issuer through the environment.
			// curveServer made its own CA, so read it back from the server.
			cert := s.Certificate()
			path := writeCertPEM(t, cert.Raw)
			trustViaEnv(t, "SSL_CERT_FILE", path)

			proxyURL, mitmCA := startProxyIn(t, t.TempDir(), "localhost\n")
			resp, err := mitmClient(proxyURL, mitmCA).Get(localhostURL(t, s) + "/")
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusTeapot {
				t.Fatalf("want status 418, got %d", resp.StatusCode)
			}
			got, _ := strconv.Atoi(resp.Header.Get("X-Curve"))
			if tls.CurveID(got) != tc.want {
				t.Errorf("want curve %v, got %v", tc.want, tls.CurveID(got))
			}
		})
	}
}

// writeCertPEM writes a DER certificate to a PEM file and returns its path.
func writeCertPEM(t *testing.T, der []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "server.pem")
	b := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}
