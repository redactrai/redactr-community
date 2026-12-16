package proxy_test

// upstream_tls_test.go proves that the proxy verifies the certificate of every
// TLS server it connects to. The test CA is made trusted with SSL_CERT_FILE.

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/redactrai/redactr-community/internal/certgen"
)

func newCA(t *testing.T) *certgen.CA {
	t.Helper()
	dir := t.TempDir()
	ca, err := certgen.GenerateCA(filepath.Join(dir, "ca.pem"), filepath.Join(dir, "ca.key"))
	if err != nil {
		t.Fatalf("GenerateCA: %v", err)
	}
	return ca
}

// trustViaEnv writes ca to a file and points SSL_CERT_FILE at it.
func trustViaEnv(t *testing.T, ca *certgen.CA) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "roots.pem")
	b := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Cert.Raw})
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SSL_CERT_FILE", path)
}

// tlsServer starts a TLS server with a certificate for name, signed by ca.
func tlsServer(t *testing.T, ca *certgen.CA, name string, hits *atomic.Int32) *httptest.Server {
	t.Helper()
	cert, err := ca.IssueCert(name)
	if err != nil {
		t.Fatalf("IssueCert: %v", err)
	}
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusTeapot)
	}))
	s.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	s.Config.ErrorLog = log.New(io.Discard, "", 0)
	s.StartTLS()
	t.Cleanup(s.Close)
	return s
}

// localhostURL returns the server URL with the host name "localhost", which
// matches the DNS name in the test certificates.
func localhostURL(t *testing.T, s *httptest.Server) string {
	t.Helper()
	_, port, err := net.SplitHostPort(s.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	return "https://localhost:" + port
}

var upstreamCases = []struct {
	name      string
	untrusted bool
	certName  string
	ok        bool
}{
	{"trusted", false, "localhost", true},
	{"untrusted", true, "localhost", false},
	{"wrong host", false, "wrong.example", false},
}

func TestUpstreamTLSVerification(t *testing.T) {
	for _, tc := range upstreamCases {
		t.Run(tc.name, func(t *testing.T) {
			trusted := newCA(t)
			issuer := trusted
			if tc.untrusted {
				issuer = newCA(t)
			}
			trustViaEnv(t, trusted)

			// Allow-list localhost so that the proxy intercepts the tunnel.
			home := t.TempDir()
			t.Setenv("HOME", home)
			t.Setenv("USERPROFILE", home)
			dir := filepath.Join(home, ".redactr")
			if err := os.MkdirAll(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "allow.txt"), []byte("localhost\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			proxyURL, mitmCA := startProxyIn(t, home)

			var hits atomic.Int32
			upstream := tlsServer(t, issuer, tc.certName, &hits)

			roots := x509.NewCertPool()
			roots.AddCert(mitmCA.Cert)
			client := &http.Client{Transport: &http.Transport{
				Proxy:             http.ProxyURL(proxyURL),
				TLSClientConfig:   &tls.Config{RootCAs: roots},
				DisableKeepAlives: true,
			}}

			for _, websocket := range []bool{false, true} {
				hits.Store(0)
				req, err := http.NewRequest(http.MethodGet, localhostURL(t, upstream), nil)
				if err != nil {
					t.Fatal(err)
				}
				if websocket {
					req.Header.Set("Connection", "Upgrade")
					req.Header.Set("Upgrade", "websocket")
				}
				resp, err := client.Do(req)
				status := 0
				if err == nil {
					status = resp.StatusCode
					resp.Body.Close()
				}
				if tc.ok && (status != http.StatusTeapot || hits.Load() != 1) {
					t.Errorf("websocket=%v: want request to pass, got status %d, err %v", websocket, status, err)
				}
				if !tc.ok && (status == http.StatusTeapot || hits.Load() != 0) {
					t.Errorf("websocket=%v: want request refused, upstream got %d requests", websocket, hits.Load())
				}
			}
		})
	}
}

// TestUpstreamProxyTLSVerification covers the CONNECT dial through a corporate
// HTTPS_PROXY, which is used for tunnels that are not intercepted.
func TestUpstreamProxyTLSVerification(t *testing.T) {
	for _, tc := range upstreamCases {
		t.Run(tc.name, func(t *testing.T) {
			trusted := newCA(t)
			issuer := trusted
			if tc.untrusted {
				issuer = newCA(t)
			}
			trustViaEnv(t, trusted)

			var hits atomic.Int32
			corporate := tlsServer(t, issuer, tc.certName, &hits)
			t.Setenv("HTTPS_PROXY", localhostURL(t, corporate))
			proxyURL := startProxy(t)

			conn, err := net.Dial("tcp", proxyURL.Host)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			target := &url.URL{Opaque: "example.test:443"}
			if err := (&http.Request{Method: http.MethodConnect, URL: target, Host: target.Opaque}).Write(conn); err != nil {
				t.Fatal(err)
			}
			reply, _ := io.ReadAll(io.LimitReader(conn, 12))

			// The fake corporate proxy answers 418, so the tunnel never opens;
			// the hit counter shows whether the proxy sent it the CONNECT.
			if tc.ok && hits.Load() != 1 {
				t.Errorf("want CONNECT to reach the corporate proxy, got reply %q", reply)
			}
			if !tc.ok && (hits.Load() != 0 || strings.Contains(string(reply), "200")) {
				t.Errorf("want corporate proxy refused, it got %d requests, reply %q", hits.Load(), reply)
			}
		})
	}
}
