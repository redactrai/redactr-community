package proxy_test

// upstream_tls_test.go proves that the proxy verifies the certificate of every
// TLS server it connects to. The test CA is made trusted with SSL_CERT_FILE or
// NODE_EXTRA_CA_CERTS.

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

// trustViaEnv writes ca to a file and points the variable env at it.
func trustViaEnv(t *testing.T, env string, ca *certgen.CA) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "roots.pem")
	b := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Cert.Raw})
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SSL_CERT_FILE", "")
	t.Setenv("NODE_EXTRA_CA_CERTS", "")
	t.Setenv(env, path)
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
	env       string // variable that names the trusted root
}{
	{"trusted", false, "localhost", true, "SSL_CERT_FILE"},
	{"trusted by NODE_EXTRA_CA_CERTS", false, "localhost", true, "NODE_EXTRA_CA_CERTS"},
	{"untrusted", true, "localhost", false, "SSL_CERT_FILE"},
	{"wrong host", false, "wrong.example", false, "SSL_CERT_FILE"},
}

func TestUpstreamTLSVerification(t *testing.T) {
	for _, tc := range upstreamCases {
		t.Run(tc.name, func(t *testing.T) {
			trusted := newCA(t)
			issuer := trusted
			if tc.untrusted {
				issuer = newCA(t)
			}
			trustViaEnv(t, tc.env, trusted)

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
				method, body := http.MethodPost, io.Reader(strings.NewReader("marker-body"))
				if websocket {
					method, body = http.MethodGet, nil
				}
				req, err := http.NewRequest(method, localhostURL(t, upstream)+"/marker-path?q=marker-query", body)
				if err != nil {
					t.Fatal(err)
				}
				req.Header.Set("X-Test", "marker-header")
				if websocket {
					req.Header.Set("Connection", "Upgrade")
					req.Header.Set("Upgrade", "websocket")
				}
				resp, err := client.Do(req)
				status, reply, stamp := 0, "", ""
				if err == nil {
					stamp = resp.Header.Get("X-Redactr-Status")
					status = resp.StatusCode
					b, _ := io.ReadAll(resp.Body)
					reply = string(b)
					resp.Body.Close()
				}
				if tc.ok && (status != http.StatusTeapot || hits.Load() != 1) {
					t.Errorf("websocket=%v: want request to pass, got status %d, err %v", websocket, status, err)
				}
				if tc.ok {
					if !websocket && stamp == "" {
						t.Error("want X-Redactr-Status on a forwarded request")
					}
					continue
				}
				// The client trusts only the MITM CA, so a response proves that
				// the proxy intercepted the tunnel and refused the upstream.
				if status != http.StatusBadGateway || hits.Load() != 0 {
					t.Errorf("websocket=%v: want 502, got status %d, err %v, upstream requests %d", websocket, status, err, hits.Load())
					continue
				}
				if stamp != "" {
					t.Errorf("websocket=%v: want no X-Redactr-Status, got %q", websocket, stamp)
				}
				cause := "unknown authority"
				if tc.certName != "localhost" {
					cause = "not localhost"
				}
				for _, want := range []string{"certificate", cause, "SSL_CERT_FILE"} {
					if !strings.Contains(reply, want) {
						t.Errorf("websocket=%v: want %q in reply %q", websocket, want, reply)
					}
				}
				if strings.Contains(reply, "marker") {
					t.Errorf("websocket=%v: reply leaks request content: %q", websocket, reply)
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
			trustViaEnv(t, tc.env, trusted)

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

func TestUnreadableCAFileWarnsOnce(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing.pem")
	empty := filepath.Join(t.TempDir(), "empty.pem")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SSL_CERT_FILE", missing)
	t.Setenv("NODE_EXTRA_CA_CERTS", empty)

	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stderr
	os.Stderr = w
	defer func() { os.Stderr = old }()
	startProxy(t)
	os.Stderr = old
	w.Close()
	out, _ := io.ReadAll(r)

	for _, want := range []string{"SSL_CERT_FILE", missing, "NODE_EXTRA_CA_CERTS", empty} {
		if n := strings.Count(string(out), want); n != 1 {
			t.Errorf("want %q once, got %d in %q", want, n, out)
		}
	}
}
