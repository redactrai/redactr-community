package proxy_test

// upstream_tls_test.go proves that the proxy verifies the certificate of every
// TLS server it connects to. The test CA is made trusted with SSL_CERT_FILE or
// NODE_EXTRA_CA_CERTS.

import (
	"crypto/tls"
	"crypto/x509"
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

// newCA makes a CA and returns it with the path of its PEM certificate file.
func newCA(t *testing.T) (*certgen.CA, string) {
	t.Helper()
	dir := t.TempDir()
	pemPath := filepath.Join(dir, "ca.pem")
	ca, err := certgen.GenerateCA(pemPath, filepath.Join(dir, "ca.key"))
	if err != nil {
		t.Fatalf("GenerateCA: %v", err)
	}
	return ca, pemPath
}

// trustViaEnv points the variable env at the CA certificate file path.
func trustViaEnv(t *testing.T, env, path string) {
	t.Helper()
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

// issuerFor trusts a new CA through env and returns the CA that signs the
// server certificate: the trusted one, or an unrelated one when untrusted.
func issuerFor(t *testing.T, env string, untrusted bool) *certgen.CA {
	t.Helper()
	trusted, path := newCA(t)
	trustViaEnv(t, env, path)
	if !untrusted {
		return trusted
	}
	other, _ := newCA(t)
	return other
}

var upstreamCases = []struct {
	name      string
	untrusted bool
	certName  string
	wantCause string // text in the 502 reply; empty means the request succeeds
	env       string // variable that names the trusted root
}{
	{"trusted", false, "localhost", "", "SSL_CERT_FILE"},
	{"trusted by NODE_EXTRA_CA_CERTS", false, "localhost", "", "NODE_EXTRA_CA_CERTS"},
	{"untrusted", true, "localhost", "unknown authority", "SSL_CERT_FILE"},
	{"wrong host", false, "wrong.example", "not localhost", "SSL_CERT_FILE"},
}

func TestUpstreamTLSVerification(t *testing.T) {
	for _, tc := range upstreamCases {
		t.Run(tc.name, func(t *testing.T) {
			issuer := issuerFor(t, tc.env, tc.untrusted)

			// Allow-list localhost so that the proxy intercepts the tunnel.
			proxyURL, mitmCA := startProxyIn(t, t.TempDir(), "localhost\n")

			var hits atomic.Int32
			upstream := tlsServer(t, issuer, tc.certName, &hits)

			roots := x509.NewCertPool()
			roots.AddCert(mitmCA.Cert)
			client := &http.Client{Transport: &http.Transport{
				Proxy:             http.ProxyURL(proxyURL),
				TLSClientConfig:   &tls.Config{RootCAs: roots},
				DisableKeepAlives: true,
			}}

			doReq := func(websocket bool) (status int, stamp, reply string, err error) {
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
				if err != nil {
					return 0, "", "", err
				}
				defer resp.Body.Close()
				b, _ := io.ReadAll(resp.Body)
				return resp.StatusCode, resp.Header.Get("X-Redactr-Status"), string(b), nil
			}

			for _, websocket := range []bool{false, true} {
				hits.Store(0)
				status, stamp, reply, err := doReq(websocket)
				if tc.wantCause == "" {
					if status != http.StatusTeapot || hits.Load() != 1 {
						t.Errorf("websocket=%v: want request to pass, got status %d, err %v", websocket, status, err)
					}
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
				for _, want := range []string{"certificate", tc.wantCause, "SSL_CERT_FILE"} {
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
			issuer := issuerFor(t, tc.env, tc.untrusted)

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
			if tc.wantCause == "" && hits.Load() != 1 {
				t.Errorf("want CONNECT to reach the corporate proxy, got reply %q", reply)
			}
			if tc.wantCause != "" && (hits.Load() != 0 || strings.Contains(string(reply), "200")) {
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

// ownCA makes redactr's own CA at HOME/.redactr/ca.pem, as redactr run and
// shell give it to child processes.
func ownCA(t *testing.T, home string) (*certgen.CA, string) {
	t.Helper()
	dir := filepath.Join(home, ".redactr")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "ca.pem")
	ca, err := certgen.GenerateCA(path, filepath.Join(dir, "ca.key"))
	if err != nil {
		t.Fatal(err)
	}
	return ca, path
}

// upstreamStatus sends one request through a new proxy to a server signed by
// issuer and returns the HTTP status.
func upstreamStatus(t *testing.T, home string, issuer *certgen.CA) int {
	t.Helper()
	proxyURL, mitmCA := startProxyIn(t, home, "localhost\n")
	var hits atomic.Int32
	upstream := tlsServer(t, issuer, "localhost", &hits)
	roots := x509.NewCertPool()
	roots.AddCert(mitmCA.Cert)
	client := &http.Client{Transport: &http.Transport{
		Proxy:             http.ProxyURL(proxyURL),
		TLSClientConfig:   &tls.Config{RootCAs: roots},
		DisableKeepAlives: true,
	}}
	resp, err := client.Get(localhostURL(t, upstream) + "/")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	return resp.StatusCode
}

func TestOwnCAInEnvIsIgnored(t *testing.T) {
	home := t.TempDir()
	own, ownPath := ownCA(t, home)
	corp, corpPath := newCA(t)
	cases := []struct {
		name, ssl, node string
		issuer          *certgen.CA
		want            int
	}{
		{"own CA only is not a root", ownPath, ownPath, own, http.StatusBadGateway},
		{"corporate CA in NODE_EXTRA_CA_CERTS", ownPath, corpPath, corp, http.StatusTeapot},
		{"corporate CA in SSL_CERT_FILE", corpPath, ownPath, corp, http.StatusTeapot},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("SSL_CERT_FILE", tc.ssl)
			t.Setenv("NODE_EXTRA_CA_CERTS", tc.node)
			if got := upstreamStatus(t, home, tc.issuer); got != tc.want {
				t.Errorf("want status %d, got %d", tc.want, got)
			}
			if tc.ssl == ownPath && os.Getenv("SSL_CERT_FILE") != "" {
				t.Error("want SSL_CERT_FILE unset when it names redactr's own CA")
			}
			if tc.ssl == corpPath && os.Getenv("SSL_CERT_FILE") != corpPath {
				t.Error("want a user SSL_CERT_FILE kept")
			}
		})
	}
}

func TestOwnCAInEnvDoesNotWarn(t *testing.T) {
	home := t.TempDir()
	_, ownPath := ownCA(t, home)
	t.Setenv("SSL_CERT_FILE", ownPath)
	t.Setenv("NODE_EXTRA_CA_CERTS", filepath.Join(filepath.Dir(ownPath), ".", "ca.pem"))
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stderr
	os.Stderr = w
	defer func() { os.Stderr = old }()
	startProxyIn(t, home, "")
	os.Stderr = old
	w.Close()
	if out, _ := io.ReadAll(r); strings.Contains(string(out), "warning") {
		t.Errorf("want no warning, got %q", out)
	}
}
