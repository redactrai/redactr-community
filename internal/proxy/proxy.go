// Package proxy implements an HTTPS MITM proxy that redacts sensitive content
// in request bodies before forwarding them to upstream AI providers.
package proxy

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/andybalholm/brotli"
	"github.com/elazarl/goproxy"
	"github.com/klauspost/compress/zstd"
	"github.com/redactrai/redactr-community/internal/certgen"
	"github.com/redactrai/redactr-community/internal/config"
)

// Proxy is an HTTPS MITM proxy that intercepts requests, redacts user content, and forwards the sanitised request to the upstream host.
type Proxy struct {
	goproxy  *goproxy.ProxyHttpServer
	server   *http.Server
	listener net.Listener
	mu       sync.Mutex
	running  bool
	handler  *bodyHandler
}

// bodyHandler finds secrets in request content and exposes a pure handleBody
// method that can be tested independently of the HTTP/TLS stack.
type bodyHandler struct {
	find Finder
}

func newBodyHandler(find Finder) *bodyHandler {
	return &bodyHandler{find: find}
}

// handleBody redacts secrets in the request's user-content fields and returns
// the new body and the number of redactions. An error means the body was not
// inspected; it is returned unchanged.
func (h *bodyHandler) handleBody(body []byte) ([]byte, int, error) {
	return h.handleJSON(body, false)
}

// handleJSON is handleBody. With credOnly, members that are not known request
// members lose only credentials: it is for hosts that are not listed.
func (h *bodyHandler) handleJSON(body []byte, credOnly bool) ([]byte, int, error) {
	if len(bytes.TrimSpace(body)) == 0 {
		return body, 0, nil
	}
	r := &redactor{find: h.find, credOnly: credOnly}
	out, err := r.rewrite(body, func(n *node) {
		if n.object {
			r.request(n, true)
			return
		}
		// No known shape: inspect all of it, a number by its text.
		if n.str == nil && body[n.start] != '[' {
			raw := string(body[n.start:n.end])
			n.str = &raw
		}
		if credOnly {
			r.credWalk(n, "")
			return
		}
		r.data(n, "", false)
	})
	if err != nil {
		return body, 0, err
	}
	return out, r.count, nil
}

// refuse is the answer to a request that is not forwarded; why says who blocked it.
func refuse(req *http.Request, why string, reason error) *http.Response {
	body, _ := json.Marshal(map[string]any{"error": map[string]string{ // strings always encode
		"type":    "redactr_blocked",
		"message": why + " blocked this request: " + reason.Error(),
	}})
	return goproxy.NewResponse(req, "application/json", http.StatusForbidden, string(body))
}

// maxDecoded bounds a decompressed request body.
const maxDecoded = 100 << 20

// decode undoes a request Content-Encoding we can inspect.
func decode(body []byte, encoding string) ([]byte, error) {
	var zr io.ReadCloser
	var err error
	switch strings.ToLower(strings.TrimSpace(encoding)) {
	case "", "identity":
		return body, nil
	case "gzip", "x-gzip":
		zr, err = gzip.NewReader(bytes.NewReader(body))
	case "deflate":
		zr, err = zlib.NewReader(bytes.NewReader(body))
	case "br":
		zr = io.NopCloser(brotli.NewReader(bytes.NewReader(body)))
	case "zstd":
		var d *zstd.Decoder
		d, err = zstd.NewReader(bytes.NewReader(body), zstd.WithDecoderConcurrency(1), zstd.WithDecoderMaxMemory(maxDecoded))
		if err == nil {
			zr = d.IOReadCloser()
		}
	default:
		return nil, fmt.Errorf("unsupported Content-Encoding %q: not inspected", encoding)
	}
	if err != nil {
		return nil, err
	}
	defer zr.Close()
	out, err := io.ReadAll(io.LimitReader(zr, maxDecoded+1))
	if err == nil && len(out) > maxDecoded {
		err = fmt.Errorf("decompressed body too large: not inspected")
	}
	return out, err
}

// New creates a Proxy that uses ca for MITM TLS and find to sanitise request
// bodies.
//
// onRedact, if non-nil, is called after each request with the upstream host and
// the number of redactions applied (may be 0 for clean requests).
func New(ca *certgen.CA, find Finder, onRedact func(host string, n int)) (*Proxy, error) {
	gp := goproxy.NewProxyHttpServer()
	gp.Verbose = false
	// Silence goproxy's own logger. Otherwise transport warnings (e.g. a client
	// closing mid-response -> "broken pipe") print to stderr and corrupt the TUI
	// of a tool launched via run/shell that shares this terminal.
	gp.Logger = log.New(io.Discard, "", 0)

	// goproxy's default disables certificate verification. Tr serves requests
	// and websocket upgrades, and ConnectDial reads this same config to reach
	// an https:// HTTPS_PROXY.
	gp.Tr.TLSClientConfig = upstreamTLSConfig()

	// Build a tls.Certificate from our CA so goproxy can sign leaf certs.
	tlsCert, err := buildTLSCert(ca)
	if err != nil {
		return nil, fmt.Errorf("build CA TLS cert: %w", err)
	}

	// Wire our CA into goproxy's global MITM signing state.
	// NOTE: GoproxyCa is a process-global in goproxy v1.8.3; there is no
	// per-instance CA. This is a known limitation of the library.
	goproxy.GoproxyCa = tlsCert

	// Strict mode refuses what cannot be inspected instead of passing it on.
	strict := StrictEnv()
	gp.NonproxyHandler = identityHandler(strict)

	bh := newBodyHandler(find)

	p := &Proxy{
		goproxy: gp,
		handler: bh,
	}

	// Load the allowlist of AI-provider hosts to MITM-decrypt; tunnel everything else.
	allow := LoadAllowlist(config.AllowPath())

	// Intercept CONNECT tunnels with MITM only for allow-listed hosts; plain-tunnel the rest.
	gp.OnRequest().HandleConnectFunc(func(host string, ctx *goproxy.ProxyCtx) (*goproxy.ConnectAction, string) {
		if allow.Match(host) {
			return goproxy.MitmConnect, host
		}
		return goproxy.OkConnect, host // plain tunnel — no decryption
	})

	gp.OnRequest().DoFunc(func(req *http.Request, ctx *goproxy.ProxyCtx) (*http.Request, *http.Response) {
		ctx.RoundTripper = goproxy.RoundTripperFunc(roundTrip)
		return req, nil
	})

	// For every request to an allow-listed host: read body → redact → rewrite if
	// needed. Plain HTTP to other hosts (a LAN gateway) has its JSON bodies
	// redacted too; what cannot be inspected passes, and strict mode ignores it.
	gp.OnRequest().DoFunc(func(req *http.Request, ctx *goproxy.ProxyCtx) (*http.Request, *http.Response) {
		// The URL names where the request goes; inside a tunnel the client also
		// sets Host, which must not be able to switch inspection off.
		listed := allow.Match(req.URL.Host) || allow.Match(req.Host)
		var body []byte
		var readErr error
		hasBody := req.Body != nil
		if hasBody {
			body, readErr = io.ReadAll(req.Body)
			req.Body.Close()
		}

		// status says what happened: "passthrough" means we did not inspect the
		// body, which must never be reported as "clean".
		newBody, n, status := body, 0, statusClean
		var skipped error // why the request was not inspected
		websocket := strings.Contains(strings.ToLower(req.Header.Get("Upgrade")), "websocket")
		// Part of a body must never reach the upstream as the whole of it: a
		// chunked request has no length that would give it away.
		if readErr != nil {
			ctx.UserData = statusBlocked
			return req, refuse(req, "redactr", fmt.Errorf("cannot read body: %w", readErr))
		}
		signed := sigV4Signed(req)
		switch {
		case websocket:
			skipped = errors.New("websocket frames are not inspected")
		case signed:
			// The signature covers the body hash: a redaction would give a 403.
			skipped = errors.New("SigV4-signed request: not changed")
			if hasBody && len(body) > 0 {
				log.Printf("redactr: warning: SigV4-signed body to %s passes unredacted", req.URL.Host)
			}
		default:
			if listed {
				newBody, n, skipped = bh.inspect(req.Header, body)
			} else {
				newBody, n, skipped = bh.inspectJSON(req.Header, body)
			}
		}
		if skipped != nil {
			if !listed { // not ours to judge: forward what we could not inspect
				if hasBody {
					req.Body = io.NopCloser(bytes.NewReader(body))
				}
				return req, nil
			}
			status = statusPassthrough
			// A websocket upgrade is a GET; only a GET without a body passes.
			if strict && listed && (websocket || req.Method != http.MethodGet || len(body) > 0) {
				ctx.UserData = statusBlocked
				return req, refuse(req, "redactr strict mode", skipped)
			}
		} else if n > 0 {
			status = statusFull
			req.Header.Del("Content-Encoding") // the rewritten body is plain
		}

		// The URL and the headers are scanned for every request to a listed
		// host, also when the body could not be read.
		meta := 0
		if listed && !signed { // the signature covers the path and the query too
			meta = bh.scanRequestMeta(req)
			if meta > 0 && status == statusClean {
				status = statusFull
			}
		}

		ctx.UserData = status
		if !hasBody {
			if onRedact != nil && meta > 0 {
				onRedact(req.Host, meta)
			}
			return req, nil
		}
		req.Body = io.NopCloser(bytes.NewReader(newBody))
		req.ContentLength = int64(len(newBody))
		if onRedact != nil {
			onRedact(req.Host, n+meta)
		}

		return req, nil
	})

	// Stamp X-Redactr-Status on every response to a forwarded request.
	gp.OnResponse().DoFunc(func(resp *http.Response, ctx *goproxy.ProxyCtx) *http.Response {
		if resp != nil {
			if status, ok := ctx.UserData.(string); ok {
				resp.Header.Set("X-Redactr-Status", status)
			}
		}
		return resp
	})

	return p, nil
}

// Start begins listening on 127.0.0.1:port in a background goroutine and
// returns the actual address as "http://127.0.0.1:<port>". When port is 0 the
// OS chooses an ephemeral port; the returned addr reflects the actual port.
func (p *Proxy) Start(port int) (addr string, err error) {
	p.mu.Lock()
	defer p.mu.Unlock()

	p.listener, err = net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		return "", err
	}

	p.server = &http.Server{Handler: p.goproxy}
	p.running = true
	go p.server.Serve(p.listener) //nolint:errcheck

	return "http://" + p.listener.Addr().String(), nil
}

// Stop shuts down the proxy.
func (p *Proxy) Stop() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.running {
		return nil
	}
	p.running = false
	return p.server.Close()
}

// Addr returns the listening address (empty if not started).
func (p *Proxy) Addr() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.listener == nil {
		return ""
	}
	return p.listener.Addr().String()
}

// awsHost reports amazonaws.com or a subdomain of it (Bedrock runtime, agent
// runtime and FIPS endpoints included). A port is ignored.
func awsHost(host string) bool {
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	return host == "amazonaws.com" || strings.HasSuffix(host, ".amazonaws.com")
}

// sigV4Signed reports an AWS Signature V4 request to an AWS host, signed in a
// header or in the query. The URL names the host: the Host header is the client's
// word and must not switch inspection off. Elsewhere a signature header is
// scanned like any other header and left as it is.
func sigV4Signed(req *http.Request) bool {
	host := req.Host
	if req.URL != nil && req.URL.Host != "" {
		host = req.URL.Host
	}
	if !awsHost(host) {
		return false
	}
	if strings.HasPrefix(strings.ToUpper(strings.TrimSpace(req.Header.Get("Authorization"))), "AWS4-HMAC-SHA256") {
		return true
	}
	if req.URL != nil {
		for k := range req.URL.Query() {
			if strings.EqualFold(k, "X-Amz-Signature") {
				return true
			}
		}
	}
	return false
}

// Status constants placed on ctx.UserData and echoed in X-Redactr-Status.
const (
	statusClean       = "clean"
	statusFull        = "full"
	statusPassthrough = "passthrough"
	statusBlocked     = "blocked"
)

// caFileVars name PEM files whose roots are trusted in addition to the system
// roots. Go reads SSL_CERT_FILE itself only on some Unix systems, and
// NODE_EXTRA_CA_CERTS never, so both are added here.
var caFileVars = []string{"SSL_CERT_FILE", "NODE_EXTRA_CA_CERTS"}

// systemCertPool is a variable so that a test can make it fail.
var systemCertPool = x509.SystemCertPool

// upstreamTLSConfig verifies servers against the system roots plus the files
// named by caFileVars. It warns about a named file that adds no certificate.
func upstreamTLSConfig() *tls.Config {
	// redactr run and shell point these variables at redactr's own CA. A proxy
	// started in such an environment must not trust only that CA. Go reads
	// SSL_CERT_FILE for its system roots on Linux and caches them on first use,
	// so unset the variable before anything loads the system pool.
	if isOwnCA(os.Getenv("SSL_CERT_FILE")) {
		os.Unsetenv("SSL_CERT_FILE")
	}
	var roots *x509.CertPool // nil means the system roots
	for _, name := range caFileVars {
		file := os.Getenv(name)
		if file == "" || isOwnCA(file) { // redactr's own CA is no extra root
			continue
		}
		if roots == nil {
			var err error
			if roots, err = systemCertPool(); err != nil {
				// An empty pool would trust only the extra CA. Keep Go's
				// default verification (roots stays nil) and add no extra CA.
				fmt.Fprintf(os.Stderr, "redactr: warning: system certificates unavailable (%v); %s file %s not added\n", err, name, file)
				break
			}
		}
		if !loadCAFile(roots, file) {
			// Printed at startup, before any tool shares the terminal.
			fmt.Fprintf(os.Stderr, "redactr: warning: no CA certificate read from %s file %s\n", name, file)
		}
	}
	return &tls.Config{
		RootCAs: roots,
		// Offer the post-quantum hybrid first and keep the classical group as
		// a fallback for servers that do not support it.
		CurvePreferences: UpstreamCurves(),
	}
}

// UpstreamCurves returns the key exchange groups offered to upstream servers.
func UpstreamCurves() []tls.CurveID {
	return []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256, tls.CurveP384}
}

// isOwnCA reports whether file is redactr's own CA certificate file.
func isOwnCA(file string) bool {
	if file == "" {
		return false
	}
	a, err1 := filepath.Abs(file)
	b, err2 := filepath.Abs(config.CAPath())
	return err1 == nil && err2 == nil && a == b
}

// loadCAFile adds the PEM certificates in the file to pool. It returns false
// when the file is unreadable or holds no certificate.
func loadCAFile(pool *x509.CertPool, path string) bool {
	b, err := os.ReadFile(path)
	return err == nil && pool.AppendCertsFromPEM(b)
}

// roundTrip sends an intercepted request upstream. goproxy closes the client
// connection without a reply on an error, so a certificate failure becomes a 502
// that names the cause. The message must not include anything from the request:
// use only the certificate error, never err itself, which can hold the URL.
func roundTrip(req *http.Request, ctx *goproxy.ProxyCtx) (*http.Response, error) {
	resp, err := ctx.Proxy.Tr.RoundTrip(req)
	var certErr *tls.CertificateVerificationError
	if !errors.As(err, &certErr) {
		return resp, err
	}
	msg := fmt.Sprintf("redactr: cannot verify the TLS certificate of the upstream server or proxy: %v\n"+
		"If your network uses its own root CA, set SSL_CERT_FILE or NODE_EXTRA_CA_CERTS "+
		"to its PEM file and restart redactr.\n", certErr.Err)
	ctx.UserData = nil // nothing was sent: no X-Redactr-Status
	resp = goproxy.NewResponse(req, goproxy.ContentTypeText, http.StatusBadGateway, msg)
	resp.TransferEncoding = nil
	return resp, nil
}

// buildTLSCert converts our certgen.CA into a tls.Certificate that goproxy
// can use to sign leaf certificates on-the-fly.
func buildTLSCert(ca *certgen.CA) (tls.Certificate, error) {
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Cert.Raw})

	keyDER, err := x509.MarshalECPrivateKey(ca.Key)
	if err != nil {
		return tls.Certificate{}, err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	tlsCert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return tls.Certificate{}, err
	}

	// goproxy reads Leaf for signing, so parse it explicitly.
	if tlsCert.Leaf == nil {
		tlsCert.Leaf, err = x509.ParseCertificate(tlsCert.Certificate[0])
		if err != nil {
			return tls.Certificate{}, err
		}
	}
	return tlsCert, nil
}
