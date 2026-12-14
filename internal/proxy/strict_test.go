package proxy_test

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/klauspost/compress/zstd"
)

// send posts body through a fresh proxy. It reports the response, its text and
// whether the upstream received the request.
func send(t *testing.T, method, body string, header map[string]string) (*http.Response, string, bool) {
	t.Helper()
	proxyURL := startProxy(t)
	var hit atomic.Bool
	upstream := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hit.Store(true) }))
	t.Cleanup(upstream.Close)
	req, err := http.NewRequest(method, upstream.URL, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range header {
		req.Header.Set(k, v)
	}
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	text, _ := io.ReadAll(resp.Body)
	return resp, string(text), hit.Load()
}

var websocketHeader = map[string]string{"Connection": "Upgrade", "Upgrade": "websocket"}

func TestE2E_WebSocketIsNotClean(t *testing.T) {
	resp, _, _ := send(t, http.MethodGet, "", websocketHeader)
	if got := resp.Header.Get("X-Redactr-Status"); got != "passthrough" {
		t.Errorf("status = %q, want passthrough", got)
	}
}

func TestE2E_Strict(t *testing.T) {
	t.Setenv("REDACTR_STRICT", "1")
	for name, c := range map[string]struct {
		body   string
		header map[string]string
		reason string
	}{
		"encoding":  {"xx", map[string]string{"Content-Encoding": "br"}, "Content-Encoding"},
		"not json":  {"password=hunter2hunter2", nil, "not JSON"},
		"multipart": {"--b\r\n\r\nx\r\n--b--", map[string]string{"Content-Type": "multipart/form-data; boundary=b"}, "multipart"},
		"websocket": {"", websocketHeader, "websocket"},
	} {
		method := http.MethodPost
		if name == "websocket" {
			method = http.MethodGet
		}
		resp, text, hit := send(t, method, c.body, c.header)
		if resp.StatusCode != http.StatusForbidden || hit {
			t.Errorf("%s: status %d, upstream hit %v", name, resp.StatusCode, hit)
		}
		if !strings.Contains(text, `"error"`) || !strings.Contains(text, c.reason) {
			t.Errorf("%s: body %q does not name %q", name, text, c.reason)
		}
		if got := resp.Header.Get("X-Redactr-Status"); got != "blocked" {
			t.Errorf("%s: X-Redactr-Status %q", name, got)
		}
	}
	w, _ := zstd.NewWriter(nil)
	for name, c := range map[string]struct {
		method, body string
		header       map[string]string
	}{
		"get":        {http.MethodGet, "", nil},
		"empty post": {http.MethodPost, "", map[string]string{"Content-Encoding": "gzip"}},
		"json":       {http.MethodPost, `{"a":1}`, nil},
		"zstd":       {http.MethodPost, string(w.EncodeAll([]byte(`{"a":1}`), nil)), map[string]string{"Content-Encoding": "zstd"}},
	} {
		if resp, _, hit := send(t, c.method, c.body, c.header); resp.StatusCode != http.StatusOK || !hit {
			t.Errorf("%s: blocked with status %d", name, resp.StatusCode)
		}
	}
}
