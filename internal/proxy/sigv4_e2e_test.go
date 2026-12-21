package proxy_test

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// A SigV4 signature header on a host that is not AWS gives no exemption: the
// body is redacted and the signature header stays as sent. (The passthrough for
// AWS hosts is covered by TestSigV4OnlyOnAWSHosts: the test cannot reach AWS.)
func TestE2E_SigV4OnNonAWSHostIsRedacted(t *testing.T) {
	proxyURL := startProxy(t)
	var got string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got = string(b)
	}))
	t.Cleanup(upstream.Close)
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}}
	body := `{"messages":[{"role":"user","content":[{"text":"mail leak@example.com"}]}]}`

	for name, build := range map[string]func() *http.Request{
		"header": func() *http.Request {
			r, _ := http.NewRequest("POST", upstream.URL+"/model/x/converse", strings.NewReader(body))
			r.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20260101/us-east-1/bedrock/aws4_request, SignedHeaders=host, Signature=abcd")
			return r
		},
		"query": func() *http.Request {
			r, _ := http.NewRequest("POST", upstream.URL+"/model/x/converse?X-Amz-Signature=0123abcd", strings.NewReader(body))
			return r
		},
	} {
		got = ""
		req := build()
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		resp.Body.Close()
		if strings.Contains(got, "leak@example.com") {
			t.Errorf("%s: body not redacted: %s", name, got)
		}
		if s := resp.Header.Get("X-Redactr-Status"); s != "full" {
			t.Errorf("%s: status %q, want full", name, s)
		}
	}
}
