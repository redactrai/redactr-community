package proxy_test

// Stream D: requests the proxy could not read, and the URL and headers.

import (
	"bytes"
	"compress/gzip"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/textproto"
	"strings"
	"sync"
	"testing"

	"github.com/andybalholm/brotli"
)

const awsKey = "AKIAIOSFODNN7EXAMPLE"

type seen struct {
	body, rawQuery, path string
	hdr                  http.Header
}

func dsend(t *testing.T, method, path string, hdr map[string]string, body []byte) (seen, *http.Response) {
	t.Helper()
	pu := startProxy(t)
	var mu sync.Mutex
	var g seen
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		g = seen{string(b), r.URL.RawQuery, r.URL.Path, r.Header.Clone()}
		mu.Unlock()
	}))
	t.Cleanup(up.Close)
	c := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(pu)}}
	req, _ := http.NewRequest(method, up.URL+path, bytes.NewReader(body))
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	mu.Lock()
	defer mu.Unlock()
	return g, resp
}

func jmsg(content string) []byte {
	return []byte(`{"model":"x","messages":[{"role":"user","content":"` + content + `"}]}`)
}

func utf16le(s string, bom bool) []byte {
	var out []byte
	if bom {
		out = append(out, 0xff, 0xfe)
	}
	for _, c := range s {
		out = append(out, byte(c), byte(c>>8))
	}
	return out
}

func TestD_BrotliJSON(t *testing.T) {
	var buf bytes.Buffer
	w := brotli.NewWriter(&buf)
	w.Write(jmsg("key " + awsKey))
	w.Close()
	g, r := dsend(t, "POST", "/v1/messages", map[string]string{"Content-Type": "application/json", "Content-Encoding": "br"}, buf.Bytes())
	var plain bytes.Buffer
	io.Copy(&plain, brotli.NewReader(strings.NewReader(g.body)))
	if strings.Contains(g.body, awsKey) || strings.Contains(plain.String(), awsKey) {
		t.Errorf("secret leaked through br body (status %s)", r.Header.Get("X-Redactr-Status"))
	}
}

func TestD_TextAndForm(t *testing.T) {
	g, _ := dsend(t, "POST", "/v1/x", map[string]string{"Content-Type": "text/plain; charset=utf-8"}, []byte("key "+awsKey))
	if strings.Contains(g.body, awsKey) {
		t.Errorf("text/plain leaked: %q", g.body)
	}
	g, _ = dsend(t, "POST", "/v1/x", map[string]string{"Content-Type": "application/x-www-form-urlencoded"}, []byte("model=m&prompt=key+"+awsKey+"&n=1"))
	if strings.Contains(g.body, awsKey) || !strings.Contains(g.body, "model=m") || !strings.Contains(g.body, "n=1") {
		t.Errorf("form body wrong: %q", g.body)
	}
}

func TestD_UTF16JSON(t *testing.T) {
	for _, bom := range []bool{true, false} {
		ct := "application/json; charset=utf-16le"
		g, _ := dsend(t, "POST", "/v1/x", map[string]string{"Content-Type": ct}, utf16le(string(jmsg("key "+awsKey)), bom))
		if bytes.Contains([]byte(g.body), utf16le(awsKey, false)) {
			t.Errorf("utf-16 leaked (bom=%v)", bom)
		}
	}
	// No charset, no BOM: detected from the NUL pattern.
	g, _ := dsend(t, "POST", "/v1/x", map[string]string{"Content-Type": "application/json"}, utf16le(string(jmsg("key "+awsKey)), false))
	if bytes.Contains([]byte(g.body), utf16le(awsKey, false)) {
		t.Errorf("undeclared utf-16 leaked")
	}
}

func TestD_Multipart(t *testing.T) {
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	mw.WriteField("prompt", "key "+awsKey)
	h := textproto.MIMEHeader{}
	h.Set("Content-Disposition", `form-data; name="file"; filename="a.png"`)
	h.Set("Content-Type", "image/png")
	fw, _ := mw.CreatePart(h)
	png := append([]byte("\x89PNG\r\n\x1a\n"), 0, 1, 2, 3, 0xff)
	fw.Write(png)
	mw.Close()
	g, _ := dsend(t, "POST", "/v1/files", map[string]string{"Content-Type": mw.FormDataContentType()}, buf.Bytes())
	if strings.Contains(g.body, awsKey) {
		t.Errorf("multipart text part leaked")
	}
	if !bytes.Contains([]byte(g.body), png) {
		t.Errorf("binary file part was altered")
	}
}

func TestD_UnreadablePassesWithHeader(t *testing.T) {
	bin := []byte{0x00, 0x01, 0xff, 0xfe, 0x00, 0x80}
	g, r := dsend(t, "POST", "/v1/x", map[string]string{"Content-Type": "application/octet-stream"}, bin)
	if g.body != string(bin) || r.Header.Get("X-Redactr-Status") != "passthrough" {
		t.Errorf("binary: body equal=%v status=%q", g.body == string(bin), r.Header.Get("X-Redactr-Status"))
	}
	g, r = dsend(t, "POST", "/v1/x", map[string]string{"Content-Type": "application/json", "Content-Encoding": "compress"}, []byte("zzz"))
	if g.body != "zzz" || r.Header.Get("X-Redactr-Status") != "passthrough" {
		t.Errorf("unknown encoding: %q %q", g.body, r.Header.Get("X-Redactr-Status"))
	}
}

func TestD_GzipOverCapPasses(t *testing.T) {
	if testing.Short() {
		t.Skip("large body")
	}
	var gb bytes.Buffer
	zw := gzip.NewWriter(&gb)
	zw.Write([]byte(`{"messages":[{"role":"user","content":"x"}],"pad":"`))
	zw.Write(bytes.Repeat([]byte("a"), 101<<20))
	zw.Write([]byte(`"}`))
	zw.Close()
	_, r := dsend(t, "POST", "/v1/x", map[string]string{"Content-Type": "application/json", "Content-Encoding": "gzip"}, gb.Bytes())
	if r.Header.Get("X-Redactr-Status") != "passthrough" {
		t.Errorf("status = %q", r.Header.Get("X-Redactr-Status"))
	}
}

func TestD_URLAndHeaders(t *testing.T) {
	g, _ := dsend(t, "GET", "/v1/models/"+awsKey+"?note="+awsKey+"&q=a", map[string]string{
		"X-Test":            awsKey,
		"Authorization":     "Bearer " + awsKey,
		"X-Api-Key":         awsKey,
		"Api-Key":           awsKey,
		"X-Goog-Api-Key":    awsKey,
		"Anthropic-Version": "2023-06-01",
	}, nil)
	if strings.Contains(g.path, awsKey) {
		t.Errorf("path leaked: %s", g.path)
	}
	if strings.Contains(g.rawQuery, awsKey) {
		t.Errorf("query leaked: %s", g.rawQuery)
	}
	if !strings.Contains(g.rawQuery, "q=a") {
		t.Errorf("query corrupted: %s", g.rawQuery)
	}
	if strings.Contains(g.hdr.Get("X-Test"), awsKey) {
		t.Errorf("custom header leaked")
	}
	for _, h := range []string{"Authorization", "X-Api-Key", "Api-Key", "X-Goog-Api-Key"} {
		if !strings.Contains(g.hdr.Get(h), awsKey) {
			t.Errorf("auth header %s was altered: %q", h, g.hdr.Get(h))
		}
	}
	if g.hdr.Get("Anthropic-Version") != "2023-06-01" {
		t.Errorf("anthropic-version altered")
	}
}

func TestD_SignedURLUntouched(t *testing.T) {
	q := "X-Amz-Signature=" + awsKey + "&token=" + awsKey + "&sig=" + awsKey
	g, _ := dsend(t, "GET", "/obj?"+q, nil, nil)
	if g.rawQuery != q {
		t.Errorf("signed params changed: %s", g.rawQuery)
	}
}
