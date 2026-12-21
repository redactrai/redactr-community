package proxy

import (
	"archive/zip"
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"mime/multipart"
	"net/http"
	"strings"
	"testing"

	"github.com/redactrai/redactr-community/internal/scanner"
)

// A real media container is never scanned: no textual leak is possible in it,
// and a rewrite would corrupt it. Text inside its metadata does not change that.

const mediaLeak = "contact alice.smith@example.com key AKIAIOSFODNN7EXAMPLE password=Zq8wXv2LmT9kPb4N "

func metaText() []byte { return []byte(strings.Repeat(mediaLeak, 30)) }

func riffFile(form string) []byte {
	body := append([]byte(form+"fmt \x10\x00\x00\x00\x01\x00\x02\x00"), metaText()...)
	body = append(body, 0x00, 0x81)
	if len(body)%2 == 1 {
		body = append(body, 0)
	}
	out := append([]byte("RIFF"), 0, 0, 0, 0)
	binary.LittleEndian.PutUint32(out[4:], uint32(len(body)))
	return append(out, body...)
}

func bmpFile() []byte {
	b := make([]byte, 14, 14+2000)
	b[0], b[1] = 'B', 'M'
	b = append(b, 40, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 1, 0, 24, 0)
	b = append(b, metaText()...)
	binary.LittleEndian.PutUint32(b[2:], uint32(len(b)))
	return b
}

func tiffFile() []byte {
	b := []byte("II*\x00\x08\x00\x00\x00\x00\x00\x00\x00\x00\x00")
	return append(b, metaText()...)
}

func icoFile() []byte {
	b := make([]byte, 22)
	copy(b, "\x00\x00\x01\x00\x01\x00")
	binary.LittleEndian.PutUint32(b[18:], 22)
	return append(b, metaText()...)
}

func storedZip(first string) []byte {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	f, _ := zw.CreateHeader(&zip.FileHeader{Name: first, Method: zip.Store})
	f.Write(metaText())
	zw.Close()
	return buf.Bytes()
}

func realMediaFixtures() map[string][]byte {
	meta := metaText()
	cat := func(head string) []byte { return append([]byte(head), meta...) }
	return map[string][]byte{
		"mp4":      cat("\x00\x00\x00\x18ftypmp42\x00\x00\x00\x00mp42isom\x00\x00\x00\x08free"),
		"mov":      cat("\x00\x00\x00\x14ftypqt  \x00\x00\x00\x00qt  \x00\x00\x00\x08wide"),
		"avif":     cat("\x00\x00\x00\x18ftypavif\x00\x00\x00\x00avifmif1\x00\x00\x00\x08meta"),
		"heic":     cat("\x00\x00\x00\x18ftypheic\x00\x00\x00\x00heicmif1\x00\x00\x00\x08meta"),
		"webm":     cat("\x1a\x45\xdf\xa3\x9f\x42\x86\x81\x01\x42\xf7\x81\x01\x42\x82\x84webm"),
		"ogg":      cat("OggS\x00\x02\x00\x00\x00\x00\x00\x00\x00\x00\x01\x02\x03\x04\x00\x00\x00\x00\x01\x1e\x01vorbis"),
		"mp3 id3":  cat("ID3\x04\x00\x00\x00\x00\x10\x00\xff\xfb\x90\x64"),
		"flac":     cat("fLaC\x00\x00\x00\x22\x10\x00\x10\x00\x00\x00\x00"),
		"wav":      riffFile("WAVE"),
		"webp":     riffFile("WEBP"),
		"ole2":     cat("\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1\x00\x00\x00\x00"),
		"pdf":      cat("%PDF-1.7\n%\xe2\xe3\xcf\xd3\n"),
		"docx":     storedZip("[Content_Types].xml"),
		"odt":      storedZip("mimetype"),
		"bmp":      bmpFile(),
		"tiff":     tiffFile(),
		"ico":      icoFile(),
		"png text": makePNG(meta),
	}
}

func finishFixture(name string, raw []byte) []byte {
	if name == "pdf" {
		return append(raw, []byte("\n1 0 obj << >> endobj\nxref\ntrailer << >>\nstartxref\n9\n%%EOF\n")...)
	}
	return raw
}

func TestRealMediaContainersAlwaysSkipped(t *testing.T) {
	for name, raw := range realMediaFixtures() {
		raw = finishFixture(name, raw)
		t.Run(name, func(t *testing.T) {
			if !validMedia(raw, false) {
				t.Fatal("recognised container with text metadata must be media")
			}
			enc := base64.StdEncoding.EncodeToString(raw)
			if !isMediaPayload(enc, false) {
				t.Error("isMediaPayload must accept it")
			}
			// JSON base64 value under an arbitrary member and as a data URL.
			for _, body := range []string{
				`{"messages":[{"role":"user","content":[{"type":"tool_use","input":{"blob":"` + enc + `"}}]}]}`,
				`{"messages":[{"role":"user","content":"data:application/octet-stream;base64,` + enc + `"}]}`,
			} {
				if name == "docx" || name == "odt" {
					body = strings.Replace(body, "application/octet-stream", "application/vnd.openxmlformats-officedocument.wordprocessingml.document", 1)
				}
				if out := redactBody(t, body); out != body {
					t.Errorf("JSON payload was rewritten: %.120s", out)
				}
			}
			// Raw body.
			h := newBodyHandler(scanner.New())
			out, n, _ := h.inspect(http.Header{"Content-Type": {"application/octet-stream"}}, raw)
			if n != 0 || !bytes.Equal(out, raw) {
				t.Errorf("raw body changed: n=%d", n)
			}
			// Multipart part (raw, and with base64 transfer encoding).
			for _, cte := range []string{"", "base64"} {
				var buf bytes.Buffer
				mw := multipart.NewWriter(&buf)
				hdr := map[string][]string{"Content-Disposition": {`form-data; name="f"; filename="x.bin"`}, "Content-Type": {"application/octet-stream"}}
				payload := raw
				if cte != "" {
					hdr["Content-Transfer-Encoding"] = []string{cte}
					payload = []byte(base64.StdEncoding.EncodeToString(raw))
				}
				w, _ := mw.CreatePart(hdr)
				w.Write(payload)
				mw.Close()
				mh := http.Header{"Content-Type": {"multipart/form-data; boundary=" + mw.Boundary()}}
				mout, mn, _ := h.inspect(mh, buf.Bytes())
				if mn != 0 || !bytes.Equal(mout, buf.Bytes()) {
					t.Errorf("multipart (cte=%q) changed: n=%d", cte, mn)
				}
			}
		})
	}
}

// A payload that only starts with a media magic is text.
func TestFakeMediaStillScanned(t *testing.T) {
	prose := []byte(" " + mediaLeak + strings.Repeat("ordinary prose follows here. ", 30))
	magics := map[string]string{
		"png": "\x89PNG\r\n\x1a\n", "jpeg": "\xff\xd8\xff", "gif": "GIF89a", "pdf": "%PDF-1.4",
		"mp4": "\x00\x00\x00\x18ftypmp42", "webm": "\x1a\x45\xdf\xa3", "ogg": "OggS", "mp3": "ID3",
		"flac": "fLaC", "ole2": "\xd0\xcf\x11\xe0", "riff wav": "RIFF\x00\x00\x00\x00WAVE", "bmp": "BM",
		"tiff": "II*\x00", "ico": "\x00\x00\x01\x00", "zip": "PK\x03\x04",
	}
	for name, m := range magics {
		raw := append([]byte(m), prose...)
		t.Run(name, func(t *testing.T) {
			if validMedia(raw, false) {
				t.Fatal("magic plus prose must not validate as media")
			}
			enc := base64.StdEncoding.EncodeToString(raw)
			body := `{"messages":[{"role":"user","content":[{"type":"tool_use","input":{"blob":"` + enc + `"}}]}]}`
			if out := redactBody(t, body); out == body {
				t.Error("JSON base64 fake media was not scanned")
			}
			h := newBodyHandler(scanner.New())
			out, n, _ := h.inspect(http.Header{"Content-Type": {"application/octet-stream"}}, raw)
			if n == 0 || strings.Contains(string(out), "AKIAIOSFODNN7EXAMPLE") {
				t.Errorf("raw fake media was not scanned: n=%d", n)
			}
		})
	}
}
