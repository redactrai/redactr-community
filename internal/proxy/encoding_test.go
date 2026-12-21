package proxy

import (
	"bytes"
	"compress/gzip"
	"testing"

	"github.com/klauspost/compress/zstd"
)

func TestDecode_gzip(t *testing.T) {
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	_, _ = w.Write([]byte(`{"a":1}`))
	_ = w.Close()
	got, err := decode(b.Bytes(), "gzip")
	if err != nil || string(got) != `{"a":1}` {
		t.Fatalf("got %q, %v", got, err)
	}
	if _, err := decode([]byte("x"), "br"); err == nil {
		t.Fatal("an encoding we cannot read must be reported")
	}
}

func TestDecode_zstd(t *testing.T) {
	w, _ := zstd.NewWriter(nil)
	got, err := decode(w.EncodeAll([]byte(`{"a":1}`), nil), "zstd")
	if err != nil || string(got) != `{"a":1}` {
		t.Fatalf("got %q, %v", got, err)
	}
	if _, err := decode(w.EncodeAll(make([]byte, maxDecoded+1), nil), "zstd"); err == nil {
		t.Fatal("a body over the size bound must be reported")
	}
}
