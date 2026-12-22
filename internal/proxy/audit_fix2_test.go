package proxy

import (
	"bytes"
	"encoding/binary"
	"strings"
	"testing"
)

// Ultra HDR / MPF JPEG: a second JPEG and an XMP packet follow the first EOI.
func TestMPFJPEGIsMedia(t *testing.T) {
	first := []byte("\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00\xff\xda\x00\x04\x00\x00\x12\x34\x56\xff\xd9")
	second := []byte("\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00\xff\xda\x00\x04\x00\x00\x65\x43\x21\xff\xd9")
	xmp := []byte(strings.Repeat("<x:xmpmeta xmlns:x='adobe:ns:meta/'> hdrgm:Version 1.0 </x:xmpmeta> ", 5))
	raw := append(append(append([]byte{}, first...), second...), xmp...)
	if !validMedia(raw, false) {
		t.Fatal("MPF JPEG with a second image must be media")
	}
	// A plain trailer of text after one JPEG is still text.
	if validMedia(append(append([]byte{}, first...), []byte(mediaLeak+mediaLeak)...), false) {
		t.Fatal("JPEG plus text trailer must not be media")
	}
}

func TestPDFNeedsStructure(t *testing.T) {
	fake := []byte("%PDF-1.4\npassword=Zq8wXv2LmT9kPb4N alice.smith@example.com " + strings.Repeat("secret words here ", 5) + "\n%%EOF\n")
	if validMedia(fake, false) {
		t.Fatal("magic, text and an EOF marker must not be a PDF")
	}
	real := []byte("%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nendobj\nxref\n0 1\ntrailer << >>\nstartxref\n9\n%%EOF\n")
	if !validMedia(real, false) {
		t.Fatal("structured PDF must be media")
	}
}

func TestFakeContainerWithOneNUL(t *testing.T) {
	raw := []byte("\x00\x00\x00\x18ftypisom\x00password=hunter2 bob@corp.com " + strings.Repeat("more prose goes here. ", 20))
	if validMedia(raw, false) {
		t.Fatal("one NUL after the magic must not make media")
	}
}

func TestDeclaredMediaRelaxesSizeChecks(t *testing.T) {
	bmp := bmpFile()
	binary.LittleEndian.PutUint32(bmp[2:], 0)
	if validMedia(bmp, false) {
		t.Error("BMP with a zero size and no declared type must not be media")
	}
	if !validMedia(bmp, true) {
		t.Error("declared BMP with a zero size must be media")
	}
	wav := append(riffFile("WAVE"), 0x00, 0x01, 0x02)
	if validMedia(wav, false) {
		t.Error("WAV with trailing bytes and no declared type must not be media")
	}
	if !validMedia(wav, true) {
		t.Error("declared WAV with trailing bytes must be media")
	}
	if !bytes.HasPrefix(bmp, []byte("BM")) {
		t.Fatal("fixture")
	}
}
