package proxy

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"hash/crc32"
	"io"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/redactrai/redactr-community/internal/scanner"
)

// The request body is never re-serialized: key order and every unchanged byte
// survive (providers reject rewritten tool schemas and billing blocks). We parse
// it with byte positions and splice in only the string literals that changed.

const maxDepth = 1000

var errNotJSON = errors.New("body is not JSON: not inspected")

type node struct {
	start, end int // byte range of the value in the body
	str        *string
	keys       []string // object member names, parallel to kids
	name       string   // the member name of this value, if it has one
	kids       []*node
	object     bool
}

// field returns the member with this name. With duplicate names it returns the
// last one: that is the one that Go's JSON decoder (and most others) keep.
func (n *node) field(key string) *node {
	for i := len(n.keys) - 1; i >= 0; i-- {
		if n.keys[i] == key {
			return n.kids[i]
		}
	}
	return nil
}

// typ returns the "type" member. When the name occurs more than once, parsers
// disagree on which one counts: the result is empty, so that the object is
// scanned as ordinary content and not skipped as a typed part.
func (n *node) typ() string {
	seen := 0
	for _, k := range n.keys {
		if k == "type" {
			seen++
		}
	}
	if seen > 1 {
		return ""
	}
	return n.text("type")
}

func (n *node) text(key string) string {
	if f := n.field(key); f != nil && f.str != nil {
		return *f.str
	}
	return ""
}

// inside reports an end of input within a value as the error it is. Only the
// first token of a new top-level value may return io.EOF.
func inside(err error) error {
	if err == io.EOF {
		return io.ErrUnexpectedEOF
	}
	return err
}

// parse reads the next value from dec, recording where it sits in body.
func parse(dec *json.Decoder, body []byte, depth int) (*node, error) {
	if depth > maxDepth {
		return nil, errNotJSON
	}
	from := int(dec.InputOffset())
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	for from < len(body) && strings.IndexByte(" \t\r\n,:", body[from]) >= 0 {
		from++
	}
	n := &node{start: from}
	switch v := tok.(type) {
	case string:
		n.str = &v
	case json.Delim:
		n.object = v == '{'
		for dec.More() {
			name := ""
			if n.object {
				k, err := dec.Token()
				if err != nil {
					return nil, inside(err)
				}
				name, _ = k.(string)
				n.keys = append(n.keys, name)
			}
			kid, err := parse(dec, body, depth+1)
			if err != nil {
				return nil, inside(err)
			}
			kid.name = name
			n.kids = append(n.kids, kid)
		}
		if _, err := dec.Token(); err != nil { // closing delimiter
			return nil, inside(err)
		}
	}
	n.end = int(dec.InputOffset())
	return n, nil
}

type edit struct {
	start, end int
	repl       []byte
}

// Finder locates the parts of a string to redact.
type Finder interface {
	// Spans scans free text.
	Spans(text string) []scanner.Span
	// SpansKeyed scans a value that has a name.
	SpansKeyed(key, value string) []scanner.Span
	// CredentialSpans scans a value that the provider reads, such as a URL.
	CredentialSpans(text string) []scanner.Span
}

type redactor struct {
	find  Finder
	edits []edit // in body order
	count int
	// credOnly: a member that is not a known request member loses only credentials.
	credOnly bool
}

// replace records a new value for the string node.
func (r *redactor) replace(n *node, s string) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(s) // encoding a string cannot fail
	r.edits = append(r.edits, edit{n.start, n.end, bytes.TrimRight(buf.Bytes(), "\n")})
}

// isBase64 reports whether s decodes as standard base64, padded or not, without
// decoding it. Like the decoder, it ignores line breaks.
func isBase64(s string) bool {
	chars, pad := 0, 0
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c == '\r' || c == '\n':
		case c == '=':
			pad++
		case pad == 0 && (c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '+' || c == '/'):
			chars++
		default:
			return false
		}
	}
	if pad == 0 {
		return chars%4 != 1
	}
	return pad <= 2 && (chars+pad)%4 == 0
}

var urlAlphabet = strings.NewReplacer("-", "+", "_", "/")
var crlfStrip = strings.NewReplacer("\r", "", "\n", "")

// mediaMagic holds the first bytes of media and document containers. Archives
// (gzip, zip) are not media: they hold files.
var mediaMagic = []string{"\x89PNG", "\xff\xd8\xff", "GIF8", "II*\x00", "MM\x00*", "%PDF", "ID3", "OggS", "fLaC",
	"\x1a\x45\xdf\xa3", "\xd0\xcf\x11\xe0", "\x00\x00\x01\x00", "\x00\x00\x00\x0cjP  ", "\x00\x00\x00\x0cJXL ",
	"#!AMR", "FLV\x01", "\x30\x26\xb2\x75\x8e\x66\xcf\x11", "\x00\x00\x01\xba", "MThd", "\xff\x4f\xff\x51"}

// hasMediaMagic reports media magic bytes. Short ones need a valid header after
// them, so that a random key does not match.
func hasMediaMagic(raw []byte) bool {
	b := string(raw)
	for _, m := range mediaMagic {
		if strings.HasPrefix(b, m) {
			return true
		}
	}
	if len(raw) < 12 {
		return false
	}
	switch {
	case b[4:8] == "ftyp", b[:4] == "RIFF" && riffForm(b[8:12]), b[:4] == "FORM" && (b[8:12] == "AIFF" || b[8:12] == "AIFC"):
		return true
	case b[0] == 'B' && b[1] == 'M' && b[6] == 0 && b[7] == 0 && b[8] == 0 && b[9] == 0: // BMP
		return true
	}
	return false
}

// isMediaMIME reports a declared type of media or of an office document.
func isMediaMIME(t string) bool {
	t = strings.ToLower(strings.TrimSpace(t))
	for _, p := range []string{"image/", "audio/", "video/", "application/pdf", "application/msword",
		"application/vnd.ms-", "application/vnd.openxmlformats-officedocument.", "application/vnd.oasis.opendocument."} {
		if strings.HasPrefix(t, p) {
			return true
		}
	}
	return false
}

// mediaFormats are bare format names, as in OpenAI input_audio ("mp3").
var mediaFormats = map[string]bool{"mp3": true, "wav": true, "aac": true, "flac": true, "ogg": true, "opus": true,
	"m4a": true, "webm": true, "mp4": true, "png": true, "jpeg": true, "jpg": true, "gif": true, "webp": true,
	"heic": true, "pdf": true, "docx": true, "xlsx": true, "pptx": true}

// declaredMedia reports whether a member of obj declares a media type.
func declaredMedia(obj *node) bool {
	// "format" holds a bare name ("mp3") or a MIME type, by provider.
	if f := obj.text("format"); mediaFormats[strings.ToLower(f)] || isMediaMIME(f) {
		return true
	}
	for _, k := range []string{"mime_type", "mimeType", "media_type", "type"} {
		if isMediaMIME(obj.text(k)) {
			return true
		}
	}
	return false
}

// isMediaPayload reports a whole-string base64 value (or a base64 data URL)
// that is media. The bytes must decode and validate as a known media format
// (magic and structure, see validMedia); text in its metadata does not matter. A declared media type (declared, or the
// MIME of the data URL) alone is not enough: a payload of text under
// "image/png" is scanned. A bare MPEG or ADTS sync is too short to prove media:
// it needs the declared type. Only that is opaque: a rule would break it. Member
// names decide nothing.
func isMediaPayload(s string, declared bool) bool {
	if strings.HasPrefix(s, "data:") {
		head, _, found := strings.Cut(s[:min(len(s), 200)], ",")
		if !found || !strings.HasSuffix(head, ";base64") {
			return false
		}
		declared = declared || isMediaMIME(strings.TrimSuffix(head[len("data:"):], ";base64"))
		s = s[len(head)+1:]
	}
	if len(s) < 16 || !isBase64(s) && !isBase64(urlAlphabet.Replace(s)) {
		return false
	}
	// Decode the head first: a payload without media magic and without a
	// declared type is not media, and need not be decoded whole.
	head := urlAlphabet.Replace(crlfStrip.Replace(s[:min(len(s), 64)]))
	headRaw, _ := base64.StdEncoding.DecodeString(head[:len(head)/4*4])
	magic := hasMediaMagic(headRaw) || bytes.HasPrefix(headRaw, []byte("PK\x03\x04"))
	if !magic && !(declared && len(s) >= 256) {
		return false
	}
	raw, err := base64.RawStdEncoding.DecodeString(strings.TrimRight(urlAlphabet.Replace(crlfStrip.Replace(s)), "="))
	if err != nil {
		return false
	}
	return validMedia(raw, declared)
}

// validMedia reports whether raw is really a medium of a known format: the
// header and the structure must hold. Data that merely starts with media magic,
// or that is declared as media, is not enough: text after a PNG signature is text.
// A recognised container is media whatever text its metadata holds: a real
// image, audio, video or document cannot leak text, and a scan would corrupt it.
func validMedia(raw []byte, declared bool) bool {
	switch {
	case bytes.HasPrefix(raw, []byte("\x89PNG\r\n\x1a\n")):
		return validPNG(raw, declared)
	case bytes.HasPrefix(raw, []byte("\xff\xd8\xff")):
		return validJPEG(raw, declared)
	case bytes.HasPrefix(raw, []byte("GIF87a")), bytes.HasPrefix(raw, []byte("GIF89a")):
		return validGIF(raw, declared)
	case bytes.HasPrefix(raw, []byte("%PDF-")):
		return validPDF(raw)
	case len(raw) >= 12 && string(raw[:4]) == "RIFF" && riffForm(string(raw[8:12])):
		// The chunk size covers the file after the first 8 bytes (plus 1 pad byte).
		// A streamed file holds 0 or 0xFFFFFFFF there.
		size := binary.LittleEndian.Uint32(raw[4:8])
		// A declared media type allows a wrong size (trailing bytes).
		sized := size == 0 || size == 0xffffffff || int(size)+8 == len(raw) || int(size)+9 == len(raw) || declared
		return sized && hasBinaryHead(raw, 12)
	case len(raw) >= 14 && raw[0] == 'B' && raw[1] == 'M':
		// BMP: the header holds the file size; a declared media type allows a
		// wrong or zero size.
		sized := int(binary.LittleEndian.Uint32(raw[2:6])) == len(raw) || declared
		return sized && hasMediaMagic(raw) && hasBinaryHead(raw, 2)
	case bytes.HasPrefix(raw, []byte("PK\x03\x04")):
		return validZip(raw) && (declared || officeZip(raw)) && hasBinaryHead(raw, 4)
	case bytes.HasPrefix(raw, []byte("II*\x00")), bytes.HasPrefix(raw, []byte("MM\x00*")):
		// TIFF: the first directory must lie inside the data.
		if len(raw) < 8 {
			return false
		}
		var order binary.ByteOrder = binary.BigEndian
		if raw[0] == 'I' {
			order = binary.LittleEndian
		}
		off := order.Uint32(raw[4:8])
		return off >= 8 && int(off)+2 <= len(raw) && hasBinaryHead(raw, 8)
	case bytes.HasPrefix(raw, []byte("\x00\x00\x01\x00")):
		// ICO: a small image count, and the first entry inside the data.
		if len(raw) < 22 {
			return false
		}
		count := binary.LittleEndian.Uint16(raw[4:6])
		return count > 0 && count < 256 && int(binary.LittleEndian.Uint32(raw[18:22])) < len(raw) && hasBinaryHead(raw, 4)
	case hasMediaMagic(raw):
		// A recognised container (mp4/mov/avif/heic, webm/mkv, ogg, mp3, flac,
		// OLE, ...): media, whatever text its metadata holds. Only a start that
		// is plain text after the magic is not a container.
		return hasBinaryHead(raw, 8) && mostlyBinary(raw, 8)
	case declared && hasAudioSync(raw):
		return hasBinaryHead(raw, 4)
	case declared:
		// Declared as media with no known magic: any readable run is text.
		return !looksLikeText(raw)
	}
	return false
}

// hasBinaryHead reports a control byte (NUL and the like) within the 512 bytes
// after the first skip bytes (the magic). A real container has binary header
// fields there; "magic, then prose" has none and is text. A byte above 0x7f
// does not count: UTF-8 prose holds such bytes.
func hasBinaryHead(raw []byte, skip int) bool {
	if len(raw) <= skip {
		return false
	}
	for _, c := range raw[skip:min(len(raw), skip+512)] {
		if c < 0x20 && c != '\n' && c != '\r' && c != '\t' || c == 0x7f {
			return true
		}
	}
	return false
}

// officeZip reports a zip whose first entry is one of an office or ODF package.
func officeZip(raw []byte) bool {
	if len(raw) < 30 {
		return false
	}
	n := int(binary.LittleEndian.Uint16(raw[26:28]))
	if 30+n > len(raw) {
		return false
	}
	name := string(raw[30 : 30+n])
	for _, p := range []string{"[Content_Types].xml", "_rels/", "docProps/", "mimetype", "META-INF/", "word/", "xl/", "ppt/"} {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}

// hasAudioSync reports an MPEG audio or ADTS frame sync.
func hasAudioSync(raw []byte) bool {
	return len(raw) >= 2 && raw[0] == 0xff && raw[1]&0xe0 == 0xe0
}

// looksLikeText reports a long run of printable ASCII with varied characters.
// Compressed media has none; a hidden secret in text does. A flat run (the same
// few bytes) is pixel or sample data, not text.
func looksLikeText(raw []byte) bool { return looksLikeTextRun(raw, 64) }

func looksLikeTextRun(raw []byte, minRun int) bool {
	const minDistinct = 16
	start := 0
	check := func(end int) bool {
		if end-start < minRun {
			return false
		}
		var seen [256]bool
		d := 0
		for _, c := range raw[start:end] {
			if !seen[c] {
				seen[c] = true
				d++
			}
		}
		return d >= minDistinct
	}
	for i, c := range raw {
		if c >= 0x20 && c < 0x7f || c == '\n' || c == '\r' || c == '\t' {
			continue
		}
		if check(i) {
			return true
		}
		start = i + 1
	}
	return check(len(raw))
}

// mostlyBinary reports that the 32 bytes after the first skip bytes are not
// mostly text: at least 10 percent are control bytes or invalid UTF-8. Real
// container fields (box sizes, flags) are binary; one stray NUL in prose is not
// enough. Valid multi-byte UTF-8 counts as text.
func mostlyBinary(raw []byte, skip int) bool {
	if len(raw) <= skip {
		return false
	}
	w := raw[skip:min(len(raw), skip+32)]
	bin := 0
	for i := 0; i < len(w); {
		c := w[i]
		if c >= 0x80 {
			if r, n := utf8.DecodeRune(w[i:]); r != utf8.RuneError || n > 1 {
				i += n
				continue
			}
			bin++
		} else if c < 0x20 && c != '\n' && c != '\r' && c != '\t' || c == 0x7f {
			bin++
		}
		i++
	}
	return bin*100 >= len(w)*10
}

// riffForm reports a RIFF form type of a media file.
func riffForm(s string) bool { return s == "WEBP" || s == "WAVE" || s == "AVI " }

// validPNG checks the chunk structure. Text inside a chunk of a well-formed
// image is not scanned: that is part of the accepted limit for containers.
func validPNG(raw []byte, lax bool) bool {
	pos := 8
	first := true
	for pos+12 <= len(raw) {
		n := int(binary.BigEndian.Uint32(raw[pos:]))
		if n < 0 || n > len(raw)-pos-12 {
			return false
		}
		typ := raw[pos+4 : pos+8]
		for _, c := range typ {
			if c < 'A' || c > 'z' || c > 'Z' && c < 'a' {
				return false
			}
		}
		if first && (string(typ) != "IHDR" || n != 13) {
			return false
		}
		first = false
		if crc32.ChecksumIEEE(raw[pos+4:pos+8+n]) != binary.BigEndian.Uint32(raw[pos+8+n:]) {
			return false
		}
		pos += 12 + n
		if string(typ) == "IEND" {
			return lax || !looksLikeText(raw[pos:])
		}
	}
	return false
}

// validJPEG checks the marker structure. After the first EOI a trailer may hold
// another JPEG (Ultra HDR / MPF) and metadata text; lax (a declared media type)
// accepts any trailer, otherwise a trailer that is not a JPEG must not be text.
func validJPEG(raw []byte, lax bool) bool {
	pos := 2
	for pos+2 <= len(raw) {
		if raw[pos] != 0xff {
			return false
		}
		m := raw[pos+1]
		switch {
		case m == 0xff: // fill byte
			pos++
			continue
		case m == 0xd9: // EOI
			trailer := raw[pos+2:]
			if lax || len(trailer) == 0 || bytes.HasPrefix(trailer, []byte("\xff\xd8")) && validJPEG(trailer, true) {
				return true
			}
			return !looksLikeText(trailer)
		case m == 0x01 || m >= 0xd0 && m <= 0xd8:
			pos += 2
			continue
		case m == 0x00:
			return false
		}
		if pos+4 > len(raw) {
			return false
		}
		l := int(binary.BigEndian.Uint16(raw[pos+2:]))
		if l < 2 || pos+2+l > len(raw) {
			return false
		}
		pos += 2 + l
		if m == 0xda { // entropy-coded data runs to the next real marker
			for pos+1 < len(raw) && !(raw[pos] == 0xff && raw[pos+1] != 0x00 && !(raw[pos+1] >= 0xd0 && raw[pos+1] <= 0xd7)) {
				pos++
			}
		}
	}
	return false
}

func validGIF(raw []byte, lax bool) bool {
	if len(raw) < 13 {
		return false
	}
	pos := 13
	if raw[10]&0x80 != 0 {
		pos += 3 << (raw[10]&7 + 1)
	}
	skipBlocks := func() bool {
		for pos < len(raw) {
			n := int(raw[pos])
			pos += 1 + n
			if n == 0 {
				return pos <= len(raw)
			}
		}
		return false
	}
	for pos < len(raw) {
		switch raw[pos] {
		case 0x3b:
			return lax || !looksLikeText(raw[pos+1:])
		case 0x21:
			pos += 2
			if !skipBlocks() {
				return false
			}
		case 0x2c:
			if pos+10 > len(raw) {
				return false
			}
			flags := raw[pos+9]
			pos += 10
			if flags&0x80 != 0 {
				pos += 3 << (flags&7 + 1)
			}
			pos++ // LZW minimum code size
			if !skipBlocks() {
				return false
			}
		default:
			return false
		}
	}
	return false
}

var pdfHeader = regexp.MustCompile(`^%PDF-\d\.\d`)

// pdfTail is the window at the end of a PDF that must hold %%EOF: writers pad
// a file after it.
const pdfTail = 64 << 10

// pdfObj matches an indirect object header ("1 0 obj").
var pdfObj = regexp.MustCompile(`\d+\s+\d+\s+obj\b`)

// validPDF needs the header, %%EOF in the tail and real structure: an object
// pair and an xref, startxref or trailer keyword. Text between a magic and
// %%EOF is not a PDF.
func validPDF(raw []byte) bool {
	if !pdfHeader.Match(raw[:min(len(raw), 16)]) || !bytes.Contains(raw[max(0, len(raw)-pdfTail):], []byte("%%EOF")) {
		return false
	}
	return pdfObj.Match(raw) && bytes.Contains(raw, []byte("endobj")) &&
		(bytes.Contains(raw, []byte("xref")) || bytes.Contains(raw, []byte("trailer")))
}

func validZip(raw []byte) bool {
	return bytes.Contains(raw[max(0, len(raw)-65600):], []byte("PK\x05\x06"))
}

// str redacts one string value. key, when set, is its member name in tool data:
// it gives keyword rules their context ({"password": "..."}).
func (r *redactor) str(n *node, key string) {
	s := *n.str
	// Inline binary (images, audio, PDFs) cannot be scanned as text.
	if isMediaPayload(s, false) {
		return
	}
	if key == "" {
		r.apply(n, r.find.Spans(s))
		return
	}
	r.apply(n, r.find.SpansKeyed(key, s))
}

// credentials redacts only certain credentials, in a value that the provider
// reads and that other rules would break.
func (r *redactor) credentials(n *node) {
	if !isMediaPayload(*n.str, false) {
		r.apply(n, r.find.CredentialSpans(*n.str))
	}
}

// userinfo redacts only the password of user:pass@host in a URL. The path and
// query stay: a signed URL (sig=, token=, X-Amz-Signature=) breaks if they change.
func (r *redactor) userinfo(n *node) {
	u := *n.str
	i := strings.Index(u, "://")
	if isMediaPayload(u, false) {
		return
	}
	if i < 0 {
		r.str(n, "")
		return
	}
	authority := i + 3 + strings.IndexAny(u[i+3:]+"/", "/?#")
	// Scan the authority alone: a later "@" in the path or query would otherwise
	// stretch the match past it.
	r.apply(n, r.find.CredentialSpans(u[:authority]))
}

func (r *redactor) apply(n *node, spans []scanner.Span) {
	if len(spans) == 0 {
		return
	}
	r.count += len(spans)
	r.replace(n, scanner.Apply(*n.str, spans))
}

// data redacts every string in free-form input and output, where member names
// belong to the user. With typedParts, typed API parts inside keep their
// structure.
func (r *redactor) data(n *node, key string, typedParts bool) {
	if n.str != nil {
		if idValueMember(key) && idShaped(*n.str) {
			r.credentials(n) // a known id member below an unknown object
			return
		}
		r.str(n, key)
		return
	}
	if typedParts {
		if t := n.typ(); strings.HasPrefix(t, "input_") || t == "computer_screenshot" {
			r.content(n)
			return
		}
	}
	known, declared := false, false // declared is computed at the first string member
	for i, kid := range n.kids {
		if n.object {
			key = n.keys[i]
			if kid.str != nil {
				if !known {
					known, declared = true, declaredMedia(n)
				}
				if isMediaPayload(*kid.str, declared) {
					continue
				}
			}
		}
		r.data(kid, key, typedParts)
	}
}

// arguments handles tool arguments that are JSON encoded inside a string.
func (r *redactor) arguments(n *node) {
	if n.str == nil {
		r.data(n, "", false)
		return
	}
	inner := &redactor{find: r.find}
	out, err := inner.rewrite([]byte(*n.str), func(n *node) { inner.data(n, "", false) })
	if err != nil {
		r.str(n, "")
		return
	}
	if inner.count > 0 {
		r.count += inner.count
		r.replace(n, string(out))
	}
}

// Members of message content that carry structure, not user text. A member
// that ends in "_pointer" (asset_pointer) holds a provider id as well.
var structural = map[string]bool{
	"type": true, "role": true, "id": true, "name": true, "status": true,
	"tool_use_id": true, "tool_call_id": true, "call_id": true, "file_id": true, "tool_id": true,
	"caller": true, "server_name": true, "namespace": true, "cache_control": true,
	"container_id": true, "approval_request_id": true, "tool_name": true,
}

// isOpaque reports a member that holds ciphertext or a signature of the
// provider. No rule runs on it: any change makes the provider reject the request.
func isOpaque(key string) bool {
	return strings.HasPrefix(key, "encrypted_") || key == "signature" || key == "reasoning_opaque" ||
		strings.HasSuffix(key, "Signature") || strings.HasSuffix(key, "_signature")
}

// Exempt members that are checked for the shape their name promises, so that the
// name alone hides nothing.
var (
	urlMembers    = map[string]bool{"image_url": true, "url": true, "uri": true, "file_uri": true, "fileUri": true, "file_url": true}
	schemaMembers = map[string]bool{"tools": true, "input_schema": true, "output_schema": true, "parameters": true, "schema": true}
	tokenMembers  = map[string]bool{"format": true, "detail": true, "media_type": true, "mime_type": true, "mimeType": true, "content_type": true}
)

// isToken reports whether s can be a keyword such as "csv" or "image/png".
func isToken(s string) bool { return len(s) <= 64 && !strings.ContainsAny(s, " \t\r\n") }

// schemaKeywords hold schema syntax that a rewrite would break.
var schemaKeywords = map[string]bool{"$schema": true, "$ref": true, "$id": true, "$anchor": true, "pattern": true}

// credWalk redacts only credentials, in every string below n. It is for members
// that the provider reads and that other rules would break: tool and function
// definitions, schemas, identifiers, settings. Opaque members stay unscanned.
func (r *redactor) credWalk(n *node, key string) {
	if n.str != nil {
		if !isOpaque(key) && !schemaKeywords[key] && !authKey(key) {
			r.credentials(n)
		}
		return
	}
	declared, known := false, false
	for i, kid := range n.kids {
		k := key
		if n.object {
			k = n.keys[i]
			if kid.str != nil {
				if !known {
					known, declared = true, declaredMedia(n)
				}
				if isMediaPayload(*kid.str, declared) {
					continue
				}
			}
		}
		r.credWalk(kid, k)
	}
}

// authKey reports a key that carries auth for the provider or for a tool
// server, for example mcp_servers[].authorization_token. The provider needs
// the value unchanged, as with the OAuth members.
func authKey(key string) bool {
	k := strings.ToLower(key)
	return oauthMembers[k] || strings.HasPrefix(k, "authorization") || strings.HasSuffix(k, "_token")
}

// content redacts message content: any string that is not structural.
func (r *redactor) content(n *node) {
	if n.str != nil {
		r.str(n, "")
		return
	}
	if !n.object {
		for _, kid := range n.kids {
			r.content(kid)
		}
		return
	}
	// Signed or encrypted reasoning: any change makes the provider reject it.
	switch t := n.typ(); {
	case t == "thinking", t == "redacted_thinking", t == "reasoning",
		strings.HasPrefix(t, "reasoning."): // reasoning_details entries
		return
	}
	declared := declaredMedia(n)
	for i, kid := range n.kids {
		if kid.str != nil && isMediaPayload(*kid.str, declared) {
			continue
		}
		switch key := n.keys[i]; {
		case urlMembers[key]:
			if kid.str != nil {
				r.userinfo(kid)
			} else {
				r.content(kid)
			}
		case schemaMembers[key]:
			if kid.str != nil { // a schema is an object or a list
				r.str(kid, "")
			} else {
				r.credWalk(kid, key)
			}
		case tokenMembers[key]:
			// An object here is a response format, which is a schema: only credentials.
			switch {
			case kid.str == nil:
				r.credWalk(kid, key)
			case isToken(*kid.str):
				r.credentials(kid)
			default:
				r.str(kid, "")
			}
		case structural[key] || strings.HasSuffix(key, "_pointer"):
			// Provider identifiers: only credential rules run, so an id stays intact.
			r.credWalk(kid, key)
		case isOpaque(key) && kid.str != nil:
		case (key == "variables" || key == "attributes" || key == "output") && kid.object:
			r.data(kid, "", true)
		case key == "arguments":
			r.arguments(kid)
		case key == "input" || key == "args" || key == "response" || key == "action":
			r.data(kid, "", false)
		default:
			r.content(kid)
		}
	}
}

// billingMarker matches a whole Claude Code billing marker: one line of
// key=value pairs. Anything else after the prefix is scanned.
var billingMarker = regexp.MustCompile(`^x-anthropic-billing-header:(?: ?[A-Za-z0-9_]+=[A-Za-z0-9._-]*;)+$`)

// system redacts a top-level "system" value. The billing marker there is a
// reserved control block that the provider rejects if it changes.
func (r *redactor) system(n *node) {
	isMarker := func(n *node) bool { return n != nil && n.str != nil && billingMarker.MatchString(*n.str) }
	switch {
	case isMarker(n):
	case n.str != nil || n.object:
		r.content(n)
	default:
		for _, block := range n.kids {
			if block.typ() != "text" || !isMarker(block.field("text")) {
				r.content(block)
			}
		}
	}
}

// Top-level members of a request that hold settings, tool definitions or
// schemas: the provider reads them, so only credentials are redacted in them.
var settingMembers = map[string]bool{
	"tools": true, "tool_choice": true, "functions": true, "function_call": true, "response_format": true,
	"text": true, "output_config": true, "output_format": true, "context_management": true, "mcp_servers": true,
	"thinking": true, "reasoning": true, "stream_options": true, "toolConfig": true, "tool_config": true,
	"generationConfig": true, "generation_config": true, "safetySettings": true, "safety_settings": true,
	"cachedContent": true, "cache_control": true, "container": true, "betas": true, "include": true,
	"modalities": true, "audio": true, "web_search_options": true, "audio_config": true,
}

// Top-level members that name a model or a version. They are never user text, and
// the entropy rule would rewrite a name such as claude-sonnet-4-5-20250929.
var skippedMembers = map[string]bool{
	"model": true, "anthropic_version": true, "anthropic_beta": true, "service_tier": true,
	"previous_response_id": true, "conversation": true, "custom_id": true, "id": true,
	"model_version": true, "modelVersion": true, "responseId": true,
}

// modelListMembers hold lists of model names. Their strings lose only credentials.
var modelListMembers = map[string]bool{
	"models": true, "fallbacks": true, "fallback_models": true, "model_list": true,
	"allowed_models": true, "fallback_model": true, "fallbackModels": true, "allowedModels": true,
	"modelList": true, "model_ids": true, "modelIds": true,
}

// idMembers hold identifiers and free-form metadata. A value that has the shape
// of an id passes: a rewrite would break attribution or the lookup. Any other
// value (an email, a sentence) is scanned in full.
var idMembers = map[string]bool{
	"metadata": true, "user": true, "user_id": true, "session_id": true, "thread_id": true, "assistant_id": true,
	"run_id": true, "prompt_cache_key": true, "safety_identifier": true, "vector_store_ids": true, "training_file": true, "validation_file": true, "fine_tuned_model": true,
	"guardrailIdentifier": true, "guardrailVersion": true, "guardrail_id": true, "deployment_id": true, "deployment": true, "project_id": true,
	"conversation_id": true, "trace_id": true, "request_id": true, "previous_response_id": true, "file_id": true,
}

// idShaped reports a token of id characters with a letter in it.
func idShaped(s string) bool {
	if len(s) < 8 || len(s) > 512 {
		return false
	}
	letter := false
	for _, c := range s {
		switch {
		case c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z':
			letter = true
		case c >= '0' && c <= '9' || strings.ContainsRune("_-.:|", c):
		default:
			return false
		}
	}
	return letter
}

// idValueMember reports an id member whose value is a single id string
// (metadata holds free-form text and is excluded).
func idValueMember(key string) bool { return idMembers[key] && key != "metadata" }

// idSuffix reports a member name that ends like an id name: file_id, fileIds.
func idSuffix(key string) bool {
	return strings.HasSuffix(key, "_id") || strings.HasSuffix(key, "_ids") || strings.HasSuffix(key, "Id") || strings.HasSuffix(key, "Ids")
}

// idWalk scans the strings below n except those that are id-shaped.
func (r *redactor) idWalk(n *node, key string) {
	if n.str != nil {
		if (idValueMember(key) || idSuffix(key)) && idShaped(*n.str) {
			r.credentials(n) // an id passes, a credential in its place does not
		} else {
			r.str(n, key)
		}
		return
	}
	for i, kid := range n.kids {
		k := key
		if n.object {
			k = n.keys[i]
		}
		r.idWalk(kid, k)
	}
}

// OAuth members carry a credential that the provider needs unchanged: a rewrite
// would make a login or a token refresh fail.
var oauthMembers = map[string]bool{
	"refresh_token": true, "access_token": true, "id_token": true, "client_secret": true,
	"code_verifier": true, "client_assertion": true, "assertion": true, "subject_token": true,
	"actor_token": true, "device_code": true,
}

// oauthExchangeMembers mark an object or form as an OAuth exchange.
var oauthExchangeMembers = map[string]bool{"grant_type": true, "redirect_uri": true, "code_verifier": true}

// oauthSharedMembers are OAuth values whose names are also common in ordinary
// content (a "code" snippet, an app "state"). The provider needs them unchanged
// only inside an OAuth exchange, and even there a credential with a clear
// signature is still redacted.
var oauthSharedMembers = map[string]bool{"code": true, "code_challenge": true, "state": true}

// oauthExchange reports whether one of the member names marks an OAuth exchange.
func oauthExchange(names func(yield func(string) bool)) bool {
	found := false
	names(func(k string) bool {
		found = oauthExchangeMembers[strings.ToLower(k)]
		return !found
	})
	return found
}

// request redacts the string members of one API request object. Message content
// and prompts are redacted in full. Settings, tool definitions and schemas lose
// only credentials. Every other member (user, metadata, stop_sequences,
// extra_body ...) is scanned too, except a short list of model and version names.
// top marks the body's own object, as opposed to a request wrapped inside it.
func (r *redactor) request(n *node, top bool) {
	if !n.object {
		return
	}
	for i, kid := range n.kids {
		switch key := n.keys[i]; {
		case key == "system":
			if top {
				r.system(kid)
			} else {
				r.content(kid)
			}
		case key == "instructions", key == "prompt", key == "suffix", key == "input", key == "messages",
			key == "contents", key == "content", key == "prediction", key == "systemInstruction",
			key == "system_instruction":
			r.content(kid)
		case key == "request", key == "batch", key == "input_config", key == "inputConfig", // Gemini wrappers
			key == "generateContentRequest", key == "generate_content_request": // countTokens
			r.request(kid, false)
		case key == "requests": // batches
			if kid.object { // Gemini nests requests.requests
				r.request(kid, false)
				continue
			}
			for _, item := range kid.kids {
				if p := item.field("params"); p != nil {
					r.request(p, false)
				} else {
					r.request(item, false)
				}
			}
		case key == "body" && kid.object: // a wrapped batch item: {"custom_id": ..., "body": {...}}
			r.request(kid, false)
		case skippedMembers[key] || isOpaque(key) || oauthMembers[strings.ToLower(key)]:
		case kid.str != nil && oauthSharedMembers[strings.ToLower(key)] && oauthExchange(func(y func(string) bool) {
			for _, k := range n.keys {
				if !y(k) {
					return
				}
			}
		}):
			r.credentials(kid) // an OAuth exchange value: only credentials go
		case modelListMembers[key]:
			r.credWalk(kid, key)
		case idMembers[key], idSuffix(key) && !r.credOnly:
			if r.credOnly {
				r.credWalk(kid, key)
			} else {
				r.idWalk(kid, key)
			}
		case (key == "text") && kid.str != nil && !r.credOnly:
			r.data(kid, key, false) // a plain string is user text, not a setting
		case settingMembers[key], r.credOnly:
			r.credWalk(kid, key)
		default:
			r.data(kid, key, false)
		}
	}
}

// rewrite parses body (one JSON value, or several as in JSON Lines), lets walk
// record edits, and returns the body with those edits applied.
func (r *redactor) rewrite(body []byte, walk func(*node)) ([]byte, error) {
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	var roots []*node
	for {
		n, err := parse(dec, body, 0)
		if err == io.EOF && len(bytes.TrimSpace(body[dec.InputOffset():])) == 0 {
			break
		}
		if err != nil {
			return body, errNotJSON
		}
		roots = append(roots, n)
	}
	if len(roots) == 0 {
		return body, errNotJSON
	}
	for _, n := range roots {
		walk(n)
	}
	if len(r.edits) == 0 {
		return body, nil
	}
	var out bytes.Buffer
	last := 0
	for _, e := range r.edits {
		out.Write(body[last:e.start])
		out.Write(e.repl)
		last = e.end
	}
	out.Write(body[last:])
	return out.Bytes(), nil
}
