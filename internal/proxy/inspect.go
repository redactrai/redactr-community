package proxy

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net/http"
	"net/url"
	"strings"
	"unicode/utf8"

	"golang.org/x/text/encoding"
	"golang.org/x/text/encoding/htmlindex"
	"golang.org/x/text/encoding/unicode/utf32"

	"github.com/redactrai/redactr-community/internal/scanner"
)

// errBinary says the content is binary: there is no text to scan.
var errBinary = errors.New("binary body: not inspected")

// maxNesting bounds multipart inside multipart.
const maxNesting = 2

// inspectJSON is the inspection for hosts that are not listed: only JSON
// bodies are redacted, and anything else passes.
func (h *bodyHandler) inspectJSON(header http.Header, body []byte) ([]byte, int, error) {
	if len(body) == 0 {
		return body, 0, nil
	}
	if strings.HasPrefix(strings.ToLower(header.Get("Content-Type")), "multipart/") {
		return body, 0, errMultipart
	}
	plain, err := decode(body, header.Get("Content-Encoding"))
	if err != nil {
		return body, 0, err
	}
	out, n, err := h.handleJSON(plain, true)
	if err != nil || n == 0 {
		return body, 0, err
	}
	header.Del("Content-Encoding")
	return out, n, nil
}

// inspect redacts one request body to a listed host. An error says why the
// body was not (or not fully) inspected; the returned bytes are then the best
// effort and equal the input when nothing was changed.
func (h *bodyHandler) inspect(header http.Header, body []byte) ([]byte, int, error) {
	return h.inspectEntity(header, body, 0)
}

// inspectEntity decodes the Content-Encoding of one message (the request or a
// multipart part), scans it by its media type and returns the new body. When it
// changes the body, it removes Content-Encoding from header.
func (h *bodyHandler) inspectEntity(header http.Header, body []byte, depth int) ([]byte, int, error) {
	if len(body) == 0 {
		return body, 0, nil
	}
	plain, err := decode(body, header.Get("Content-Encoding"))
	if err != nil {
		return body, 0, err
	}
	mt, params := splitMediaType(header.Get("Content-Type"))
	out, n, err := h.inspectPlain(plain, mt, params["charset"], params["boundary"], depth)
	if n == 0 {
		return body, 0, err // the original bytes, still encoded
	}
	// With n > 0 and err != nil the body was scanned as far as possible: the
	// redacted bytes are returned together with the reason it is incomplete.
	header.Del("Content-Encoding")
	return out, n, err
}

func splitMediaType(ct string) (string, map[string]string) {
	mt, params, err := mime.ParseMediaType(ct)
	if err != nil && mt == "" { // a malformed parameter: keep the type
		mt, _, _ = strings.Cut(ct, ";")
		mt = strings.ToLower(strings.TrimSpace(mt))
	}
	if params == nil {
		params = map[string]string{}
	}
	if err != nil && params["boundary"] == "" && strings.HasPrefix(mt, "multipart/") {
		// A stray parameter must not hide the boundary: the body would pass unscanned.
		for _, p := range strings.Split(ct, ";")[1:] {
			if k, v, ok := strings.Cut(p, "="); ok && strings.EqualFold(strings.TrimSpace(k), "boundary") {
				params["boundary"] = strings.Trim(strings.TrimSpace(v), `"`)
			}
		}
	}
	return mt, params
}

// looksJSON reports a body that starts like JSON and parses as JSON.
func looksJSON(text string) bool {
	t := strings.TrimSpace(text)
	return (strings.HasPrefix(t, "{") || strings.HasPrefix(t, "[")) && json.Valid([]byte(t))
}

func isJSONType(mt string) bool {
	return mt == "application/json" || strings.HasSuffix(mt, "+json") ||
		mt == "application/x-ndjson" || mt == "application/jsonl" || mt == "application/x-jsonlines"
}

func isTextType(mt string) bool {
	return strings.HasPrefix(mt, "text/") || strings.HasSuffix(mt, "+xml") ||
		mt == "application/xml" || mt == "application/javascript" || mt == "application/yaml" ||
		mt == "application/x-yaml" || mt == "application/graphql" || mt == "application/sql"
}

func isBinaryType(mt string) bool {
	for _, p := range []string{"image/", "audio/", "video/", "font/"} {
		if strings.HasPrefix(mt, p) {
			return true
		}
	}
	switch mt {
	case "application/octet-stream", "application/pdf", "application/zip", "application/gzip", "application/x-tar", "application/wasm":
		return true
	}
	return false
}

// fakeMediaText reports data that starts with a media magic but holds plain
// text after it: not a real container, so it is scanned.
func fakeMediaText(b []byte) bool {
	return hasMediaMagic(b) && !hasBinaryHead(b, 8) && !bytes.ContainsRune(b[min(8, len(b)):], 0) && !validMedia(b, false)
}

// inspectPlain scans a decoded body by its media type.
func (h *bodyHandler) inspectPlain(plain []byte, mt, charset, boundary string, depth int) ([]byte, int, error) {
	if fakeMediaText(plain) && !strings.HasPrefix(mt, "multipart/") {
		// Scan the text with the first 8 bytes replaced, so the magic does not
		// match again. Valid UTF-8 in those bytes is put back in the output.
		head := plain[:min(8, len(plain))]
		text := []byte("\uFFFD" + strings.ToValidUTF8(string(plain[min(8, len(plain)):]), "\uFFFD"))
		out, n, err := h.inspectPlain(text, mt, charset, boundary, depth)
		if n == 0 {
			return plain, 0, err
		}
		if utf8.Valid(head) && bytes.HasPrefix(out, []byte("\uFFFD")) {
			out = append(append([]byte{}, head...), out[len("\uFFFD"):]...)
		}
		return out, n, errors.Join(err, errors.New("media magic without a media structure: scanned as text"))
	}
	if strings.HasPrefix(mt, "multipart/") {
		return h.multipart(plain, boundary, depth)
	}
	// A real container is media whatever its label says (curl -d @img.png sends
	// a form-urlencoded label): a scan would corrupt it.
	if validMedia(plain, false) {
		return plain, 0, errBinary
	}
	// A file under octet-stream or SVG may be text (.env, .toml): look at the bytes.
	// A binary label is not trusted either: text under it is scanned.
	if isBinaryType(mt) {
		if sniffed, _, _, err := toUTF8(plain, charset); err != nil || !looksText(sniffed) {
			return plain, 0, errBinary
		}
	}
	text, conv, lossy, err := toUTF8(plain, charset)
	if err != nil {
		return plain, 0, err
	}
	var out string
	var n int
	var incomplete error // the body was scanned as text but is not what it claims
	switch {
	case mt == "application/x-www-form-urlencoded" && !looksJSON(text):
		out, n = h.form(text)
	case mt == "application/x-www-form-urlencoded": // curl -d labels JSON as a form
		out, n, incomplete = h.jsonOrText(text)
	case isJSONType(mt):
		out, n, incomplete = h.jsonOrText(text)
	case isTextType(mt):
		out, n = h.text(text)
	default:
		// No usable type: JSON if it parses, else text, else binary.
		if res, c, err := h.handleBody([]byte(text)); err == nil {
			out, n = string(res), c
		} else if !looksText(text) {
			return plain, 0, errBinary
		} else if t := strings.TrimSpace(text); strings.HasPrefix(t, "{") || strings.HasPrefix(t, "[") {
			out, n = h.text(text) // cut-off JSON: scan it, but it is incomplete
			incomplete = err
		} else {
			out, n = h.text(text)
		}
	}
	if incomplete == nil && (isTextType(mt) || mt == "application/x-www-form-urlencoded") {
		if strings.ContainsRune(text, 0) {
			// Text with NUL bytes and no decoder (UTF-16 or UTF-32 without a mark):
			// the rules cannot match across the NULs, so it is not stamped clean.
			incomplete = errors.New("NUL bytes in a text body: not fully inspected")
		} else if !utf8.ValidString(text) {
			// A binary body under a text label (curl -d @backup.tar.gz): it is
			// not text, so it is not stamped clean.
			incomplete = errors.New("invalid UTF-8 in a text body: not fully inspected")
		}
	}
	if lossy && incomplete == nil {
		// Invalid bytes became U+FFFD: a redaction still goes out, the stray
		// bytes in the body change, and the body counts as not fully inspected.
		incomplete = errors.New("invalid bytes for charset " + charset)
	}
	if n == 0 {
		return plain, 0, incomplete
	}
	enc, err := conv(out)
	if err != nil {
		return plain, 0, err
	}
	return enc, n, incomplete
}

// jsonOrText scans JSON; a body that does not parse is scanned as text and
// reported as incomplete.
func (h *bodyHandler) jsonOrText(text string) (string, int, error) {
	res, c, err := h.handleBody([]byte(text))
	if err == nil {
		return string(res), c, nil
	}
	out, n := h.text(text)
	return out, n, err
}

func (h *bodyHandler) text(text string) (string, int) {
	spans := h.find.Spans(text)
	if len(spans) == 0 {
		return text, 0
	}
	return scanner.Apply(text, spans), len(spans)
}

// form scans the values of a urlencoded body and keeps every other byte.
func (h *bodyHandler) form(text string) (string, int) {
	pairs := strings.Split(text, "&")
	exchange := oauthExchange(func(yield func(string) bool) {
		for _, p := range pairs {
			k, _, _ := strings.Cut(p, "=")
			if key, err := url.QueryUnescape(k); err == nil {
				k = key
			}
			if !yield(k) {
				return
			}
		}
	})
	total := 0
	for i, p := range pairs {
		k, v, ok := strings.Cut(p, "=")
		if !ok { // no "=": free text, not a pair
			if spans := h.find.Spans(p); len(spans) > 0 {
				pairs[i] = scanner.Apply(p, spans)
				total += len(spans)
			}
			continue
		}
		key, e1 := url.QueryUnescape(k)
		if e1 != nil {
			key = k
		}
		// The provider needs OAuth values as sent, as in a JSON body. A "code",
		// "state" or "code_challenge" is ambiguous: inside an OAuth exchange only
		// credentials go.
		lk := strings.ToLower(key)
		if oauthMembers[lk] {
			continue
		}
		credOnly := exchange && oauthSharedMembers[lk]
		val, e2 := url.QueryUnescape(v)
		if e1 != nil || e2 != nil { // not valid escaping: scan the raw text
			spans := h.find.SpansKeyed(key, v)
			if credOnly {
				spans = h.find.CredentialSpans(v)
			}
			if len(spans) > 0 {
				pairs[i] = k + "=" + scanner.Apply(v, spans)
				total += len(spans)
			}
			continue
		}
		spans := h.find.SpansKeyed(key, val)
		if credOnly {
			spans = h.find.CredentialSpans(val)
		}
		if len(spans) > 0 {
			pairs[i] = k + "=" + url.QueryEscape(scanner.Apply(val, spans))
			total += len(spans)
		}
	}
	if total == 0 {
		return text, 0
	}
	return strings.Join(pairs, "&"), total
}

// looksText reports whether the data is text that can be scanned. A real media
// container (see validMedia) is not text; data that only starts with media magic is.
func looksText(s string) bool {
	return utf8.ValidString(s) && !strings.ContainsRune(s, 0) && !validMedia([]byte(s), false)
}

// toUTF8 returns the body as UTF-8 text and a function that converts a changed
// text back to the original charset and byte order mark.
func toUTF8(b []byte, charset string) (string, func(string) ([]byte, error), bool, error) {
	same := func(s string) ([]byte, error) { return []byte(s), nil }
	var bom []byte
	var enc encoding.Encoding
	switch {
	// UTF-32 marks first: the UTF-32LE mark starts with the UTF-16LE mark.
	case bytes.HasPrefix(b, []byte{0xff, 0xfe, 0, 0}):
		bom, enc = b[:4], utf32.UTF32(utf32.LittleEndian, utf32.IgnoreBOM)
	case bytes.HasPrefix(b, []byte{0, 0, 0xfe, 0xff}):
		bom, enc = b[:4], utf32.UTF32(utf32.BigEndian, utf32.IgnoreBOM)
	case bytes.HasPrefix(b, []byte{0xff, 0xfe}):
		bom, enc = b[:2], mustEncoding("utf-16le")
	case bytes.HasPrefix(b, []byte{0xfe, 0xff}):
		bom, enc = b[:2], mustEncoding("utf-16be")
	case bytes.HasPrefix(b, []byte{0xef, 0xbb, 0xbf}):
		bom = b[:3]
	}
	if bom != nil {
		b = b[len(bom):]
	}
	if enc == nil {
		cs := strings.ToLower(strings.TrimSpace(charset))
		switch cs {
		case "", "utf-8", "utf8", "us-ascii", "ascii":
			// Text with no charset and a NUL in every second byte is UTF-16.
			if cs == "" && bom == nil {
				if len(b) >= 4 && len(b)%2 == 0 {
					if b[0] != 0 && b[1] == 0 && b[3] == 0 {
						enc = mustEncoding("utf-16le")
					} else if b[0] == 0 && b[1] != 0 && b[2] == 0 {
						enc = mustEncoding("utf-16be")
					}
				}
			}
		default:
			e, err := htmlindex.Get(cs)
			if err == nil && e == encoding.Replacement { // decodes everything to U+FFFD
				err = errors.New("replacement charset")
			}
			if err != nil {
				return "", nil, false, errors.New("unsupported charset " + charset + ": not inspected")
			}
			enc = e
		}
	}
	if enc == nil {
		if bom != nil { // a UTF-8 mark: the text has none, the restore adds it
			return string(b), func(s string) ([]byte, error) { return append(append([]byte{}, bom...), s...), nil }, false, nil
		}
		return string(b), same, false, nil
	}
	dec, err := enc.NewDecoder().Bytes(b)
	if err != nil {
		return "", nil, false, err
	}
	// The decode is lossy when an invalid byte became U+FFFD: the text then does
	// not encode back to the same bytes. A valid text may encode to other bytes.
	back, err := enc.NewEncoder().Bytes(dec)
	lossy := err != nil || bytes.ContainsRune(dec, utf8.RuneError) && !bytes.Equal(back, b)
	restore := func(s string) ([]byte, error) {
		// A character that the charset lacks becomes an HTML escape: no error.
		out, err := encoding.HTMLEscapeUnsupported(enc.NewEncoder()).Bytes([]byte(s))
		if err != nil {
			return nil, err
		}
		return append(append([]byte{}, bom...), out...), nil
	}
	return string(dec), restore, lossy, nil
}

func mustEncoding(name string) encoding.Encoding {
	e, err := htmlindex.Get(name)
	if err != nil {
		panic(err)
	}
	return e
}

// part scans one multipart part. A part with a Content-Transfer-Encoding is
// decoded, scanned and encoded again only when it changed.
func (h *bodyHandler) part(header http.Header, pb []byte, depth int) ([]byte, int, error) {
	cte := strings.ToLower(strings.TrimSpace(header.Get("Content-Transfer-Encoding")))
	if cte != "base64" && cte != "quoted-printable" {
		return h.inspectEntity(header, pb, depth)
	}
	var raw []byte
	var err error
	if cte == "base64" {
		raw, err = base64.StdEncoding.DecodeString(strings.Join(strings.Fields(string(pb)), ""))
	} else {
		raw, err = io.ReadAll(quotedprintable.NewReader(bytes.NewReader(pb)))
	}
	if err != nil {
		return pb, 0, errors.New("part with Content-Transfer-Encoding " + cte + " does not decode: not inspected")
	}
	inner := http.Header{"Content-Type": header.Values("Content-Type"), "Content-Encoding": header.Values("Content-Encoding")}
	out, n, err := h.inspectEntity(inner, raw, depth)
	if n == 0 {
		return pb, 0, err
	}
	header.Del("Content-Encoding") // the changed part is plain
	var enc bytes.Buffer
	if cte == "base64" {
		s := base64.StdEncoding.EncodeToString(out)
		for len(s) > 76 {
			enc.WriteString(s[:76] + "\r\n")
			s = s[76:]
		}
		enc.WriteString(s)
	} else {
		w := quotedprintable.NewWriter(&enc)
		w.Binary = true // keep every line break as it is
		_, _ = w.Write(out)
		_ = w.Close()
	}
	return enc.Bytes(), n, err
}

// multipart scans every part and rebuilds the body only when a part changes.
// A binary part is left alone.
func (h *bodyHandler) multipart(body []byte, boundary string, depth int) ([]byte, int, error) {
	if boundary == "" || depth >= maxNesting {
		return body, 0, errMultipart
	}
	mr := multipart.NewReader(bytes.NewReader(body), boundary)
	var out bytes.Buffer
	mw := multipart.NewWriter(&out)
	if err := mw.SetBoundary(boundary); err != nil {
		return body, 0, err
	}
	total := 0
	parts := 0           // parts written to out so far
	var incomplete error // the first part that could not be inspected fully
	// fail handles a reader error: the rewritten earlier parts stay, and the
	// rest of the body goes on as sent, so a secret in a readable part is gone.
	fail := func(err error) ([]byte, int, error) {
		at := delimiterStart(body, boundary, parts)
		if total == 0 || at < 0 {
			return body, 0, err
		}
		out.Write(body[at:])
		return out.Bytes(), total, err
	}
	for {
		part, err := mr.NextRawPart() // raw: keeps Content-Transfer-Encoding as sent
		if err == io.EOF {
			break
		}
		if err != nil {
			return fail(err)
		}
		pb, err := io.ReadAll(part)
		if err != nil {
			return fail(err)
		}
		nb, n, err := h.part(http.Header(part.Header), pb, depth+1)
		if errors.Is(err, errBinary) {
			err = nil
		}
		if err != nil { // keep this part as sent, scan the others, report it
			if incomplete == nil {
				incomplete = err
			}
			if n == 0 {
				nb = pb
			}
		}
		w, err := mw.CreatePart(part.Header)
		if err != nil {
			return fail(err)
		}
		if _, err := w.Write(nb); err != nil {
			return fail(err)
		}
		total += n
		parts++
	}
	if err := mw.Close(); err != nil {
		return body, 0, err
	}
	if total == 0 {
		return body, 0, incomplete
	}
	return out.Bytes(), total, incomplete
}

// delimiterStart returns the offset in body of the line break that comes before
// the delimiter line of part number idx (counting from 0), or -1 when there is
// no such delimiter or no line break before it.
func delimiterStart(body []byte, boundary string, idx int) int {
	delim := []byte("--" + boundary)
	for pos, n := 0, 0; pos < len(body); {
		end := bytes.IndexByte(body[pos:], '\n')
		line := body[pos:]
		if end >= 0 {
			line = body[pos : pos+end]
		}
		if rest, ok := bytes.CutPrefix(line, delim); ok {
			if r := bytes.TrimRight(rest, " \t\r"); len(r) == 0 || string(r) == "--" {
				if n == idx {
					switch {
					case pos >= 2 && body[pos-2] == '\r':
						return pos - 2
					case pos >= 1:
						return pos - 1
					}
					return -1
				}
				n++
			}
		}
		if end < 0 {
			break
		}
		pos += end + 1
	}
	return -1
}

var errMultipart = errors.New("multipart body: not inspected")

var (
	exemptPrefixes = []string{"x-amz-", "x-goog-", "x-ms-", "x-stainless-", "sec-", "anthropic-", "openai-", "x-ratelimit-"}
	exemptContains = []string{"key", "token", "auth", "secret", "signature", "credential", "session", "cookie", "password", "jwt", "assertion", "oidc"}
)

// exemptHeader reports whether a header carries a credential or a value that
// the provider or the transport needs unchanged.
func exemptHeader(name string) bool {
	n := strings.ToLower(name)
	switch n {
	case "host", "content-type", "content-length", "content-encoding", "user-agent",
		"upgrade", "connection", "accept", "accept-encoding", "te", "transfer-encoding",
		"idempotency-key", "x-request-id", "x-client-request-id", "traceparent", "tracestate":
		return true
	}
	for _, p := range exemptPrefixes {
		if strings.HasPrefix(n, p) {
			return true
		}
	}
	for _, s := range exemptContains {
		if strings.Contains(n, s) {
			return true
		}
	}
	return false
}

// authParams are query parameters that carry a credential for the provider.
var authParams = map[string]bool{
	"key": true, "api_key": true, "api-key": true, "apikey": true, "x-api-key": true,
	"x-goog-api-key": true, "access_token": true, "id_token": true, "refresh_token": true,
	"client_secret": true, "code": true, "sas_token": true, "token": true, "auth": true, "authorization": true,
}

// signedParams mark a URL whose query is covered by a signature.
var signedParams = map[string]bool{
	"sig": true, "signature": true, "x-amz-signature": true, "x-goog-signature": true,
	"x-amz-credential": true, "awsaccesskeyid": true, "x-amz-security-token": true,
}

// scanRequestMeta redacts credentials in the URL path, the URL query and the
// headers that are not credential carriers. It uses the credential rules only,
// because the broad rules would rewrite resource ids. It returns the number of
// redactions.
func (h *bodyHandler) scanRequestMeta(req *http.Request) int {
	n := 0
	if u := req.URL; u != nil {
		if !signedQuery(u.RawQuery) { // a signature may cover the path as well
			n += h.scanPath(u)
		}
		n += h.scanQuery(u)
	}
	for name, vals := range req.Header {
		if exemptHeader(name) {
			continue
		}
		for i, v := range vals {
			if spans := h.find.CredentialSpans(v); len(spans) > 0 {
				vals[i] = scanner.Apply(v, spans)
				n += len(spans)
			}
		}
	}
	return n
}

func (h *bodyHandler) scanPath(u *url.URL) int {
	segs := strings.Split(u.EscapedPath(), "/")
	n := 0
	for i, s := range segs {
		dec, err := url.PathUnescape(s)
		if err != nil {
			dec = s
		}
		if spans := h.find.CredentialSpans(dec); len(spans) > 0 {
			segs[i] = url.PathEscape(scanner.Apply(dec, spans))
			n += len(spans)
		}
	}
	if n == 0 {
		return 0
	}
	esc := strings.Join(segs, "/")
	if p, err := url.PathUnescape(esc); err == nil {
		u.Path, u.RawPath = p, esc
	}
	return n
}

// signedQuery reports a query that carries a signature parameter.
func signedQuery(raw string) bool {
	for _, p := range strings.Split(raw, "&") {
		k, _, _ := strings.Cut(p, "=")
		if dk, err := url.QueryUnescape(k); err == nil {
			k = dk
		}
		if signedParams[strings.ToLower(k)] {
			return true
		}
	}
	return false
}

func (h *bodyHandler) scanQuery(u *url.URL) int {
	if u.RawQuery == "" {
		return 0
	}
	pairs := strings.Split(u.RawQuery, "&")
	keys := make([]string, len(pairs))
	for i, p := range pairs {
		k, _, _ := strings.Cut(p, "=")
		if dk, err := url.QueryUnescape(k); err == nil {
			k = dk
		}
		keys[i] = strings.ToLower(k)
		if signedParams[keys[i]] {
			return 0 // a signature covers the query: any change breaks it
		}
	}
	n := 0
	for i, p := range pairs {
		k, v, ok := strings.Cut(p, "=")
		if !ok { // a bare token: a value with an empty key
			k, v = "", p
		} else if authParams[keys[i]] {
			continue
		}
		dec, err := url.QueryUnescape(v)
		if err != nil {
			dec = v
		}
		if spans := h.find.CredentialSpans(dec); len(spans) > 0 {
			pairs[i] = url.QueryEscape(scanner.Apply(dec, spans))
			if ok {
				pairs[i] = k + "=" + pairs[i]
			}
			n += len(spans)
		}
	}
	if n > 0 {
		u.RawQuery = strings.Join(pairs, "&")
	}
	return n
}
